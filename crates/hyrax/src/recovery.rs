#![forbid(unsafe_code)]

use crate::{
    Error, Result,
    config::Config,
    domain::run_label,
    engine::Paths,
    process::{self, ProcessIdentity},
    sandbox,
    store::{self, Store},
};
use rusqlite::params;
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
pub struct Recovery {
    pub interrupted: Vec<i64>,
    pub lost_attempts: Vec<i64>,
    pub removed_containers: Vec<String>,
    pub quarantined: Vec<String>,
}

fn recorded_identity(dir: &Path, nonce: &str, kind: &str) -> Option<ProcessIdentity> {
    let path = dir.join(format!("{nonce}-{kind}.json"));
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn alive(identity: &ProcessIdentity) -> bool {
    process::identity(identity.pid).is_ok_and(|now| now == *identity)
}

pub async fn recover(store: &Store, paths: &Paths, config: &Config) -> Result<Recovery> {
    let mut out = Recovery::default();
    let runs = store.call(|c| store::unfinished_runs(c)).await?;
    for run in &runs {
        if matches!(
            run.status,
            crate::domain::RunStatus::Created | crate::domain::RunStatus::Running
        ) {
            let id = run.id;
            store
                .tx(move |tx| {
                    let n = tx.execute(
                        "UPDATE runs SET status = 'interrupted' WHERE id = ?1 AND status IN ('created','running')",
                        [id],
                    )?;
                    if n == 1 {
                        store::event(tx, Some(id), None, None, "interrupted", json!({"reason": "owner exited without finalising"}))?;
                    }
                    Ok(())
                })
                .await?;
            out.interrupted.push(run.id);
        }
        let run_id = run.id;
        let live = store.call(move |c| store::live_attempts(c, run_id)).await?;
        for attempt in live {
            let mut quarantine = None;
            let dir = attempt.workspace_path.as_ref().map(PathBuf::from);
            if let (Some(dir), Some(nonce)) = (&dir, &attempt.supervisor_nonce) {
                let ids: Vec<ProcessIdentity> = ["supervisor", "worker"]
                    .iter()
                    .filter_map(|k| recorded_identity(dir, nonce, k))
                    .collect();
                if ids.is_empty() {
                    quarantine = Some(format!(
                        "attempt {}: registration evidence is missing or malformed",
                        attempt.id
                    ));
                }
                let started = Instant::now();
                let ids2 = ids.clone();
                let still = tokio::task::spawn_blocking(move || {
                    while started.elapsed() < Duration::from_secs(20) {
                        if !ids2.iter().any(alive) {
                            return false;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    ids2.iter().any(alive)
                })
                .await?;
                if still {
                    quarantine = Some(format!(
                        "attempt {} of {}: recorded process identity still alive after owner loss",
                        attempt.id,
                        run_label(run_id)
                    ));
                }
            }
            if let Some(name) = &attempt.container_id {
                let result: Result<bool> = match (&dir, &attempt.supervisor_nonce) {
                    (Some(dir), Some(nonce)) => (|| {
                        let bytes = crate::engine::read_bounded(
                            &dir.join(format!("{nonce}-request.json")),
                            128 * 1024,
                        )?;
                        let request: process::ProbeRequest = serde_json::from_slice(&bytes)?;
                        let owned = request.container.ok_or_else(|| {
                            Error::Quarantined("missing pinned container ownership intent".into())
                        })?;
                        if owned.name != *name
                            || owned.labels.get("hyrax.db") != Some(&store.uuid)
                            || owned.labels.get("hyrax.run") != Some(&run_id.to_string())
                            || owned.labels.get("hyrax.attempt") != Some(&attempt.id.to_string())
                        {
                            return Err(Error::Quarantined(
                                "container intent does not match the database/run/attempt".into(),
                            ));
                        }
                        owned.cleanup()
                    })(),
                    _ => Err(Error::Quarantined(
                        "container has no durable request/nonce".into(),
                    )),
                };
                match result {
                    Ok(true) => out.removed_containers.push(name.clone()),
                    _ => {
                        quarantine = Some(format!(
                            "container {name}: full ownership or cleanup could not be verified"
                        ))
                    }
                }
            }
            let attempt_id = attempt.id;
            let task_id = attempt.task_id;
            let max_infra = config.limits.max_infra_retries as i64;
            let q = quarantine.clone();
            store
                .tx(move |tx| {
                    tx.execute(
                        "UPDATE attempts SET status = 'lost', stop_reason = 'lost', finished_at = ?2 WHERE id = ?1 AND status IN ('starting','running')",
                        params![attempt_id, store::now()],
                    )?;
                    tx.execute(
                        "UPDATE tasks SET status = CASE WHEN infra_retries + 1 > ?3 THEN 'parked' ELSE 'ready' END,
                                          park_reason = CASE WHEN infra_retries + 1 > ?3 THEN 'attempt lost too often' ELSE park_reason END,
                                          infra_retries = infra_retries + 1, attempts_used = MAX(attempts_used - 1, 0), updated_at = ?4
                         WHERE id = ?1 AND current_attempt_id = ?2 AND status = 'running'",
                        params![task_id, attempt_id, max_infra, store::now()],
                    )?;
                    store::event(tx, Some(run_id), Some(task_id), Some(attempt_id), "lost", json!({"quarantine": q}))?;
                    if let Some(reason) = &q {
                        tx.execute(
                            "INSERT INTO quarantine(run_id, attempt_id, reason, evidence_json, created_at) VALUES (?1, ?2, ?3, '{}', ?4)",
                            params![run_id, attempt_id, reason, store::now()],
                        )?;
                    }
                    Ok(())
                })
                .await?;
            out.lost_attempts.push(attempt.id);
            if let Some(q) = quarantine {
                out.quarantined.push(q);
            }
        }
        store
            .tx(move |tx| {
                tx.execute(
                    "UPDATE tasks SET status = 'ready', updated_at = ?2 WHERE run_id = ?1 AND status = 'running'
                     AND (current_attempt_id IS NULL OR current_attempt_id IN (SELECT id FROM attempts WHERE status NOT IN ('starting','running')))",
                    params![run_id, store::now()],
                )?;
                Ok(())
            })
            .await?;
    }
    if let Ok(runtime) = sandbox::runtime(&config.container) {
        let uuid = store.uuid.clone();
        let rt = runtime.clone();
        if let Ok(Ok(list)) =
            tokio::task::spawn_blocking(move || sandbox::list_owned(&rt, &uuid)).await
        {
            for (name, _) in list {
                let reason = format!(
                    "orphan container {name}: cannot associate full durable run/attempt intent; automatic removal refused"
                );
                let saved = reason.clone();
                store.tx(move|tx|{
                    tx.execute("INSERT INTO quarantine(run_id,attempt_id,reason,evidence_json,created_at) SELECT NULL,NULL,?1,'{}',?2 WHERE NOT EXISTS(SELECT 1 FROM quarantine WHERE reason=?1 AND resolved_at IS NULL)",params![saved,store::now()])?;
                    Ok(())
                }).await?;
                out.quarantined.push(reason);
            }
        }
    }
    let _ = paths;
    Ok(out)
}

pub async fn ensure_no_quarantine(store: &Store) -> Result<()> {
    if let Some(state) = store.path.parent() {
        for marker in [crate::doctor::QUARANTINE_MARKER, "m0-quarantine.json"] {
            if state.join(marker).try_exists()? {
                return Err(Error::Quarantined(format!(
                    "unresolved doctor resource marker: {marker}"
                )));
            }
        }
    }
    let open = store.call(|c| store::open_quarantines(c)).await?;
    if let Some((id, run, reason)) = open.first() {
        return Err(Error::Quarantined(format!(
            "Q-{id}{}: {reason}. Inspect it and run `hyrax reconcile {}`",
            run.map(|r| format!(" ({})", run_label(r)))
                .unwrap_or_default(),
            run.map(run_label).unwrap_or_else(|| "orphans".into())
        )));
    }
    Ok(())
}

pub async fn reconcile(
    store: &Store,
    _config: &Config,
    run: Option<i64>,
    confirm: &[i64],
) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    let rows = store
        .call(move |c| {
            let mut s = c.prepare(
                "SELECT q.id, q.reason, a.workspace_path, a.supervisor_nonce, a.container_id, q.run_id
                 FROM quarantine q LEFT JOIN attempts a ON a.id = q.attempt_id
                 WHERE q.resolved_at IS NULL AND (q.run_id IS ?1 OR q.run_id IS NULL)",
            )?;
            let rows = s
                .query_map([run], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .await?;
    for (id, reason, ws, nonce, container, owner_run) in rows {
        let mut verified = false;
        if let (Some(ws), Some(nonce)) = (&ws, &nonce) {
            let dir = PathBuf::from(ws);
            let ids: Vec<_> = ["supervisor", "worker"]
                .into_iter()
                .map(|kind| recorded_identity(&dir, nonce, kind))
                .collect();
            verified = ids.iter().all(Option::is_some) && !ids.iter().flatten().any(alive);
            if container.is_some() {
                verified &= match crate::engine::read_bounded(
                    &dir.join(format!("{nonce}-request.json")),
                    128 * 1024,
                )
                .ok()
                .and_then(|b| serde_json::from_slice::<process::ProbeRequest>(&b).ok())
                .and_then(|r| r.container)
                {
                    Some(owned) if owned.labels.get("hyrax.db") == Some(&store.uuid) => {
                        tokio::task::spawn_blocking(move || owned.cleanup())
                            .await?
                            .unwrap_or(false)
                    }
                    _ => false,
                };
            }
        }
        let resolution = if verified {
            Some("verified: recorded processes/containers are gone")
        } else if confirm.contains(&id) {
            Some("resolved explicitly by the user")
        } else {
            None
        };
        match resolution {
            Some(text) => {
                let t = text.to_owned();
                store
                    .tx(move |tx| {
                        tx.execute("UPDATE quarantine SET resolved_at = ?2, resolution = ?3 WHERE id = ?1", params![id, store::now(), t])?;
                        store::event(tx, owner_run, None, None, "quarantine_resolved", json!({"quarantine": id, "resolution": t}))?;
                        Ok(())
                    })
                    .await?;
                lines.push(format!("Q-{id}: resolved ({text})"));
            }
            None => lines.push(format!(
                "Q-{id}: UNRESOLVED — {reason}. Verify the resources yourself, then run `hyrax reconcile {} --confirm Q-{id}`",
                run.map(run_label).unwrap_or_else(||"orphans".into())
            )),
        }
    }
    Ok(lines)
}
