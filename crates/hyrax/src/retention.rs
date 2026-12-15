#![forbid(unsafe_code)]
use crate::{
    Error, Result,
    engine::{Paths, read_bounded},
    process::{self, ProbeRequest, ProbeResult},
    snapshot,
    store::{self, Store},
};
use rusqlite::params;
use std::path::PathBuf;

pub async fn clean(store: &Store, paths: &Paths, run: i64) -> Result<u32> {
    crate::recovery::ensure_no_quarantine(store).await?;
    let row = store.call(move |c| store::get_run(c, run)).await?;
    if !row.status.is_final() {
        return Err(Error::Usage("only finished runs can be cleaned".into()));
    }
    let attempts = store.call(move |c| store::attempts(c, run)).await?;
    let root = paths.run_dir(run);
    for attempt in attempts {
        if matches!(
            attempt.status,
            crate::domain::AttemptStatus::Starting | crate::domain::AttemptStatus::Running
        ) {
            return Err(Error::Quarantined(
                "run has a live attempt; cleanup refused".into(),
            ));
        }
        if let Some(nonce) = attempt.supervisor_nonce {
            let dir =
                PathBuf::from(attempt.workspace_path.ok_or_else(|| {
                    Error::Quarantined("attempt has no resource directory".into())
                })?);
            if !dir.starts_with(root.join("attempts")) {
                return Err(Error::Quarantined(
                    "attempt directory is outside its run".into(),
                ));
            }
            if !root.join("attempts").try_exists()? {
                continue;
            }
            let result: ProbeResult = serde_json::from_slice(&read_bounded(
                &dir.join(format!("{nonce}-result.json")),
                64 * 1024,
            )?)?;
            if !result.direct_child_reaped || result.quarantined {
                return Err(Error::Quarantined(
                    "attempt cleanup was never established".into(),
                ));
            }
            for kind in ["supervisor", "worker"] {
                let identity: process::ProcessIdentity = serde_json::from_slice(&read_bounded(
                    &dir.join(format!("{nonce}-{kind}.json")),
                    4096,
                )?)?;
                if process::identity(identity.pid).is_ok_and(|now| now == identity) {
                    return Err(Error::Quarantined(
                        "recorded attempt identity is still alive".into(),
                    ));
                }
            }
            if attempt.container_id.is_some() {
                let request: ProbeRequest = serde_json::from_slice(&read_bounded(
                    &dir.join(format!("{nonce}-request.json")),
                    128 * 1024,
                )?)?;
                let owned = request.container.ok_or_else(|| {
                    Error::Quarantined("missing pinned container ownership".into())
                })?;
                if owned.labels.get("hyrax.db") != Some(&store.uuid)
                    || owned.labels.get("hyrax.run") != Some(&run.to_string())
                    || owned.labels.get("hyrax.attempt") != Some(&attempt.id.to_string())
                {
                    return Err(Error::Quarantined(
                        "cleanup intent ownership differs from the database".into(),
                    ));
                }
                if !tokio::task::spawn_blocking(move || owned.cleanup()).await?? {
                    return Err(Error::Quarantined("container cleanup not verified".into()));
                }
            }
        }
    }
    let mut removed = 0;
    for name in ["snapshot", "attempts"] {
        let path = root.join(name);
        if path.try_exists()? {
            snapshot::remove(&path)?;
            removed += 1;
        }
    }
    store
        .tx(move |tx| {
            store::event(
                tx,
                Some(run),
                None,
                None,
                "cleaned",
                serde_json::json!({"removed":["snapshot","attempts"],"ownership_verified":true}),
            )?;
            Ok(())
        })
        .await?;
    Ok(removed)
}

pub async fn retain_failed(store: &Store, paths: &Paths, keep: u32) -> Result<()> {
    retain(store, paths, "('failed','partial','cancelled')", keep).await
}

pub async fn retain_completed(store: &Store, paths: &Paths, keep: u32) -> Result<()> {
    retain(store, paths, "('completed')", keep).await
}

async fn retain(store: &Store, paths: &Paths, statuses: &'static str, keep: u32) -> Result<()> {
    let runs=store.call(move|c|{
        let mut q=c.prepare(&format!("SELECT id FROM runs WHERE status IN {statuses} AND NOT EXISTS(SELECT 1 FROM events WHERE run_id=runs.id AND type='cleaned') ORDER BY id DESC LIMIT -1 OFFSET ?1"))?;
        Ok(q.query_map([keep],|r|r.get::<_,i64>(0))?.collect::<rusqlite::Result<Vec<_>>>()?)
    }).await?;
    if !runs.is_empty() {
        crate::resources::invalidate();
    }
    for run in runs.into_iter().take(100) {
        match clean(store, paths, run).await {
            Ok(_) => {}
            Err(e) => {
                let detail = e.to_string();
                store
                    .tx(move |tx| {
                        store::event(
                            tx,
                            Some(run),
                            None,
                            None,
                            "retention_preserved",
                            serde_json::json!({"reason":detail}),
                        )?;
                        tx.execute(
                            "UPDATE runs SET stop_reason=COALESCE(stop_reason,?2) WHERE id=?1",
                            params![run, "retention needs manual reconciliation"],
                        )?;
                        Ok(())
                    })
                    .await?;
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn failed_retention_keeps_the_newest_work_tree_and_all_records() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        crate::artifact::private_dir(temp.path()).unwrap();
        let state = temp.path().join("state");
        crate::artifact::private_dir(&state).unwrap();
        let paths = Paths {
            home: temp.path().to_path_buf(),
            config_dir: temp.path().join("config"),
            db: state.join("hyrax.db"),
            state,
        };
        let store = Store::start(paths.db.clone(), false).unwrap();
        for _ in 0..3 {
            store.tx(|tx|{tx.execute("INSERT INTO runs(project_path,mode,status,budget_seconds,deadline_at,config_hash,profile,workers,created_at) VALUES('/fixture','audit','failed',1,'2000-01-01T00:00:00Z','hash','host-readonly',1,'2000-01-01T00:00:00Z')",[])?;Ok(())}).await.unwrap();
        }
        for run in 1..=3 {
            let root = paths.run_dir(run);
            crate::artifact::private_dir(&root.join("snapshot")).unwrap();
            std::fs::write(root.join("report.md"), "retained report").unwrap();
        }
        retain_failed(&store, &paths, 1).await.unwrap();
        assert!(!paths.run_dir(1).join("snapshot").exists());
        assert!(!paths.run_dir(2).join("snapshot").exists());
        assert!(paths.run_dir(3).join("snapshot").exists());
        for run in 1..=3 {
            assert!(paths.run_dir(run).join("report.md").exists());
        }
        assert_eq!(
            store
                .call(|c| Ok(c.query_row("SELECT count(*) FROM runs", [], |r| r.get::<_, i64>(0))?))
                .await
                .unwrap(),
            3
        );
    }
}
