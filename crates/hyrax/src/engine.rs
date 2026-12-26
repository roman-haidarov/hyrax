#![forbid(unsafe_code)]

use crate::{
    Error, Result, artifact,
    config::{Config, ProjectConfig, RoleUse, parse_duration},
    doctor::{SupportMatrix, SupportRow},
    domain::{
        AttemptStatus, Mode, Profile, ProviderName, Role, RunStatus, Stage, StopReason, TaskEvent,
        TaskStatus, actual_vendor, run_label, transition,
    },
    git,
    process::{self, ProbeRequest},
    providers::{self, Provider, Request},
    report, roles, sandbox, snapshot,
    store::{self, NewTask, RunRow, Store, TaskRow},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub state: PathBuf,
    pub config_dir: PathBuf,
    pub db: PathBuf,
}

impl Paths {
    pub fn from_env() -> Result<Self> {
        let home = PathBuf::from(
            std::env::var_os("HOME").ok_or_else(|| Error::Usage("HOME is required".into()))?,
        );
        if !home.is_absolute() {
            return Err(Error::Usage("HOME must be absolute".into()));
        }
        let state = home.join(".hyrax");
        Ok(Self {
            config_dir: home.join(".config/hyrax"),
            db: state.join("hyrax.db"),
            home,
            state,
        })
    }
    pub fn run_dir(&self, run: i64) -> PathBuf {
        self.state.join("runs").join(run_label(run))
    }
    pub fn support(&self) -> PathBuf {
        self.state.join("support.json")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Frozen {
    pub config: Config,
    pub project: ProjectConfig,
    pub project_policy_hash: String,
    pub prompts: BTreeMap<String, String>,
    pub support: Vec<SupportRow>,
    pub hyrax_version: String,
    pub build_sha: String,
    pub feedback: Option<String>,
    pub previous_report: Option<String>,
    pub notes: Vec<String>,
}

impl Frozen {
    pub fn hash(&self) -> Result<String> {
        Ok(artifact::sha256(&serde_json::to_vec(self)?))
    }
    pub fn candidates(&self, role: Role, profile: Profile) -> Vec<(RoleUse, SupportRow)> {
        self.config
            .role(role.as_str())
            .into_iter()
            .filter_map(|u| {
                let row = self.support.iter().find(|row| {
                    row.provider.as_str() == u.provider
                        && row.profile == profile
                        && row.verified
                        && row.model.as_deref() == Some(u.model.as_str())
                        && row.effort == u.effort
                })?;
                Some((u, row.clone()))
            })
            .collect()
    }
}

pub fn load_frozen(run_dir: &Path) -> Result<Frozen> {
    let bytes = read_bounded(&run_dir.join("frozen.json"), 8 * 1024 * 1024)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn load_manifest(run_dir: &Path) -> Result<snapshot::Manifest> {
    let bytes = read_bounded(&run_dir.join("manifest.json"), 256 * 1024 * 1024)?;
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::Policy(format!(
            "{} exceeds {max} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

#[derive(Debug, Clone)]
pub struct RunRequest {
    pub mode: Mode,
    pub project: PathBuf,
    pub goal: Option<String>,
    pub spec: Option<PathBuf>,
    pub base: Option<String>,
    pub head: Option<String>,
    pub workers: Option<u32>,
    pub budget: Option<String>,
    pub profile: Option<Profile>,
    pub config: Config,
    pub parent: Option<i64>,
}

pub async fn create_run(store: &Store, paths: &Paths, req: RunRequest) -> Result<i64> {
    if matches!(req.mode, Mode::Develop | Mode::Fix) {
        return Err(Error::Usage(
            "develop and fix need the verified container writing profile and the merge queue (milestone M3), which this version does not implement; use audit or review".into(),
        ));
    }
    let project = git::toplevel(&req.project)?;
    let project_config = ProjectConfig::load(&project)?;
    let policy_hash = project_config.policy_hash()?;
    {
        let p = project.clone();
        let h = policy_hash.clone();
        let trusted = store.call(move |c| store::is_trusted(c, &p, &h)).await?;
        if !trusted {
            return Err(Error::Usage(format!(
                "project policy {} is not approved for unattended use; review it with `hyrax trust` in {}",
                &policy_hash[..12],
                project.display()
            )));
        }
    }
    let config = req.config.clone();
    crate::retention::retain_failed(store, paths, config.limits.keep_failed).await?;
    crate::retention::retain_completed(store, paths, config.limits.keep_completed).await?;
    crate::resources::check(&paths.state, None, &config.limits)?;
    let profile = req.profile.unwrap_or(Profile::ContainerReadonly);
    match profile {
        Profile::HostReadonly if !config.policy.host_readonly => {
            return Err(Error::Usage(
                "host-readonly needs policy.host_readonly = true (explicit opt-in; not a security boundary)".into(),
            ));
        }
        Profile::ContainerWrite | Profile::Attended => {
            return Err(Error::Usage(
                "writing profiles are not available in this version".into(),
            ));
        }
        _ => {}
    }
    let support: SupportMatrix = match read_bounded(&paths.support(), 16 * 1024 * 1024) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(_) => {
            return Err(Error::Preflight(
                "no verified provider support matrix; run `hyrax doctor --live` first".into(),
            ));
        }
    };
    let support_rows = fast_preflight(&config, &support, profile).await?;
    let mut frozen = Frozen {
        config: config.clone(),
        project: project_config.clone(),
        project_policy_hash: policy_hash.clone(),
        prompts: BTreeMap::new(),
        support: support_rows,
        hyrax_version: env!("CARGO_PKG_VERSION").into(),
        build_sha: env!("HYRAX_BUILD_SHA").into(),
        feedback: None,
        previous_report: None,
        notes: if crate::doctor::fixture_enabled() {
            vec!["SYNTHETIC FIXTURE: this run proves controller behavior only; it is not a real-model audit or profile qualification.".into()]
        } else {
            vec![]
        },
    };
    let needed: &[Role] = match req.mode {
        Mode::Audit => &[
            Role::Planner,
            Role::Scanner,
            Role::Aggregator,
            Role::Verifier,
        ],
        _ => &[Role::Scanner, Role::Aggregator, Role::Verifier],
    };
    for role in needed {
        if frozen.candidates(*role, profile).is_empty() {
            return Err(Error::Preflight(format!(
                "role {} has no provider verified for profile {}; check `hyrax doctor` and [roles.{}]",
                role.as_str(),
                profile.as_str(),
                role.as_str()
            )));
        }
    }
    let vendors: BTreeSet<String> = frozen
        .support
        .iter()
        .filter(|r| r.profile == profile)
        .filter_map(|r| r.vendor.clone())
        .collect();
    if vendors.len() < 2 {
        frozen.notes.push(format!(
            "Degraded preview: only {} independent model vendor(s) verified in {}; independent verification is limited.",
            vendors.len(),
            profile.as_str()
        ));
    }
    for (role, _) in roles::SCHEMA_ROLES {
        frozen.prompts.insert(
            role.as_str().into(),
            roles::load_prompt(&paths.config_dir, role)?,
        );
    }
    let spec_text = match &req.spec {
        Some(path) => {
            let text = String::from_utf8(read_bounded(path, 256 * 1024)?)
                .map_err(|_| Error::Usage("--spec must be UTF-8 text of at most 256 KiB".into()))?;
            Some(text)
        }
        None => None,
    };
    let goal = match (&req.goal, &spec_text) {
        (Some(g), _) => g.clone(),
        (None, Some(s)) => s.clone(),
        (None, None) if req.mode == Mode::Review => "Review the patch for defects".into(),
        (None, None) => {
            return Err(Error::Usage(
                "audit needs --goal TEXT or --spec FILE".into(),
            ));
        }
    };
    if goal.len() > 256 * 1024 {
        return Err(Error::Usage("goal too long".into()));
    }
    let patterns = config.redactions()?;
    if crate::redaction::json(&config, &patterns)? != serde_json::to_value(&config)? {
        return Err(Error::Usage("configuration contains a configured secret; use environment names and minimal auth files".into()));
    }
    let redacted_goal = crate::redaction::text(&goal, patterns.clone())?;
    if redacted_goal != goal {
        frozen.notes.push(
            "Goal contains semantic redaction: configured secret replaced with [REDACTED].".into(),
        );
    }
    let goal = redacted_goal;
    let (base_ref, base_sha, head_ref, head_sha) = {
        let project = project.clone();
        let mode = req.mode;
        let base = req.base.clone();
        let head = req.head.clone();
        tokio::task::spawn_blocking(move || -> Result<_> {
            match mode {
                Mode::Review => {
                    let base =
                        base.ok_or_else(|| Error::Usage("review needs --base REF".into()))?;
                    let head = head.unwrap_or_else(|| "HEAD".into());
                    let b = git::rev_parse(&project, &base)?;
                    let h = git::rev_parse(&project, &head)?;
                    Ok((Some(base), Some(b), Some(head), Some(h)))
                }
                _ => {
                    let base = base.or(head).unwrap_or_else(|| "HEAD".into());
                    let b = git::rev_parse(&project, &base)?;
                    Ok((Some(base), Some(b.clone()), None, None))
                }
            }
        })
        .await??
    };
    let budget = parse_duration(req.budget.as_deref().unwrap_or(&config.limits.run_budget))?;
    if budget <= parse_duration(&config.limits.deadline_reserve)? {
        return Err(Error::Usage(
            "run budget must exceed deadline_reserve".into(),
        ));
    }
    let workers = req.workers.unwrap_or(config.limits.workers);
    if !(1..=16).contains(&workers) {
        return Err(Error::Usage("--workers must be 1..=16".into()));
    }
    if let Some(parent) = req.parent {
        let parent_dir = paths.run_dir(parent);
        frozen.previous_report = read_bounded(&parent_dir.join("report.md"), 4 * 1024 * 1024)
            .ok()
            .map(|b| truncate(&String::from_utf8_lossy(&b), 32 * 1024));
        let fb = store
            .call(move |c| {
                let mut s = c.prepare(
                    "SELECT content FROM feedback WHERE run_id = ?1 AND consumed_by_run_id IS NULL ORDER BY id",
                )?;
                let rows = s
                    .query_map([parent], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await?;
        if !fb.is_empty() {
            frozen.feedback = Some(truncate(&fb.join("\n\n"), 32 * 1024));
        }
    }
    let before = serde_json::to_value(&frozen)?;
    let after = crate::redaction::json(&frozen, &patterns)?;
    if before != after {
        frozen = serde_json::from_value(after)?;
        frozen.notes.push("Configured secret redaction changed durable inputs; affected evidence is semantically redacted.".into());
    }
    let config_hash = frozen.hash()?;
    let frozen_bytes = serde_json::to_vec_pretty(&frozen)?;
    let project_s = project.to_string_lossy().into_owned();
    if crate::redaction::contains(project_s.as_bytes(), &config.redactions()?) {
        return Err(Error::Usage(
            "configured secret in project path; refusing durable metadata".into(),
        ));
    }
    let mode = req.mode;
    let parent = req.parent;
    let goal_c = goal.clone();
    let spec_path = req.spec.as_ref().map(|p| p.to_string_lossy().into_owned());
    let input_name = format!("{}.json", artifact::nonce()?);
    let input_artifact =
        artifact::publish(&paths.state.join("inputs"), &input_name, &frozen_bytes)?;
    let input_path = format!("inputs/{input_name}");
    let runs_dir = paths.state.join("runs");
    let frozen_copy = frozen_bytes.clone();
    let staging = runs_dir.join(format!(".staging-{}", artifact::nonce()?));
    {
        let (staging, frozen) = (staging.clone(), frozen_copy.clone());
        tokio::task::spawn_blocking(move || -> Result<()> {
            artifact::private_dir(&staging)?;
            artifact::publish(&staging, "frozen.json", &frozen)?;
            Ok(())
        })
        .await??;
    }
    let created = store
        .tx(move |tx| {
            tx.execute(
                "INSERT INTO runs(project_path, mode, goal, spec_path, base_ref, base_sha, head_ref, head_sha, status, budget_seconds, deadline_at, parent_run_id, config_hash, profile, workers, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'created', ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![project_s, mode.as_str(), goal_c, spec_path, base_ref, base_sha, head_ref, head_sha,
                    budget.as_secs() as i64, store::time_plus(budget), parent, config_hash, profile.as_str(), workers, store::now()],
            )?;
            let id = tx.last_insert_rowid();
            tx.execute("INSERT INTO artifacts(owner_id, generation, kind, relative_path, sha256, size, state) VALUES (?1, 1, 'run_inputs', ?2, ?3, ?4, 'published')",
                params![id, input_path, input_artifact.sha256, input_artifact.size as i64])?;
            if let Some(parent) = parent {
                tx.execute(
                    "UPDATE feedback SET consumed_by_run_id = ?1 WHERE run_id = ?2 AND consumed_by_run_id IS NULL",
                    params![id, parent],
                )?;
            }
            store::event(tx, Some(id), None, None, "run_created",
                json!({"mode": mode.as_str(), "profile": profile.as_str(), "parent": parent, "workers": workers}))?;
            Ok(id)
        })
        .await;
    let run_id = match created {
        Ok(id) => id,
        Err(e) => {
            let _ = snapshot::remove(&staging);
            return Err(e);
        }
    };
    let run_dir = runs_dir.join(run_label(run_id));
    tokio::task::spawn_blocking(move || install_run_dir(&runs_dir, &staging, &run_dir)).await??;
    Ok(run_id)
}

fn install_run_dir(runs_dir: &Path, staging: &Path, run_dir: &Path) -> Result<()> {
    if std::fs::symlink_metadata(run_dir).is_ok() {
        let name = run_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let aside = runs_dir.join(format!(".stale-{name}-{}", artifact::nonce()?));
        std::fs::rename(run_dir, &aside)?;
    }
    std::fs::rename(staging, run_dir)?;
    std::fs::File::open(runs_dir)?.sync_all()?;
    Ok(())
}

async fn fast_preflight(
    config: &Config,
    support: &SupportMatrix,
    profile: Profile,
) -> Result<Vec<SupportRow>> {
    let mut rows = Vec::new();
    for row in support
        .rows
        .iter()
        .filter(|r| r.profile == profile && r.verified)
    {
        if !crate::doctor::qualification_allowed(row)
            || row.policy_fingerprint != crate::doctor::fingerprint(config, row.provider, profile)?
        {
            continue;
        }
        let row = row.clone();
        let cfg = config.provider(row.provider);
        let container = config.container.clone();
        let ok = tokio::task::spawn_blocking(move || -> Result<(bool, SupportRow)> {
            if profile.is_container() {
                let Some(pc) = cfg.container else {
                    return Ok((false, row));
                };
                let runtime = sandbox::runtime(&container)?;
                let (code, out) = sandbox::runtime_command(
                    &runtime,
                    &["image", "inspect", "--format", "{{.Id}}", &pc.image],
                    Duration::from_secs(30),
                )?;
                let same = code == 0 && Some(out.trim()) == row.image_id.as_deref();
                Ok((same, row))
            } else {
                let current = crate::config::resolve_binary(&cfg.binary);
                let same = match (&current, &row.binary, &row.binary_sha256) {
                    (Some(now), Some(then), Some(hash)) => {
                        now == then && artifact::file_hash(now)? == *hash
                    }
                    _ => false,
                };
                Ok((same, row))
            }
        })
        .await??;
        if ok.0 {
            rows.push(ok.1);
        }
    }
    if rows.is_empty() {
        return Err(Error::Preflight(format!(
            "no provider is verified for {} with the currently installed binaries/images; run `hyrax doctor --live --profile {}`",
            profile.as_str(),
            profile.as_str()
        )));
    }
    Ok(rows)
}

async fn restore_inputs(store: &Store, paths: &Paths, run: i64) -> Result<()> {
    let recorded: Option<(String, String, i64)> = store.call(move |c| {
        Ok(c.query_row("SELECT relative_path, sha256, size FROM artifacts WHERE owner_id=?1 AND kind='run_inputs' AND state='published'", [run], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?)
    }).await?;
    let (relative, hash, size) = recorded.ok_or_else(|| {
        Error::Policy(
            "run inputs have no durable artifact anchor; legacy run must be archived, not resumed"
                .into(),
        )
    })?;
    artifact::validate_relative(Path::new(&relative))?;
    let bytes = read_bounded(&paths.state.join(relative), 8 * 1024 * 1024)?;
    if bytes.len() as i64 != size || artifact::sha256(&bytes) != hash {
        return Err(Error::Quarantined("canonical run inputs changed".into()));
    }
    let dir = paths.run_dir(run);
    artifact::private_dir(&dir)?;
    let target = dir.join("frozen.json");
    if !target.try_exists()? {
        artifact::publish(&dir, "frozen.json", &bytes)?;
    }
    if read_bounded(&target, 8 * 1024 * 1024)? != bytes {
        return Err(Error::Quarantined(
            "run-directory inputs differ from their durable anchor".into(),
        ));
    }
    Ok(())
}

async fn anchor_manifest(store: &Store, dir: &Path, run: i64) -> Result<()> {
    let hash = artifact::file_hash(&dir.join("manifest.json"))?;
    let size = std::fs::metadata(dir.join("manifest.json"))?.len();
    let diff = if dir.join("diff.json").exists() {
        Some((
            artifact::file_hash(&dir.join("diff.json"))?,
            std::fs::metadata(dir.join("diff.json"))?.len(),
        ))
    } else {
        None
    };
    store.tx(move |tx| {
        let tasks: i64 = tx.query_row("SELECT count(*) FROM tasks WHERE run_id=?1", [run], |r| r.get(0))?;
        for (kind, hash, size) in std::iter::once(("manifest", hash, size)).chain(diff.map(|(h,s)| ("diff",h,s))) {
            let old: Option<String> = tx.query_row("SELECT sha256 FROM artifacts WHERE owner_id=?1 AND kind=?2 AND state='published'", params![run,kind], |r|r.get(0)).optional()?;
            match old {
                Some(old) if old == hash => {},
                Some(_) => return Err(Error::Quarantined(format!("{kind} changed after publication"))),
                None if tasks > 0 => return Err(Error::Quarantined(format!("{kind} has no durable anchor"))),
                None => { tx.execute("INSERT INTO artifacts(owner_id,generation,kind,relative_path,sha256,size,state) VALUES (?1,1,?2,?3,?4,?5,'published')", params![run,kind,format!("runs/{}/{kind}.json",run_label(run)),hash,size as i64])?; }
            }
        }
        Ok(())
    }).await
}

fn verify_snapshot(run: &RunRow, dir: &Path, manifest: &snapshot::Manifest) -> Result<()> {
    let expected = run.head_sha.as_ref().or(run.base_sha.as_ref());
    if expected != Some(&manifest.commit) || !snapshot::verify(&dir.join("snapshot"), manifest)? {
        return Err(Error::Quarantined(
            "snapshot bytes, paths, types, permissions or pinned commit changed".into(),
        ));
    }
    if run.mode == Mode::Review && !dir.join("diff.json").is_file() {
        return Err(Error::Quarantined("review diff missing".into()));
    }
    Ok(())
}

pub async fn validate_resume(store: &Store, paths: &Paths, run: i64) -> Result<()> {
    restore_inputs(store, paths, run).await?;
    let dir = paths.run_dir(run);
    let frozen = load_frozen(&dir)?;
    let row = store.call(move |c| store::get_run(c, run)).await?;
    if frozen.hash()? != row.config_hash || frozen.hyrax_version != env!("CARGO_PKG_VERSION") {
        return Err(Error::Preflight(
            "frozen inputs/build changed; resume refused".into(),
        ));
    }
    let matrix = SupportMatrix {
        rows: frozen.support.clone(),
        ..Default::default()
    };
    let applicable = fast_preflight(&frozen.config, &matrix, row.profile).await?;
    if applicable.len() != frozen.support.len() {
        return Err(Error::Preflight(
            "one or more frozen CLI/profile identities changed; resume refused".into(),
        ));
    }
    if dir.join("manifest.json").try_exists()? {
        let anchored = store.call(move|c|Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM artifacts WHERE owner_id=?1 AND kind='manifest' AND state='published')",[run],|r|r.get::<_,bool>(0))?)).await?;
        if !anchored {
            let tasks = store.call(move |c| store::tasks(c, run)).await?;
            if !tasks.is_empty() {
                return Err(Error::Quarantined(
                    "published tasks have no anchored snapshot".into(),
                ));
            }
            let orphan = dir.join(format!("uncommitted-{}", artifact::nonce()?));
            artifact::private_dir(&orphan)?;
            for name in ["manifest.json", "diff.json", "snapshot"] {
                let source = dir.join(name);
                if source.try_exists()? {
                    std::fs::rename(&source, orphan.join(name))?;
                }
            }
            std::fs::File::open(&dir)?.sync_all()?;
            return Ok(());
        }
        anchor_manifest(store, &dir, run).await?;
        verify_snapshot(&row, &dir, &load_manifest(&dir)?)?;
    } else {
        let has_tasks = store
            .call(move |c| Ok(!store::tasks(c, run)?.is_empty()))
            .await?;
        if has_tasks {
            return Err(Error::Quarantined(
                "snapshot manifest missing for existing tasks".into(),
            ));
        }
    }
    crate::resources::check(&paths.state, Some(&dir), &frozen.config.limits)?;
    Ok(())
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}\n[truncated]", &s[..cut])
}

pub async fn prepare_run(store: &Store, paths: &Paths, run_id: i64) -> Result<()> {
    let run = store.call(move |c| store::get_run(c, run_id)).await?;
    let run_dir = paths.run_dir(run_id);
    restore_inputs(store, paths, run_id).await?;
    let frozen = load_frozen(&run_dir)?;
    crate::resources::check(&paths.state, Some(&run_dir), &frozen.config.limits)?;
    let manifest_exists = run_dir.join("manifest.json").exists();
    if !manifest_exists {
        crate::resources::admit(
            &paths.state,
            Some(&run_dir),
            &frozen.config.limits,
            frozen.project.snapshot.max_total_bytes,
        )?;
        let project = run.project_path.clone();
        let commit = run
            .head_sha
            .clone()
            .or(run.base_sha.clone())
            .ok_or_else(|| Error::Policy("run has no pinned commit".into()))?;
        let snap = run_dir.join("snapshot");
        let limits = snapshot::Limits {
            secrets: frozen.config.redactions()?,
            exclude: frozen
                .project
                .snapshot
                .exclude
                .iter()
                .chain(&frozen.config.policy.secret_globs)
                .cloned()
                .collect(),
            max_file_bytes: frozen.project.snapshot.max_file_bytes,
            max_total_bytes: frozen.project.snapshot.max_total_bytes,
            max_files: frozen.project.snapshot.max_files,
        };
        let rd = run_dir.clone();
        let review = run.mode == Mode::Review;
        let base_sha = run.base_sha.clone();
        let max_diff = frozen.config.review.max_diff_bytes as usize;
        tokio::task::spawn_blocking(move || -> Result<()> {
            snapshot::remove(&snap)?;
            let manifest = snapshot::materialize(&project, &commit, &snap, &limits)?;
            if review {
                let diff = sanitized_diff(
                    &project,
                    base_sha.as_deref().unwrap_or(""),
                    &commit,
                    &manifest,
                    &limits,
                    max_diff,
                )?;
                artifact::publish(&rd, "diff.json", &serde_json::to_vec(&diff)?)?;
            }
            artifact::publish(&rd, "manifest.json", &serde_json::to_vec(&manifest)?)?;
            Ok(())
        })
        .await??;
    }
    let manifest = load_manifest(&run_dir)?;
    anchor_manifest(store, &run_dir, run_id).await?;
    verify_snapshot(&run, &run_dir, &manifest)?;
    let has_tasks = store
        .call(move |c| Ok(!store::tasks(c, run_id)?.is_empty()))
        .await?;
    if !has_tasks {
        let cfg = frozen.config.clone();
        let initial: Vec<NewTask> = match run.mode {
            Mode::Audit => {
                let files: Vec<&str> = manifest
                    .entries
                    .iter()
                    .map(|e| e.path.as_str())
                    .take(3000)
                    .collect();
                vec![NewTask {
                    stage: Stage::Map.as_str().into(),
                    title: "Map the repository into audit areas".into(),
                    card: json!({
                        "mode": "audit",
                        "goal": run.goal,
                        "commit": manifest.commit,
                        "file_count": manifest.entries.len(),
                        "files": files,
                        "files_truncated": manifest.entries.len() > 3000,
                        "omitted_from_snapshot": manifest.omitted.len(),
                        "max_areas": cfg.audit.max_areas,
                        "previous_report": frozen.previous_report,
                        "user_feedback": frozen.feedback.as_deref().and_then(crate::feedback::for_agents),
                    }),
                    role: Role::Planner.as_str().into(),
                    priority: 40,
                    max_attempts: cfg.limits.max_attempts as i64,
                    required_provider: None,
                }]
            }
            _ => review_scan_tasks(&run, &run_dir, &frozen)?,
        };
        let mut review_gaps = Vec::new();
        if run.mode == Mode::Review {
            let diff: Vec<DiffFile> = serde_json::from_slice(&read_bounded(
                &run_dir.join("diff.json"),
                8 * 1024 * 1024,
            )?)?;
            let covered: BTreeSet<String> = initial
                .iter()
                .flat_map(|t| {
                    t.card["diff"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|d| d["patch"].is_string())
                        .filter_map(|d| d["path"].as_str().map(str::to_owned))
                })
                .collect();
            for file in diff {
                if !covered.contains(&file.path) {
                    review_gaps.push(json!({"file":file.path,"reason":file.omitted.unwrap_or_else(||"review task/card budget exhausted".into())}));
                }
            }
        }
        let marker = if run.mode == Mode::Review {
            "stage_scan_planned"
        } else {
            "stage_map_planned"
        };
        store
            .tx(move |tx| {
                for t in &initial {
                    store::insert_task(tx, run_id, t)?;
                }
                for gap in review_gaps {
                    store::event(tx, Some(run_id), None, None, "coverage_gap", gap)?;
                }
                store::event(
                    tx,
                    Some(run_id),
                    None,
                    None,
                    marker,
                    json!({"tasks": initial.len()}),
                )?;
                Ok(())
            })
            .await?;
    }
    store
        .tx(move |tx| {
            let n = tx.execute(
                "UPDATE runs SET status = 'running', started_at = COALESCE(started_at, ?2) WHERE id = ?1 AND status IN ('created','interrupted','paused')",
                params![run_id, store::now()],
            )?;
            if n == 1 {
                store::event(tx, Some(run_id), None, None, "run_started", json!({}))?;
            }
            Ok(())
        })
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffFile {
    pub status: String,
    pub path: String,
    pub patch: Option<String>,
    pub omitted: Option<String>,
}

fn sanitized_diff(
    project: &Path,
    base: &str,
    head: &str,
    manifest: &snapshot::Manifest,
    limits: &snapshot::Limits,
    max_bytes: usize,
) -> Result<Vec<DiffFile>> {
    let mut used = 0;
    let mut out = Vec::new();
    let mut secret = snapshot::secret_paths(&limits.exclude);
    for (status, path) in git::diff_names(project, base, head)? {
        let Ok(path) = String::from_utf8(path) else {
            continue;
        };
        let mut file = DiffFile {
            status: status.to_string(),
            path: path.clone(),
            patch: None,
            omitted: None,
        };
        if crate::redaction::contains(path.as_bytes(), &limits.secrets) {
            file.path = crate::redaction::text(&path, limits.secrets.clone())?;
            file.omitted = Some("configured secret in path (semantically redacted)".into());
        } else if secret.matches(&path) {
            file.omitted = Some("secret path policy".into());
        } else if status != 'D' && !manifest.contains(&path) {
            file.omitted = Some("not in the sanitised snapshot".into());
        } else {
            let patch = git::diff_path(project, base, head, &path)?;
            if crate::redaction::contains(&patch, &limits.secrets) {
                file.omitted = Some("configured redaction secret in diff; excluded".into());
            } else if let Some(what) = snapshot::looks_like_credential(&patch) {
                file.omitted = Some(format!("diff contains a possible credential ({what})"));
            } else if used + patch.len() > max_bytes {
                file.omitted = Some("diff size budget exhausted".into());
            } else {
                used += patch.len();
                file.patch = Some(String::from_utf8_lossy(&patch).into_owned());
            }
        }
        out.push(file);
    }
    Ok(out)
}

fn review_scan_tasks(run: &RunRow, run_dir: &Path, frozen: &Frozen) -> Result<Vec<NewTask>> {
    let diff: Vec<DiffFile> =
        serde_json::from_slice(&read_bounded(&run_dir.join("diff.json"), 8 * 1024 * 1024)?)?;
    let reviewable: Vec<&DiffFile> = diff.iter().filter(|d| d.patch.is_some()).collect();
    let size = frozen.config.review.group_size as usize;
    let mut groups: Vec<Vec<&DiffFile>> = Vec::new();
    let mut by_dir: BTreeMap<String, Vec<&DiffFile>> = BTreeMap::new();
    for f in &reviewable {
        let dir = Path::new(&f.path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        by_dir.entry(dir).or_default().push(f);
    }
    let mut current = Vec::new();
    for (_, files) in by_dir {
        for f in files {
            current.push(f);
            if current.len() == size {
                groups.push(std::mem::take(&mut current));
            }
        }
    }
    if !current.is_empty() {
        groups.push(current);
    }
    let scanners = frozen.candidates(Role::Scanner, run.profile);
    let fanout = frozen.config.review.scan_fanout as usize;
    let chosen = distinct_vendors(&scanners, fanout);
    let mut tasks = Vec::new();
    for (i, group) in groups.iter().enumerate() {
        for (u, _) in &chosen {
            if tasks.len() >= frozen.config.limits.max_cards as usize {
                return Ok(tasks);
            }
            tasks.push(NewTask {
                stage: Stage::Scan.as_str().into(),
                title: format!("Review file group {} ({} files) with {}", i + 1, group.len(), u.provider),
                card: json!({
                    "mode": "review",
                    "goal": run.goal,
                    "base_sha": run.base_sha,
                    "head_sha": run.head_sha,
                    "area": {"id": format!("G{}", i + 1), "title": format!("File group {}", i + 1),
                             "paths": group.iter().map(|f| f.path.clone()).collect::<Vec<_>>(), "problem_classes": [], "critical": false},
                    "diff": group,
                    "user_feedback": frozen.feedback.as_deref().and_then(crate::feedback::for_agents),
                    "model": u.model, "effort": u.effort,
                }),
                role: Role::Scanner.as_str().into(),
                priority: 30,
                max_attempts: frozen.config.limits.max_attempts as i64,
                required_provider: Some(u.provider.clone()),
            });
        }
    }
    Ok(tasks)
}

fn distinct_vendors(candidates: &[(RoleUse, SupportRow)], n: usize) -> Vec<(RoleUse, SupportRow)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (u, row) in candidates {
        let vendor = row
            .vendor
            .clone()
            .unwrap_or_else(|| format!("unknown:{}", u.provider));
        if seen.insert(vendor) {
            out.push((u.clone(), row.clone()));
        }
        if out.len() == n {
            break;
        }
    }
    out
}

#[derive(Debug)]
struct Outcome {
    task_id: i64,
    attempt_id: i64,
    provider: ProviderName,
    stop: StopReason,
    exit_code: Option<i32>,
    actual_model: Option<String>,
    session_id: Option<String>,
    usage: Option<Value>,
    structured: Option<Value>,
    looked_at_files: bool,
    detail: Option<String>,
    quarantine: Option<String>,
    retry_after: Option<u64>,
    container: Option<String>,
    identity: Option<process::ProcessIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Cancel,
    Budget,
    Quarantine,
    Pause,
}

pub struct Engine {
    pub store: Store,
    pub paths: Paths,
    pub run: RunRow,
    pub frozen: Frozen,
    pub run_dir: PathBuf,
    pub manifest: Arc<snapshot::Manifest>,
    snapshot_print: Arc<snapshot::StatPrint>,
    pub supervisor: PathBuf,
    pub redactions: Vec<Vec<u8>>,
    pub cancel: CancellationToken,
    validators: HashMap<Role, Arc<jsonschema::Validator>>,
    busy: HashMap<ProviderName, u32>,
    running: HashMap<i64, i64>,
    mirrored: i64,
    stop: Option<Stop>,
}

pub struct Finish {
    pub status: RunStatus,
    pub report: PathBuf,
}

impl Engine {
    pub async fn open(
        store: Store,
        paths: Paths,
        run_id: i64,
        supervisor: PathBuf,
        cancel: CancellationToken,
    ) -> Result<Self> {
        let run = store.call(move |c| store::get_run(c, run_id)).await?;
        let run_dir = paths.run_dir(run_id);
        let frozen = load_frozen(&run_dir)?;
        if frozen.hash()? != run.config_hash {
            return Err(Error::Policy(
                "frozen run configuration does not match its recorded hash".into(),
            ));
        }
        validate_resume(&store, &paths, run_id).await?;
        let manifest = Arc::new(load_manifest(&run_dir)?);
        let snapshot_print = {
            let (dir, m) = (run_dir.join("snapshot"), manifest.clone());
            Arc::new(tokio::task::spawn_blocking(move || snapshot::stat_print(&dir, &m)).await??)
        };
        let redactions = frozen.config.redactions()?;
        let mut validators = HashMap::new();
        for (role, _) in roles::SCHEMA_ROLES {
            let v = jsonschema::draft202012::new(&roles::schema_for(role))
                .map_err(|e| Error::Policy(format!("schema: {e}")))?;
            validators.insert(role, Arc::new(v));
        }
        let mirrored = std::fs::read_to_string(run_dir.join("events.mirror"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        Ok(Self {
            store,
            paths,
            run,
            frozen,
            run_dir,
            manifest,
            snapshot_print,
            supervisor,
            redactions,
            cancel,
            validators,
            busy: HashMap::new(),
            running: HashMap::new(),
            mirrored,
            stop: None,
        })
    }

    fn id(&self) -> i64 {
        self.run.id
    }

    pub async fn drive(&mut self) -> Result<Finish> {
        struct CancelOnDrop(CancellationToken);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }
        let _cancel_on_error = CancelOnDrop(self.cancel.clone());
        // Cooldowns are global. A rate limit stays across runs, but an auth failure or an
        // unavailable model is fixed by a new login or config between runs; carried over, it
        // would shut the provider out of this run until an earlier run's deadline.
        self.store
            .tx(|tx| {
                tx.execute(
                    "UPDATE provider_state SET cooldown_until = NULL WHERE reason IN ('auth', 'unavailable')",
                    [],
                )?;
                Ok(())
            })
            .await?;
        let mut joins: JoinSet<Outcome> = JoinSet::new();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_lease = Instant::now();
        let mut last_disk = Instant::now() - Duration::from_secs(2);
        let reserve = parse_duration(&self.frozen.config.limits.deadline_reserve)?;
        let mut last_wall = time::OffsetDateTime::now_utc();
        let mut last_mono = Instant::now();
        let mut spins = 0;
        loop {
            if self.stop.is_none() && last_disk.elapsed() >= Duration::from_secs(1) {
                let wal = self.store.checkpoint().await?;
                if wal.busy != 0 || wal.pending_bytes >= 64 * 1024 * 1024 {
                    self.stop = Some(Stop::Pause);
                    self.event(
                        None,
                        None,
                        "wal_checkpoint_pressure",
                        serde_json::to_value(wal)?,
                    )
                    .await?;
                }
                let state = self.paths.state.clone();
                let dir = self.run_dir.clone();
                let limits = self.frozen.config.limits.clone();
                let result = tokio::task::spawn_blocking(move || {
                    crate::resources::check(&state, Some(&dir), &limits)
                })
                .await?;
                if let Err(e) = result {
                    self.stop = Some(Stop::Pause);
                    self.event(
                        None,
                        None,
                        "resource_pressure",
                        json!({"reason":e.to_string()}),
                    )
                    .await?;
                }
                last_disk = Instant::now();
                let run = self.id();
                let active = self
                    .store
                    .call(move |c| store::live_attempts(c, run))
                    .await?;
                for attempt in active {
                    if let (Some(dir), Some(nonce)) =
                        (attempt.workspace_path, attempt.supervisor_nonce)
                    {
                        let path = Path::new(&dir).join(format!("{nonce}-stall.json"));
                        if path.try_exists()? {
                            let diagnostic: Value =
                                serde_json::from_slice(&read_bounded(&path, 4096)?)?;
                            self.store.tx(move|tx| {
                                let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE attempt_id=?1 AND type='attempt_stalled')",[attempt.id],|r|r.get(0))?;
                                if !exists {store::event(tx,Some(run),Some(attempt.task_id),Some(attempt.id),"attempt_stalled",diagnostic)?;}
                                Ok(())
                            }).await?;
                        }
                    }
                }
            }
            if self.stop.is_none() && self.control_requested().await? {
                self.stop = Some(Stop::Cancel);
                self.event(None, None, "cancel_observed", json!({})).await?;
            }
            let wall = time::OffsetDateTime::now_utc();
            let drift = (wall - last_wall).whole_seconds() - last_mono.elapsed().as_secs() as i64;
            if drift.abs() > 300 {
                self.stop = Some(Stop::Pause);
                self.event(
                    None,
                    None,
                    "clock_jump_admissions_stopped",
                    json!({"drift_seconds": drift}),
                )
                .await?;
            }
            last_wall = wall;
            last_mono = Instant::now();
            let remaining = store::seconds_until(&self.run.deadline_at) - reserve.as_secs() as i64;
            if self.stop.is_none() && remaining <= 0 {
                self.stop = Some(Stop::Budget);
                self.event(
                    None,
                    None,
                    "budget_exhausted",
                    json!({"deadline_at": self.run.deadline_at}),
                )
                .await?;
            }
            if self.stop.is_some() {
                self.cancel.cancel();
                while let Some(joined) = joins.join_next().await {
                    self.on_joined(joined).await?;
                }
                break;
            }
            self.advance().await?;
            let launched = self.schedule(&mut joins, remaining).await?;
            if joins.is_empty() && !launched {
                match self.idle_state().await? {
                    Idle::Finished => break,
                    Idle::Advance => {
                        spins += 1;
                        if spins < 16 {
                            continue;
                        }
                    }
                    Idle::Cooldown(until) => {
                        if until > remaining {
                            self.park_waiting("no provider available before the deadline reserve")
                                .await?;
                            continue;
                        }
                    }
                    Idle::Stuck => {
                        self.park_waiting("no eligible provider for this role")
                            .await?;
                        continue;
                    }
                }
            }
            spins = 0;
            tokio::select! {
                joined = joins.join_next(), if !joins.is_empty() => {
                    if let Some(joined) = joined { self.on_joined(joined).await?; }
                }
                _ = tick.tick() => {}
                _ = self.cancel.cancelled(), if self.stop.is_none() => {
                    self.stop = Some(Stop::Cancel);
                }
            }
            if last_lease.elapsed() >= Duration::from_secs(30) {
                self.renew_leases().await?;
                last_lease = Instant::now();
            }
            self.mirror_events().await?;
        }
        if self.stop == Some(Stop::Pause) {
            let run = self.id();
            self.store.tx(move|tx|{
                tx.execute("UPDATE runs SET status='paused', stop_reason='admissions paused: disk/WAL pressure or clock jump' WHERE id=?1",[run])?;
                store::event(tx,Some(run),None,None,"run_paused",json!({"resumable":true}))?;
                Ok(())
            }).await?;
            return Ok(Finish {
                status: RunStatus::Paused,
                report: write_report(&self.paths, run).await?,
            });
        }
        self.finalize().await
    }

    async fn on_joined(
        &mut self,
        joined: std::result::Result<Outcome, tokio::task::JoinError>,
    ) -> Result<()> {
        match joined {
            Ok(outcome) => self.handle(outcome).await,
            Err(e) => {
                let reason = format!("attempt task failed: {e}");
                let run = self.id();
                self.store
                    .tx(move |tx| {
                        tx.execute(
                            "INSERT INTO quarantine(run_id, reason, evidence_json, created_at) VALUES (?1, ?2, '{}', ?3)",
                            params![run, reason, store::now()],
                        )?;
                        Ok(())
                    })
                    .await?;
                self.stop = Some(Stop::Quarantine);
                Ok(())
            }
        }
    }

    async fn event(
        &self,
        task: Option<i64>,
        attempt: Option<i64>,
        kind: &'static str,
        payload: Value,
    ) -> Result<()> {
        let run = self.id();
        self.store
            .tx(move |tx| {
                store::event(tx, Some(run), task, attempt, kind, payload)?;
                Ok(())
            })
            .await
    }

    async fn control_requested(&self) -> Result<bool> {
        let run = self.id();
        self.store
            .call(move |c| {
                Ok(c.query_row(
                    "SELECT 1 FROM control_requests WHERE run_id = ?1 AND kind = 'cancel' AND handled_at IS NULL",
                    [run],
                    |_| Ok(()),
                )
                .optional()?
                .is_some())
            })
            .await
    }

    async fn renew_leases(&self) -> Result<()> {
        let ids: Vec<i64> = self.running.keys().copied().collect();
        self.store
            .tx(move |tx| {
                let lease = store::time_plus(Duration::from_secs(90));
                for id in ids {
                    tx.execute(
                        "UPDATE attempts SET lease_until = ?2, heartbeat_at = ?3 WHERE id = ?1 AND status IN ('starting','running')",
                        params![id, lease, store::now()],
                    )?;
                }
                Ok(())
            })
            .await
    }

    async fn mirror_events(&mut self) -> Result<()> {
        let run = self.id();
        let after = self.mirrored;
        let events = self
            .store
            .call(move |c| store::events_after(c, run, after, 1000))
            .await?;
        if events.is_empty() {
            return Ok(());
        }
        let mut text = String::new();
        for e in &events {
            text.push_str(&serde_json::to_string(e)?);
            text.push('\n');
        }
        let last = events.last().map(|e| e.id).unwrap_or(after);
        let dir = self.run_dir.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(dir.join("events.jsonl"))?;
            f.write_all(text.as_bytes())?;
            f.sync_data()?;
            let tmp = dir.join(".events.mirror.tmp");
            std::fs::write(&tmp, last.to_string())?;
            std::fs::rename(tmp, dir.join("events.mirror"))?;
            Ok(())
        })
        .await??;
        self.mirrored = last;
        Ok(())
    }

    async fn marker(&self, kind: &'static str) -> Result<bool> {
        let run = self.id();
        self.store
            .call(move |c| {
                Ok(c.query_row(
                    "SELECT 1 FROM events WHERE run_id = ?1 AND type = ?2 LIMIT 1",
                    params![run, kind],
                    |_| Ok(()),
                )
                .optional()?
                .is_some())
            })
            .await
    }

    async fn tasks(&self) -> Result<Vec<TaskRow>> {
        let run = self.id();
        self.store.call(move |c| store::tasks(c, run)).await
    }

    async fn advance(&mut self) -> Result<()> {
        let tasks = self.tasks().await?;
        let stage_tasks = |s: Stage| tasks.iter().filter(move |t| t.stage == s.as_str());
        let terminal = |s: Stage| stage_tasks(s).all(|t| t.status.is_terminal());
        if self.run.mode == Mode::Audit && !self.marker("stage_scan_planned").await? {
            let Some(map) = stage_tasks(Stage::Map).next() else {
                return Ok(());
            };
            if !map.status.is_terminal() {
                return Ok(());
            }
            let areas = match (&map.status, &map.result) {
                (TaskStatus::Done, Some(result)) => {
                    roles::parse_map(result, self.frozen.config.audit.max_areas as usize)?.areas
                }
                _ => {
                    self.event(
                        Some(map.id),
                        None,
                        "map_fallback",
                        json!({"reason": "planner parked; deterministic areas by directory"}),
                    )
                    .await?;
                    fallback_areas(
                        &self.manifest,
                        self.frozen.config.audit.fallback_area_files as usize,
                    )
                }
            };
            self.plan_scans(areas).await?;
            return Ok(());
        }
        if stage_tasks(Stage::Scan).next().is_some()
            && terminal(Stage::Scan)
            && !self.marker("stage_aggregate_planned").await?
        {
            self.plan_aggregate().await?;
            return Ok(());
        }
        if self.marker("stage_aggregate_planned").await?
            && terminal(Stage::Aggregate)
            && !self.marker("stage_aggregated").await?
        {
            let agg = stage_tasks(Stage::Aggregate).next().cloned();
            self.apply_aggregate(agg, true).await?;
            return Ok(());
        }
        Ok(())
    }

    async fn plan_scans(&mut self, mut areas: Vec<roles::Area>) -> Result<()> {
        let scanners = self.frozen.candidates(Role::Scanner, self.run.profile);
        let mut tasks = Vec::new();
        let mut gaps = Vec::new();
        let uncovered: Vec<String> = self
            .manifest
            .entries
            .iter()
            .filter(|e| {
                !areas
                    .iter()
                    .any(|a| a.paths.iter().any(|p| in_area(&e.path, p)))
            })
            .map(|e| e.path.clone())
            .collect();
        for (i, paths) in uncovered.chunks(500).enumerate() {
            areas.push(roles::Area {
                id: format!("unmapped-{i}"),
                title: "Files omitted by the planner".into(),
                paths: paths.to_vec(),
                problem_classes: vec![],
                critical: false,
            });
        }
        for area in &areas {
            let wanted = if area.critical {
                self.frozen.config.audit.scan_fanout as usize
            } else {
                1
            };
            let chosen = distinct_vendors(&scanners, wanted);
            if chosen.len() < wanted {
                gaps.push(
                    json!({"area": area.id, "wanted_vendors": wanted, "available": chosen.len()}),
                );
            }
            let files: Vec<&str> = self
                .manifest
                .entries
                .iter()
                .map(|e| e.path.as_str())
                .filter(|p| area.paths.iter().any(|a| in_area(p, a)))
                .collect();
            let omitted: Vec<&snapshot::Omitted> = self
                .manifest
                .omitted
                .iter()
                .filter(|o| area.paths.iter().any(|a| in_area(&o.path, a)))
                .take(100)
                .collect();
            for file_chunk in files.chunks(500) {
                for (u, _) in &chosen {
                    tasks.push(NewTask {
                        stage: Stage::Scan.as_str().into(),
                        title: format!(
                            "Scan area {} — {} with {}",
                            area.id,
                            truncate(&area.title, 80),
                            u.provider
                        ),
                        card: json!({
                            "mode": "audit",
                            "goal": self.run.goal,
                            "area": area,
                            "files": file_chunk,
                            "files_truncated": false,
                            "omitted_from_snapshot": omitted,
                            "user_feedback": self.frozen.feedback.as_deref().and_then(crate::feedback::for_agents),
                            "model": u.model, "effort": u.effort,
                        }),
                        role: Role::Scanner.as_str().into(),
                        priority: 30,
                        max_attempts: self.frozen.config.limits.max_attempts as i64,
                        required_provider: Some(u.provider.clone()),
                    });
                }
            }
        }
        let max_cards = self.frozen.config.limits.max_cards as usize;
        let dropped = tasks.len().saturating_sub(max_cards);
        tasks.truncate(max_cards);
        let run = self.id();
        let n_areas = areas.len();
        self.store
            .tx(move |tx| {
                for t in &tasks {
                    store::insert_task(tx, run, t)?;
                }
                for g in gaps {
                    store::event(tx, Some(run), None, None, "coverage_gap", g)?;
                }
                if dropped > 0 {
                    store::event(
                        tx,
                        Some(run),
                        None,
                        None,
                        "coverage_gap",
                        json!({"reason": "max_cards", "scan_tasks_not_created": dropped}),
                    )?;
                }
                store::event(
                    tx,
                    Some(run),
                    None,
                    None,
                    "stage_scan_planned",
                    json!({"areas": n_areas, "tasks": tasks.len()}),
                )?;
                Ok(())
            })
            .await
    }

    async fn plan_aggregate(&mut self) -> Result<()> {
        let run = self.id();
        let sources = self
            .store
            .call(move |c| {
                Ok(store::findings(c, run)?
                    .into_iter()
                    .filter(|f| !f.is_merged)
                    .collect::<Vec<_>>())
            })
            .await?;
        let aggregators = self.frozen.candidates(Role::Aggregator, self.run.profile);
        if sources.len() <= 1 || sources.len() > 300 || aggregators.is_empty() {
            let reason = if sources.len() <= 1 {
                "at most one finding"
            } else if sources.len() > 300 {
                "too many findings for one aggregation card"
            } else {
                "no aggregator available"
            };
            self.store
                .tx(move |tx| {
                    store::event(
                        tx,
                        Some(run),
                        None,
                        None,
                        "stage_aggregate_planned",
                        json!({"deterministic": true, "reason": reason}),
                    )?;
                    Ok(())
                })
                .await?;
            return self.apply_aggregate(None, true).await;
        }
        let card = json!({
            "mode": self.run.mode.as_str(),
            "goal": self.run.goal,
            "findings": sources.iter().map(|f| json!({
                "id": format!("F-{}", f.id), "title": f.title, "category": f.category, "severity": f.severity,
                "file": f.location["file"], "line_start": f.location["line_start"], "line_end": f.location["line_end"],
                "evidence": f.evidence, "reasoning": truncate(&f.reasoning, 2048), "reproduction_idea": f.reproduction,
                "reported_by": f.sources["provider"],
            })).collect::<Vec<_>>(),
        });
        let max_attempts = self.frozen.config.limits.max_attempts as i64;
        self.store
            .tx(move |tx| {
                store::insert_task(
                    tx,
                    run,
                    &NewTask {
                        stage: Stage::Aggregate.as_str().into(),
                        title: format!("Aggregate {} findings", sources.len()),
                        card,
                        role: Role::Aggregator.as_str().into(),
                        priority: 20,
                        max_attempts,
                        required_provider: None,
                    },
                )?;
                store::event(
                    tx,
                    Some(run),
                    None,
                    None,
                    "stage_aggregate_planned",
                    json!({"deterministic": false}),
                )?;
                Ok(())
            })
            .await
    }

    async fn apply_aggregate(&mut self, task: Option<TaskRow>, plan_verify: bool) -> Result<()> {
        let run = self.id();
        let sources = self
            .store
            .call(move |c| {
                Ok(store::findings(c, run)?
                    .into_iter()
                    .filter(|f| !f.is_merged)
                    .collect::<Vec<_>>())
            })
            .await?;
        let ids: Vec<String> = sources.iter().map(|f| format!("F-{}", f.id)).collect();
        let mut fallback_reason = None;
        let groups: Vec<roles::AggregateGroup> = match &task {
            Some(t) if t.status == TaskStatus::Done => {
                match t.result.as_ref().map(|r| roles::parse_aggregate(r, &ids)) {
                    Some(Ok(o)) => o.groups,
                    Some(Err(e)) => {
                        fallback_reason = Some(format!("aggregator output rejected: {e}"));
                        deterministic_groups(&sources)
                    }
                    None => deterministic_groups(&sources),
                }
            }
            Some(_) => {
                fallback_reason = Some("aggregator parked".into());
                deterministic_groups(&sources)
            }
            None => deterministic_groups(&sources),
        };
        let snap = self.run_dir.join("snapshot");
        let project = self.run.project_path.clone();
        let verify = plan_verify && self.verify_enabled();
        let max_attempts = self.frozen.config.limits.max_attempts as i64;
        let goal = self.run.goal.clone();
        let diff: Vec<DiffFile> = if self.run.mode == Mode::Review {
            serde_json::from_slice(&read_bounded(
                &self.run_dir.join("diff.json"),
                8 * 1024 * 1024,
            )?)?
        } else {
            vec![]
        };
        let task_id = task.as_ref().map(|t| t.id);
        self.store
            .tx(move |tx| {
                let suppressions = crate::feedback::active(tx, &project)?;
                let by_id: HashMap<String, &store::FindingRow> = sources.iter().map(|f| (format!("F-{}", f.id), f)).collect();
                let mut planned = 0;
                for g in &groups {
                    let members: Vec<&store::FindingRow> = g.source_ids.iter().filter_map(|id| by_id.get(id).copied()).collect();
                    let vendors: BTreeSet<String> = members.iter().flat_map(|m| m.vendors.clone()).collect();
                    let (fingerprint, valid) = fingerprint(&snap, &g.category.to_string(), &g.file, g.line_start, g.line_end, &g.evidence);
                    let own = crate::feedback::suppression_for(&suppressions, &snap, &g.file, g.line_start as u64, g.line_end as u64, &g.evidence, g.category.as_str());
                    let member_suppressions: Vec<Option<i64>> = members.iter().map(|m| crate::feedback::suppression_for(&suppressions, &snap,
                        m.location["file"].as_str().unwrap_or(""), m.location["line_start"].as_u64().unwrap_or(0), m.location["line_end"].as_u64().unwrap_or(0), &m.evidence, &m.category)).collect();
                    let source_matches: Vec<(&str, Option<i64>)> = members.iter().zip(&member_suppressions)
                        .map(|(m, s)| (m.location["file"].as_str().unwrap_or(""), *s)).collect();
                    let suppression = merged_suppression(own, &g.file, &source_matches);
                    // Visible with some matching sources: the report names them. Hidden: the
                    // report names the sources that did not match by themselves (other files).
                    let suppressed_sources: Vec<Value> = if suppression.is_none() {
                        members.iter().zip(&member_suppressions)
                            .filter_map(|(m, s)| s.map(|s| json!({"id": format!("F-{}", m.id), "suppression": s})))
                            .collect()
                    } else {
                        vec![]
                    };
                    let hidden_with: Vec<Value> = if suppression.is_some() {
                        members.iter().zip(&member_suppressions)
                            .filter(|(_, s)| s.is_none())
                            .map(|(m, _)| json!({"id": format!("F-{}", m.id), "location": m.location}))
                            .collect()
                    } else {
                        vec![]
                    };
                    let source_list: Vec<Value> = members.iter().map(|m| m.sources.clone()).collect();
                    tx.execute(
                        "INSERT INTO findings(run_id, task_id, is_merged, title, category, severity, location_json, evidence, reasoning, reproduction, source_json, vendors_json, location_valid, fingerprint, suppression_id, created_at)
                         VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                        params![run, task_id, g.title, g.category.as_str(), g.severity.as_str(),
                            json!({"file": g.file, "line_start": g.line_start, "line_end": g.line_end, "side": if diff.iter().any(|d|d.path==g.file && d.status=="D") {"base"} else {"head"}}).to_string(),
                            g.evidence, g.reasoning, g.reproduction_idea,
                            json!({"members": g.source_ids, "sources": source_list, "suppressed_sources": suppressed_sources, "hidden_with": hidden_with}).to_string(),
                            serde_json::to_string(&vendors)?, valid as i64, fingerprint, suppression, store::now()],
                    )?;
                    let merged = tx.last_insert_rowid();
                    if !suppressed_sources.is_empty() {
                        store::event(tx, Some(run), None, None, "suppression_partial",
                            json!({"finding": format!("F-{merged}"), "suppressed_sources": suppressed_sources}))?;
                    }
                    for m in &members {
                        tx.execute("UPDATE findings SET merged_into = ?1 WHERE id = ?2 AND merged_into IS NULL", params![merged, m.id])?;
                    }
                    if suppression.is_none() && verify {
                        store::insert_task(tx, run, &NewTask {
                            stage: Stage::VerifyFindings.as_str().into(),
                            title: format!("Verify F-{merged}: {}", truncate(&g.title, 80)),
                            card: json!({
                                "goal": goal,
                                "finding": {"id": format!("F-{merged}"), "title": g.title, "category": g.category, "severity": g.severity,
                                    "file": g.file, "line_start": g.line_start, "line_end": g.line_end, "evidence": g.evidence,
                                    "reasoning": g.reasoning, "reproduction_idea": g.reproduction_idea},
                                "diff": diff.iter().filter(|d|d.path==g.file).collect::<Vec<_>>(),
                                "finding_id": merged,
                                "avoid_vendors": vendors,
                            }),
                            role: Role::Verifier.as_str().into(),
                            priority: 10,
                            max_attempts,
                            required_provider: None,
                        })?;
                        planned += 1;
                    }
                }
                store::event(tx, Some(run), task_id, None, "stage_aggregated",
                    json!({"sources": sources.len(), "merged": groups.len(), "verifications": planned, "fallback": fallback_reason}))?;
                Ok(())
            })
            .await
    }

    fn verify_enabled(&self) -> bool {
        !self
            .frozen
            .candidates(Role::Verifier, self.run.profile)
            .is_empty()
    }

    async fn idle_state(&self) -> Result<Idle> {
        let tasks = self.tasks().await?;
        let ready = tasks.iter().any(|t| t.status == TaskStatus::Ready);
        if !ready {
            let all_terminal = tasks.iter().all(|t| t.status.is_terminal());
            let map_pending =
                self.run.mode == Mode::Audit && !self.marker("stage_scan_planned").await?;
            let agg_pending = tasks.iter().any(|t| t.stage == Stage::Scan.as_str())
                && !self.marker("stage_aggregated").await?;
            return Ok(if all_terminal && (map_pending || agg_pending) {
                Idle::Advance
            } else {
                Idle::Finished
            });
        }
        let cooldowns = self
            .store
            .call(|c| {
                let mut s = c.prepare(
                    "SELECT cooldown_until FROM provider_state WHERE cooldown_until IS NOT NULL",
                )?;
                let rows = s
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await?;
        match cooldowns
            .iter()
            .map(|c| store::seconds_until(c))
            .filter(|s| *s > 0)
            .min()
        {
            Some(secs) => Ok(Idle::Cooldown(secs)),
            None => Ok(Idle::Stuck),
        }
    }

    async fn park_waiting(&self, reason: &'static str) -> Result<()> {
        let run = self.id();
        self.store
            .tx(move |tx| {
                let ids: Vec<i64> = {
                    let mut s = tx.prepare("SELECT id FROM tasks WHERE run_id = ?1 AND status = 'ready'")?;
                    s.query_map([run], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
                };
                for id in ids {
                    tx.execute("UPDATE tasks SET status = 'parked', park_reason = ?2, updated_at = ?3 WHERE id = ?1 AND status = 'ready'", params![id, reason, store::now()])?;
                    store::event(tx, Some(run), Some(id), None, "parked", json!({"reason": reason}))?;
                }
                Ok(())
            })
            .await
    }

    async fn provider_available(&self, provider: &str) -> Result<bool> {
        let p = provider.to_owned();
        let cooldown: Option<String> = self
            .store
            .call(move |c| {
                Ok(c.query_row(
                    "SELECT cooldown_until FROM provider_state WHERE provider = ?1",
                    [p],
                    |r| r.get(0),
                )
                .optional()?
                .flatten())
            })
            .await?;
        Ok(cooldown.is_none_or(|c| store::seconds_until(&c) <= 0))
    }

    async fn schedule(
        &mut self,
        joins: &mut JoinSet<Outcome>,
        remaining_secs: i64,
    ) -> Result<bool> {
        let workers = self.run.workers as usize;
        if self.running.len() >= workers || remaining_secs <= 0 {
            return Ok(false);
        }
        let run = self.id();
        let mut calls: i64 = self
            .store
            .call(move |c| Ok(c.query_row("SELECT COUNT(*) FROM attempts WHERE task_id IN (SELECT id FROM tasks WHERE run_id = ?1)", [run], |r| r.get(0))?))
            .await?;
        let mut ready: Vec<TaskRow> = self
            .tasks()
            .await?
            .into_iter()
            .filter(|t| t.status == TaskStatus::Ready)
            .collect();
        if calls >= self.frozen.config.limits.max_model_calls as i64 {
            if !ready.is_empty() {
                self.park_waiting("max_model_calls reached").await?;
            }
            return Ok(false);
        }
        ready.sort_by_key(|t| (t.priority, t.id));
        let mut launched = false;
        for task in ready {
            if self.running.len() >= workers
                || calls >= self.frozen.config.limits.max_model_calls as i64
            {
                break;
            }
            let reserve = (self.frozen.config.limits.max_log_mib * 1024 * 1024 + 32 * 1024 * 1024)
                .saturating_mul(self.running.len() as u64 + 1);
            let state = self.paths.state.clone();
            let dir = self.run_dir.clone();
            let limits = self.frozen.config.limits.clone();
            let admission = tokio::task::spawn_blocking(move || {
                crate::resources::admit(&state, Some(&dir), &limits, reserve)
            })
            .await?;
            if let Err(error) = admission {
                self.event(
                    None,
                    None,
                    "resource_pressure",
                    json!({"reason":error.to_string()}),
                )
                .await?;
                self.stop = Some(Stop::Pause);
                return Ok(launched);
            }
            let role =
                Role::parse(&task.role).ok_or_else(|| Error::Policy("stored role".into()))?;
            let Some((choice, row)) = self.choose(&task, role).await? else {
                continue;
            };
            let provider = row.provider;
            let attempt_id = self.claim(&task, &choice, &row).await?;
            let Some(attempt_id) = attempt_id else {
                continue;
            };
            calls += 1;
            *self.busy.entry(provider).or_default() += 1;
            self.running.insert(attempt_id, task.id);
            let attempt_timeout = parse_duration(&self.frozen.config.limits.attempt_timeout)?;
            let timeout = attempt_timeout.min(Duration::from_secs(remaining_secs.max(1) as u64));
            let ctx = AttemptCtx {
                store: self.store.clone(),
                run: self.run.clone(),
                run_dir: self.run_dir.clone(),
                task: task.clone(),
                role,
                attempt_id,
                choice,
                row,
                frozen: self.frozen.clone(),
                supervisor: self.supervisor.clone(),
                redactions: self.redactions.clone(),
                cancel: self.cancel.child_token(),
                timeout,
                validator: self.validators.get(&role).cloned(),
            };
            joins.spawn(ctx.execute());
            launched = true;
        }
        Ok(launched)
    }

    async fn choose(&self, task: &TaskRow, role: Role) -> Result<Option<(RoleUse, SupportRow)>> {
        let mut candidates = self.frozen.candidates(role, self.run.profile);
        if let Some(p) = &task.required_provider {
            let model = task
                .card
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_owned);
            candidates
                .retain(|(u, _)| &u.provider == p && model.as_ref().is_none_or(|m| *m == u.model));
        }
        if role == Role::Verifier {
            let avoid: BTreeSet<String> = task
                .card
                .get("avoid_vendors")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            if !self.frozen.config.policy.allow_same_vendor_review
                || self
                    .frozen
                    .config
                    .roles
                    .get(role.as_str())
                    .is_some_and(|r| r.rule.as_deref() == Some("other-vendor"))
            {
                candidates.retain(|(_, r)| {
                    !avoid.is_empty() && r.vendor.as_ref().is_some_and(|v| !avoid.contains(v))
                });
            } else {
                candidates
                    .sort_by_key(|(_, r)| r.vendor.as_ref().is_none_or(|v| avoid.contains(v)));
            }
        }
        for (u, row) in candidates {
            let cap = self.frozen.config.provider(row.provider).max_concurrent;
            if self.busy.get(&row.provider).copied().unwrap_or(0) >= cap {
                continue;
            }
            if !self.provider_available(&u.provider).await? {
                continue;
            }
            return Ok(Some((u, row)));
        }
        Ok(None)
    }

    async fn claim(&self, task: &TaskRow, u: &RoleUse, row: &SupportRow) -> Result<Option<i64>> {
        let run = self.id();
        let task_id = task.id;
        let u = u.clone();
        let version = row.version.clone();
        let base_sha = self.manifest.commit.clone();
        let max_calls = self.frozen.config.limits.max_model_calls as i64;
        if transition(TaskStatus::Ready, TaskEvent::Claimed) != Some(TaskStatus::Running) {
            return Err(Error::Policy("state machine".into()));
        }
        self.store
            .call(move |c| {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let calls: i64 = tx.query_row("SELECT count(*) FROM attempts WHERE task_id IN (SELECT id FROM tasks WHERE run_id=?1)", [run], |r| r.get(0))?;
                if calls >= max_calls { return Ok(None); }
                tx.execute(
                    "INSERT INTO attempts(task_id, provider, model, effort, cli_version, base_sha, status, started_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'starting', ?7)",
                    params![task_id, u.provider, u.model, u.effort, version, base_sha, store::now()],
                )?;
                let attempt = tx.last_insert_rowid();
                let n = tx.execute(
                    "UPDATE tasks SET status = 'running', current_attempt_id = ?2, attempts_used = attempts_used + 1, updated_at = ?3 WHERE id = ?1 AND status = 'ready'",
                    params![task_id, attempt, store::now()],
                )?;
                if n != 1 {
                    return Ok(None);
                }
                store::event(&tx, Some(run), Some(task_id), Some(attempt), "claimed", json!({"provider": u.provider, "model": u.model, "effort": u.effort}))?;
                tx.commit()?;
                Ok(Some(attempt))
            })
            .await
    }

    async fn handle(&mut self, o: Outcome) -> Result<()> {
        self.running.remove(&o.attempt_id);
        if let Some(n) = self.busy.get_mut(&o.provider) {
            *n = n.saturating_sub(1);
        }
        let integrity = {
            let (run, dir) = (self.run.clone(), self.run_dir.clone());
            let (manifest, print) = (self.manifest.clone(), self.snapshot_print.clone());
            tokio::task::spawn_blocking(move || -> Result<()> {
                if snapshot::stat_print(&dir.join("snapshot"), &manifest).is_ok_and(|p| p == *print)
                {
                    return Ok(());
                }
                verify_snapshot(&run, &dir, &manifest)
            })
            .await
            .map_err(|e| Error::Policy(format!("snapshot check task failed: {e}")))
            .and_then(|r| r)
        };
        if let Err(error) = integrity {
            self.stop = Some(Stop::Quarantine);
            let run = self.id();
            let attempt = o.attempt_id;
            let reason = error.to_string();
            self.store.tx(move|tx| {
                tx.execute("INSERT INTO quarantine(run_id,attempt_id,reason,evidence_json,created_at) VALUES (?1,?2,?3,'{}',?4)",params![run,attempt,reason,store::now()])?;
                store::event(tx,Some(run),None,Some(attempt),"snapshot_integrity_failed",json!({"reason":reason}))?;
                Ok(())
            }).await?;
            return Ok(());
        }
        if let Some(q) = &o.quarantine {
            let run = self.id();
            let (attempt, reason) = (o.attempt_id, q.clone());
            let evidence = json!({"container": o.container, "identity": o.identity}).to_string();
            self.store
                .tx(move |tx| {
                    tx.execute(
                        "INSERT INTO quarantine(run_id, attempt_id, reason, evidence_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![run, attempt, reason, evidence, store::now()],
                    )?;
                    store::event(tx, Some(run), None, Some(attempt), "quarantined", json!({"reason": reason}))?;
                    Ok(())
                })
                .await?;
            self.stop = Some(Stop::Quarantine);
        }
        let task = {
            let id = o.task_id;
            self.store.call(move |c| store::task(c, id)).await?
        };
        if task.current_attempt_id != Some(o.attempt_id) || task.status != TaskStatus::Running {
            let run = self.id();
            let attempt = o.attempt_id;
            self.store
                .tx(move |tx| {
                    tx.execute("UPDATE attempts SET status = 'failed', stop_reason = 'stale', finished_at = ?2 WHERE id = ?1 AND status IN ('starting','running')", params![attempt, store::now()])?;
                    store::event(tx, Some(run), None, Some(attempt), "stale_result", json!({}))?;
                    Ok(())
                })
                .await?;
            return Ok(());
        }
        let role = Role::parse(&task.role).ok_or_else(|| Error::Policy("stored role".into()))?;
        let snap = self.run_dir.join("snapshot");
        let mut grounded_scan: Option<Value> = None;
        let mut dropped_findings: Vec<(String, String)> = Vec::new();
        let mut semantic: std::result::Result<Value, String> = match (&o.stop, &o.structured) {
            (StopReason::Completed, Some(v)) => Ok(v.clone()),
            (StopReason::Completed, None) => Err("no structured answer".into()),
            (s, _) => Err(o.detail.clone().unwrap_or_else(|| s.as_str().to_owned())),
        };
        if let Ok(v) = &semantic {
            let status = v.get("status").and_then(Value::as_str);
            if status == Some("blocked") {
                semantic = Err(format!(
                    "agent reported blocked: {}",
                    truncate(v.get("summary").and_then(Value::as_str).unwrap_or(""), 500)
                ));
            } else if role == Role::Scanner && !o.looked_at_files && needs_file_reads(&task.card) {
                semantic = Err("the scanner answered without reading any file of its area".into());
            } else {
                let checked = match role {
                    Role::Planner => {
                        roles::parse_map(v, self.frozen.config.audit.max_areas as usize).map(|_| ())
                    }
                    Role::Scanner => roles::parse_scan(v).and_then(|scan| {
                        let grounding = ground_scan(&snap, &scan);
                        if grounding.kept.is_empty() && !grounding.dropped.is_empty() {
                            return Err(Error::Policy(format!(
                                "no finding's evidence excerpt occurs in the snapshot: {}",
                                grounding
                                    .dropped
                                    .iter()
                                    .take(5)
                                    .map(|(f, why)| format!("{f}: {why}"))
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            )));
                        }
                        if !grounding.dropped.is_empty() {
                            let mut grounded = v.clone();
                            grounded["findings"] = serde_json::to_value(&grounding.kept)?;
                            grounded_scan = Some(grounded);
                        }
                        dropped_findings = grounding.dropped;
                        Ok(())
                    }),
                    Role::Verifier => roles::parse_verify(v).map(|_| ()),
                    _ => Ok(()),
                };
                if let Err(e) = checked {
                    semantic = Err(format!("semantic validation failed: {e}"));
                } else if let Some(grounded) = grounded_scan.take() {
                    semantic = Ok(grounded);
                }
            }
        }
        let vendor = o
            .actual_model
            .as_deref()
            .and_then(actual_vendor)
            .map(str::to_owned);
        if o.stop == StopReason::Completed && vendor.is_none() {
            semantic = Err("actual model/vendor is unknown; answer cannot be accepted".into());
        }
        if role == Role::Verifier
            && (!self.frozen.config.policy.allow_same_vendor_review
                || self
                    .frozen
                    .config
                    .roles
                    .get(role.as_str())
                    .is_some_and(|r| r.rule.as_deref() == Some("other-vendor")))
        {
            let avoid = task.card.get("avoid_vendors").and_then(Value::as_array);
            if vendor.as_ref().is_none_or(|v| {
                avoid.is_none_or(|a| a.is_empty() || a.iter().any(|x| x.as_str() == Some(v)))
            }) {
                semantic = Err(
                    "no independent reviewer: actual vendor unknown or matches a reporter".into(),
                );
            }
        }
        let run = self.id();
        let config = self.frozen.config.clone();
        let deadline = self.run.deadline_at.clone();
        let o = Arc::new(o);
        let oc = o.clone();
        self.store
            .call(move |c| {
                let o = oc;
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let attempt_status = match (&o.stop, &semantic) {
                    (StopReason::Completed, Ok(_)) => AttemptStatus::Passed,
                    (StopReason::Timeout, _) => AttemptStatus::TimedOut,
                    (StopReason::Killed, _) => AttemptStatus::Killed,
                    (StopReason::RateLimited, _) => AttemptStatus::RateLimited,
                    _ => AttemptStatus::Failed,
                };
                let n = tx.execute(
                    "UPDATE attempts SET status = ?2, exit_code = ?3, stop_reason = ?4, actual_model = ?5, session_id = ?6, usage_json = ?7, detail = ?8, container_id = COALESCE(container_id, ?9),
                       pid = ?10, pgid = ?11, process_start = ?12, boot_id = ?13, finished_at = ?14
                     WHERE id = ?1 AND status IN ('starting','running')",
                    params![o.attempt_id, attempt_status.as_str(), o.exit_code, o.stop.as_str(), o.actual_model, o.session_id,
                        o.usage.as_ref().map(|u| u.to_string()), semantic.as_ref().err().cloned().or(o.detail.clone()), o.container,
                        o.identity.as_ref().map(|i| i.pid as i64), o.identity.as_ref().map(|i| i.pgid as i64),
                        o.identity.as_ref().map(|i| i.start.clone()), o.identity.as_ref().map(|i| i.boot.clone()), store::now()],
                )?;
                if n != 1 {
                    return Ok(());
                }
                store::event(&tx, Some(run), Some(task.id), Some(o.attempt_id), "exited",
                    json!({"provider": o.provider.as_str(), "actual_model": o.actual_model, "stop_reason": o.stop.as_str(), "exit_code": o.exit_code}))?;
                match (&o.stop, semantic) {
                    (StopReason::Killed, _) => {
                        tx.execute("UPDATE tasks SET status = 'ready', updated_at = ?2 WHERE id = ?1 AND status = 'running' AND current_attempt_id = ?3",
                            params![task.id, store::now(), o.attempt_id])?;
                    }
                    (StopReason::Completed, Ok(value)) => {
                        let next = transition(TaskStatus::Running, TaskEvent::ReadOnlySucceeded).ok_or_else(|| Error::Policy("transition".into()))?;
                        tx.execute("UPDATE tasks SET status = ?2, result_json = ?3, updated_at = ?4 WHERE id = ?1 AND status = 'running' AND current_attempt_id = ?5",
                            params![task.id, next.as_str(), value.to_string(), store::now(), o.attempt_id])?;
                        if role == Role::Scanner {
                            for (finding, reason) in &dropped_findings {
                                store::event(&tx, Some(run), Some(task.id), Some(o.attempt_id), "finding_dropped",
                                    json!({"finding": finding, "reason": reason}))?;
                            }
                            let scan = roles::parse_scan(&value)?;
                            for f in scan.findings {
                                let (fp, valid) = fingerprint(&snap, f.category.as_str(), &f.file, f.line_start, f.line_end, &f.evidence);
                                tx.execute(
                                    "INSERT INTO findings(run_id, task_id, title, category, severity, location_json, evidence, reasoning, reproduction, source_json, vendors_json, location_valid, fingerprint, created_at)
                                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                                    params![run, task.id, f.title, f.category.as_str(), f.severity.as_str(),
                                        json!({"file": f.file, "line_start": f.line_start, "line_end": f.line_end}).to_string(),
                                        f.evidence, f.reasoning, f.reproduction_idea,
                                        json!({"provider": o.provider.as_str(), "model": task.card.get("model"), "actual_model": o.actual_model, "vendor": vendor, "task": task.id, "attempt": o.attempt_id}).to_string(),
                                        serde_json::to_string(&vendor.iter().collect::<Vec<_>>())?, valid as i64, fp, store::now()],
                                )?;
                            }
                        }
                        if role == Role::Verifier
                            && let Some(fid) = task.card.get("finding_id").and_then(Value::as_i64)
                        {
                            let v = roles::parse_verify(&value)?;
                            let class = classify_verdict(&v);
                            let verifier_vendor = vendor.clone();
                            let same_vendor = task.card.get("avoid_vendors").and_then(|a| a.as_array()).is_some_and(|a| {
                                verifier_vendor.as_ref().is_some_and(|vv| a.iter().any(|x| x.as_str() == Some(vv)))
                            });
                            tx.execute("UPDATE findings SET class = ?2, verdict_json = ?3 WHERE id = ?1",
                                params![fid, class.as_str(), json!({"verdict": v.verdict, "code_path": v.code_path, "evidence": v.evidence, "reasoning": v.reasoning,
                                    "verifier": {"provider": o.provider.as_str(), "actual_model": o.actual_model, "vendor": verifier_vendor, "same_vendor_as_reporter": same_vendor}}).to_string()])?;
                        }
                        store::event(&tx, Some(run), Some(task.id), Some(o.attempt_id), "done", json!({}))?;
                    }
                    (StopReason::RateLimited | StopReason::Auth | StopReason::Unavailable, _) => {
                        let backoff = provider_backoff(&tx, o.provider.as_str())?;
                        // Auth and unavailable models do not recover by waiting: the provider
                        // is out for the rest of this run, so its waiting tasks park at once
                        // instead of retrying until the deadline.
                        let secs = match o.stop {
                            StopReason::Auth | StopReason::Unavailable => store::seconds_until(&deadline).max(60) as u64,
                            _ => o.retry_after.unwrap_or(backoff),
                        };
                        let until = store::time_plus(Duration::from_secs(secs.min(store::seconds_until(&deadline).max(60) as u64)));
                        tx.execute(
                            "INSERT INTO provider_state(provider, cooldown_until, consecutive_failures, reason) VALUES (?1, ?2, 1, ?3)
                             ON CONFLICT(provider) DO UPDATE SET cooldown_until = ?2, consecutive_failures = consecutive_failures + 1, reason = ?3",
                            params![o.provider.as_str(), until, o.stop.as_str()],
                        )?;
                        let infra = task.infra_retries + 1;
                        let retry = infra <= config.limits.max_infra_retries as i64;
                        let next = transition(TaskStatus::Running, TaskEvent::AttemptFailed { retry_left: retry }).ok_or_else(|| Error::Policy("transition".into()))?;
                        let reason = format!("{} on {}", o.stop.as_str(), o.provider.as_str());
                        tx.execute(
                            "UPDATE tasks SET status = ?2, attempts_used = attempts_used - 1, infra_retries = ?3, park_reason = CASE WHEN ?2 = 'parked' THEN ?4 ELSE park_reason END, feedback_json = ?7, updated_at = ?5
                             WHERE id = ?1 AND status = 'running' AND current_attempt_id = ?6",
                            params![task.id, next.as_str(), infra, reason, store::now(), o.attempt_id, json!(reason).to_string()],
                        )?;
                        if o.stop == StopReason::Unavailable {
                            store::event(&tx, Some(run), Some(task.id), Some(o.attempt_id), "provider_unavailable", json!({"provider": o.provider.as_str(), "model": task.card.get("model"),
                                "reason": "the configured model cannot be used for the rest of this run; change the model or the plan, run `hyrax doctor --live`, then start a new run",
                                "cli_said": o.detail}))?;
                        } else {
                            store::event(&tx, Some(run), Some(task.id), Some(o.attempt_id), "rate_limited", json!({"provider": o.provider.as_str(), "reason": o.stop.as_str(), "cooldown_until": until}))?;
                        }
                        if next == TaskStatus::Parked {
                            store::event(&tx, Some(run), Some(task.id), None, "parked", json!({"reason": reason}))?;
                        }
                    }
                    (s, r) => {
                        let reason = r.err().unwrap_or_else(|| s.as_str().to_owned());
                        let retry = task.attempts_used < task.max_attempts;
                        let next = transition(TaskStatus::Running, TaskEvent::AttemptFailed { retry_left: retry }).ok_or_else(|| Error::Policy("transition".into()))?;
                        let reason = truncate(&reason, 2000);
                        tx.execute(
                            "UPDATE tasks SET status = ?2, park_reason = CASE WHEN ?2 = 'parked' THEN ?3 ELSE park_reason END, feedback_json = ?6, updated_at = ?4
                             WHERE id = ?1 AND status = 'running' AND current_attempt_id = ?5",
                            params![task.id, next.as_str(), reason, store::now(), o.attempt_id, json!(reason).to_string()],
                        )?;
                        store::event(&tx, Some(run), Some(task.id), Some(o.attempt_id), if next == TaskStatus::Parked { "parked" } else { "retry" }, json!({"reason": reason}))?;
                    }
                }
                if o.stop == StopReason::Completed {
                    tx.execute("UPDATE provider_state SET consecutive_failures = 0 WHERE provider = ?1", [o.provider.as_str()])?;
                }
                tx.commit()?;
                Ok(())
            })
            .await
    }

    async fn finalize(&mut self) -> Result<Finish> {
        let run = self.id();
        if !self.marker("stage_aggregated").await? {
            let has_findings = self
                .store
                .call(move |c| Ok(!store::findings(c, run)?.is_empty()))
                .await?;
            if has_findings {
                let (r, n) = (run, "stage_aggregate_planned");
                self.store.tx(move |tx| { store::event(tx, Some(r), None, None, n, json!({"deterministic": true, "reason": "run stopped before aggregation"}))?; Ok(()) }).await?;
                self.apply_aggregate(None, false).await?;
            }
        }
        let stop = self.stop;
        let status = self
            .store
            .call(move |c| {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let open: Vec<i64> = {
                    let mut s = tx.prepare("SELECT id FROM tasks WHERE run_id = ?1 AND status NOT IN ('done','parked','blocked','cancelled')")?;
                    s.query_map([run], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
                };
                let (task_state, reason) = match stop {
                    Some(Stop::Cancel) => ("cancelled", "run cancelled"),
                    Some(Stop::Quarantine) => ("parked", "run stopped: uncertain process cleanup was quarantined"),
                    _ => ("parked", "budget exhausted"),
                };
                for id in &open {
                    tx.execute("UPDATE tasks SET status = ?2, park_reason = ?3, updated_at = ?4 WHERE id = ?1", params![id, task_state, reason, store::now()])?;
                    store::event(&tx, Some(run), Some(*id), None, if task_state == "cancelled" { "cancelled" } else { "parked" }, json!({"reason": reason}))?;
                }
                tx.execute("UPDATE findings SET class = 'unconfirmed' WHERE run_id = ?1 AND is_merged = 1 AND class IS NULL AND suppression_id IS NULL", [run])?;
                let (done, total, parked): (i64, i64, i64) = tx.query_row(
                    "SELECT SUM(status = 'done'), COUNT(*), SUM(status IN ('parked','blocked')) FROM tasks WHERE run_id = ?1",
                    [run], |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get(1)?, r.get::<_, Option<i64>>(2)?.unwrap_or(0))))?;
                let status = match stop {
                    Some(Stop::Cancel) => RunStatus::Cancelled,
                    _ if total > 0 && done == 0 => RunStatus::Failed,
                    Some(_) => RunStatus::Partial,
                    None if parked > 0 => RunStatus::Partial,
                    None if tx.query_row("SELECT EXISTS(SELECT 1 FROM events WHERE run_id=?1 AND type='coverage_gap')", [run], |r|r.get::<_,bool>(0))? => RunStatus::Partial,
                    None => RunStatus::Completed,
                };
                let stop_reason = match stop {
                    Some(Stop::Cancel) => Some("cancelled"),
                    Some(Stop::Budget) => Some("budget"),
                    Some(Stop::Quarantine) => Some("quarantine"),
                    Some(Stop::Pause) => Some("admissions paused"),
                    None => None,
                };
                tx.execute("UPDATE runs SET status = ?2, stop_reason = ?3, finished_at = ?4 WHERE id = ?1", params![run, status.as_str(), stop_reason, store::now()])?;
                tx.execute("UPDATE control_requests SET handled_at = ?2 WHERE run_id = ?1 AND handled_at IS NULL", params![run, store::now()])?;
                store::event(&tx, Some(run), None, None, "finished", json!({"status": status.as_str(), "stop_reason": stop_reason}))?;
                tx.commit()?;
                Ok(status)
            })
            .await?;
        self.mirror_events().await?;
        let report = write_report(&self.paths, run).await?;
        notify(&format!("{} finished: {}", run_label(run), status.as_str()));
        Ok(Finish { status, report })
    }
}

enum Idle {
    Finished,
    Advance,
    Cooldown(i64),
    Stuck,
}

fn provider_backoff(tx: &rusqlite::Transaction<'_>, provider: &str) -> Result<u64> {
    let failures: i64 = tx
        .query_row(
            "SELECT consecutive_failures FROM provider_state WHERE provider = ?1",
            [provider],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    Ok(match failures {
        0 => 300,
        1 => 900,
        2 => 2700,
        _ => 7200,
    })
}

fn classify_verdict(v: &roles::VerifyOutput) -> crate::domain::FindingClass {
    use crate::domain::FindingClass;
    match v.verdict {
        roles::Verdict::Supported if !v.code_path.is_empty() => FindingClass::Likely,
        roles::Verdict::Refuted if !v.evidence.trim().is_empty() => FindingClass::Refuted,
        _ => FindingClass::Unconfirmed,
    }
}

const EVIDENCE_LINE_TOLERANCE: u32 = 5;
const EVIDENCE_MIN_CHARS: usize = 8;

struct Grounding {
    kept: Vec<roles::ScanFinding>,
    dropped: Vec<(String, String)>,
}

fn ground_scan(snap: &Path, scan: &roles::ScanOutput) -> Grounding {
    let mut grounding = Grounding {
        kept: Vec::new(),
        dropped: Vec::new(),
    };
    for finding in &scan.findings {
        match locate_evidence(snap, finding) {
            Ok((line_start, line_end)) => {
                let mut kept = finding.clone();
                kept.line_start = line_start;
                kept.line_end = line_end;
                grounding.kept.push(kept);
            }
            Err(reason) => grounding.dropped.push((
                format!(
                    "{} ({}:{}-{})",
                    truncate(&finding.title, 200),
                    finding.file,
                    finding.line_start,
                    finding.line_end
                ),
                reason,
            )),
        }
    }
    grounding
}

fn evidence_segments(evidence: &str) -> Vec<Vec<String>> {
    let lines: Vec<&str> = evidence
        .lines()
        .filter(|l| !l.trim_start().starts_with("```"))
        .collect();
    let mut variants = vec![lines.join("\n")];
    let marked: Vec<&str> = lines.iter().copied().filter(|l| !l.is_empty()).collect();
    if !marked.is_empty()
        && marked
            .iter()
            .all(|l| l.starts_with('+') || l.starts_with('-') || l.starts_with(' '))
    {
        variants.push(
            lines
                .iter()
                .map(|l| l.get(1..).unwrap_or(""))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    variants
        .iter()
        .map(|text| {
            text.replace('…', "...")
                .split("...")
                .map(|seg| seg.split_whitespace().collect::<Vec<_>>().join(" "))
                .filter(|seg| !seg.is_empty())
                .collect()
        })
        .collect()
}

fn find_segments(
    lines: &[&str],
    from: usize,
    to: usize,
    segments: &[String],
) -> Option<(u32, u32)> {
    let mut norm = String::new();
    let mut owner: Vec<(usize, usize)> = Vec::new();
    for (index, line) in lines.iter().enumerate().take(to).skip(from) {
        for token in line.split_whitespace() {
            if !norm.is_empty() {
                norm.push(' ');
            }
            owner.push((norm.len(), index));
            norm.push_str(token);
        }
    }
    let line_at = |offset: usize| {
        let i = owner.partition_point(|(start, _)| *start <= offset);
        owner.get(i.checked_sub(1)?).map(|(_, line)| *line)
    };
    let mut position = 0;
    let mut first = None;
    let mut last = 0;
    for segment in segments {
        let found = norm.get(position..)?.find(segment.as_str())? + position;
        first.get_or_insert(found);
        last = found + segment.len() - 1;
        position = found + segment.len();
    }
    let (first, last) = (line_at(first?)?, line_at(last)?);
    Some((first as u32 + 1, last as u32 + 1))
}

fn locate_evidence(snap: &Path, f: &roles::ScanFinding) -> std::result::Result<(u32, u32), String> {
    let variants = evidence_segments(&f.evidence);
    let chars = variants
        .first()
        .map(|segments| {
            segments
                .iter()
                .map(|s| s.chars().filter(|c| !c.is_whitespace()).count())
                .sum::<usize>()
        })
        .unwrap_or(0);
    if chars < EVIDENCE_MIN_CHARS {
        return Err("the evidence excerpt is too short to identify code".into());
    }
    if f.line_start == 0 || f.line_end < f.line_start || f.line_end - f.line_start > 500 {
        return Err("invalid line range".into());
    }
    artifact::validate_relative(Path::new(&f.file)).map_err(|_| "invalid file path".to_owned())?;
    let path = snap.join(&f.file);
    let text = match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() && meta.len() <= 64 * 1024 * 1024 => std::fs::read(&path)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| "the cited file is not readable UTF-8 text".to_owned())?,
        Ok(_) => return Err("the cited path is not a regular file".into()),
        Err(_) => {
            let (_, deleted) = deleted_evidence(snap, &f.file, f.line_start, f.line_end)
                .ok_or_else(|| "the cited file is not in the snapshot".to_owned())?;
            let lines: Vec<&str> = deleted.split('\n').collect();
            return variants
                .iter()
                .any(|segments| find_segments(&lines, 0, lines.len(), segments).is_some())
                .then_some((f.line_start, f.line_end))
                .ok_or_else(|| "the excerpt does not occur in the cited deleted lines".into());
        }
    };
    let lines: Vec<&str> = text.split('\n').collect();
    let (start, end) = (f.line_start as usize, f.line_end as usize);
    if start > lines.len() {
        return Err(format!("line {start} is beyond the end of the file"));
    }
    let tolerance = EVIDENCE_LINE_TOLERANCE as usize;
    for segments in &variants {
        if find_segments(&lines, start - 1, end.min(lines.len()), segments).is_some() {
            return Ok((f.line_start, f.line_end.min(lines.len() as u32)));
        }
    }
    for segments in &variants {
        if let Some(span) = find_segments(
            &lines,
            start.saturating_sub(1 + tolerance),
            (end + tolerance).min(lines.len()),
            segments,
        ) {
            return Ok(span);
        }
    }
    Err(format!(
        "the excerpt does not occur in lines {}-{} or within {tolerance} lines of them",
        f.line_start, f.line_end
    ))
}

fn fingerprint(
    snap: &Path,
    category: &str,
    file: &str,
    start: u32,
    end: u32,
    evidence: &str,
) -> (String, bool) {
    match snapshot::code_fingerprint(snap, file, start as u64, end as u64) {
        Some(code) => (
            artifact::sha256(format!("{category}\0{file}\0{code}").as_bytes()),
            true,
        ),
        None => {
            if let Some((code, _)) = deleted_evidence(snap, file, start, end) {
                return (
                    artifact::sha256(format!("{category}\0{file}\0base\0{code}").as_bytes()),
                    true,
                );
            }
            let normalized: String = evidence.split_whitespace().collect::<Vec<_>>().join(" ");
            (
                artifact::sha256(format!("{category}\0{file}\0evidence\0{normalized}").as_bytes()),
                false,
            )
        }
    }
}

fn deleted_evidence(snap: &Path, file: &str, start: u32, end: u32) -> Option<(String, String)> {
    if start == 0 || end < start || end - start > 200 {
        return None;
    }
    let diff: Vec<DiffFile> = serde_json::from_slice(
        &read_bounded(&snap.parent()?.join("diff.json"), 8 * 1024 * 1024).ok()?,
    )
    .ok()?;
    let patch = diff
        .iter()
        .find(|d| d.path == file && d.status == "D")?
        .patch
        .as_ref()?;
    let hunk = patch.lines().find(|line| line.starts_with("@@ "))?;
    if !hunk.starts_with("@@ -1,") && !hunk.starts_with("@@ -1 ") {
        return None;
    }
    let old: Vec<_> = patch
        .lines()
        .skip_while(|line| !line.starts_with("@@ "))
        .skip(1)
        .filter_map(|line| line.strip_prefix('-'))
        .collect();
    let lines = old.get(start as usize - 1..end as usize)?;
    let text = lines.join("\n");
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    Some((artifact::sha256(normalized.as_bytes()), text))
}

fn in_area(path: &str, area: &str) -> bool {
    let area = area.trim_end_matches('/');
    path == area || path.starts_with(&format!("{area}/")) || area.is_empty()
}

/// Whether a merged finding is suppressed, given the suppression matched at its own location
/// (`own`) and at each source finding's location (`sources`: file and match).
///
/// The merged finding is the defect at its own location. It is hidden when that location
/// matches and every source in the same file matches too; sources in other files are the same
/// defect seen from elsewhere (a call site) and are hidden with it, but the report names them.
/// A merged finding whose own location does not match stays visible, even when some sources
/// match: the grouping is a model's decision, and one suppressed source must never hide a real
/// defect at another place (live case 2026-12-15: a suppression at `server.py` matched one
/// source of the mutable-default bug in `pricing.py`). If the own location drifted but every
/// source matches, the finding is hidden.
fn merged_suppression(
    own: Option<i64>,
    anchor_file: &str,
    sources: &[(&str, Option<i64>)],
) -> Option<i64> {
    if sources.is_empty() {
        return own;
    }
    match own {
        Some(s)
            if sources
                .iter()
                .filter(|(file, _)| *file == anchor_file)
                .all(|(_, m)| m.is_some()) =>
        {
            Some(s)
        }
        Some(_) => None,
        None if sources.iter().all(|(_, m)| m.is_some()) => sources[0].1,
        None => None,
    }
}

fn deterministic_groups(sources: &[store::FindingRow]) -> Vec<roles::AggregateGroup> {
    let mut groups: Vec<(roles::AggregateGroup, String)> = Vec::new();
    for f in sources {
        let file = f.location["file"].as_str().unwrap_or("").to_owned();
        let start = f.location["line_start"].as_u64().unwrap_or(1) as u32;
        let end = f.location["line_end"].as_u64().unwrap_or(start as u64) as u32;
        let key = format!("{}|{}", f.category, f.fingerprint);
        if let Some((g, _)) = groups.iter_mut().find(|(g, k)| {
            *k == key && g.file == file && start <= g.line_end && end >= g.line_start
        }) {
            g.source_ids.push(format!("F-{}", f.id));
            continue;
        }
        groups.push((
            roles::AggregateGroup {
                source_ids: vec![format!("F-{}", f.id)],
                title: f.title.clone(),
                category: crate::domain::Category::parse(&f.category)
                    .unwrap_or(crate::domain::Category::Correctness),
                severity: crate::domain::Severity::parse(&f.severity)
                    .unwrap_or(crate::domain::Severity::Medium),
                file,
                line_start: start.max(1),
                line_end: end.max(start.max(1)),
                evidence: f.evidence.clone(),
                reasoning: f.reasoning.clone(),
                reproduction_idea: f.reproduction.clone(),
            },
            key,
        ));
    }
    groups.into_iter().map(|(g, _)| g).collect()
}

fn fallback_areas(manifest: &snapshot::Manifest, per_area: usize) -> Vec<roles::Area> {
    let mut by_top: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in &manifest.entries {
        let top = match e.path.split_once('/') {
            Some((dir, _)) => dir.to_owned(),
            None => String::new(),
        };
        by_top.entry(top).or_default().push(e.path.clone());
    }
    let mut areas = Vec::new();
    for (top, files) in by_top {
        for (i, chunk) in files.chunks(per_area.max(1)).enumerate() {
            let id = format!("A{}", areas.len() + 1);
            let title = if top.is_empty() {
                format!("Top-level files part {}", i + 1)
            } else {
                format!("{top}/ part {}", i + 1)
            };
            areas.push(roles::Area {
                id,
                title,
                paths: chunk.to_vec(),
                problem_classes: vec![],
                critical: false,
            });
        }
    }
    areas
}

pub async fn write_report(paths: &Paths, run: i64) -> Result<PathBuf> {
    let db = paths.db.clone();
    let dir = paths.run_dir(run);
    tokio::task::spawn_blocking(move || -> Result<PathBuf> {
        let c = store::open_reader(&db)?;
        let text = report::render(&c, run, &dir)?;
        let frozen = load_frozen(&dir)?;
        let text = crate::redaction::text(&text, frozen.config.redactions()?)?;
        let tmp = dir.join(format!(".report.{}.tmp", artifact::nonce()?));
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
        }
        let path = dir.join("report.md");
        std::fs::rename(&tmp, &path)?;
        std::fs::File::open(&dir)?.sync_all()?;
        Ok(path)
    })
    .await?
}

pub fn notify(message: &str) {
    if cfg!(target_os = "macos") && Path::new("/usr/bin/osascript").exists() {
        let safe: String = message
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || " -:.".contains(*c))
            .collect();
        let _ = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                &format!("display notification \"{safe}\" with title \"Hyrax\""),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .and_then(|mut c| c.wait());
    }
}

struct AttemptCtx {
    store: Store,
    run: RunRow,
    run_dir: PathBuf,
    task: TaskRow,
    role: Role,
    attempt_id: i64,
    choice: RoleUse,
    row: SupportRow,
    frozen: Frozen,
    supervisor: PathBuf,
    redactions: Vec<Vec<u8>>,
    cancel: CancellationToken,
    timeout: Duration,
    validator: Option<Arc<jsonschema::Validator>>,
}

#[derive(Default)]
struct AttemptExtras {
    sidecar: Option<sandbox::Sidecar>,
    private_dir: Option<PathBuf>,
    log_dir: Option<PathBuf>,
}

impl AttemptCtx {
    async fn execute(self) -> Outcome {
        let mut outcome = Outcome {
            task_id: self.task.id,
            attempt_id: self.attempt_id,
            provider: self.row.provider,
            stop: StopReason::Crashed,
            exit_code: None,
            actual_model: None,
            session_id: None,
            usage: None,
            structured: None,
            looked_at_files: false,
            detail: None,
            quarantine: None,
            retry_after: None,
            container: None,
            identity: None,
        };
        let mut extras = AttemptExtras::default();
        if let Err(e) = self.run_attempt(&mut outcome, &mut extras).await {
            if let Error::Quarantined(q) = &e {
                outcome.quarantine = Some(q.clone());
            }
            outcome.detail = Some(truncate(&e.to_string(), 2000));
            if outcome.stop == StopReason::Completed {
                outcome.stop = StopReason::InvalidOutput;
            }
        }
        if let Some(sidecar) = extras.sidecar.take() {
            let redactions = self.redactions.clone();
            let log_dir = extras.log_dir.clone();
            let stopped = tokio::task::spawn_blocking(move || -> Result<BTreeSet<String>> {
                let logged = sidecar.logs().and_then(|logs| {
                    if let Some(dir) = log_dir {
                        let redacted = crate::redaction::text(&logs, redactions)?;
                        artifact::publish(&dir, "egress.log", redacted.as_bytes())?;
                    }
                    Ok(sandbox::denied_hosts(&logs))
                });
                let removed = sidecar.stop();
                removed?;
                logged
            })
            .await;
            match stopped {
                Ok(Ok(denied)) => {
                    if !denied.is_empty() && outcome.stop != StopReason::Completed {
                        let note = format!(
                            "egress proxy refused: {}",
                            denied.into_iter().collect::<Vec<_>>().join(", ")
                        );
                        outcome.detail = Some(truncate(
                            &match &outcome.detail {
                                Some(d) => format!("{d}; {note}"),
                                None => note,
                            },
                            2000,
                        ));
                    }
                }
                Ok(Err(e)) => {
                    outcome.quarantine = Some(format!("egress sidecar cleanup uncertain: {e}"));
                }
                Err(e) => {
                    outcome.quarantine = Some(format!("egress sidecar cleanup uncertain: {e}"));
                }
            }
        }
        if let Some(dir) = extras.private_dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
        outcome
    }

    async fn run_attempt(&self, o: &mut Outcome, extras: &mut AttemptExtras) -> Result<()> {
        let dir = self
            .run_dir
            .join("attempts")
            .join(format!("a{}", self.attempt_id));
        let cfg_dir = dir.join("cfg");
        let report_dir = dir.join("report");
        let (d, c, r) = (dir.clone(), cfg_dir.clone(), report_dir.clone());
        tokio::task::spawn_blocking(move || -> Result<()> {
            artifact::private_dir(&d)?;
            artifact::private_dir(&c)?;
            artifact::private_dir(&r)?;
            Ok(())
        })
        .await??;
        let provider = providers::adapter(self.row.provider);
        let schema = roles::schema_for(self.role);
        let template = self
            .frozen
            .prompts
            .get(self.role.as_str())
            .cloned()
            .unwrap_or_else(|| roles::embedded_prompt(self.role).to_owned());
        let mut card = self.task.card.clone();
        if let Some(obj) = card.as_object_mut() {
            obj.remove("model");
            obj.remove("effort");
            obj.remove("avoid_vendors");
            obj.remove("finding_id");
            if let Some(fb) = &self.task.feedback {
                obj.insert("previous_attempt_problem".into(), fb.clone());
            }
            obj.insert("task_id".into(), json!(format!("T-{}", self.task.id)));
        }
        let prompt = roles::render(&template, self.role, self.row.provider, &card, &schema);
        let container = self.run.profile.is_container();
        let (workdir, cfg_view, report_view) = if container {
            (
                PathBuf::from(sandbox::WORK),
                PathBuf::from(sandbox::CFG),
                PathBuf::from(sandbox::REPORT),
            )
        } else {
            (
                self.run_dir.join("snapshot"),
                cfg_dir.clone(),
                report_dir.clone(),
            )
        };
        let pconf = self.frozen.config.provider(self.row.provider);
        let binary = if container {
            PathBuf::from(
                pconf
                    .container
                    .as_ref()
                    .map(|c| c.binary.clone())
                    .unwrap_or_default(),
            )
        } else {
            self.row
                .binary
                .clone()
                .ok_or_else(|| Error::Preflight("verified binary missing".into()))?
        };
        let request = Request {
            role: self.role,
            profile: self.run.profile,
            binary,
            workdir,
            cfg_dir: cfg_view,
            report_dir: report_view.clone(),
            model: self.choice.model.clone(),
            effort: self.choice.effort.clone(),
            prompt,
            schema,
            help: self.row.help.clone(),
            effort_profiles: pconf.effort_profiles.clone(),
            read_tools: pconf.read_tools.clone(),
        };
        let invocation = provider.command(&request)?;
        let mut files = invocation.files.clone();
        files.push(("task.json".into(), serde_json::to_vec_pretty(&card)?));
        let cdir = cfg_dir.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            for (name, bytes) in files {
                artifact::publish(&cdir, &name, &bytes)?;
            }
            Ok(())
        })
        .await??;
        let mut spec = invocation.spec;
        if !container {
            spec.env
                .push(("TASK_FILE".into(), cfg_dir.join("task.json").into()));
            spec.env
                .push(("REPORT_DIR".into(), report_dir.clone().into()));
        }
        let mut container_name = None;
        if container {
            let pc = pconf
                .container
                .clone()
                .ok_or_else(|| Error::Preflight("provider has no container settings".into()))?;
            let name = sandbox::container_name(&self.store.uuid, self.attempt_id, "w");
            let labels: Vec<(String, String)> = vec![
                ("hyrax.db".into(), self.store.uuid.clone()),
                ("hyrax.run".into(), self.run.id.to_string()),
                ("hyrax.attempt".into(), self.attempt_id.to_string()),
            ];
            let runtime = sandbox::runtime(&self.frozen.config.container)?;
            let private = self
                .run_dir
                .join("private")
                .join(format!("a{}", self.attempt_id));
            extras.private_dir = Some(private.clone());
            extras.log_dir = Some(dir.clone());
            let (env_file, seccomp_profile) = {
                let (private, secrets, codex) = (
                    private.clone(),
                    pc.secret_files(&Paths::from_env()?.home),
                    self.row.provider == ProviderName::Codex,
                );
                tokio::task::spawn_blocking(
                    move || -> Result<(Option<PathBuf>, Option<PathBuf>)> {
                        artifact::private_dir(&private)?;
                        let env_file =
                            sandbox::secret_env_file(&secrets, &private)?.map(|(p, _)| p);
                        let seccomp = if codex {
                            Some(sandbox::seccomp_profile(&private)?)
                        } else {
                            None
                        };
                        Ok((env_file, seccomp))
                    },
                )
                .await??
            };
            let (network, egress_proxy) = if self.frozen.config.container.network == sandbox::EGRESS
            {
                let (rt, config, base, l, allow) = (
                    runtime.clone(),
                    self.frozen.config.container.clone(),
                    name.clone(),
                    labels.clone(),
                    pc.allowlist(self.row.provider),
                );
                let sidecar = tokio::task::spawn_blocking(move || {
                    sandbox::Sidecar::start(&rt, &config, &base, &l, &allow)
                })
                .await??;
                let network = sidecar.network.clone();
                extras.sidecar = Some(sidecar);
                (network, true)
            } else {
                (self.frozen.config.container.network.clone(), false)
            };
            let ctx = sandbox::Context {
                runtime,
                name: name.clone(),
                labels,
                config: self.frozen.config.container.clone(),
                provider: pc,
                snapshot: self.run_dir.join("snapshot"),
                cfg_dir: cfg_dir.clone(),
                report_dir: report_dir.clone(),
                interactive_stdin: invocation.stdin.is_some(),
                network,
                egress_proxy,
                env_file,
                seccomp_profile,
            };
            spec = sandbox::wrap(spec, &ctx)?;
            container_name = Some(name);
        }
        let nonce = artifact::nonce()?;
        {
            let (attempt, n, cn, ws) = (
                self.attempt_id,
                nonce.clone(),
                container_name.clone(),
                dir.to_string_lossy().into_owned(),
            );
            let run = self.run.id;
            let task = self.task.id;
            self.store
                .tx(move |tx| {
                    let changed = tx.execute(
                        "UPDATE attempts SET status = 'running', supervisor_nonce = ?2, container_id = ?3, workspace_path = ?4, heartbeat_at = ?5, lease_until = ?6 WHERE id = ?1 AND status = 'starting'",
                        params![attempt, n, cn, ws, store::now(), store::time_plus(Duration::from_secs(90))],
                    )?;
                    if changed != 1 {
                        return Err(Error::Policy("attempt fenced before launch".into()));
                    }
                    store::event(tx, Some(run), Some(task), Some(attempt), "started", json!({"container": cn}))?;
                    Ok(())
                })
                .await?;
        }
        o.container = container_name.clone();
        let log_limit = self.frozen.config.limits.max_log_mib * 1024 * 1024;
        let owned = {
            let spec = spec.clone();
            tokio::task::spawn_blocking(move || sandbox::OwnedContainer::from_command(&spec))
                .await??
        };
        let probe = process::probe(
            &self.supervisor,
            ProbeRequest {
                stall_timeout_ms: Some(
                    parse_duration(&self.frozen.config.limits.stall_timeout)?.as_millis() as u64,
                ),
                container: owned,
                provider: Some(self.row.provider),
                nonce: nonce.clone(),
                command: spec,
                output_dir: dir.clone(),
                timeout_ms: (self.timeout.as_millis() as u64).clamp(1000, process::MAX_TIMEOUT_MS),
                log_limit,
                stdin_path: invocation
                    .stdin
                    .as_ref()
                    .map(|_| cfg_dir.join("prompt.txt")),
            },
            self.redactions.clone(),
            self.cancel.clone(),
        )
        .await;
        o.identity = std::fs::read(dir.join(format!("{nonce}-worker.json")))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        let result = match probe {
            Ok(r) => r,
            Err(Error::Quarantined(q)) => {
                o.quarantine = Some(q);
                return Err(Error::Policy("worker cleanup uncertain".into()));
            }
            Err(e) => {
                if e.to_string().contains("quarantine") {
                    o.quarantine = Some(e.to_string());
                }
                return Err(e);
            }
        };
        if result.quarantined {
            o.quarantine = Some(
                result
                    .diagnostic
                    .clone()
                    .unwrap_or_else(|| "uncertain worker cleanup".into()),
            );
        }
        o.exit_code = result.code;
        let stdout_path = dir.join(&result.stdout);
        let stderr_path = dir.join(&result.stderr);
        let mut tail = read_bounded_tail(&stdout_path, 32 * 1024).unwrap_or_default();
        tail.extend(read_bounded_tail(&stderr_path, 32 * 1024).unwrap_or_default());
        let tail = String::from_utf8_lossy(&tail).into_owned();
        let parsed: std::result::Result<crate::parser::Parsed, String> = (|| {
            let a = result.parsed.as_ref().ok_or_else(|| {
                result
                    .parse_error
                    .clone()
                    .unwrap_or_else(|| "missing parsed protocol artifact".into())
            })?;
            artifact::validate_relative(Path::new(&a.name)).map_err(|e| e.to_string())?;
            let bytes =
                read_bounded(&dir.join(&a.name), 16 * 1024 * 1024).map_err(|e| e.to_string())?;
            if bytes.len() as u64 != a.size || artifact::sha256(&bytes) != a.sha256 {
                return Err("parsed protocol artifact changed".into());
            }
            serde_json::from_slice(&bytes).map_err(|e| e.to_string())
        })();
        let structured_ok = result.diagnostic.is_none()
            && match &parsed {
                Ok(p) => match (&p.structured, &self.validator) {
                    (Some(v), Some(validator)) => {
                        if validator.is_valid(v) {
                            true
                        } else {
                            let errors: Vec<String> = validator
                                .iter_errors(v)
                                .take(5)
                                .map(|e| e.to_string())
                                .collect();
                            o.detail = Some(truncate(
                                &format!("schema validation failed: {}", errors.join("; ")),
                                2000,
                            ));
                            false
                        }
                    }
                    (Some(_), None) => true,
                    (None, _) => false,
                },
                Err(e) => {
                    o.detail = Some(truncate(&format!("output rejected: {e}"), 2000));
                    false
                }
            };
        if let Ok(p) = &parsed {
            o.actual_model = p.actual_model.clone();
            if o.actual_model.is_none()
                && self.row.provider == ProviderName::Codex
                && structured_ok
                && crate::domain::actual_vendor(&self.choice.model) == Some("openai")
            {
                o.actual_model = Some(self.choice.model.clone());
            }
            o.session_id = p.session_id.clone();
            o.usage = p.usage.clone();
            o.looked_at_files = p.looked_at_files();
            if structured_ok {
                o.structured = p.structured.clone();
            }
        }
        let patterns = self.frozen.config.stop_patterns(self.row.provider);
        o.stop = providers::classify(
            result.cancelled,
            result.timed_out,
            result.code,
            structured_ok,
            &tail,
            &patterns,
        );
        if o.stop == StopReason::RateLimited {
            o.retry_after = providers::retry_after(&tail);
        }
        if o.stop == StopReason::Unavailable {
            o.detail = providers::excerpt(&tail, &patterns.unavailable);
        }
        if result.output_truncated && o.stop != StopReason::Completed {
            o.detail = Some(format!(
                "{} (log truncated at cap)",
                o.detail.clone().unwrap_or_default()
            ));
        }
        if o.detail.is_none() && o.stop != StopReason::Completed {
            o.detail = Some(format!("{}: exit {:?}", o.stop.as_str(), result.code));
        }
        if !invocation.notes.is_empty() {
            let (run, task, attempt, notes) = (
                self.run.id,
                self.task.id,
                self.attempt_id,
                invocation.notes.clone(),
            );
            self.store
                .tx(move |tx| {
                    store::event(
                        tx,
                        Some(run),
                        Some(task),
                        Some(attempt),
                        "adapter_note",
                        json!({"notes": notes}),
                    )?;
                    Ok(())
                })
                .await?;
        }
        Ok(())
    }
}

/// An audit card lists only paths, so an answer given without reading is not a scan.
/// A review card carries the diff itself, and an area may hold no readable file.
fn needs_file_reads(card: &Value) -> bool {
    card.get("diff").is_none()
        && card
            .get("files")
            .and_then(Value::as_array)
            .is_some_and(|files| !files.is_empty())
}

fn read_bounded_tail(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(max)))?;
    let mut out = Vec::new();
    f.take(max).read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppression_follows_the_merged_findings_own_location() {
        // RUN-0010: the merged mutable-default bug sat in pricing.py; one source at
        // server.py:41-42 matched a suppression made for another finding. It stays visible.
        let b5 = [
            ("server.py", Some(1)),
            ("pricing.py", None),
            ("pricing.py", None),
            ("pricing.py", None),
        ];
        assert_eq!(merged_suppression(None, "pricing.py", &b5), None);
        // RUN-0012: the suppressed SQL injection at db.py:30-32, three sources there and one
        // at its call site in server.py. It is hidden; the call-site source goes with it.
        let b1 = [
            ("server.py", None),
            ("db.py", Some(3)),
            ("db.py", Some(3)),
            ("db.py", Some(3)),
        ];
        assert_eq!(merged_suppression(Some(3), "db.py", &b1), Some(3));
        // A source in the same file that does not match keeps the finding visible.
        assert_eq!(
            merged_suppression(Some(3), "db.py", &[("db.py", Some(3)), ("db.py", None)]),
            None
        );
        // The own location drifted but every source matches: hidden.
        assert_eq!(
            merged_suppression(None, "db.py", &[("db.py", Some(2)), ("db.py", Some(2))]),
            Some(2)
        );
        assert_eq!(merged_suppression(Some(4), "a.py", &[]), Some(4));
        assert_eq!(merged_suppression(None, "a.py", &[]), None);
    }
    fn scan_of(findings: &[(&str, u32, u32)]) -> roles::ScanOutput {
        roles::parse_scan(&json!({
            "status": "done", "summary": "scan", "decisions": [], "requests": [],
            "findings": findings.iter().map(|(evidence, a, b)| json!({
                "title": "wrong sum", "category": "correctness", "severity": "medium",
                "file": "total.py", "line_start": a, "line_end": b,
                "evidence": evidence, "reasoning": "the first element is omitted",
                "reproduction_idea": "call with a nonzero first element"
            })).collect::<Vec<_>>()
        }))
        .unwrap()
    }

    fn snapshot() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let mut text = String::new();
        for i in 1..=10 {
            text.push_str(&format!("# filler line {i}\n"));
        }
        text.push_str("def total(values):\n    if not values:\n        return 0\n    return sum(values[1:])\n");
        std::fs::write(dir.path().join("total.py"), text).unwrap();
        dir
    }

    #[test]
    fn scanner_cannot_submit_a_fabricated_source_excerpt() {
        let dir = snapshot();
        let g = ground_scan(dir.path(), &scan_of(&[("return sum(values[1:])", 14, 14)]));
        assert_eq!(g.kept.len(), 1);
        assert_eq!((g.kept[0].line_start, g.kept[0].line_end), (14, 14));
        for fabricated in ["return a + b", "for v in values: acc += v"] {
            let g = ground_scan(dir.path(), &scan_of(&[(fabricated, 14, 14)]));
            assert!(g.kept.is_empty() && g.dropped.len() == 1, "{fabricated}");
        }
        let far = ground_scan(dir.path(), &scan_of(&[("def total(values):", 1, 1)]));
        assert!(
            far.kept.is_empty(),
            "more than five lines away is not the cited code"
        );
    }

    #[test]
    fn small_citation_slips_are_corrected_not_fatal() {
        let dir = snapshot();
        let g = ground_scan(
            dir.path(),
            &scan_of(&[
                ("return sum(values[1:])", 12, 12),
                (
                    "def total(values):\n...\n    return sum(values[1:])",
                    11,
                    13,
                ),
                ("+    if not values:\n+        return 0", 12, 13),
                ("```python\n    return sum(values[1:])\n```", 14, 14),
            ]),
        );
        assert!(g.dropped.is_empty(), "{:?}", g.dropped);
        let spans: Vec<_> = g.kept.iter().map(|f| (f.line_start, f.line_end)).collect();
        assert_eq!(spans, vec![(14, 14), (11, 14), (12, 13), (14, 14)]);
    }

    #[test]
    fn one_ungrounded_finding_drops_alone_and_trivial_excerpts_never_ground() {
        let dir = snapshot();
        let g = ground_scan(
            dir.path(),
            &scan_of(&[
                ("return sum(values[1:])", 14, 14),
                ("return values.sort()", 14, 14),
                ("(", 14, 14),
                ("return", 14, 14),
            ]),
        );
        assert_eq!(g.kept.len(), 1);
        assert_eq!(g.dropped.len(), 3);
        assert!(g.dropped[1].1.contains("too short"), "{:?}", g.dropped);
    }

    #[test]
    fn only_audit_cards_with_files_need_reads() {
        assert!(needs_file_reads(&json!({"files": ["a.rs"]})));
        assert!(!needs_file_reads(&json!({"files": []})));
        assert!(!needs_file_reads(&json!({"files": ["a.rs"], "diff": []})));
        assert!(!needs_file_reads(&json!({})));
    }

    #[test]
    fn area_prefixes() {
        assert!(in_area("src/a.rs", "src"));
        assert!(in_area("src/a.rs", "src/"));
        assert!(in_area("src/a.rs", "src/a.rs"));
        assert!(!in_area("srcx/a.rs", "src"));
    }
    #[test]
    fn fallback_areas_cover_every_file() {
        let manifest = snapshot::Manifest {
            commit: "c".into(),
            entries: ["a.rs", "src/b.rs", "src/c.rs", "src/d.rs"]
                .iter()
                .map(|p| snapshot::ManifestEntry {
                    path: (*p).into(),
                    sha256: String::new(),
                    bytes: 0,
                    mode: 0o444,
                })
                .collect(),
            omitted: vec![],
            total_bytes: 0,
        };
        let areas = fallback_areas(&manifest, 2);
        let covered: usize = areas.iter().map(|a| a.paths.len()).sum();
        assert_eq!(covered, 4);
        assert_eq!(areas.len(), 3);
    }
    #[test]
    fn verdict_classes_need_evidence() {
        let mk = |verdict, code_path: Vec<&str>, evidence: &str| roles::VerifyOutput {
            status: roles::Status::Done,
            summary: String::new(),
            decisions: vec![],
            requests: vec![],
            verdict,
            code_path: code_path.into_iter().map(String::from).collect(),
            evidence: evidence.into(),
            reasoning: String::new(),
        };
        use crate::domain::FindingClass;
        assert_eq!(
            classify_verdict(&mk(roles::Verdict::Supported, vec!["a.rs:1"], "")),
            FindingClass::Likely
        );
        assert_eq!(
            classify_verdict(&mk(roles::Verdict::Supported, vec![], "")),
            FindingClass::Unconfirmed
        );
        assert_eq!(
            classify_verdict(&mk(roles::Verdict::Refuted, vec![], "  ")),
            FindingClass::Unconfirmed
        );
        assert_eq!(
            classify_verdict(&mk(roles::Verdict::Refuted, vec![], "guard at a.rs:3")),
            FindingClass::Refuted
        );
    }
}
