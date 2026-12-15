#![forbid(unsafe_code)]

use crate::{
    Error, Result, artifact,
    domain::{AttemptStatus, Mode, Profile, RunStatus, TaskStatus},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

pub const SCHEMA_VERSION: i32 = 1;

const MIGRATION_1: &str = r#"
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_path TEXT NOT NULL,
  mode TEXT NOT NULL,
  goal TEXT,
  spec_path TEXT,
  base_ref TEXT,
  base_sha TEXT,
  head_ref TEXT,
  head_sha TEXT,
  accept_target_ref TEXT,
  accept_expected_sha TEXT,
  integration_branch TEXT,
  last_green_sha TEXT,
  status TEXT NOT NULL,
  stop_reason TEXT,
  budget_seconds INTEGER NOT NULL,
  deadline_at TEXT NOT NULL,
  parent_run_id INTEGER REFERENCES runs(id),
  config_hash TEXT NOT NULL,
  profile TEXT NOT NULL,
  workers INTEGER NOT NULL,
  revision INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT
);
CREATE TABLE tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  stage TEXT NOT NULL,
  title TEXT NOT NULL,
  spec_ref TEXT,
  card_json TEXT NOT NULL,
  write_set_json TEXT NOT NULL DEFAULT '[]',
  contracts_json TEXT NOT NULL DEFAULT '[]',
  role TEXT NOT NULL,
  status TEXT NOT NULL,
  priority INTEGER NOT NULL,
  current_attempt_id INTEGER REFERENCES attempts(id),
  attempts_used INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL,
  infra_retries INTEGER NOT NULL DEFAULT 0,
  required_provider TEXT,
  park_reason TEXT,
  result_json TEXT,
  feedback_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE dependencies (
  task_id INTEGER NOT NULL REFERENCES tasks(id),
  depends_on_id INTEGER NOT NULL REFERENCES tasks(id),
  PRIMARY KEY (task_id, depends_on_id)
);
CREATE TABLE attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER NOT NULL REFERENCES tasks(id),
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  actual_model TEXT,
  effort TEXT,
  cli_version TEXT,
  base_sha TEXT,
  workspace_path TEXT,
  branch TEXT,
  session_id TEXT,
  pid INTEGER,
  pgid INTEGER,
  process_start TEXT,
  boot_id TEXT,
  container_id TEXT,
  supervisor_nonce TEXT,
  lease_until TEXT,
  heartbeat_at TEXT,
  status TEXT NOT NULL,
  exit_code INTEGER,
  stop_reason TEXT,
  result_sha TEXT,
  usage_json TEXT,
  detail TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT
);
CREATE TRIGGER tasks_current_attempt_same_task
BEFORE UPDATE OF current_attempt_id ON tasks
WHEN NEW.current_attempt_id IS NOT NULL
 AND (SELECT task_id FROM attempts WHERE id = NEW.current_attempt_id) IS NOT NEW.id
BEGIN SELECT RAISE(ABORT, 'current_attempt_id belongs to another task'); END;
CREATE TABLE jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  task_id INTEGER REFERENCES tasks(id),
  target_attempt_id INTEGER REFERENCES attempts(id),
  kind TEXT NOT NULL,
  target_sha TEXT,
  policy_hash TEXT NOT NULL,
  generation INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL,
  retry_count INTEGER NOT NULL DEFAULT 0,
  result_path TEXT
);
CREATE UNIQUE INDEX jobs_one_active ON jobs(task_id, kind, target_sha)
  WHERE state IN ('pending', 'running');
CREATE TABLE checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL REFERENCES jobs(id),
  job_generation INTEGER NOT NULL,
  attempt_id INTEGER REFERENCES attempts(id),
  check_id TEXT NOT NULL,
  checked_sha TEXT NOT NULL,
  policy_hash TEXT NOT NULL,
  exit_code INTEGER,
  passed INTEGER NOT NULL,
  log_path TEXT
);
CREATE TABLE reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL REFERENCES jobs(id),
  job_generation INTEGER NOT NULL,
  attempt_id INTEGER REFERENCES attempts(id),
  reviewer_provider TEXT NOT NULL,
  reviewer_model TEXT NOT NULL,
  reviewed_sha TEXT NOT NULL,
  base_sha TEXT NOT NULL,
  patch_hash TEXT NOT NULL,
  verdict TEXT NOT NULL,
  issues_json TEXT NOT NULL
);
CREATE TABLE findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  task_id INTEGER REFERENCES tasks(id),
  merged_into INTEGER REFERENCES findings(id),
  is_merged INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  location_json TEXT NOT NULL,
  evidence TEXT NOT NULL,
  reasoning TEXT NOT NULL,
  reproduction TEXT NOT NULL,
  source_json TEXT NOT NULL,
  vendors_json TEXT NOT NULL DEFAULT '[]',
  class TEXT,
  verdict_json TEXT,
  location_valid INTEGER NOT NULL DEFAULT 1,
  reproducer_path TEXT,
  fingerprint TEXT NOT NULL,
  suppression_id INTEGER REFERENCES suppressions(id),
  created_at TEXT NOT NULL
);
CREATE TABLE merge_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  attempt_id INTEGER NOT NULL REFERENCES attempts(id),
  candidate_ref TEXT NOT NULL,
  candidate_sha TEXT NOT NULL,
  expected_sha TEXT NOT NULL,
  patch_hash TEXT NOT NULL,
  policy_hash TEXT NOT NULL,
  status TEXT NOT NULL,
  intent_at TEXT,
  applied_at TEXT,
  UNIQUE (candidate_ref, candidate_sha)
);
CREATE TABLE accept_intents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  target_ref TEXT NOT NULL,
  expected_sha TEXT NOT NULL,
  candidate_sha TEXT NOT NULL,
  status TEXT NOT NULL,
  intent_at TEXT NOT NULL,
  applied_at TEXT
);
CREATE TABLE artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  kind TEXT NOT NULL,
  relative_path TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  state TEXT NOT NULL
);
CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER REFERENCES runs(id),
  task_id INTEGER REFERENCES tasks(id),
  attempt_id INTEGER REFERENCES attempts(id),
  type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE feedback (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  path TEXT NOT NULL,
  content TEXT NOT NULL,
  consumed_by_run_id INTEGER REFERENCES runs(id),
  created_at TEXT NOT NULL
);
CREATE TABLE suppressions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_path TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  scope TEXT NOT NULL,
  evidence TEXT NOT NULL,
  title TEXT NOT NULL,
  source_finding TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE TABLE provider_state (
  provider TEXT PRIMARY KEY,
  cooldown_until TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  reason TEXT
);
CREATE TABLE control_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(id),
  kind TEXT NOT NULL,
  created_at TEXT NOT NULL,
  handled_at TEXT,
  UNIQUE (run_id, kind)
);
CREATE TABLE trusted_policies (
  project_path TEXT NOT NULL,
  policy_hash TEXT NOT NULL,
  approved_at TEXT NOT NULL,
  PRIMARY KEY (project_path, policy_hash)
);
CREATE TABLE quarantine (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER REFERENCES runs(id),
  attempt_id INTEGER REFERENCES attempts(id),
  reason TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  resolved_at TEXT,
  resolution TEXT
);
CREATE INDEX tasks_run_status_priority ON tasks(run_id, status, priority);
CREATE INDEX attempts_task ON attempts(task_id, id);
CREATE INDEX events_run ON events(run_id, id);
CREATE INDEX findings_run ON findings(run_id, merged_into);
CREATE INDEX merge_queue_status ON merge_queue(status, id);
CREATE INDEX suppressions_project ON suppressions(project_path, fingerprint);
CREATE VIEW provider_stats AS
  SELECT a.provider, a.model, a.actual_model, a.status, COUNT(*) AS attempts,
         SUM(CASE WHEN a.status = 'passed' THEN 1 ELSE 0 END) AS passed
  FROM attempts a GROUP BY a.provider, a.model, a.actual_model, a.status;
"#;

pub fn now() -> String {
    time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

pub fn parse_time(s: &str) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
}

pub fn time_plus(d: Duration) -> String {
    let t = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        + d;
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

pub fn seconds_until(s: &str) -> i64 {
    parse_time(s)
        .map(|t| (t - time::OffsetDateTime::now_utc()).whole_seconds())
        .unwrap_or(0)
}

fn configure(c: &Connection, strict: bool) -> Result<()> {
    c.busy_timeout(Duration::from_millis(5000))?;
    c.pragma_update(None, "foreign_keys", "ON")?;
    c.pragma_update(None, "synchronous", "FULL")?;
    if strict {
        c.pragma_update(None, "fullfsync", "ON")?;
        c.pragma_update(None, "checkpoint_fullfsync", "ON")?;
    }
    Ok(())
}

pub fn open_owner(path: &Path, strict: bool) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        artifact::private_dir(parent)?;
    }
    if std::fs::symlink_metadata(path).is_err() {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(Error::Policy(
            "state database must be a regular file".into(),
        ));
    }
    let c = Connection::open(path)?;
    let mode: String = c.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
    if mode != "wal" {
        return Err(Error::Policy(format!(
            "SQLite WAL unavailable (journal_mode={mode}); a local filesystem is required"
        )));
    }
    configure(&c, strict)?;
    migrate(&c)?;
    Ok(c)
}

pub fn open_reader(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.busy_timeout(Duration::from_millis(5000))?;
    c.pragma_update(None, "query_only", "ON")?;
    let version: i32 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(Error::Policy(format!(
            "state database schema {version} is not {SCHEMA_VERSION}; run an owner command (e.g. hyrax status after hyrax run) with this version"
        )));
    }
    Ok(c)
}

pub fn open_control(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    configure(&c, false)?;
    Ok(c)
}

pub fn migrate(c: &Connection) -> Result<()> {
    let version: i32 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(Error::Policy(format!(
            "state database schema {version} is newer than this binary ({SCHEMA_VERSION})"
        )));
    }
    if version < 1 {
        let tx = c.unchecked_transaction()?;
        tx.execute_batch(MIGRATION_1)?;
        tx.execute(
            "INSERT INTO meta(key, value) VALUES ('db_uuid', ?1), ('created_at', ?2)",
            params![artifact::nonce()?, now()],
        )?;
        tx.pragma_update(None, "user_version", 1)?;
        tx.commit()?;
    }
    Ok(())
}

pub fn db_uuid(c: &Connection) -> Result<String> {
    Ok(
        c.query_row("SELECT value FROM meta WHERE key='db_uuid'", [], |r| {
            r.get(0)
        })?,
    )
}

pub fn integrity(c: &Connection) -> Result<(String, usize)> {
    let quick: String = c.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    let fk = c
        .prepare("PRAGMA foreign_key_check")?
        .query_map([], |_| Ok(()))?
        .count();
    Ok((quick, fk))
}

pub fn event(
    tx: &Transaction<'_>,
    run: Option<i64>,
    task: Option<i64>,
    attempt: Option<i64>,
    kind: &str,
    payload: Value,
) -> Result<i64> {
    tx.execute(
        "INSERT INTO events(run_id, task_id, attempt_id, type, payload_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![run, task, attempt, kind, payload.to_string(), now()],
    )?;
    Ok(tx.last_insert_rowid())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRow {
    pub id: i64,
    pub project_path: PathBuf,
    pub mode: Mode,
    pub goal: Option<String>,
    pub base_ref: Option<String>,
    pub base_sha: Option<String>,
    pub head_ref: Option<String>,
    pub head_sha: Option<String>,
    pub status: RunStatus,
    pub stop_reason: Option<String>,
    pub budget_seconds: i64,
    pub deadline_at: String,
    pub parent_run_id: Option<i64>,
    pub config_hash: String,
    pub profile: Profile,
    pub workers: i64,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}

const RUN_COLUMNS: &str = "id, project_path, mode, goal, base_ref, base_sha, head_ref, head_sha, status, stop_reason, budget_seconds, deadline_at, parent_run_id, config_hash, profile, workers, created_at, started_at, finished_at";

fn bad(column: usize, what: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        column,
        rusqlite::types::Type::Text,
        format!("invalid stored {what}").into(),
    )
}

fn run_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunRow> {
    Ok(RunRow {
        id: r.get(0)?,
        project_path: PathBuf::from(r.get::<_, String>(1)?),
        mode: Mode::parse(&r.get::<_, String>(2)?).ok_or_else(|| bad(2, "mode"))?,
        goal: r.get(3)?,
        base_ref: r.get(4)?,
        base_sha: r.get(5)?,
        head_ref: r.get(6)?,
        head_sha: r.get(7)?,
        status: RunStatus::parse(&r.get::<_, String>(8)?).ok_or_else(|| bad(8, "status"))?,
        stop_reason: r.get(9)?,
        budget_seconds: r.get(10)?,
        deadline_at: r.get(11)?,
        parent_run_id: r.get(12)?,
        config_hash: r.get(13)?,
        profile: Profile::parse(&r.get::<_, String>(14)?).ok_or_else(|| bad(14, "profile"))?,
        workers: r.get(15)?,
        created_at: r.get(16)?,
        started_at: r.get(17)?,
        finished_at: r.get(18)?,
    })
}

pub fn get_run(c: &Connection, id: i64) -> Result<RunRow> {
    c.query_row(
        &format!("SELECT {RUN_COLUMNS} FROM runs WHERE id = ?1"),
        [id],
        run_row,
    )
    .optional()?
    .ok_or_else(|| Error::Usage(format!("no such run: {}", crate::domain::run_label(id))))
}

pub fn list_runs(c: &Connection, limit: i64, offset: i64) -> Result<Vec<RunRow>> {
    let mut s = c.prepare(&format!(
        "SELECT {RUN_COLUMNS} FROM runs ORDER BY id DESC LIMIT ?1 OFFSET ?2"
    ))?;
    let rows = s
        .query_map([limit, offset], run_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn unfinished_runs(c: &Connection) -> Result<Vec<RunRow>> {
    let mut s = c.prepare(&format!(
        "SELECT {RUN_COLUMNS} FROM runs WHERE status IN ('created','running','paused','interrupted') ORDER BY id"
    ))?;
    let rows = s
        .query_map([], run_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRow {
    pub id: i64,
    pub run_id: i64,
    pub stage: String,
    pub title: String,
    pub card: Value,
    pub role: String,
    pub status: TaskStatus,
    pub priority: i64,
    pub current_attempt_id: Option<i64>,
    pub attempts_used: i64,
    pub max_attempts: i64,
    pub infra_retries: i64,
    pub required_provider: Option<String>,
    pub park_reason: Option<String>,
    pub result: Option<Value>,
    pub feedback: Option<Value>,
}

const TASK_COLUMNS: &str = "id, run_id, stage, title, card_json, role, status, priority, current_attempt_id, attempts_used, max_attempts, infra_retries, required_provider, park_reason, result_json, feedback_json";

fn json_col(r: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<Option<Value>> {
    let text: Option<String> = r.get(i)?;
    text.map(|t| serde_json::from_str(&t).map_err(|_| bad(i, "JSON")))
        .transpose()
}

fn task_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRow> {
    Ok(TaskRow {
        id: r.get(0)?,
        run_id: r.get(1)?,
        stage: r.get(2)?,
        title: r.get(3)?,
        card: json_col(r, 4)?.unwrap_or(Value::Null),
        role: r.get(5)?,
        status: TaskStatus::parse(&r.get::<_, String>(6)?).ok_or_else(|| bad(6, "status"))?,
        priority: r.get(7)?,
        current_attempt_id: r.get(8)?,
        attempts_used: r.get(9)?,
        max_attempts: r.get(10)?,
        infra_retries: r.get(11)?,
        required_provider: r.get(12)?,
        park_reason: r.get(13)?,
        result: json_col(r, 14)?,
        feedback: json_col(r, 15)?,
    })
}

pub fn tasks(c: &Connection, run: i64) -> Result<Vec<TaskRow>> {
    let mut s = c.prepare(&format!(
        "SELECT {TASK_COLUMNS} FROM tasks WHERE run_id = ?1 ORDER BY id"
    ))?;
    let rows = s
        .query_map([run], task_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn task(c: &Connection, id: i64) -> Result<TaskRow> {
    Ok(c.query_row(
        &format!("SELECT {TASK_COLUMNS} FROM tasks WHERE id = ?1"),
        [id],
        task_row,
    )?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewTask {
    pub stage: String,
    pub title: String,
    pub card: Value,
    pub role: String,
    pub priority: i64,
    pub max_attempts: i64,
    pub required_provider: Option<String>,
}

pub fn insert_task(tx: &Transaction<'_>, run: i64, t: &NewTask) -> Result<i64> {
    let ts = now();
    tx.execute(
        "INSERT INTO tasks(run_id, stage, title, card_json, role, status, priority, max_attempts, required_provider, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'ready', ?6, ?7, ?8, ?9, ?9)",
        params![run, t.stage, t.title, t.card.to_string(), t.role, t.priority, t.max_attempts, t.required_provider, ts],
    )?;
    let id = tx.last_insert_rowid();
    event(
        tx,
        Some(run),
        Some(id),
        None,
        "task_created",
        serde_json::json!({"stage": t.stage, "role": t.role, "title": t.title, "provider": t.required_provider}),
    )?;
    Ok(id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttemptRow {
    pub id: i64,
    pub task_id: i64,
    pub provider: String,
    pub model: String,
    pub actual_model: Option<String>,
    pub effort: Option<String>,
    pub cli_version: Option<String>,
    pub workspace_path: Option<String>,
    pub session_id: Option<String>,
    pub container_id: Option<String>,
    pub supervisor_nonce: Option<String>,
    pub status: AttemptStatus,
    pub exit_code: Option<i64>,
    pub stop_reason: Option<String>,
    pub usage: Option<Value>,
    pub detail: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
}

const ATTEMPT_COLUMNS: &str = "id, task_id, provider, model, actual_model, effort, cli_version, workspace_path, session_id, container_id, supervisor_nonce, status, exit_code, stop_reason, usage_json, detail, started_at, finished_at";

fn attempt_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AttemptRow> {
    Ok(AttemptRow {
        id: r.get(0)?,
        task_id: r.get(1)?,
        provider: r.get(2)?,
        model: r.get(3)?,
        actual_model: r.get(4)?,
        effort: r.get(5)?,
        cli_version: r.get(6)?,
        workspace_path: r.get(7)?,
        session_id: r.get(8)?,
        container_id: r.get(9)?,
        supervisor_nonce: r.get(10)?,
        status: AttemptStatus::parse(&r.get::<_, String>(11)?).ok_or_else(|| bad(11, "status"))?,
        exit_code: r.get(12)?,
        stop_reason: r.get(13)?,
        usage: json_col(r, 14)?,
        detail: r.get(15)?,
        started_at: r.get(16)?,
        finished_at: r.get(17)?,
    })
}

pub fn attempts(c: &Connection, run: i64) -> Result<Vec<AttemptRow>> {
    let mut s = c.prepare(&format!(
        "SELECT {} FROM attempts a WHERE a.task_id IN (SELECT id FROM tasks WHERE run_id = ?1) ORDER BY a.id",
        ATTEMPT_COLUMNS.split(", ").map(|c| format!("a.{c}")).collect::<Vec<_>>().join(", ")
    ))?;
    let rows = s
        .query_map([run], attempt_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn live_attempts(c: &Connection, run: i64) -> Result<Vec<AttemptRow>> {
    Ok(attempts(c, run)?
        .into_iter()
        .filter(|a| matches!(a.status, AttemptStatus::Starting | AttemptStatus::Running))
        .collect())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingRow {
    pub id: i64,
    pub run_id: i64,
    pub task_id: Option<i64>,
    pub merged_into: Option<i64>,
    pub is_merged: bool,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub location: Value,
    pub evidence: String,
    pub reasoning: String,
    pub reproduction: String,
    pub sources: Value,
    pub vendors: Vec<String>,
    pub class: Option<String>,
    pub verdict: Option<Value>,
    pub location_valid: bool,
    pub fingerprint: String,
    pub suppression_id: Option<i64>,
}

const FINDING_COLUMNS: &str = "id, run_id, task_id, merged_into, is_merged, title, category, severity, location_json, evidence, reasoning, reproduction, source_json, vendors_json, class, verdict_json, location_valid, fingerprint, suppression_id";

fn finding_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<FindingRow> {
    Ok(FindingRow {
        id: r.get(0)?,
        run_id: r.get(1)?,
        task_id: r.get(2)?,
        merged_into: r.get(3)?,
        is_merged: r.get::<_, i64>(4)? != 0,
        title: r.get(5)?,
        category: r.get(6)?,
        severity: r.get(7)?,
        location: json_col(r, 8)?.unwrap_or(Value::Null),
        evidence: r.get(9)?,
        reasoning: r.get(10)?,
        reproduction: r.get(11)?,
        sources: json_col(r, 12)?.unwrap_or(Value::Null),
        vendors: json_col(r, 13)?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default(),
        class: r.get(14)?,
        verdict: json_col(r, 15)?,
        location_valid: r.get::<_, i64>(16)? != 0,
        fingerprint: r.get(17)?,
        suppression_id: r.get(18)?,
    })
}

pub fn findings(c: &Connection, run: i64) -> Result<Vec<FindingRow>> {
    let mut s = c.prepare(&format!(
        "SELECT {FINDING_COLUMNS} FROM findings WHERE run_id = ?1 ORDER BY id"
    ))?;
    let rows = s
        .query_map([run], finding_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRow {
    pub id: i64,
    pub run_id: Option<i64>,
    pub task_id: Option<i64>,
    pub attempt_id: Option<i64>,
    pub kind: String,
    pub payload: Value,
    pub created_at: String,
}

pub fn events_after(c: &Connection, run: i64, after: i64, limit: i64) -> Result<Vec<EventRow>> {
    let mut s = c.prepare(
        "SELECT id, run_id, task_id, attempt_id, type, payload_json, created_at FROM events
         WHERE run_id = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
    )?;
    let rows = s
        .query_map(params![run, after, limit], |r| {
            Ok(EventRow {
                id: r.get(0)?,
                run_id: r.get(1)?,
                task_id: r.get(2)?,
                attempt_id: r.get(3)?,
                kind: r.get(4)?,
                payload: json_col(r, 5)?.unwrap_or(Value::Null),
                created_at: r.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suppression {
    pub id: i64,
    pub fingerprint: String,
    pub scope: String,
    pub evidence: String,
    pub title: String,
    pub source_finding: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

pub fn suppressions(c: &Connection, project: &Path) -> Result<Vec<Suppression>> {
    let mut s = c.prepare(
        "SELECT id, fingerprint, scope, evidence, title, source_finding, created_at, revoked_at
         FROM suppressions WHERE project_path = ?1 ORDER BY id",
    )?;
    let rows = s
        .query_map([project.to_string_lossy()], |r| {
            Ok(Suppression {
                id: r.get(0)?,
                fingerprint: r.get(1)?,
                scope: r.get(2)?,
                evidence: r.get(3)?,
                title: r.get(4)?,
                source_finding: r.get(5)?,
                created_at: r.get(6)?,
                revoked_at: r.get(7)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn open_quarantines(c: &Connection) -> Result<Vec<(i64, Option<i64>, String)>> {
    let mut s = c.prepare(
        "SELECT id, run_id, reason FROM quarantine WHERE resolved_at IS NULL ORDER BY id",
    )?;
    let rows = s
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn is_trusted(c: &Connection, project: &Path, hash: &str) -> Result<bool> {
    Ok(c.query_row(
        "SELECT 1 FROM trusted_policies WHERE project_path = ?1 AND policy_hash = ?2",
        params![project.to_string_lossy(), hash],
        |_| Ok(()),
    )
    .optional()?
    .is_some())
}

type Job = Box<dyn FnOnce(&mut Connection) + Send>;

#[derive(Clone)]
pub struct Store {
    tx: tokio::sync::mpsc::Sender<Job>,
    pub path: PathBuf,
    pub uuid: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct WalPressure {
    pub busy: i64,
    pub frames: i64,
    pub checkpointed: i64,
    pub pending_bytes: u64,
}

impl Store {
    pub async fn checkpoint(&self) -> Result<WalPressure> {
        self.call(|c| {
            let (busy, frames, checkpointed): (i64, i64, i64) =
                c.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            let page_size: u64 = c
                .pragma_query_value(None, "page_size", |r| r.get::<_, i64>(0))
                .map(|v| v as u64)?;
            Ok(WalPressure {
                busy,
                frames,
                checkpointed,
                pending_bytes: frames.saturating_sub(checkpointed).max(0) as u64 * page_size,
            })
        })
        .await
    }
    pub fn start(path: PathBuf, strict: bool) -> Result<Self> {
        let mut connection = open_owner(&path, strict)?;
        let uuid = db_uuid(&connection)?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Job>(64);
        std::thread::Builder::new()
            .name("hyrax-store".into())
            .spawn(move || {
                let mut checkpoint = std::time::Instant::now();
                while let Some(job) = rx.blocking_recv() {
                    job(&mut connection);
                    if checkpoint.elapsed() >= std::time::Duration::from_secs(1) {
                        let _ = connection.execute_batch("PRAGMA wal_checkpoint(PASSIVE)");
                        checkpoint = std::time::Instant::now();
                    }
                }
                let _ = connection.execute_batch("PRAGMA wal_checkpoint(PASSIVE)");
            })?;
        Ok(Self { tx, path, uuid })
    }

    pub async fn call<R, F>(&self, f: F) -> Result<R>
    where
        R: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<R> + Send + 'static,
    {
        let (otx, orx) = tokio::sync::oneshot::channel();
        self.tx
            .send(Box::new(move |c: &mut Connection| {
                let _ = otx.send(f(c));
            }))
            .await
            .map_err(|_| Error::Policy("store thread stopped".into()))?;
        orx.await
            .map_err(|_| Error::Policy("store thread dropped a request".into()))?
    }

    pub async fn tx<R, F>(&self, f: F) -> Result<R>
    where
        R: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<R> + Send + 'static,
    {
        self.call(move |c| {
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let r = f(&tx)?;
            tx.commit()?;
            Ok(r)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn temp() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        t
    }
    #[test]
    fn migration_pragmas_and_integrity() {
        let t = temp();
        let c = open_owner(&t.path().join("hyrax.db"), false).unwrap();
        let mode: String = c
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        let sync: i64 = c
            .pragma_query_value(None, "synchronous", |r| r.get(0))
            .unwrap();
        assert_eq!((mode.as_str(), sync), ("wal", 2));
        assert_eq!(integrity(&c).unwrap(), ("ok".into(), 0));
        migrate(&c).unwrap();
        let r = open_reader(&t.path().join("hyrax.db")).unwrap();
        assert!(r.execute("DELETE FROM meta", []).is_err());
    }
    #[test]
    fn trigger_rejects_foreign_current_attempt() {
        let t = temp();
        let mut c = open_owner(&t.path().join("hyrax.db"), false).unwrap();
        let tx = c.transaction().unwrap();
        tx.execute("INSERT INTO runs(project_path, mode, status, budget_seconds, deadline_at, config_hash, profile, workers, created_at) VALUES ('/p','audit','running',1,'x','h','host-readonly',1,'x')", []).unwrap();
        let card = NewTask {
            stage: "scan".into(),
            title: "t".into(),
            card: Value::Null,
            role: "scanner".into(),
            priority: 0,
            max_attempts: 1,
            required_provider: None,
        };
        let a = insert_task(&tx, 1, &card).unwrap();
        let b = insert_task(&tx, 1, &card).unwrap();
        tx.execute("INSERT INTO attempts(task_id, provider, model, status, started_at) VALUES (?1,'codex','m','running','x')", [a]).unwrap();
        let attempt = tx.last_insert_rowid();
        assert!(
            tx.execute(
                "UPDATE tasks SET current_attempt_id=?1 WHERE id=?2",
                [attempt, b]
            )
            .is_err()
        );
        assert!(
            tx.execute(
                "UPDATE tasks SET current_attempt_id=?1 WHERE id=?2",
                [attempt, a]
            )
            .is_ok()
        );
    }
    #[test]
    fn query_plans_use_indexes() {
        let t = temp();
        let c = open_owner(&t.path().join("hyrax.db"), false).unwrap();
        let plan: String = c
            .query_row(
                "EXPLAIN QUERY PLAN SELECT id FROM tasks WHERE run_id=1 AND status='ready' ORDER BY priority",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("tasks_run_status_priority"), "{plan}");
    }

    #[tokio::test]
    async fn checkpoint_reports_a_reader_blocked_tail_then_progress() {
        let t = temp();
        let path = t.path().join("hyrax.db");
        let store = Store::start(path.clone(), false).unwrap();
        store
            .tx(|tx| {
                event(tx, None, None, None, "before_reader", serde_json::json!({}))?;
                Ok(())
            })
            .await
            .unwrap();
        let reader = open_reader(&path).unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM events;")
            .unwrap();
        for _ in 0..4 {
            store
                .tx(|tx| {
                    event(
                        tx,
                        None,
                        None,
                        None,
                        "volume",
                        serde_json::json!({"padding":"x".repeat(256*1024)}),
                    )?;
                    Ok(())
                })
                .await
                .unwrap();
        }
        let blocked = store.checkpoint().await.unwrap();
        assert!(
            blocked.frames > blocked.checkpointed && blocked.pending_bytes > 0,
            "{blocked:?}"
        );
        reader.execute_batch("COMMIT").unwrap();
        let progress = store.checkpoint().await.unwrap();
        assert_eq!(progress.pending_bytes, 0);
    }

    #[tokio::test]
    async fn sqlite_full_rolls_back_the_failed_transaction_and_preserves_committed_state() {
        let t = temp();
        let path = t.path().join("hyrax.db");
        let store = Store::start(path.clone(), true).unwrap();
        store
            .tx(|tx| {
                event(
                    tx,
                    None,
                    None,
                    None,
                    "committed",
                    serde_json::json!({"keep":true}),
                )?;
                Ok(())
            })
            .await
            .unwrap();
        store
            .call(|c| {
                c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA max_page_count=128;")?;
                Ok(())
            })
            .await
            .unwrap();
        let failed = store
            .tx(|tx| {
                event(tx, None, None, None, "must_rollback", serde_json::json!({}))?;
                event(
                    tx,
                    None,
                    None,
                    None,
                    "too_large",
                    serde_json::json!({"padding":"x".repeat(2*1024*1024)}),
                )?;
                Ok(())
            })
            .await;
        assert!(
            matches!(failed,Err(Error::Sqlite(rusqlite::Error::SqliteFailure(ref e,_))) if e.code==rusqlite::ErrorCode::DiskFull),
            "{failed:?}"
        );
        let reader = open_reader(&path).unwrap();
        assert_eq!(
            reader
                .query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            reader
                .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
    }
}
