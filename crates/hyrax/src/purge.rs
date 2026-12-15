#![forbid(unsafe_code)]

use crate::{
    Error, Result,
    artifact::OwnerLock,
    engine::Paths,
    process::{ProbeRequest, ProbeResult},
    store,
};
use std::{
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAX_ENTRIES: usize = 2_000_000;
const MAX_DEPTH: usize = 128;
const MAX_TIME: Duration = Duration::from_secs(30);

struct Bound {
    entries: usize,
    started: Instant,
}
impl Bound {
    fn new() -> Self {
        Self {
            entries: 0,
            started: Instant::now(),
        }
    }
    fn visit(&mut self, depth: usize) -> Result<()> {
        self.entries += 1;
        if self.entries > MAX_ENTRIES || depth > MAX_DEPTH || self.started.elapsed() > MAX_TIME {
            return Err(Error::Preflight("purge filesystem bound reached; binary and owner lock retained; inspect remaining data before retrying".into()));
        }
        Ok(())
    }
}

fn uncertain(path: &Path, why: &str) -> Error {
    Error::Quarantined(format!(
        "purge refused: {why}: {}; reconcile and retain the evidence first",
        path.display()
    ))
}

fn regular(path: &Path, max: usize) -> Result<Vec<u8>> {
    let md =
        fs::symlink_metadata(path).map_err(|_| uncertain(path, "missing subprocess evidence"))?;
    if !md.is_file() || md.len() > max as u64 {
        return Err(uncertain(path, "invalid subprocess evidence"));
    }
    crate::engine::read_bounded(path, max)
        .map_err(|_| uncertain(path, "unreadable subprocess evidence"))
}

fn completed_request(dir: &Path, nonce: &str) -> Result<()> {
    let request_path = dir.join(format!("{nonce}-request.json"));
    let request: ProbeRequest = serde_json::from_slice(&regular(&request_path, 128 * 1024)?)
        .map_err(|_| uncertain(&request_path, "malformed subprocess request"))?;
    if request.nonce != nonce {
        return Err(uncertain(&request_path, "subprocess nonce mismatch"));
    }
    let result_path = dir.join(format!("{nonce}-result.json"));
    let result: ProbeResult = serde_json::from_slice(&regular(&result_path, 128 * 1024)?)
        .map_err(|_| uncertain(&result_path, "malformed subprocess result"))?;
    if result.quarantined || !result.direct_child_reaped {
        return Err(uncertain(
            &result_path,
            "subprocess cleanup was not verified",
        ));
    }
    Ok(())
}

fn inspect_tree(path: &Path, depth: usize, bound: &mut Bound, records: bool) -> Result<()> {
    bound.visit(depth)?;
    let md = fs::symlink_metadata(path)?;
    if md.is_dir() {
        let repository_snapshot =
            path.file_name().is_some_and(|n| n == "snapshot") && md.mode() & 0o777 == 0o555;
        let records = records && !repository_snapshot;
        for entry in fs::read_dir(path)? {
            inspect_tree(&entry?.path(), depth + 1, bound, records)?;
        }
    } else if records && let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        for suffix in [
            "-request.json",
            "-supervisor.json",
            "-worker.json",
            "-result.json",
        ] {
            if let Some(nonce) = name.strip_suffix(suffix)
                && nonce.len() == 32
                && nonce.bytes().all(|b| b.is_ascii_hexdigit())
            {
                completed_request(
                    path.parent()
                        .ok_or_else(|| uncertain(path, "missing parent"))?,
                    nonce,
                )?;
                break;
            }
        }
    }
    Ok(())
}

fn quiescent(paths: &Paths) -> Result<()> {
    for name in [crate::doctor::QUARANTINE_MARKER, "m0-quarantine.json"] {
        match fs::symlink_metadata(paths.state.join(name)) {
            Ok(_) => {
                return Err(uncertain(
                    &paths.state.join(name),
                    "unresolved doctor quarantine",
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    match fs::symlink_metadata(&paths.db) {
        Ok(md) => {
            if !md.is_file() {
                return Err(uncertain(&paths.db, "database is not a regular file"));
            }
            for suffix in ["-wal", "-shm"] {
                let path = paths.state.join(format!("hyrax.db{suffix}"));
                if fs::symlink_metadata(&path).is_ok_and(|md| !md.is_file()) {
                    return Err(uncertain(&path, "invalid database sidecar"));
                }
            }
            let c = store::open_reader(&paths.db)?;
            let (quick, foreign) = store::integrity(&c)?;
            if quick != "ok" || foreign != 0 {
                return Err(uncertain(&paths.db, "database integrity is uncertain"));
            }
            for (sql, reason) in [
                (
                    "SELECT EXISTS(SELECT 1 FROM quarantine WHERE resolved_at IS NULL)",
                    "unresolved quarantine",
                ),
                (
                    "SELECT EXISTS(SELECT 1 FROM runs WHERE status NOT IN ('completed','partial','failed','cancelled'))",
                    "unfinished run",
                ),
                (
                    "SELECT EXISTS(SELECT 1 FROM attempts WHERE status NOT IN ('exited','passed','failed','timed_out','killed','rate_limited','lost'))",
                    "unfinished attempt",
                ),
                (
                    "SELECT EXISTS(SELECT 1 FROM jobs WHERE state NOT IN ('done','failed','cancelled'))",
                    "unfinished job",
                ),
                (
                    "SELECT EXISTS(SELECT 1 FROM merge_queue)",
                    "writing-mode intent unsupported by this build",
                ),
                (
                    "SELECT EXISTS(SELECT 1 FROM accept_intents)",
                    "acceptance intent unsupported by this build",
                ),
            ] {
                if c.query_row(sql, [], |r| r.get::<_, bool>(0))? {
                    return Err(uncertain(&paths.db, reason));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let runs = paths.state.join("runs");
            if runs.try_exists()? && fs::read_dir(&runs)?.next().is_some() {
                return Err(uncertain(&runs, "run records exist without their database"));
            }
        }
        Err(e) => return Err(e.into()),
    }
    inspect_tree(&paths.state, 0, &mut Bound::new(), true)
}

fn config_root(paths: &Paths) -> Result<Option<PathBuf>> {
    match fs::symlink_metadata(&paths.config_dir) {
        Ok(md) => {
            let expected = paths.home.canonicalize()?.join(".config/hyrax");
            if !md.is_dir()
                || md.uid() != rustix::process::getuid().as_raw()
                || paths.config_dir.canonicalize()? != expected
            {
                return Err(Error::Policy(
                    "purge refuses an aliased or foreign configuration directory".into(),
                ));
            }
            inspect_tree(&paths.config_dir, 0, &mut Bound::new(), false)?;
            Ok(Some(paths.config_dir.clone()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn erase(path: &Path, depth: usize, bound: &mut Bound) -> Result<()> {
    bound.visit(depth)?;
    let md = fs::symlink_metadata(path)?;
    if md.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(md.mode() | 0o700))?;
        for entry in fs::read_dir(path)? {
            erase(&entry?.path(), depth + 1, bound)?;
        }
        fs::remove_dir(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn marker(paths: &Paths) -> PathBuf {
    paths.state.join(crate::artifact::PURGE_MARKER)
}

fn resuming(paths: &Paths) -> Result<bool> {
    match fs::symlink_metadata(marker(paths)) {
        Ok(md) if md.is_file() => Ok(true),
        Ok(_) => Err(uncertain(
            &marker(paths),
            "purge marker is not a regular file",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn record_intent(paths: &Paths) -> Result<()> {
    if resuming(paths)? {
        return Ok(());
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(marker(paths))?;
    std::io::Write::write_all(
        &mut file,
        b"hyrax purge validated this state and started removing it; rerun `install.sh --purge` to finish\n",
    )?;
    file.sync_all()?;
    fs::File::open(&paths.state)?.sync_all()?;
    Ok(())
}

fn clear_locked(paths: &Paths, _owner: &OwnerLock, config: Option<&Path>) -> Result<()> {
    record_intent(paths)?;
    let mut bound = Bound::new();
    if let Some(config) = config {
        erase(config, 0, &mut bound)?;
        if let Some(parent) = config.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
    }
    let mut database = Vec::new();
    for entry in fs::read_dir(&paths.state)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == "owner.lock" || name == crate::artifact::PURGE_MARKER {
            continue;
        }
        if name.to_string_lossy().starts_with("hyrax.db") {
            database.push(entry.path());
        } else {
            erase(&entry.path(), 1, &mut bound)?;
        }
    }
    database.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
    for path in database {
        erase(&path, 1, &mut bound)?;
    }
    fs::File::open(&paths.state)?.sync_all()?;
    fs::remove_file(marker(paths))?;
    fs::File::open(&paths.state)?.sync_all()?;
    Ok(())
}

pub fn run(paths: &Paths, binary: &Path) -> Result<()> {
    let md = fs::symlink_metadata(binary)?;
    let executable = std::env::current_exe()?.canonicalize()?;
    if !md.is_file() || binary.canonicalize()? != executable {
        return Err(Error::Policy(
            "purge --binary must identify this regular executable, not a symlink or another file"
                .into(),
        ));
    }
    let owner = OwnerLock::acquire_for_purge(&paths.state)?;
    if !resuming(paths)? {
        quiescent(paths)?;
    }
    let config = config_root(paths)?;
    let now = fs::symlink_metadata(binary)?;
    if now.dev() != md.dev() || now.ino() != md.ino() || !now.is_file() {
        return Err(Error::Policy("binary changed while preparing purge".into()));
    }
    clear_locked(paths, &owner, config.as_deref())?;
    fs::remove_file(binary)?;
    if let Some(parent) = executable.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn paths(root: &Path) -> Paths {
        let home = root.to_path_buf();
        let state = home.join(".hyrax");
        Paths {
            db: state.join("hyrax.db"),
            config_dir: home.join(".config/hyrax"),
            home,
            state,
        }
    }
    #[test]
    fn data_removal_preserves_the_locked_inode_and_does_not_follow_links() {
        let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let p = paths(t.path());
        let owner = OwnerLock::acquire(&p.state).unwrap();
        let lock = p.state.join("owner.lock");
        let inode = fs::metadata(&lock).unwrap().ino();
        let outside = t.path().join("keep.txt");
        fs::write(&outside, "keep").unwrap();
        std::os::unix::fs::symlink(&outside, p.state.join("alias")).unwrap();
        fs::create_dir_all(p.state.join("readonly/deep")).unwrap();
        fs::write(p.state.join("readonly/deep/data"), "x").unwrap();
        fs::set_permissions(p.state.join("readonly"), fs::Permissions::from_mode(0o555)).unwrap();
        quiescent(&p).unwrap();
        clear_locked(&p, &owner, None).unwrap();
        assert_eq!(fs::metadata(&lock).unwrap().ino(), inode);
        assert!(matches!(
            OwnerLock::acquire(&p.state),
            Err(Error::OwnerActive)
        ));
        assert_eq!(fs::read_to_string(outside).unwrap(), "keep");
        assert_eq!(fs::read_dir(&p.state).unwrap().count(), 1);
        drop(owner);
        assert!(OwnerLock::acquire(&p.state).is_ok());
    }
    #[test]
    fn quarantine_and_incomplete_registrations_stop_purge_before_removal() {
        let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let p = paths(t.path());
        let _owner = OwnerLock::acquire(&p.state).unwrap();
        let marker = p.state.join(crate::doctor::QUARANTINE_MARKER);
        fs::write(&marker, "retain").unwrap();
        assert!(matches!(quiescent(&p), Err(Error::Quarantined(_))));
        assert_eq!(fs::read_to_string(&marker).unwrap(), "retain");
        fs::remove_file(marker).unwrap();
        let record = p.state.join(format!("{}-request.json", "a".repeat(32)));
        fs::write(&record, "{}").unwrap();
        assert!(matches!(quiescent(&p), Err(Error::Quarantined(_))));
        assert!(record.exists());
    }
    #[test]
    fn a_custom_output_directory_named_report_does_not_hide_incomplete_records() {
        let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let p = paths(t.path());
        let _owner = OwnerLock::acquire(&p.state).unwrap();
        let output = p.state.join("report");
        fs::create_dir(&output).unwrap();
        let record = output.join(format!("{}-request.json", "b".repeat(32)));
        fs::write(&record, "{}").unwrap();
        assert!(matches!(quiescent(&p), Err(Error::Quarantined(_))));
        assert!(record.exists());
    }
    #[test]
    fn purge_marker_freezes_state_and_a_repeated_purge_finishes_removal() {
        let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let p = paths(t.path());
        let owner = OwnerLock::acquire_for_purge(&p.state).unwrap();
        let c = store::open_owner(&p.db, false).unwrap();
        drop(c);
        fs::create_dir_all(p.state.join("runs/RUN-0001")).unwrap();
        fs::write(p.state.join("runs/RUN-0001/report.md"), "r").unwrap();
        quiescent(&p).unwrap();
        record_intent(&p).unwrap();
        for name in ["hyrax.db", "hyrax.db-wal", "hyrax.db-shm"] {
            let _ = fs::remove_file(p.state.join(name));
        }
        drop(owner);
        assert!(matches!(
            OwnerLock::acquire(&p.state),
            Err(Error::Preflight(_))
        ));
        let owner = OwnerLock::acquire_for_purge(&p.state).unwrap();
        assert!(matches!(quiescent(&p), Err(Error::Quarantined(_))));
        assert!(resuming(&p).unwrap());
        clear_locked(&p, &owner, None).unwrap();
        let left: Vec<_> = fs::read_dir(&p.state)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("owner.lock")]);
        drop(owner);
        assert!(OwnerLock::acquire(&p.state).is_ok());
    }
    #[test]
    fn unfinished_database_and_quarantine_rows_are_not_erased() {
        let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let p = paths(t.path());
        let _owner = OwnerLock::acquire(&p.state).unwrap();
        let c = store::open_owner(&p.db, false).unwrap();
        c.execute("INSERT INTO runs(project_path,mode,status,budget_seconds,deadline_at,config_hash,profile,workers,created_at) VALUES ('/fixture','audit','running',60,'2030-01-01T00:00:00Z','h','host-readonly',1,'2026-12-13T00:00:00Z')", []).unwrap();
        assert!(matches!(quiescent(&p), Err(Error::Quarantined(_))));
        c.execute("UPDATE runs SET status='completed'", []).unwrap();
        quiescent(&p).unwrap();
        c.execute("INSERT INTO quarantine(reason,evidence_json,created_at) VALUES ('unknown','{}','2026-12-13T00:00:00Z')", []).unwrap();
        assert!(matches!(quiescent(&p), Err(Error::Quarantined(_))));
        assert!(p.db.exists());
    }
}
