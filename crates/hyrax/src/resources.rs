#![forbid(unsafe_code)]
use crate::{
    Error, Result,
    config::{Limits, parse_size},
};
use std::{
    path::Path,
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
pub struct Usage {
    pub total: u64,
    pub workspace: u64,
}

const WALK_ENTRIES: usize = 2_000_000;
const WALK_TIME: Duration = Duration::from_secs(30);

pub fn usage(root: &Path) -> Result<Usage> {
    usage_excluding(root, &[])
}

fn usage_excluding(root: &Path, skip: &[&str]) -> Result<Usage> {
    fn walk(
        path: &Path,
        depth: usize,
        count: &mut usize,
        start: Instant,
        out: &mut Usage,
        workspace: bool,
        skip: &[&str],
    ) -> Result<()> {
        *count += 1;
        if *count > WALK_ENTRIES || depth > 128 || start.elapsed() > WALK_TIME {
            return Err(Error::Preflight(format!(
                "disk accounting bound exceeded ({} entries or {} s) under {}; admissions stopped. Remove finished runs with `hyrax clean RUN-N` or lower limits.keep_completed/keep_failed",
                WALK_ENTRIES,
                WALK_TIME.as_secs(),
                path.display()
            )));
        }
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let bytes = meta.len();
        out.total = out.total.saturating_add(bytes);
        if workspace {
            out.workspace = out.workspace.saturating_add(bytes);
        }
        if meta.is_dir() {
            for entry in std::fs::read_dir(path)? {
                let entry = entry?;
                if depth == 0 && skip.iter().any(|s| entry.file_name() == *s) {
                    continue;
                }
                let ws =
                    workspace || entry.file_name() == "snapshot" || entry.file_name() == "attempts";
                walk(&entry.path(), depth + 1, count, start, out, ws, skip)?;
            }
        }
        Ok(())
    }
    let mut out = Usage::default();
    walk(root, 0, &mut 0, Instant::now(), &mut out, false, skip)?;
    Ok(out)
}

pub fn invalidate() {}

pub fn check(state: &Path, run: Option<&Path>, limits: &Limits) -> Result<()> {
    admit(state, run, limits, 0)
}

pub fn admit(state: &Path, run: Option<&Path>, limits: &Limits, incoming: u64) -> Result<()> {
    let stat = rustix::fs::statvfs(state).map_err(std::io::Error::from)?;
    let free = stat.f_bavail.saturating_mul(stat.f_frsize);
    let reserve = parse_size(&limits.min_free_space)?;
    if free < reserve.saturating_add(1024 * 1024).saturating_add(incoming) {
        return Err(Error::Preflight(format!(
            "free disk space {free} B is below reserve {reserve} B; admissions stopped"
        )));
    }
    let usage = usage(state)?;
    if usage.total.saturating_add(incoming) >= parse_size(&limits.retained_quota)? {
        return Err(Error::Preflight(
            "retained_quota reached; inspect and clean inactive runs".into(),
        ));
    }
    if usage
        .workspace
        .saturating_add(incoming)
        .saturating_add(1024 * 1024)
        >= parse_size(&limits.workspace_quota)?
    {
        return Err(Error::Preflight(
            "workspace_quota reached; admissions stopped".into(),
        ));
    }
    let used = run.map(usage_for_run).transpose()?.unwrap_or(0);
    if used.saturating_add(1024 * 1024).saturating_add(incoming)
        >= parse_size(&limits.run_disk_quota)?
    {
        return Err(Error::Preflight(
            "run_disk_quota reached (including report reserve)".into(),
        ));
    }
    Ok(())
}
fn usage_for_run(path: &Path) -> Result<u64> {
    Ok(usage(path)?.total)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn impossible_reserves_and_one_byte_policies_stop_admissions() {
        let root = tempfile::tempdir().unwrap();
        let mut limits = Limits {
            min_free_space: "100000GiB".into(),
            ..Default::default()
        };
        assert!(check(root.path(), None, &limits).is_err());
        limits.min_free_space = "1MiB".into();
        for key in ["run", "workspace", "retained"] {
            invalidate();
            let mut l = limits.clone();
            match key {
                "run" => l.run_disk_quota = "1B".into(),
                "workspace" => l.workspace_quota = "1B".into(),
                _ => l.retained_quota = "1B".into(),
            }
            std::fs::create_dir_all(root.path().join("snapshot")).unwrap();
            std::fs::write(root.path().join("snapshot/file"), b"x").unwrap();
            std::fs::create_dir_all(root.path().join("attempts")).unwrap();
            std::fs::write(root.path().join("attempts/log"), b"x").unwrap();
            assert!(check(root.path(), Some(root.path()), &l).is_err(), "{key}");
        }
    }
}
