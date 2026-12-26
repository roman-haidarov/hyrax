#![forbid(unsafe_code)]
use hyrax::{command, snapshot};
use std::{
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
        ])
        .args(args)
        .current_dir(repo)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", repo)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn a_self_materialized_snapshot_must_pass_its_own_verifier() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    let mut deep = repo.clone();
    for _ in 0..101 {
        deep.push("d");
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("main.rs"), "fn main() {}\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-qm", "fixture"]);
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    let dest = temp.path().join("snapshot");
    let limits = snapshot::Limits {
        secrets: vec![],
        exclude: vec![],
        max_file_bytes: 1024,
        max_total_bytes: 65536,
        max_files: 1024,
    };
    let manifest = snapshot::materialize(&repo, commit.trim(), &dest, &limits).unwrap();
    let result = snapshot::verify(&dest, &manifest);
    let first = snapshot::stat_print(&dest, &manifest);
    let second = snapshot::stat_print(&dest, &manifest);
    assert!(
        first.is_ok(),
        "deep snapshot stat fingerprint failed: {first:?}"
    );
    assert_eq!(first.unwrap(), second.unwrap());
    eprintln!(
        "depth=101 manifest_entries={} materialized_bytes={} verification={result:?}",
        manifest.entries.len(),
        manifest.entries.iter().map(|e| e.bytes).sum::<u64>()
    );
    snapshot::remove(&dest).unwrap();
    assert!(
        matches!(result, Ok(true)),
        "the pristine one-file snapshot produced by materialize was quarantined by its own verifier"
    );
}

#[test]
fn post_exit_pipe_activity_must_not_hide_a_live_descendant() {
    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("child.py");
    let marker = temp.path().join("pid");
    let stop = temp.path().join("stop");
    let done = temp.path().join("done");
    std::fs::write(
        &script,
        r#"import os,sys,time
from pathlib import Path
def finish():
 Path(sys.argv[3]).write_text('done')
 os._exit(0)
pid=os.fork()
if pid:
 Path(sys.argv[1]).write_text(str(pid))
 os._exit(0)
for _ in range(30):
 if Path(sys.argv[2]).exists(): finish()
 # The reader may close the pipe just before the stop file appears.
 try: os.write(1,b'x')
 except BrokenPipeError: pass
 time.sleep(.2)
os.close(1); os.close(2)
for _ in range(120):
 if Path(sys.argv[2]).exists(): break
 time.sleep(.05)
finish()
"#,
    )
    .unwrap();
    let mut child = Command::new("/usr/bin/python3");
    child.arg(&script).arg(&marker).arg(&stop).arg(&done);
    let started = Instant::now();
    let result = command::run(child, &[], 1024, Duration::from_secs(12));
    let pid: u32 = std::fs::read_to_string(&marker).unwrap().parse().unwrap();
    let live = hyrax::process::identity(pid).is_ok();
    std::fs::write(&stop, "stop").unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    while !done.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        done.exists(),
        "private test child did not acknowledge cooperative cleanup"
    );
    eprintln!(
        "elapsed={:?} descendant_alive={live} result={result:?}",
        started.elapsed()
    );
    assert!(
        !live || matches!(result, Err(hyrax::Error::Quarantined(_))),
        "the leader exited; periodic pipe output reset the post-exit bound and a live descendant was accepted as success"
    );
}

#[test]
fn an_uncreatable_file_leaves_no_unmanifested_directory() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    std::fs::write(repo.join("ok.txt"), "ok\n").unwrap();
    git(&repo, &["add", "-A"]);
    let mut hash = Command::new("git");
    hash.args(["hash-object", "-w", "--stdin"])
        .current_dir(&repo)
        .env("HOME", &repo)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());
    let mut child = hash.spawn().unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"long\n").unwrap();
    let oid = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    let long = format!("sub/deeper/{}.txt", "a".repeat(300));
    git(
        &repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{},{}", oid.trim(), long),
        ],
    );
    git(&repo, &["commit", "-qm", "fixture"]);
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    let dest = temp.path().join("snapshot");
    let limits = snapshot::Limits {
        secrets: vec![],
        exclude: vec![],
        max_file_bytes: 1024,
        max_total_bytes: 65536,
        max_files: 1024,
    };
    let manifest = snapshot::materialize(&repo, commit.trim(), &dest, &limits).unwrap();
    let verified = snapshot::verify(&dest, &manifest);
    let printed = snapshot::stat_print(&dest, &manifest).map(|_| ());
    let leftover = dest.join("sub").exists();
    snapshot::remove(&dest).unwrap();
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.omitted.len(), 1);
    assert!(!leftover, "directory created for an omitted file was kept");
    assert!(matches!(verified, Ok(true)), "{verified:?}");
    assert!(printed.is_ok(), "{printed:?}");
}

#[test]
fn slow_consumption_of_buffered_output_is_not_a_post_exit_violation() {
    let mut child = Command::new("/bin/sh");
    child.args(["-c", "printf a; sleep 0.4; printf b"]);
    let started = Instant::now();
    let result = command::stream(child, &[], 1024, Duration::from_secs(30), |_| {
        std::thread::sleep(Duration::from_millis(2500));
        Ok(())
    });
    assert!(result.is_ok(), "{result:?} after {:?}", started.elapsed());
}

#[test]
fn a_descendant_that_closes_its_pipes_is_not_accepted_as_success() {
    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("child.py");
    let marker = temp.path().join("pid");
    let stop = temp.path().join("stop");
    std::fs::write(
        &script,
        r#"import os,sys,time
from pathlib import Path
pid=os.fork()
if pid:
 Path(sys.argv[1]).write_text(str(pid)); os._exit(0)
os.close(0); os.close(1); os.close(2)
for _ in range(200):
 if Path(sys.argv[2]).exists(): break
 time.sleep(.05)
os._exit(0)
"#,
    )
    .unwrap();
    let mut child = Command::new("/usr/bin/python3");
    child.arg(&script).arg(&marker).arg(&stop);
    let result = command::run(child, &[], 1024, Duration::from_secs(20));
    let pid: u32 = std::fs::read_to_string(&marker).unwrap().parse().unwrap();
    let live = hyrax::process::identity(pid).is_ok();
    std::fs::write(&stop, "stop").unwrap();
    assert!(
        !live || matches!(result, Err(hyrax::Error::Quarantined(_))),
        "live descendant with closed pipes accepted: {:?}",
        result.map(|r| r.0)
    );
}

#[test]
fn a_live_descendant_at_the_overall_deadline_is_quarantined() {
    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("child.py");
    let marker = temp.path().join("pid");
    let stop = temp.path().join("stop");
    std::fs::write(
        &script,
        r#"import os,sys,time
from pathlib import Path
pid=os.fork()
if pid:
 Path(sys.argv[1]).write_text(str(pid)); os._exit(0)
os.close(0); os.close(1); os.close(2)
for _ in range(200):
 if Path(sys.argv[2]).exists(): break
 time.sleep(.05)
os._exit(0)
"#,
    )
    .unwrap();
    let mut child = Command::new("/usr/bin/python3");
    child.arg(&script).arg(&marker).arg(&stop);
    let result = command::run(child, &[], 1024, Duration::from_secs(1));
    let pid: u32 = std::fs::read_to_string(&marker).unwrap().parse().unwrap();
    let live = hyrax::process::identity(pid).is_ok();
    std::fs::write(&stop, "stop").unwrap();
    assert!(live, "the fixture descendant must outlive the deadline");
    assert!(
        matches!(&result, Err(hyrax::Error::Quarantined(text)) if text.contains("process_group_alive=true")),
        "live descendant at the overall deadline was not quarantined: {result:?}"
    );
}

#[test]
fn a_descendant_that_exits_shortly_after_the_leader_is_still_success() {
    let mut child = Command::new("/bin/sh");
    child.args(["-c", "(exec 0<&- 1>&- 2>&-; sleep 0.5) & printf ok"]);
    let result = command::run(child, &[], 1024, Duration::from_secs(20));
    assert!(
        matches!(&result, Ok((s, out, _)) if s.success() && out == b"ok"),
        "{result:?}"
    );
}
