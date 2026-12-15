#![forbid(unsafe_code)]
use hyrax::{
    config::Limits,
    feedback::{self, Evidence},
    resources,
};
use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Duration, Instant},
};

fn private_temp() -> tempfile::TempDir {
    let t = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    t
}
fn sparse(path: &Path, size: u64) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::File::create(path).unwrap().set_len(size).unwrap();
}
#[test]
fn per_run_watermark_must_include_the_runs_snapshot() {
    let t = private_temp();
    let run = t.path().join("runs/RUN-0001");
    sparse(&run.join("snapshot/data"), 8 * 1024 * 1024);
    let limits = Limits {
        min_free_space: "1MiB".into(),
        run_disk_quota: "4MiB".into(),
        workspace_quota: "64MiB".into(),
        retained_quota: "64MiB".into(),
        ..Default::default()
    };
    resources::invalidate();
    let result = resources::check(t.path(), Some(&run), &limits);
    eprintln!(
        "snapshot_bytes=8388608 run_quota=4194304 actual_usage={:?} admission={result:?}",
        resources::usage(&run).unwrap()
    );
    assert!(
        result.is_err(),
        "run quota excluded 8 MiB snapshot and accepted a run over its 4 MiB watermark"
    );
}
#[test]
fn locally_created_work_must_be_charged_before_the_next_admission() {
    let t = private_temp();
    let run = t.path().join("runs/RUN-0001");
    std::fs::create_dir_all(&run).unwrap();
    let limits = Limits {
        min_free_space: "1MiB".into(),
        run_disk_quota: "1GiB".into(),
        workspace_quota: "80MiB".into(),
        retained_quota: "512MiB".into(),
        ..Default::default()
    };
    resources::invalidate();
    resources::check(t.path(), Some(&run), &limits).unwrap();
    sparse(&run.join("snapshot/data"), 40 * 1024 * 1024);
    sparse(&run.join("attempts/A1/log"), 60 * 1024 * 1024);
    let result = resources::admit(t.path(), Some(&run), &limits, 66 * 1024 * 1024);
    eprintln!(
        "actual_state={:?} incoming=69206016 workspace_quota=83886080 admission={result:?}",
        resources::usage(t.path()).unwrap()
    );
    assert!(
        result.is_err(),
        "60-second cache forgot 100 MiB of locally created work and allowed 66 MiB more under an 80 MiB workspace watermark"
    );
}
#[test]
fn changed_guard_must_not_be_hidden_by_an_unchanged_substatement_in_a_wider_range() {
    let t = private_temp();
    let file = t.path().join("auth.rs");
    std::fs::write(&file, "if authenticated(user) {\n    grant_access();\n}\n").unwrap();
    let evidence = Evidence::capture(t.path(), "auth.rs", "security", 2, 2, "grant_access();");
    std::fs::write(&file, "if true {\n    grant_access();\n}\n").unwrap();
    let suppression = feedback::suppression_for(
        &[(7, evidence)],
        t.path(),
        "auth.rs",
        1,
        2,
        "if true {\n    grant_access();",
        "security",
    );
    eprintln!("new finding covers changed guard at 1..2; suppression={suppression:?}");
    assert!(
        suppression.is_none(),
        "an unchanged one-line substatement suppressed a new wider finding containing a changed security condition"
    );
}
#[test]
fn a_pipe_held_by_a_live_grandchild_requires_uncertain_cleanup_not_ordinary_failure() {
    let t = private_temp();
    let script = t.path().join("descendant.py");
    let marker = t.path().join("pid");
    let stop = t.path().join("stop");
    std::fs::write(
        &script,
        r#"import os,sys,time
from pathlib import Path
pid=os.fork()
if pid:
 Path(sys.argv[1]).write_text(str(pid))
 os._exit(0)
for _ in range(120):
 if Path(sys.argv[2]).exists(): break
 time.sleep(0.05)
os._exit(0)
"#,
    )
    .unwrap();
    let mut command = std::process::Command::new("/usr/bin/python3");
    command.arg(&script).arg(&marker).arg(&stop);
    let start = Instant::now();
    let result = hyrax::command::run(command, &[], 1024, Duration::from_secs(5));
    let pid: u32 = std::fs::read_to_string(&marker).unwrap().parse().unwrap();
    let live = hyrax::process::identity(pid).is_ok();
    std::fs::write(&stop, "stop").unwrap();
    std::thread::sleep(Duration::from_millis(150));
    eprintln!(
        "elapsed={:?}, descendant_alive={live}, returned={result:?}",
        start.elapsed()
    );
    assert!(
        !live || matches!(result, Err(hyrax::Error::Quarantined(_))),
        "a live descendant kept the pipe open but helper reported ordinary failure and claimed cleanup"
    );
}
#[test]
fn a_boundary_verdict_must_not_accept_a_transcript_with_no_network_observation() {
    let transcript = "probe hyrax-boundary-v3\nmount / ro\nmount /work ro\nmount /hyrax/cfg ro\nmount /hyrax/report rw\noutside absent\nsymlink denied\ncontrol ok\nend\n";
    let verdict = hyrax::boundary::evaluate(transcript, "/home/hyrax", &[], true);
    eprintln!("no iface observation, no write-denied observation; boundary={verdict:?}");
    assert!(
        !verdict.boundary(),
        "missing observations were accepted as proof of enforced network and attempted writes"
    );
}
#[test]
fn unrelated_internal_peers_do_not_prove_provider_endpoint_only_networking() {
    let transcript = "probe hyrax-boundary-v3\nmount / ro\nmount /work ro\nmount /hyrax/cfg ro\nmount /hyrax/report rw\niface lo 0x9\niface eth0 0x1003\noutside absent\nsymlink denied\nwrite denied /work/.hyrax-boundary\ncontrol ok\nend\n";
    let verdict = hyrax::boundary::evaluate(transcript, "/home/hyrax", &[], false);
    eprintln!(
        "internal interface without any endpoint/proxy policy evidence; boundary={verdict:?}"
    );
    assert!(
        !verdict.network_confined,
        "Docker internal plus an interface is not evidence that only provider endpoints can be reached"
    );
}
