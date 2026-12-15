#![forbid(unsafe_code)]
use std::{
    process::Command,
    time::{Duration, Instant},
};
#[test]
fn trusted_utility_deadline_kills_and_reaps_its_child() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("hang.py");
    let marker = dir.path().join("pid");
    std::fs::write(&script,"import sys,os,time\nfrom pathlib import Path\nPath(sys.argv[1]).write_text(str(os.getpid()))\ntime.sleep(60)\n").unwrap();
    let mut command = Command::new("/usr/bin/python3");
    command.arg(&script).arg(&marker);
    let start = Instant::now();
    assert!(
        matches!(
            hyrax::command::run(command, &[], 1024, Duration::from_millis(150)),
            Err(hyrax::Error::Preflight(_))
        ),
        "verified cleanup must remain an ordinary timeout, not blanket quarantine"
    );
    assert!(start.elapsed() < Duration::from_secs(3));
    let pid: u32 = std::fs::read_to_string(marker).unwrap().parse().unwrap();
    assert!(hyrax::process::identity(pid).is_err());
}
#[test]
fn stdout_and_stderr_are_drained_together_and_caps_are_independent() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("volume.py");
    std::fs::write(
        &script,
        "import os\nfor _ in range(16):\n os.write(1,b'o'*32768)\n os.write(2,b'e'*32768)\n",
    )
    .unwrap();
    let mut command = Command::new("/usr/bin/python3");
    command.arg(&script);
    let (status, out, err) =
        hyrax::command::run(command, &[], 1024 * 1024, Duration::from_secs(5)).unwrap();
    assert!(status.success());
    assert_eq!(out.len(), 16 * 32768);
    assert_eq!(err.len(), 64 * 1024);
}
#[test]
fn a_grandchild_holding_stdout_is_not_a_completed_utility() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("hold.py");
    let stop = dir.path().join("stop");
    let done = dir.path().join("done");
    std::fs::write(
        &script,
        "import os,time,sys\nfrom pathlib import Path\nif os.fork()==0:\n for _ in range(3000):\n  if Path(sys.argv[1]).exists(): break\n  time.sleep(.01)\n Path(sys.argv[2]).write_text('done')\n os._exit(0)\nos._exit(0)\n",
    )
    .unwrap();
    let mut command = Command::new("/usr/bin/python3");
    command.arg(&script).arg(&stop).arg(&done);
    let start = Instant::now();
    let error = hyrax::command::run(command, &[], 1024, Duration::from_secs(30)).unwrap_err();
    std::fs::write(&stop, "stop").unwrap();
    let cleanup = Instant::now();
    while !done.exists() && cleanup.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        done.exists(),
        "private test child did not acknowledge cleanup"
    );
    assert!(
        matches!(error, hyrax::Error::Quarantined(ref text) if text.contains("post-exit pipe deadline")),
        "{error}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "{:?}",
        start.elapsed()
    );
}
#[test]
fn oversized_stdout_stops_the_utility_and_reaps_it() {
    let mut command = Command::new("/usr/bin/yes");
    command.arg("synthetic");
    let start = Instant::now();
    assert!(hyrax::command::run(command, &[], 1024, Duration::from_secs(3)).is_err());
    assert!(start.elapsed() < Duration::from_secs(2));
}
