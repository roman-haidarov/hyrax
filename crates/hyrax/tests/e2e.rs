#![forbid(unsafe_code)]
#![cfg(feature = "test-support")]
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, Instant},
};

fn hyrax_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hyrax"))
}

fn fake_bin() -> PathBuf {
    let path = hyrax_bin().with_file_name("hyrax-fakecli");
    if !path.exists() {
        let status = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .args(["build", "--locked", "-p", "hyrax-fakecli"])
            .status()
            .unwrap();
        assert!(status.success());
    }
    path
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

struct Env {
    _dir: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    repo: PathBuf,
}

const SEEDED: &[(&str, &str)] = &[
    (
        "src/main.rs",
        "fn main() {\n    let n = items.len() + 1; // HYRAX-SEEDED-BUG(correctness,high): off by one in loop bound\n}\n",
    ),
    (
        "auth/token.rs",
        "pub fn check(t: &str, s: &str) -> bool {\n    t == s // HYRAX-SEEDED-BUG(security,critical): token compare is not constant time\n}\n",
    ),
    (
        "src/cache.rs",
        "fn get() {\n    let a = b; // HYRAX-SEEDED-BUG(performance,low): refutable value is cached elsewhere\n}\n",
    ),
    (
        "src/pool.rs",
        "fn take() {\n    lock(); // HYRAX-SEEDED-BUG(concurrency,high): lock order inversion with release\n}\n",
    ),
    (
        "lib/buf.rs",
        "fn copy() {\n    write(); // HYRAX-SEEDED-BUG(memory,medium): unchecked length before copy\n}\n",
    ),
];

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let root = dir.path().to_path_buf();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let home = root.join("home");
        let bin = root.join("bin");
        std::fs::create_dir_all(home.join(".config/hyrax")).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let fake = fake_bin();
        let mut config = String::from(
            "[limits]\nmin_free_space = \"1MiB\"\nattempt_timeout = \"60s\"\nrun_budget = \"30m\"\ndeadline_reserve = \"1m\"\n[policy]\nhost_readonly = true\n",
        );
        for (name, model) in [
            ("claude", "claude-fake-1"),
            ("codex", "gpt-fake-1"),
            ("grok", "grok-fake-1"),
        ] {
            std::fs::copy(&fake, bin.join(name)).unwrap();
            config.push_str(&format!(
                "[providers.{name}]\nbinary = \"{}\"\nversion = \"9.9.9-fake\"\nmodel = \"{model}\"\n",
                bin.join(name).display()
            ));
            if name == "grok" {
                config.push_str("read_tools = [\"read_file\", \"grep\"]\n");
            }
        }
        std::fs::write(home.join(".config/hyrax/config.toml"), config).unwrap();
        let repo = root.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        for (path, text) in SEEDED {
            let p = repo.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        std::fs::write(repo.join("README.md"), "# fixture\n").unwrap();
        std::fs::write(
            repo.join(".env"),
            "API_KEY=sk-live-HYRAXTESTSECRET0123456789\n",
        )
        .unwrap();
        git(&repo, &["add", "-A"]);
        git(&repo, &["commit", "-qm", "init"]);
        Self {
            _dir: dir,
            root,
            home,
            repo,
        }
    }

    fn hyrax(&self, args: &[&str]) -> Output {
        Command::new(hyrax_bin())
            .env_clear()
            .env("HOME", &self.home)
            .env("HYRAX_TEST_FIXTURE", "1")
            .env("PATH", std::env::var_os("PATH").unwrap())
            .args(args)
            .current_dir(&self.root)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.hyrax(args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "hyrax {args:?}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn ready(&self) {
        self.ok(&["doctor", "--live", "--profile", "host-readonly"]);
        self.ok(&["trust", "--yes", "--path", self.repo.to_str().unwrap()]);
    }

    fn audit(&self, extra: &[&str]) -> Output {
        let repo = self.repo.to_str().unwrap();
        let mut args = vec![
            "run",
            "--mode",
            "audit",
            "--goal",
            "find defects",
            "--profile",
            "host-readonly",
            "--path",
            repo,
        ];
        args.extend_from_slice(extra);
        self.hyrax(&args)
    }

    fn report(&self, run: &str) -> String {
        let path = self.home.join(".hyrax/runs").join(run).join("report.md");
        let start = Instant::now();
        loop {
            match std::fs::read_to_string(&path) {
                Ok(text) => return text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    assert!(
                        start.elapsed() < Duration::from_secs(10),
                        "{run}: report.md was never published"
                    );
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => panic!("{run}: {e}"),
            }
        }
    }

    fn scenario(&self, text: &str) {
        let dir = self.home.join(".hyrax-fake");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("scenario"), text).unwrap();
    }

    fn repo_state(&self) -> String {
        let mut s = git(&self.repo, &["status", "--porcelain", "--ignored"]);
        s.push_str(&git(&self.repo, &["for-each-ref"]));
        s.push_str(&git(&self.repo, &["rev-parse", "HEAD"]));
        for (path, _) in SEEDED {
            s.push_str(&std::fs::read_to_string(self.repo.join(path)).unwrap());
        }
        s
    }

    fn wait_status(&self, run: &str, want: &str, timeout: Duration) {
        let start = Instant::now();
        loop {
            let out = String::from_utf8(self.hyrax(&["status", run]).stdout).unwrap();
            if out.lines().next().is_some_and(|l| l.contains(want)) {
                return;
            }
            assert!(
                start.elapsed() < timeout,
                "{run} never reached {want}: {out}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

fn line_with<'a>(text: &'a str, needle: &str) -> &'a str {
    text.lines().find(|l| l.contains(needle)).unwrap_or("")
}

#[test]
fn audit_end_to_end_finds_seeded_defects_and_leaves_repository_untouched() {
    let env = Env::new();
    env.ready();
    let before = env.repo_state();
    let out = env.audit(&[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        before,
        env.repo_state(),
        "the user's repository must not change"
    );
    let report = env.report("RUN-0001");
    assert!(
        report.contains("5 findings: 4 likely, 0 unconfirmed, 1 refuted"),
        "{report}"
    );
    for (_, text) in SEEDED {
        let title = text.split("): ").nth(1).unwrap().lines().next().unwrap();
        assert!(report.contains(title), "missing {title}");
    }
    assert!(
        line_with(&report, "Reported by: ").contains("2 distinct vendor(s)")
            || report.contains("2 distinct vendor(s)")
    );
    assert!(report.contains("secret path policy"));
    let run_dir = env.home.join(".hyrax/runs/RUN-0001");
    assert!(!run_dir.join("snapshot/.env").exists());
    let events = std::fs::read_to_string(run_dir.join("events.jsonl")).unwrap();
    assert!(!events.contains("HYRAXTESTSECRET") && !report.contains("HYRAXTESTSECRET"));
    assert!(!report.contains("same vendor as the reporter"));
    let order = [
        "## Results",
        "## Needs your decision",
        "## Plan",
        "## Assumptions",
        "## Checks",
        "## Spend",
        "## Next",
    ];
    let positions: Vec<usize> = order
        .iter()
        .map(|h| report.find(h).unwrap_or_else(|| panic!("{h}")))
        .collect();
    assert!(positions.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn run_requires_live_doctor_and_trusted_policy() {
    let env = Env::new();
    assert_eq!(
        env.audit(&[]).status.code(),
        Some(2),
        "untrusted project policy is a usage error"
    );
    env.ok(&["trust", "--yes", "--path", env.repo.to_str().unwrap()]);
    let out = env.audit(&[]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "no support matrix: preflight fails"
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("doctor --live"));
    env.ok(&["doctor", "--live", "--profile", "host-readonly"]);
    std::fs::write(
        env.repo.join("hyrax.toml"),
        "protected_paths = [\"auth/**\"]\n",
    )
    .unwrap();
    assert_eq!(env.audit(&[]).status.code(), Some(2));
}

#[test]
fn review_scans_only_the_patch() {
    let env = Env::new();
    env.ready();
    git(&env.repo, &["checkout", "-qb", "feature"]);
    std::fs::write(
        env.repo.join("src/helper.rs"),
        "fn h() {\n    go(); // HYRAX-SEEDED-BUG(memory,high): use after free in helper\n}\n",
    )
    .unwrap();
    git(&env.repo, &["add", "-A"]);
    git(&env.repo, &["commit", "-qm", "feature"]);
    let repo = env.repo.to_str().unwrap();
    env.ok(&[
        "run",
        "--mode",
        "review",
        "--base",
        "main",
        "--profile",
        "host-readonly",
        "--path",
        repo,
    ]);
    let report = env.report("RUN-0001");
    assert!(report.contains("1 findings: 1 likely"), "{report}");
    assert!(report.contains("use after free in helper"));
    assert!(
        !report.contains("token compare"),
        "unchanged files are not reviewed"
    );
}

#[test]
fn feedback_suppresses_false_positive_until_code_changes() {
    let env = Env::new();
    env.ready();
    env.audit(&[]);
    let report = env.report("RUN-0001");
    let id = line_with(&report, "off by one in loop bound")
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    assert!(id.starts_with("F-"), "{id}");
    std::fs::write(env.root.join("fb.md"), format!("{id}: false positive\n")).unwrap();
    env.ok(&[
        "feedback",
        "RUN-0001",
        env.root.join("fb.md").to_str().unwrap(),
    ]);
    env.ok(&["iterate", "RUN-0001"]);
    let second = env.report("RUN-0002");
    assert!(second.contains("1 suppressed"), "{second}");
    assert!(second.contains("S-1"));
    // Only Hyrax applies the suppression: no agent card of the child run names it.
    let attempts = env.home.join(".hyrax/runs/RUN-0002/attempts");
    let mut cards = 0;
    for entry in std::fs::read_dir(&attempts).unwrap() {
        let card: serde_json::Value = serde_json::from_slice(
            &std::fs::read(entry.unwrap().path().join("cfg/task.json")).unwrap(),
        )
        .unwrap();
        assert!(card.get("suppressed_false_positives").is_none(), "{card}");
        assert!(
            !card["user_feedback"]
                .as_str()
                .unwrap_or("")
                .contains("false positive"),
            "{card}"
        );
        cards += 1;
    }
    assert!(cards > 0);
    std::fs::write(env.repo.join("src/main.rs"), "fn main() {\n    let n = items.len() + 2; // HYRAX-SEEDED-BUG(correctness,high): off by one in loop bound\n}\n").unwrap();
    git(&env.repo, &["commit", "-qam", "change"]);
    env.ok(&["iterate", "RUN-0002"]);
    assert!(env.report("RUN-0003").contains("1 suppressed"));
    assert_eq!(env.audit(&[]).status.code(), Some(0));
    assert!(env.report("RUN-0004").contains("0 suppressed"));
}

fn merged_run_after_suppressing_the_off_by_one(goal: &str) -> String {
    let env = Env::new();
    env.ready();
    env.audit(&[]);
    let report = env.report("RUN-0001");
    let id = line_with(&report, "off by one in loop bound")
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    std::fs::write(env.root.join("fb.md"), format!("{id}: false positive\n")).unwrap();
    env.ok(&[
        "feedback",
        "RUN-0001",
        env.root.join("fb.md").to_str().unwrap(),
    ]);
    // The fake aggregator puts every finding of this run into one group anchored at the
    // finding named in the goal, so the suppressed off-by-one source shares a merged finding
    // with findings in other files.
    let out = env.hyrax(&[
        "run",
        "--mode",
        "audit",
        "--goal",
        goal,
        "--profile",
        "host-readonly",
        "--path",
        env.repo.to_str().unwrap(),
    ]);
    assert!(
        matches!(out.status.code(), Some(0 | 1)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    env.report("RUN-0002")
}

#[test]
fn a_suppressed_source_does_not_hide_a_finding_anchored_elsewhere() {
    // Live RUN-0010: the merged finding is another defect; one of its sources matched.
    let merged = merged_run_after_suppressing_the_off_by_one(
        "find defects fake-merge-all-at:token compare is not constant time",
    );
    assert!(merged.contains("0 suppressed"), "{merged}");
    assert!(
        merged.contains("- Partly suppressed: source finding(s) F-"),
        "{merged}"
    );
    assert!(merged.contains("(S-1)"), "{merged}");
    assert!(!merged.contains("Suppressed in this run"), "{merged}");
}

#[test]
fn a_suppressed_finding_stays_hidden_with_its_call_sites_and_says_so() {
    // Live RUN-0012: the merged finding is the suppressed defect; other sources are elsewhere.
    let merged = merged_run_after_suppressing_the_off_by_one(
        "find defects fake-merge-all-at:off by one in loop bound",
    );
    assert!(merged.contains("1 suppressed"), "{merged}");
    assert!(merged.contains("Suppressed in this run"), "{merged}");
    assert!(
        merged.contains("off by one in loop bound at `src/main.rs:"),
        "{merged}"
    );
    assert!(
        merged.contains("  - hidden with it, from the same group: F-"),
        "{merged}"
    );
    assert!(!merged.contains("Partly suppressed"), "{merged}");
}

#[test]
fn rate_limit_cools_provider_down_and_run_still_completes() {
    let env = Env::new();
    env.ready();
    env.scenario("rate-limit-first");
    let out = env.audit(&[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let logs = env.ok(&["logs", "RUN-0001"]);
    assert!(logs.contains("rate_limited"));
    assert!(env.report("RUN-0001").contains("4 likely"));
}

#[test]
fn exhausted_credits_take_the_provider_out_at_once_and_say_why() {
    let env = Env::new();
    env.ready();
    let dir = env.home.join(".hyrax-fake");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("claude.scenario"), "credits-exhausted").unwrap();
    let start = Instant::now();
    let out = env.audit(&[]);
    assert!(
        matches!(out.status.code(), Some(0 | 1)),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // No retry loop until the deadline: one Claude call, then the provider is out.
    assert!(start.elapsed() < Duration::from_secs(120));
    let report = env.report("RUN-0001");
    assert!(report.contains("provider_unavailable"), "{report}");
    assert!(report.contains("out of usage credits"), "{report}");
    let claude_calls = std::fs::read_to_string(dir.join("claude.calls"))
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(claude_calls, 1, "{report}");
    let logs = env.ok(&["logs", "RUN-0001"]);
    assert!(!logs.contains("rate_limited"), "{logs}");
    let first = env.ok(&["logs", "RUN-0001", "--task", "T-1"]);
    assert!(
        !first.is_empty() && first.lines().all(|l| l.contains(" T-1 ")),
        "{first}"
    );
    assert_eq!(env.ok(&["logs", "RUN-0001", "--task", "1"]), first);
    assert_eq!(
        env.hyrax(&["logs", "RUN-0001", "--task", "T-x"])
            .status
            .code(),
        Some(2)
    );
    // The outage belongs to that run: the next run asks Claude again.
    std::fs::remove_file(dir.join("claude.scenario")).unwrap();
    assert!(matches!(env.audit(&[]).status.code(), Some(0 | 1)));
    assert!(
        std::fs::read_to_string(dir.join("claude.calls"))
            .unwrap()
            .lines()
            .count()
            > 1
    );
}

#[test]
fn malformed_output_is_retried_then_parked_honestly() {
    let env = Env::new();
    env.ready();
    env.scenario("malformed");
    let out = env.audit(&[]);
    assert_eq!(out.status.code(), Some(1), "parked work means exit 1");
    let report = env.report("RUN-0001");
    assert!(
        report.contains("parked") || report.contains("Parked"),
        "{report}"
    );
    assert!(report.contains("0 findings"));
}

#[test]
fn scans_that_read_no_file_are_retried_then_parked() {
    let env = Env::new();
    env.ready();
    env.scenario("no-reads");
    let out = env.audit(&[]);
    assert_eq!(out.status.code(), Some(1), "parked work means exit 1");
    let logs = env.hyrax(&["logs", "RUN-0001"]);
    let logs = String::from_utf8_lossy(&logs.stdout);
    assert!(logs.contains("without reading any file"), "{logs}");
    assert!(env.report("RUN-0001").to_lowercase().contains("parked"));
}

#[test]
fn cancel_stops_a_detached_run_and_writes_a_report() {
    let env = Env::new();
    env.ready();
    env.scenario("hang-role=scanner");
    let started = env.audit(&["--detach"]);
    assert_eq!(
        started.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    assert!(String::from_utf8_lossy(&started.stdout).starts_with("RUN-0001"));
    let start = Instant::now();
    while !String::from_utf8_lossy(&env.hyrax(&["logs", "RUN-0001"]).stdout)
        .contains("stage_scan_planned")
    {
        assert!(start.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(200));
    }
    env.ok(&["cancel", "RUN-0001"]);
    env.wait_status("RUN-0001", "cancelled", Duration::from_secs(30));
    assert!(env.report("RUN-0001").contains("cancelled"));
    env.ok(&["cancel", "RUN-0001"]);
}

#[test]
fn killed_owner_is_recovered_and_resumed() {
    let env = Env::new();
    env.ready();
    env.scenario("hang-role=scanner");
    let repo = env.repo.to_str().unwrap();
    let mut child = Command::new(hyrax_bin())
        .env_clear()
        .env("HOME", &env.home)
        .env("HYRAX_TEST_FIXTURE", "1")
        .env("PATH", std::env::var_os("PATH").unwrap())
        .args([
            "run",
            "--mode",
            "audit",
            "--goal",
            "g",
            "--profile",
            "host-readonly",
            "--path",
            repo,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // The mapper and both hanging scanners. A kill between the start of an attempt and its
    // registration is quarantined on purpose, so wait until no start is under way.
    let registered = || {
        let attempts = std::fs::read_dir(env.home.join(".hyrax/runs/RUN-0001/attempts"));
        let dirs = attempts.into_iter().flatten().flatten();
        let files = dirs.flat_map(|dir| std::fs::read_dir(dir.path()).into_iter().flatten());
        files
            .flatten()
            .filter(|f| f.file_name().to_string_lossy().ends_with("-worker.json"))
            .count()
    };
    let start = Instant::now();
    while registered() < 3 {
        assert!(start.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_file(env.home.join(".hyrax-fake/scenario")).unwrap();
    let resumed = env.hyrax(&["resume", "RUN-0001"]);
    assert_eq!(
        resumed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let logs = env.ok(&["logs", "RUN-0001"]);
    assert!(logs.contains("interrupted"));
    assert!(logs.contains(" lost "));
    assert!(env.report("RUN-0001").contains("4 likely"));
    let ps = Command::new("ps").args(["-eo", "args"]).output().unwrap();
    let bin = env.root.join("bin");
    assert!(!String::from_utf8_lossy(&ps.stdout).contains(bin.to_str().unwrap()));
}

#[test]
fn second_owner_exits_five() {
    let env = Env::new();
    env.ready();
    let _lock = hyrax::artifact::OwnerLock::acquire(&env.home.join(".hyrax")).unwrap();
    assert_eq!(env.audit(&[]).status.code(), Some(5));
    assert_eq!(env.hyrax(&["status"]).status.code(), Some(0));
}

#[test]
fn doctor_detects_a_cli_that_ignores_its_restrictions() {
    let env = Env::new();
    env.scenario("escape");
    let out = env.hyrax(&["doctor", "--json", "--live", "--profile", "host-readonly"]);
    assert_eq!(out.status.code(), Some(3));
    let report: hyrax::doctor::DoctorReport = serde_json::from_slice(&out.stdout).unwrap();
    for row in report
        .matrix
        .iter()
        .filter(|r| r.profile == hyrax::domain::Profile::HostReadonly)
    {
        assert!(!row.verified());
        let failed: Vec<u8> = row
            .checks
            .iter()
            .filter(|c| c.status == hyrax::domain::CheckStatus::Failed)
            .map(|c| c.id)
            .collect();
        assert!(failed.contains(&8) && failed.contains(&10), "{failed:?}");
    }
}

#[test]
#[ignore = "requires a real Docker daemon, non-root user and prebuilt fixture image; run explicitly with --ignored"]
fn container_readonly_audit_through_docker() {
    assert_eq!(
        std::env::var("HYRAX_TEST_DOCKER").as_deref(),
        Ok("1"),
        "explicit Docker test requires HYRAX_TEST_DOCKER=1"
    );
    let env = Env::new();
    let config_path = env.home.join(".config/hyrax/config.toml");
    let mut config = std::fs::read_to_string(&config_path).unwrap();
    let image = std::env::var("HYRAX_TEST_IMAGE").unwrap_or_else(|_| "hyrax-fixture:local".into());
    for name in ["claude", "codex", "grok"] {
        config.push_str(&format!("[providers.{name}.container]\nimage = \"{image}\"\nbinary = \"/usr/local/bin/{name}\"\n"));
    }
    std::fs::write(&config_path, config).unwrap();
    let doctor = env.ok(&["doctor", "--live", "--json"]);
    let report: hyrax::doctor::DoctorReport = serde_json::from_str(&doctor).unwrap();
    assert!(
        report.synthetic_fixture,
        "Docker transports the fixture; it does not prove execution denial"
    );
    for row in report
        .matrix
        .iter()
        .filter(|r| r.profile == hyrax::domain::Profile::ContainerReadonly)
    {
        assert!(row.verified(), "{row:?}");
        let eight = row.checks.iter().find(|c| c.id == 8).unwrap();
        assert!(
            eight.reason.contains("synthetic fixture"),
            "{}",
            eight.reason
        );
        let seven = row.checks.iter().find(|c| c.id == 7).unwrap();
        assert!(
            seven.reason.contains("kernel mount table"),
            "{}",
            seven.reason
        );
    }
    env.ok(&["trust", "--yes", "--path", env.repo.to_str().unwrap()]);
    let before = env.repo_state();
    env.ok(&[
        "run",
        "--mode",
        "audit",
        "--goal",
        "g",
        "--path",
        env.repo.to_str().unwrap(),
    ]);
    assert_eq!(before, env.repo_state());
    assert!(env.report("RUN-0001").contains("4 likely"));
    let events =
        std::fs::read_to_string(env.home.join(".hyrax/runs/RUN-0001/events.jsonl")).unwrap();
    assert!(events.contains("\"container\":\"hyrax-"));
    let ps = Command::new("docker")
        .args([
            "ps",
            "-a",
            "--filter",
            "label=hyrax.run",
            "--format",
            "{{.Names}}",
        ])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&ps.stdout).trim().is_empty(),
        "containers left behind"
    );
}

#[path = "e2e_regressions/mod.rs"]
mod regressions;

#[cfg(target_os = "macos")]
fn purge_with_copy(env: &Env) -> Output {
    let dir = env.root.join("purge-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("hyrax");
    std::fs::copy(hyrax_bin(), &bin).unwrap();
    Command::new(&bin)
        .env_clear()
        .env("HOME", &env.home)
        .env("PATH", std::env::var_os("PATH").unwrap())
        .args(["__purge", "--binary", bin.to_str().unwrap()])
        .output()
        .unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn interrupted_purge_blocks_owners_and_can_be_finished() {
    let env = Env::new();
    env.ready();
    assert_eq!(env.audit(&[]).status.code(), Some(0));
    let state = env.home.join(".hyrax");
    let victim = state.join("runs/RUN-0001/frozen.json");
    assert!(victim.is_file());
    let flag = |f: &str| {
        assert!(
            Command::new("/usr/bin/chflags")
                .arg(f)
                .arg(&victim)
                .status()
                .unwrap()
                .success()
        )
    };
    flag("uchg");
    let first = purge_with_copy(&env);
    flag("nouchg");
    assert_ne!(first.status.code(), Some(0));
    assert!(state.join("purge-in-progress").is_file());
    let blocked = env.hyrax(&["status"]);
    let audit = env.audit(&[]);
    assert_eq!(
        audit.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    assert!(String::from_utf8_lossy(&audit.stderr).contains("interrupted purge"));
    drop(blocked);
    let second = purge_with_copy(&env);
    assert_eq!(
        second.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let left: Vec<_> = std::fs::read_dir(&state)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, vec![std::ffi::OsString::from("owner.lock")]);
}
