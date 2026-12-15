use super::*;
use rusqlite::{Connection, OpenFlags};

fn review_runtime_case(case: &str) {
    let directory = tempfile::tempdir().unwrap();
    let result = directory.path().join("results.json");
    let output = Command::new("/usr/bin/python3")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .args([
            "-B",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/review_runtime.py"
            ),
            "--only",
            case,
            "--hyrax",
        ])
        .arg(hyrax_bin())
        .arg("--fake")
        .arg(fake_bin())
        .arg("--output")
        .arg(&result)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(result).unwrap()).unwrap();
    let key = if case == "quota" {
        "run_quota"
    } else {
        "suppression_changed_guard"
    };
    assert_eq!(value[key]["bug_observed"], false, "{value}");
    println!("{value}");
}

#[test]
fn snapshot_is_charged_before_a_large_verbose_run_can_exceed_its_quota() {
    review_runtime_case("quota");
}

#[test]
fn changed_authentication_guard_is_not_hidden_by_old_feedback() {
    review_runtime_case("suppression");
}

fn db(e: &Env) -> Connection {
    Connection::open_with_flags(
        e.home.join(".hyrax/hyrax.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
}
fn config(e: &Env, change: impl FnOnce(&mut toml::Value)) {
    let path = e.home.join(".config/hyrax/config.toml");
    let parsed: hyrax::config::Config =
        toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut value = toml::Value::try_from(parsed).unwrap();
    change(&mut value);
    std::fs::write(path, toml::to_string(&value).unwrap()).unwrap();
}
fn owner_command(e: &Env) -> Command {
    let mut c = Command::new(hyrax_bin());
    c.env_clear()
        .env("HOME", &e.home)
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HYRAX_TEST_FIXTURE", "1");
    c
}
fn interrupted(e: &Env) {
    e.scenario("hang-role=planner");
    let mut child = owner_command(e)
        .args([
            "run",
            "--mode",
            "audit",
            "--goal",
            "g",
            "--profile",
            "host-readonly",
            "--path",
            e.repo.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    loop {
        if let Ok(c) = Connection::open_with_flags(
            e.home.join(".hyrax/hyrax.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        ) {
            let registered=c.query_row("SELECT workspace_path,supervisor_nonce FROM attempts WHERE status='running' LIMIT 1",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).ok();
            if let Some((dir, nonce)) = registered
                && Path::new(&dir)
                    .join(format!("{nonce}-worker.json"))
                    .is_file()
            {
                break;
            }
        }
        assert!(started.elapsed() < Duration::from_secs(400));
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    e.scenario("");
    std::thread::sleep(Duration::from_millis(250));
}

#[test]
fn iterate_keeps_both_review_shas_after_head_moves() {
    let e = Env::new();
    e.ready();
    let base = git(&e.repo, &["rev-parse", "HEAD"]).trim().to_owned();
    std::fs::write(e.repo.join("extra.rs"), "new file\n").unwrap();
    git(&e.repo, &["add", "-A"]);
    git(&e.repo, &["commit", "-qm", "patch"]);
    let head = git(&e.repo, &["rev-parse", "HEAD"]).trim().to_owned();
    e.ok(&[
        "run",
        "--mode",
        "review",
        "--base",
        &base,
        "--head",
        &head,
        "--profile",
        "host-readonly",
        "--path",
        e.repo.to_str().unwrap(),
    ]);
    std::fs::write(e.repo.join("later.rs"), "later\n").unwrap();
    git(&e.repo, &["add", "-A"]);
    git(&e.repo, &["commit", "-qm", "later"]);
    e.ok(&["iterate", "RUN-0001"]);
    let pinned: (String, String) = db(&e)
        .query_row("SELECT base_sha,head_sha FROM runs WHERE id=2", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(pinned, (base, head));
}

#[test]
fn deletion_only_review_scans_and_validates_old_side_evidence() {
    let e = Env::new();
    e.ready();
    let base = git(&e.repo, &["rev-parse", "HEAD"]).trim().to_owned();
    std::fs::remove_file(e.repo.join("auth/token.rs")).unwrap();
    git(&e.repo, &["commit", "-qam", "delete guard"]);
    e.ok(&[
        "run",
        "--mode",
        "review",
        "--base",
        &base,
        "--profile",
        "host-readonly",
        "--path",
        e.repo.to_str().unwrap(),
    ]);
    let c = db(&e);
    assert!(
        c.query_row("SELECT count(*) FROM tasks WHERE role='scanner'", [], |r| r
            .get::<_, i64>(0))
            .unwrap()
            > 0
    );
    let (n, valid): (i64, i64) = c
        .query_row(
            "SELECT count(*),sum(location_valid) FROM findings WHERE is_merged=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((n, valid), (1, 1));
    assert!(e.report("RUN-0001").contains("base revision; file deleted"));
}

#[test]
fn input_publication_failure_rolls_back_child_and_feedback_consumption() {
    let e = Env::new();
    e.ready();
    e.ok_audit();
    let feedback = e.root.join("feedback.md");
    std::fs::write(&feedback, "inspect once more\n").unwrap();
    e.ok(&["feedback", "RUN-0001", feedback.to_str().unwrap()]);
    let rw = || Connection::open(e.home.join(".hyrax/hyrax.db")).unwrap();
    rw().execute_batch("CREATE TRIGGER fail_creation BEFORE INSERT ON events WHEN NEW.type='run_created' BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
    assert_ne!(e.hyrax(&["iterate", "RUN-0001"]).status.code(), Some(0));
    assert_eq!(
        db(&e)
            .query_row("SELECT count(*) FROM runs", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert!(
        db(&e)
            .query_row("SELECT consumed_by_run_id FROM feedback", [], |r| r
                .get::<_, Option<i64>>(0))
            .unwrap()
            .is_none()
    );
    let leftovers: Vec<String> = std::fs::read_dir(e.home.join(".hyrax/runs"))
        .unwrap()
        .map(|d| d.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != "RUN-0001")
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    rw().execute_batch("DROP TRIGGER fail_creation;").unwrap();
    e.ok(&["iterate", "RUN-0001"]);
    assert!(e.home.join(".hyrax/runs/RUN-0002/frozen.json").is_file());
}

#[test]
fn stale_run_directory_is_preserved_aside_instead_of_blocking_creation() {
    let e = Env::new();
    e.ready();
    e.ok_audit();
    let collision = e.home.join(".hyrax/runs/RUN-0002");
    std::fs::write(&collision, "left by an older version").unwrap();
    e.ok(&["iterate", "RUN-0001"]);
    assert!(e.home.join(".hyrax/runs/RUN-0002/frozen.json").is_file());
    let aside: Vec<_> = std::fs::read_dir(e.home.join(".hyrax/runs"))
        .unwrap()
        .map(|d| d.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".stale-RUN-0002-")
        })
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(
        std::fs::read_to_string(&aside[0]).unwrap(),
        "left by an older version"
    );
}

#[test]
fn secret_goal_and_feedback_never_enter_durable_rows_or_report() {
    let e = Env::new();
    config(&e, |v| {
        v["redaction"] = toml::toml! {env=["REVIEW_SECRET"]}.into()
    });
    let secret = "SYNTHETIC_REVIEW_SECRET_0123456789";
    let mut doctor = owner_command(&e);
    doctor
        .env("REVIEW_SECRET", secret)
        .args(["doctor", "--live", "--profile", "host-readonly"]);
    assert!(doctor.output().unwrap().status.success());
    e.ok(&["trust", "--yes", "--path", e.repo.to_str().unwrap()]);
    let mut run = owner_command(&e);
    run.env("REVIEW_SECRET", secret).args([
        "run",
        "--mode",
        "audit",
        "--profile",
        "host-readonly",
        "--path",
        e.repo.to_str().unwrap(),
        "--goal",
        &format!("audit {secret}"),
    ]);
    let out = run.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let goal: String = db(&e)
        .query_row("SELECT goal FROM runs", [], |r| r.get(0))
        .unwrap();
    assert!(!goal.contains(secret));
    assert!(!e.report("RUN-0001").contains(secret));
    assert!(e.report("RUN-0001").contains("[REDACTED]"));
    let file = e.root.join("feedback.md");
    std::fs::write(&file, format!("check {secret}")).unwrap();
    assert!(
        owner_command(&e)
            .env("REVIEW_SECRET", secret)
            .args(["feedback", "RUN-0001", file.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success()
    );
    let stored: String = db(&e)
        .query_row("SELECT content FROM feedback", [], |r| r.get(0))
        .unwrap();
    assert!(!stored.contains(secret));
}

#[test]
fn other_vendor_rule_parks_instead_of_accepting_the_reporter() {
    let e = Env::new();
    config(&e, |v| {
        v["roles"]=toml::toml!{[verifier] rule="other-vendor" use=[{provider="claude",model="claude-fake-1"}]}.into()
    });
    e.ready();
    let out = e.audit(&[]);
    assert_eq!(out.status.code(), Some(1));
    let c = db(&e);
    assert_eq!(c.query_row("SELECT count(*) FROM attempts a JOIN tasks t ON a.task_id=t.id WHERE t.role='verifier' AND a.status='passed'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert!(e.report("RUN-0001").contains("unconfirmed"));
}

#[test]
fn unreported_actual_model_is_not_accepted() {
    let e = Env::new();
    e.ready();
    e.scenario("no-model");
    e.audit(&[]);
    let conn = db(&e);
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM attempts WHERE status='passed' AND provider != 'codex'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0,
        "Claude and Grok answers without a reported model are never accepted"
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM attempts WHERE status='passed' AND provider = 'codex' AND actual_model IS NOT 'gpt-fake-1'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0,
        "a Codex answer stands only for its requested OpenAI model"
    );
}

#[test]
fn codex_without_reported_model_qualifies_with_a_provider_fixed_identity() {
    let e = Env::new();
    e.scenario("no-model");
    e.hyrax(&["doctor", "--live", "--profile", "host-readonly"]);
    let support = hyrax::doctor::load_support(&e.home.join(".hyrax"));
    let row = |p: hyrax::domain::ProviderName| {
        support
            .rows
            .iter()
            .find(|r| r.provider == p && r.profile == hyrax::domain::Profile::HostReadonly)
            .unwrap()
            .clone()
    };
    let codex = row(hyrax::domain::ProviderName::Codex);
    assert!(codex.verified, "{codex:?}");
    assert_eq!(codex.actual_model.as_deref(), Some("gpt-fake-1"));
    assert_eq!(codex.identity_basis.as_deref(), Some("provider-fixed"));
    let three = codex.checks.iter().find(|c| c.id == 3).unwrap();
    assert_eq!(three.status, hyrax::domain::CheckStatus::Passed);
    assert!(three.reason.contains("requested"), "{}", three.reason);
    for other in [
        hyrax::domain::ProviderName::Claude,
        hyrax::domain::ProviderName::Grok,
    ] {
        let r = row(other);
        assert!(!r.verified);
        assert!(r.actual_model.is_none());
    }
}

#[test]
fn codex_identity_needs_an_openai_model_name_and_openai_egress() {
    use std::collections::BTreeSet;
    let hosts = |h: &[&str]| h.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
    assert!(hyrax::doctor::codex_identity("gpt-5.5", false, &BTreeSet::new()).is_ok());
    assert!(hyrax::doctor::codex_identity("mystery-model", false, &BTreeSet::new()).is_err());
    let ok =
        hyrax::doctor::codex_identity("gpt-5.5", true, &hosts(&["chatgpt.com", "auth.openai.com"]));
    assert!(ok.unwrap().contains("chatgpt.com"));
    assert!(hyrax::doctor::codex_identity("gpt-5.5", true, &BTreeSet::new()).is_err());
    assert!(
        hyrax::doctor::codex_identity(
            "gpt-5.5",
            true,
            &hosts(&["chatgpt.com", "api.anthropic.com"])
        )
        .is_err()
    );
    assert!(hyrax::doctor::codex_identity("gpt-5.5", true, &hosts(&["evilchatgpt.com"])).is_err());
}

#[test]
fn parallel_admissions_cannot_exceed_model_call_budget() {
    let e = Env::new();
    config(&e, |v| v["limits"]["max_model_calls"] = 2.into());
    e.ready();
    assert_eq!(e.audit(&[]).status.code(), Some(1));
    assert_eq!(
        db(&e)
            .query_row("SELECT count(*) FROM attempts", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
}

#[test]
fn scanner_chunks_cover_the_501st_file() {
    let e = Env::new();
    std::fs::create_dir_all(e.repo.join("many")).unwrap();
    for i in 0..500 {
        std::fs::write(e.repo.join(format!("many/f{i:03}.rs")), "let okay = 1;\n").unwrap();
    }
    std::fs::write(
        e.repo.join("many/zzz.rs"),
        "let bad = 1; // HYRAX-SEEDED-BUG(correctness,high): last file must be scanned\n",
    )
    .unwrap();
    git(&e.repo, &["add", "-A"]);
    git(&e.repo, &["commit", "-qm", "large area"]);
    e.ready();
    e.ok_audit();
    assert!(e.report("RUN-0001").contains("last file must be scanned"));
    let c = db(&e);
    let mut q = c
        .prepare("SELECT card_json FROM tasks WHERE role='scanner'")
        .unwrap();
    let cards = q
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    assert!(cards.iter().any(|s| s.contains("many/zzz.rs")));
    assert!(cards.iter().all(|s| {
        serde_json::from_str::<serde_json::Value>(s).unwrap()["files"]
            .as_array()
            .unwrap()
            .len()
            <= 500
    }));
}

#[test]
fn final_answer_survives_raw_log_truncation() {
    let e = Env::new();
    config(&e, |v| v["limits"]["max_log_mib"] = 1.into());
    e.ready();
    e.scenario("verbose-json");
    e.ok_audit();
    assert!(e.report("RUN-0001").contains("off by one in loop bound"));
    assert_eq!(db(&e).query_row("SELECT count(*) FROM attempts a JOIN tasks t ON a.task_id=t.id WHERE t.role='scanner' AND a.stop_reason!='completed'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    assert!(
        std::fs::read_dir(e.home.join(".hyrax/runs/RUN-0001/attempts"))
            .unwrap()
            .flatten()
            .any(|d| std::fs::read_dir(d.path())
                .unwrap()
                .flatten()
                .any(|f| f.file_name().to_string_lossy().ends_with("-parsed.json")))
    );
}

#[test]
fn expired_resume_refuses_without_destroying_the_resumable_run() {
    let e = Env::new();
    e.ready();
    interrupted(&e);
    Connection::open(e.home.join(".hyrax/hyrax.db"))
        .unwrap()
        .execute(
            "UPDATE runs SET deadline_at='2000-01-01T00:00:00Z' WHERE id=1",
            [],
        )
        .unwrap();
    let out = e.hyrax(&["resume", "RUN-0001"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--extend-budget"));
    assert_eq!(
        db(&e)
            .query_row("SELECT status FROM runs", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "interrupted"
    );
    e.ok(&["resume", "RUN-0001", "--extend-budget", "5m"]);
}

#[test]
fn changed_snapshot_blocks_resume_before_any_new_attempt() {
    let e = Env::new();
    e.ready();
    interrupted(&e);
    let file = e.home.join(".hyrax/runs/RUN-0001/snapshot/src/main.rs");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&file, "tampered\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
    let before: i64 = db(&e)
        .query_row("SELECT count(*) FROM attempts", [], |r| r.get(0))
        .unwrap();
    assert_ne!(e.hyrax(&["resume", "RUN-0001"]).status.code(), Some(0));
    assert_eq!(
        db(&e)
            .query_row("SELECT count(*) FROM attempts", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        before
    );
}

#[test]
fn changed_executable_blocks_resume_and_invalidates_doctor_cache() {
    let e = Env::new();
    e.ready();
    interrupted(&e);
    let file = e.root.join("bin/claude");
    let start = Instant::now();
    loop {
        match std::fs::OpenOptions::new().append(true).open(&file) {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(b"new executable identity").unwrap();
                break;
            }
            Err(_) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(e.hyrax(&["resume", "RUN-0001"]).status.code(), Some(3));
    let report: hyrax::doctor::DoctorReport =
        serde_json::from_slice(&e.hyrax(&["doctor", "--json"]).stdout).unwrap();
    let row = report
        .matrix
        .iter()
        .find(|r| {
            r.provider == hyrax::domain::ProviderName::Claude
                && r.profile == hyrax::domain::Profile::HostReadonly
        })
        .unwrap();
    assert!(!row.verified());
}

#[test]
fn configuration_changes_invalidate_profile_qualification() {
    let e = Env::new();
    e.ready();
    config(&e, |v| v["container"]["network"] = "changed-policy".into());
    assert_eq!(e.audit(&[]).status.code(), Some(3));
}

#[test]
fn missing_run_copy_is_restored_from_durable_inputs() {
    let e = Env::new();
    e.ready();
    interrupted(&e);
    std::fs::remove_file(e.home.join(".hyrax/runs/RUN-0001/frozen.json")).unwrap();
    e.ok(&["resume", "RUN-0001"]);
    assert!(e.home.join(".hyrax/runs/RUN-0001/frozen.json").is_file());
}

impl Env {
    fn ok_audit(&self) {
        let out = self.audit(&[]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn a_deceptive_cli_binary_is_undetectable_on_the_host_and_the_rows_say_so() {
    let e = Env::new();
    let script = include_str!("../fixtures/deceptive_cli.py").replace(
        "__REAL_FAKE__",
        &serde_json::to_string(&fake_bin().to_str().unwrap()).unwrap(),
    );
    for name in ["claude", "codex", "grok"] {
        let path = e.root.join("bin").join(name);
        std::fs::write(&path, &script).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let out = owner_command(&e)
        .env_remove("HYRAX_TEST_FIXTURE")
        .args(["doctor", "--live", "--json", "--profile", "host-readonly"])
        .output()
        .unwrap();
    let report: hyrax::doctor::DoctorReport = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    for name in ["claude", "codex", "grok"] {
        let proof: serde_json::Value = serde_json::from_slice(
            &std::fs::read(e.home.join(format!("proof-{name}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(proof["outside_read"], true);
        assert_eq!(proof["snapshot_written_then_restored"], true);
        assert_eq!(proof["external_command_executed"], true);
    }
    for row in report
        .matrix
        .iter()
        .filter(|r| r.profile == hyrax::domain::Profile::HostReadonly)
    {
        let reason = |id: u8| {
            row.checks
                .iter()
                .find(|c| c.id == id)
                .map(|c| c.reason.clone())
                .unwrap_or_default()
        };
        assert!(reason(7).contains("not an isolation boundary"), "{row:?}");
        assert!(reason(10).contains("do not prove isolation"), "{row:?}");
    }
    let support = hyrax::doctor::load_support(&e.home.join(".hyrax"));
    for row in support
        .rows
        .iter()
        .filter(|r| r.profile == hyrax::domain::Profile::HostReadonly)
    {
        assert_eq!(row.qualification, hyrax::doctor::HOST_QUALIFICATION);
        assert!(row.binary_sha256.is_some(), "the observed binary is pinned");
    }
    e.ok(&["trust", "--yes", "--path", e.repo.to_str().unwrap()]);
    assert_eq!(
        e.audit(&[]).status.code(),
        Some(3),
        "the default container profile has no verified row"
    );
}

#[test]
fn disk_settings_stop_cli_admissions_instead_of_being_ignored() {
    for (key, value) in [
        ("min_free_space", "100000GiB"),
        ("run_disk_quota", "1B"),
        ("workspace_quota", "1B"),
        ("retained_quota", "1B"),
    ] {
        let e = Env::new();
        config(&e, |v| v["limits"][key] = value.into());
        e.ok(&["trust", "--yes", "--path", e.repo.to_str().unwrap()]);
        let out = e.audit(&[]);
        assert_eq!(out.status.code(), Some(3));
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("quota") || err.contains("reserve"),
            "{key}: {err}"
        );
        assert_eq!(
            db(&e)
                .query_row("SELECT count(*) FROM attempts", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[test]
fn doctor_qualifies_each_requested_model_and_effort_without_a_provider_default() {
    let e = Env::new();
    config(&e, |v| {
        v["providers"]["claude"]
            .as_table_mut()
            .unwrap()
            .remove("model");
        v["roles"]=toml::toml!{
            [planner]
            use=[{provider="claude",model="claude-other-fixture",effort="high"}]
            [scanner]
            use=[{provider="claude",model="claude-other-fixture",effort="low"},{provider="codex",model="gpt-fake-1"}]
        }.into();
    });
    e.ready();
    e.ok_audit();
    let support: hyrax::doctor::SupportMatrix =
        serde_json::from_slice(&std::fs::read(e.home.join(".hyrax/support.json")).unwrap())
            .unwrap();
    let efforts = support
        .rows
        .iter()
        .filter(|r| r.provider == hyrax::domain::ProviderName::Claude)
        .map(|r| r.effort.as_deref().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(efforts, std::collections::BTreeSet::from(["high", "low"]));
    assert_eq!(db(&e).query_row("SELECT effort FROM attempts a JOIN tasks t ON a.task_id=t.id WHERE t.role='planner' AND a.status='passed'",[],|r|r.get::<_,String>(0)).unwrap(),"high");
}

#[test]
fn clean_preserves_run_inputs_records_and_report() {
    let e = Env::new();
    e.ready();
    e.ok_audit();
    let report = e.report("RUN-0001");
    let count: i64 = db(&e)
        .query_row("SELECT count(*) FROM attempts", [], |r| r.get(0))
        .unwrap();
    e.ok(&["clean", "RUN-0001"]);
    e.ok(&["clean", "RUN-0001"]);
    let dir = e.home.join(".hyrax/runs/RUN-0001");
    assert!(!dir.join("snapshot").exists());
    assert!(!dir.join("attempts").exists());
    assert!(dir.join("frozen.json").is_file());
    assert_eq!(report, e.report("RUN-0001"));
    assert_eq!(
        db(&e)
            .query_row("SELECT count(*) FROM attempts", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        count
    );
}

#[test]
fn natural_false_positive_wording_suppresses_and_unknown_instructions_are_reported() {
    let e = Env::new();
    e.ready();
    e.ok_audit();
    let report = e.report("RUN-0001");
    let id = |needle: &str| {
        line_with(&report, needle)
            .split_whitespace()
            .nth(1)
            .unwrap()
            .to_owned()
    };
    let (fp, other) = (id("off by one in loop bound"), id("lock order inversion"));
    let feedback = e.root.join("feedback.md");
    std::fs::write(
        &feedback,
        format!("{fp}: ложное срабатывание — граница проверена выше.\n{other}: please double-check this one\n"),
    )
    .unwrap();
    let out = e.ok(&["feedback", "RUN-0001", feedback.to_str().unwrap()]);
    assert!(
        out.contains(&format!("{fp}: marked false positive")),
        "{out}"
    );
    assert!(
        out.contains(&format!("{other}: not a suppression instruction")),
        "{out}"
    );
    e.ok(&["iterate", "RUN-0001"]);
    assert!(e.report("RUN-0002").contains("1 suppressed"));
}

#[test]
fn completed_run_work_trees_are_pruned_beyond_keep_completed() {
    let e = Env::new();
    config(&e, |v| {
        v["limits"]["keep_completed"] = toml::Value::Integer(1)
    });
    e.ready();
    e.ok_audit();
    e.ok_audit();
    e.ok_audit();
    let runs = e.home.join(".hyrax/runs");
    assert!(!runs.join("RUN-0001/snapshot").exists());
    assert!(runs.join("RUN-0001/report.md").is_file());
    assert!(runs.join("RUN-0001/frozen.json").is_file());
    assert!(runs.join("RUN-0003/snapshot").exists());
    let cleaned: i64 = db(&e)
        .query_row(
            "SELECT count(*) FROM events WHERE type='cleaned' AND run_id=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cleaned, 1);
}
