#![forbid(unsafe_code)]
use assert_cmd::Command;
use hyrax::{artifact, doctor::DoctorReport};
use std::os::unix::fs::PermissionsExt;

fn command() -> Command {
    Command::new(assert_cmd::cargo::cargo_bin!("hyrax"))
}
fn private_temp() -> tempfile::TempDir {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
}

#[test]
fn version_does_not_open_home_database_or_runtime_state() {
    let home = private_temp();
    let output = command()
        .env("HOME", home.path())
        .arg("version")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    snapbox::assert_data_eq!(
        String::from_utf8(output).unwrap(),
        format!("hyrax {} ([..])\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn unimplemented_workflows_are_not_exposed_as_successful_stubs() {
    let home = private_temp();
    command()
        .env("HOME", home.path())
        .args(["accept", "RUN-0001"])
        .assert()
        .code(2);
    for mode in ["develop", "fix"] {
        command()
            .env("HOME", home.path())
            .args(["run", "--mode", mode, "--goal", "x"])
            .assert()
            .code(2);
    }
    for name in ["resume", "iterate"] {
        command()
            .env("HOME", home.path())
            .arg(name)
            .assert()
            .code(2);
    }
}

#[test]
fn doctor_reports_every_provider_and_profile_and_exits_three() {
    let home = private_temp();
    let config = home.path().join("candidates.toml");
    std::fs::write(&config,"[providers.claude]\nbinary='/missing-claude'\nversion=''\n[providers.codex]\nbinary='/missing-codex'\nversion=''\n[providers.grok]\nbinary='/missing-grok'\nversion=''\n").unwrap();
    let output = command()
        .env("HOME", home.path())
        .args(["doctor", "--json", "--config"])
        .arg(config)
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let report: DoctorReport = serde_json::from_slice(&output).unwrap();
    assert_eq!(report.matrix.len(), 12);
    assert_eq!(report.inventory.len(), 3);
    assert!(
        report
            .matrix
            .iter()
            .all(|row| row.checks.len() == 10 && !row.verified())
    );
    assert!(!report.ready);
    assert!(report.verified_vendors.is_empty());
    assert!(report.evidence_directory.join("report.md").is_file());
    let manifest: Vec<artifact::Artifact> = serde_json::from_slice(
        &std::fs::read(report.evidence_directory.join("artifacts.json")).unwrap(),
    )
    .unwrap();
    for item in manifest {
        let path = report.evidence_directory.join(item.name);
        assert_eq!(artifact::file_hash(&path).unwrap(), item.sha256);
    }
    let mode = report
        .evidence_directory
        .join("sqlite-probe.db")
        .metadata()
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn live_never_enables_host_profile_implicitly() {
    let home = private_temp();
    let config = home.path().join("c.toml");
    std::fs::write(
        &config,
        "[providers.claude]\nbinary='/bin/true'\nversion='1'\nmodel='m'\n",
    )
    .unwrap();
    let output = command()
        .env("HOME", home.path())
        .args([
            "doctor",
            "--json",
            "--live",
            "--profile",
            "host-readonly",
            "--config",
        ])
        .arg(&config)
        .assert()
        .code(3)
        .get_output()
        .stdout
        .clone();
    let report: DoctorReport = serde_json::from_slice(&output).unwrap();
    assert!(report.blockers.iter().any(|b| b.contains("host_readonly")));
    assert!(!report.matrix.iter().any(|r| r.verified()));
}

#[test]
fn owner_lock_loser_exits_five_without_touching_evidence() {
    let home = private_temp();
    let state = home.path().join(".hyrax");
    let _guard = artifact::OwnerLock::acquire(&state).unwrap();
    command()
        .env("HOME", home.path())
        .arg("doctor")
        .assert()
        .code(5);
    assert!(!state.join("doctor").exists());
}

#[test]
fn unknown_config_fields_cannot_expand_policy() {
    let home = private_temp();
    let config = home.path().join("policy.toml");
    std::fs::write(&config, "[policy]\nhost_read_only=true\n").unwrap();
    command()
        .env("HOME", home.path())
        .args(["doctor", "--config"])
        .arg(config)
        .assert()
        .code(2);
}

#[test]
fn unresolved_quarantine_blocks_all_new_probes() {
    let home = private_temp();
    let state = home.path().join(".hyrax");
    artifact::private_dir(&state).unwrap();
    artifact::publish(&state, "m0-quarantine.json", b"{}").unwrap();
    command()
        .env("HOME", home.path())
        .arg("doctor")
        .assert()
        .code(3);
    assert!(!state.join("doctor").exists());
}
