#![forbid(unsafe_code)]

#[test]
fn installer_preserves_working_updates_and_serializes_purge() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let temporary = tempfile::tempdir().unwrap();
    let output = std::process::Command::new("/usr/bin/python3")
        .arg("-B")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/installer_runtime.py"
        ))
        .arg("--source")
        .arg(root)
        .arg("--hyrax")
        .arg(env!("CARGO_BIN_EXE_hyrax"))
        .arg("--output")
        .arg(temporary.path().join("result.json"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
