#![forbid(unsafe_code)]

#[test]
fn source_zip_is_verified_after_unpacking_and_rejects_corruption() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let result = std::process::Command::new("/usr/bin/python3")
        .arg("-B")
        .arg(root.join("tests/packaging_checks.py"))
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
