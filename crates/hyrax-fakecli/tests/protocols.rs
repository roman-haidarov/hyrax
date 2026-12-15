#![forbid(unsafe_code)]
use assert_cmd::Command;

#[test]
fn synthetic_protocols_accept_vendor_flags_and_split_output() {
    for provider in ["claude", "codex", "grok"] {
        let out = Command::new(env!("CARGO_BIN_EXE_hyrax-fakecli"))
            .args([
                "--provider",
                provider,
                "--chunk-size",
                "1",
                "--json",
                "--sandbox",
                "read-only",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let lines: Vec<serde_json::Value> = out
            .split(|b| *b == b'\n')
            .filter(|s| !s.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert!(!lines.is_empty());
        assert!(
            lines
                .iter()
                .any(|line| line["type"] == "result" || line["type"] == "turn.completed")
        );
    }
}

#[test]
fn fixtures_fail_in_controlled_ways_without_a_real_model() {
    for (scenario, code) in [("auth", 77), ("rate-limit", 75)] {
        Command::new(env!("CARGO_BIN_EXE_hyrax-fakecli"))
            .args(["--scenario", scenario])
            .assert()
            .code(code);
    }
}
