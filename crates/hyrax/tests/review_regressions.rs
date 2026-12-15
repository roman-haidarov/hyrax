#![forbid(unsafe_code)]
use hyrax::{
    artifact,
    config::Config,
    feedback::{self, Evidence},
    snapshot,
};

#[test]
fn a_known_credential_after_64_decoys_must_still_be_excluded() {
    let credential = format!("ghp_{}", "A".repeat(40));
    assert!(snapshot::looks_like_credential(credential.as_bytes()).is_some());
    let input = format!("{}{}", "ghp_x\n".repeat(64), credential);
    assert!(
        snapshot::looks_like_credential(input.as_bytes()).is_some(),
        "65th known-format credential was missed"
    );
}

#[test]
fn negative_false_positive_feedback_must_not_create_a_suppression() {
    let items = feedback::parse("F-7: not a false positive; keep this finding");
    assert!(
        !items[0].false_positive(),
        "explicit negative feedback was parsed as suppression approval"
    );
}

#[test]
fn changing_the_flagged_condition_must_invalidate_suppression() {
    let e = Evidence {
        file: "auth.rs".into(),
        category: "security".into(),
        line_start: 1,
        line_end: 2,
        line_hashes: vec![
            artifact::sha256(b"if authenticated(user) {"),
            artifact::sha256(b"grant_access();"),
        ],
        excerpt: String::new(),
        context: None,
    };
    let changed = vec![
        artifact::sha256(b"if true {"),
        artifact::sha256(b"grant_access();"),
    ];
    assert!(
        !feedback::matches(&e, "auth.rs", &changed),
        "changed security condition was still suppressed because one line survived"
    );
}

#[test]
fn an_alias_of_the_whole_home_must_not_be_an_auth_mount() {
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let alias = tmp.path().join("auth-alias");
    let home = std::env::var_os("HOME").unwrap();
    std::os::unix::fs::symlink(home, &alias).unwrap();
    let text = format!(
        "[providers.claude]\nbinary='claude'\n[providers.claude.container]\nimage='example/image:tag'\nbinary='/bin/cli'\nmounts=[{{source='{}',target='/home/hyrax/auth'}}]\n",
        alias.display()
    );
    let config: Config = toml::from_str(&text).unwrap();
    assert!(
        config.validate().is_err(),
        "a symlink to the entire HOME was accepted as a minimal auth mount"
    );
}

#[test]
fn escaped_json_metadata_does_not_hide_a_configured_secret() {
    let secret = "synthetic-secret\"with\\escapes";
    let value = serde_json::json!({"nested":[{"text":format!("prefix {secret} suffix")} ]});
    let redacted = hyrax::redaction::json(&value, &[secret.as_bytes().to_vec()]).unwrap();
    assert_eq!(redacted["nested"][0]["text"], "prefix [REDACTED] suffix");
}

#[test]
fn feedback_negations_and_revocation_negations_are_inert_in_both_languages() {
    for text in [
        "F-7: это не ложное срабатывание",
        "F-7: not a false positive",
        "S-1: do not revoke",
        "S-1: не отменить подавление",
    ] {
        let item = &feedback::parse(text)[0];
        assert!(!item.false_positive() && !item.revoke(), "{text}");
    }
}
