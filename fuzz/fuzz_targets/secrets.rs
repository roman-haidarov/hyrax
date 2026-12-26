#![no_main]
use hyrax::{
    redaction::{self, Redactor},
    snapshot::looks_like_credential,
};

// One is the beginning of another, one starts inside another.
const SECRETS: [&[u8]; 4] = [b"hunter2", b"hunter2-long", b"r2-longer", b"\xff\x00key"];

/// The same rule written the obvious way: from left to right, the longest secret wins.
fn obvious(mut rest: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    while let Some(byte) = rest.first() {
        let here = SECRETS.iter().filter(|secret| rest.starts_with(secret));
        let length = here.map(|secret| secret.len()).max();
        match length {
            Some(_) => output.extend(b"[REDACTED]"),
            None => output.push(*byte),
        }
        rest = &rest[length.unwrap_or(1)..];
    }
    output
}

libfuzzer_sys::fuzz_target!(|input: (u16, &[u8])| {
    let (split, bytes) = input;
    looks_like_credential(bytes);
    let patterns = || {
        SECRETS
            .iter()
            .map(|secret| secret.to_vec())
            .collect::<Vec<_>>()
    };
    let (head, tail) = bytes.split_at((split as usize).min(bytes.len()));
    if head.len() > 64 * 1024 || tail.len() > 64 * 1024 {
        return;
    }
    let mut redactor = Redactor::new(patterns()).unwrap();
    let mut output = redactor.feed(head).unwrap();
    output.extend(redactor.feed(tail).unwrap());
    output.extend(redactor.finish());
    let whole = redaction::redact(bytes, patterns()).unwrap();
    assert_eq!(output, whole, "chunk boundaries must not matter");
    assert_eq!(output, obvious(bytes));
    assert!(
        !redaction::contains(&output, &patterns()),
        "a secret survived redaction"
    );
});
