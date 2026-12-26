//! Counts repeat to within 0.01 % on one machine, so a change of a few percent is a real one.
use gungraun::Dhat;
use gungraun::prelude::*;
use hyrax::{
    domain::ProviderName,
    parser::{JsonlParser, OutputParser, Stream},
    redaction::{self, Redactor},
    snapshot,
};
use std::hint::black_box;

/// Fixed source-like text: the numbers must not move when a file in this repository does.
fn text(bytes: usize) -> Vec<u8> {
    let words = [
        "fn", "let", "state", "token", "sk-", "AK", "{", "}", "=", "self.", "\n",
    ];
    let mut seed = 1_u32;
    let mut out = Vec::with_capacity(bytes + 8);
    while out.len() < bytes {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.extend_from_slice(words[(seed >> 24) as usize % words.len()].as_bytes());
        out.push(b' ');
    }
    out.truncate(bytes);
    out
}

/// One line full of key block markers: the scan must stay linear in it.
fn hostile(bytes: usize) -> Vec<u8> {
    b"-----BEGIN ".iter().copied().cycle().take(bytes).collect()
}

fn patterns() -> Vec<Vec<u8>> {
    (0..16)
        .map(|i| format!("PRIVATE-TOKEN-{i:02}-EXAMPLE").into_bytes())
        .collect()
}

fn json_rows() -> serde_json::Value {
    let row = |i| match i % 5 {
        0 => format!("line {i}: PRIVATE-TOKEN-{:02}-EXAMPLE", i % 16),
        _ => format!("ordinary line {i}"),
    };
    serde_json::json!({"rows": (0..200).map(row).collect::<Vec<_>>()})
}

#[library_benchmark]
#[bench::source_64k(text(64 * 1024))]
#[bench::repeated_markers_64k(hostile(64 * 1024))]
fn credential_scan(data: Vec<u8>) -> Option<&'static str> {
    snapshot::looks_like_credential(black_box(&data))
}

#[library_benchmark]
#[bench::claude(ProviderName::Claude, include_bytes!("../../../tests/fixtures/claude.synthetic.jsonl"))]
#[bench::codex(ProviderName::Codex, include_bytes!("../../../tests/fixtures/codex.synthetic.jsonl"))]
#[bench::grok(ProviderName::Grok, include_bytes!("../../../tests/fixtures/grok.synthetic.jsonl"))]
fn parse_stream(provider: ProviderName, bytes: &[u8]) -> bool {
    let mut parser = JsonlParser::new(provider);
    parser.feed(Stream::Stdout, black_box(bytes)).unwrap();
    Box::new(parser).finish().unwrap().terminal_success
}

#[library_benchmark]
#[bench::source_64k(text(64 * 1024), patterns())]
fn redact_stream(data: Vec<u8>, secrets: Vec<Vec<u8>>) -> usize {
    let mut redactor = Redactor::new(secrets).unwrap();
    let output = redactor.feed(black_box(&data)).unwrap();
    output.len() + redactor.finish().len()
}

#[library_benchmark]
#[bench::rows_200(json_rows(), patterns())]
fn redact_json(value: serde_json::Value, secrets: Vec<Vec<u8>>) -> serde_json::Value {
    redaction::json(black_box(&value), &secrets).unwrap()
}

type Snapshot = (Vec<String>, Vec<String>);

fn ordinary_tree() -> Snapshot {
    let exclude = (0..20).map(|i| format!("services/team{i}/**/generated/**"));
    let paths = (0..200).map(|i| format!("services/team{}/src/api/v{i}/handler_{i}.rs", i % 9));
    (exclude.collect(), paths.collect())
}

// A repository chooses its own `snapshot.exclude` and file names. These almost match, everywhere.
fn hostile_tree() -> Snapshot {
    let exclude = (0..120).map(|i| format!("*{}b{i:03}*", "a".repeat(120)));
    let paths = (0..10).map(|i| format!("{}{i}", "a".repeat(240)));
    (exclude.collect(), paths.collect())
}

#[library_benchmark]
#[bench::ordinary(ordinary_tree())]
#[bench::hostile(hostile_tree())]
fn secret_paths((exclude, paths): Snapshot) -> usize {
    let mut secret = snapshot::secret_paths(black_box(&exclude));
    paths.iter().filter(|path| secret.matches(path)).count()
}

library_benchmark_group!(
    name = hot_paths;
    config = LibraryBenchmarkConfig::default().tool(Dhat::default());
    benchmarks = credential_scan, parse_stream, redact_stream, redact_json, secret_paths
);

main!(library_benchmark_groups = hot_paths);
