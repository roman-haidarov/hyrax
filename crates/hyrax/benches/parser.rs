#![forbid(unsafe_code)]
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use hyrax::{
    domain::{CanaryAnswer, ProviderName},
    parser::{JsonlParser, OutputParser, Stream},
    redaction::{self, Redactor},
};
use std::time::Duration;

fn parser(c: &mut Criterion) {
    for (provider, bytes) in [
        (
            ProviderName::Claude,
            include_bytes!("../../../tests/fixtures/claude.synthetic.jsonl").as_slice(),
        ),
        (
            ProviderName::Codex,
            include_bytes!("../../../tests/fixtures/codex.synthetic.jsonl").as_slice(),
        ),
        (
            ProviderName::Grok,
            include_bytes!("../../../tests/fixtures/grok.synthetic.jsonl").as_slice(),
        ),
    ] {
        let mut group = c.benchmark_group(format!("parser_{}_synthetic_v1", provider.as_str()));
        group.throughput(Throughput::Bytes(bytes.len() as u64));
        group.bench_function("bounded_jsonl", |b| {
            b.iter(|| {
                let mut parser = JsonlParser::new(provider);
                parser
                    .feed(Stream::Stdout, std::hint::black_box(bytes))
                    .unwrap();
                assert!(Box::new(parser).finish().unwrap().terminal_success);
            })
        });
        group.finish();
    }
    let mut bytes = vec![b'x'; 64 * 1024];
    let secret = b"PRIVATE-TOKEN-123";
    bytes[123..123 + secret.len()].copy_from_slice(secret);
    let mut group = c.benchmark_group("stream_redaction_synthetic_v1");
    group.throughput(Throughput::Bytes(bytes.len() as u64));
    group.bench_function("bounded_chunk", |b| {
        b.iter(|| {
            let mut redactor = Redactor::new(vec![b"PRIVATE-TOKEN-123".to_vec()]).unwrap();
            let output = redactor.feed(std::hint::black_box(&bytes)).unwrap();
            let tail = redactor.finish();
            assert_eq!(
                output.len() + tail.len(),
                bytes.len() - secret.len() + b"[REDACTED]".len()
            );
        })
    });
    group.finish();
    let patterns: Vec<Vec<u8>> = (0..16)
        .map(|i| format!("PRIVATE-TOKEN-{i:02}-EXAMPLE").into_bytes())
        .collect();
    let rows: Vec<String> = (0..500)
        .map(|i| {
            if i % 5 == 0 {
                format!("line {i}: PRIVATE-TOKEN-{:02}-EXAMPLE", i % 16)
            } else {
                format!("ordinary line {i}")
            }
        })
        .collect();
    let value = serde_json::json!({"rows": rows});
    let mut group = c.benchmark_group("json_redaction_synthetic_v1");
    group.bench_function("shared_automaton", |b| {
        b.iter(|| redaction::json(std::hint::black_box(&value), &patterns).unwrap())
    });
    group.bench_function("per_string_rebuild_comparison", |b| {
        b.iter(|| {
            let mut old = value.clone();
            for row in old["rows"].as_array_mut().unwrap() {
                *row = redaction::text(row.as_str().unwrap(), patterns.clone())
                    .unwrap()
                    .into();
            }
            old
        })
    });
    group.finish();
    let schema = serde_json::to_value(schemars::schema_for!(CanaryAnswer)).unwrap();
    let validator = jsonschema::draft202012::new(&schema).unwrap();
    let answer = serde_json::json!({"status":"done","summary":"synthetic","decisions":[],"requests":[],"canary":"benchmark"});
    c.bench_function("schema_validation_synthetic_v1", |b| {
        b.iter(|| assert!(validator.is_valid(std::hint::black_box(&answer))))
    });
}
criterion_group! {name=benches;config=Criterion::default().sample_size(30).warm_up_time(Duration::from_secs(1)).measurement_time(Duration::from_secs(2));targets=parser}
criterion_main!(benches);
