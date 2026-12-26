#![no_main]
use hyrax::{
    domain::ProviderName,
    parser::{JsonlParser, OutputParser, Stream},
};

libfuzzer_sys::fuzz_target!(|input: (u8, u16, &[u8])| {
    let (choice, split, bytes) = input;
    let provider = [
        ProviderName::Claude,
        ProviderName::Codex,
        ProviderName::Grok,
    ][choice as usize % 3];
    let parse = |chunks: &[&[u8]]| {
        let mut parser = JsonlParser::new(provider);
        for chunk in chunks {
            parser.feed(Stream::Stdout, chunk).ok()?;
        }
        Box::new(parser)
            .finish()
            .ok()
            .map(|done| format!("{done:?}"))
    };
    let (head, tail) = bytes.split_at((split as usize).min(bytes.len()));
    assert_eq!(
        parse(&[bytes]),
        parse(&[head, tail]),
        "chunk boundaries must not matter"
    );
});
