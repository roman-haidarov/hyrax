#![no_main]
use hyrax::glob::PathSet;

/// The same rules written the obvious way, which is exponential: only for short input.
fn obvious(pattern: &str, path: &str) -> bool {
    fn within(pattern: &[u8], name: &[u8]) -> bool {
        match (pattern.split_first(), name.split_first()) {
            (None, _) => name.is_empty(),
            (Some((b'*', rest)), _) => (0..=name.len()).any(|skip| within(rest, &name[skip..])),
            (Some((b'?', rest)), Some((_, name))) => within(rest, name),
            (Some((one, rest)), Some((other, name))) => one == other && within(rest, name),
            (Some(_), None) => false,
        }
    }
    fn across(pattern: &[&str], path: &[&str]) -> bool {
        match (pattern.split_first(), path.split_first()) {
            (None, _) => path.is_empty(),
            (Some((&"**", rest)), _) => (0..=path.len()).any(|skip| across(rest, &path[skip..])),
            (Some((one, rest)), Some((name, path))) => {
                within(one.as_bytes(), name.as_bytes()) && across(rest, path)
            }
            (Some(_), None) => false,
        }
    }
    let segments: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    let names: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    if pattern.contains('/') {
        across(&segments, &names)
    } else {
        names
            .last()
            .is_some_and(|name| within(pattern.as_bytes(), name.as_bytes()))
    }
}

libfuzzer_sys::fuzz_target!(|input: (&str, &str)| {
    let (patterns, path) = input;
    let mut set = PathSet::new(patterns.lines());
    let matched = set.matches(path);
    assert_eq!(matched, set.matches(path), "the last path must not matter");
    let short = |pattern: &str| pattern.matches('*').count() <= 6 && pattern.len() <= 64;
    if path.len() <= 48 && patterns.lines().all(short) {
        let expected = patterns.lines().any(|pattern| obvious(pattern, path));
        assert_eq!(matched, expected);
    }
});
