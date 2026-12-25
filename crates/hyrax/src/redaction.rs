#![forbid(unsafe_code)]

use crate::{Error, Result};

pub fn redact(bytes: &[u8], patterns: Vec<Vec<u8>>) -> Result<Vec<u8>> {
    let mut redactor = Redactor::new(patterns)?;
    let mut out = Vec::with_capacity(bytes.len());
    for chunk in bytes.chunks(64 * 1024) {
        out.extend(redactor.feed(chunk)?);
    }
    out.extend(redactor.finish());
    Ok(out)
}

pub fn text(value: &str, patterns: Vec<Vec<u8>>) -> Result<String> {
    Ok(String::from_utf8_lossy(&redact(value.as_bytes(), patterns)?).into_owned())
}

pub fn contains(bytes: &[u8], patterns: &[Vec<u8>]) -> bool {
    patterns
        .iter()
        .any(|p| !p.is_empty() && bytes.windows(p.len()).any(|w| w == p))
}

pub fn json(value: &impl serde::Serialize, patterns: &[Vec<u8>]) -> Result<serde_json::Value> {
    fn walk(v: &mut serde_json::Value, finder: &aho_corasick::AhoCorasick) -> Result<()> {
        match v {
            serde_json::Value::String(s) => {
                let mut out = Vec::with_capacity(s.len());
                let mut offset = 0;
                for matched in finder.find_iter(s.as_bytes()) {
                    out.extend_from_slice(&s.as_bytes()[offset..matched.start()]);
                    out.extend_from_slice(b"[REDACTED]");
                    offset = matched.end();
                }
                out.extend_from_slice(&s.as_bytes()[offset..]);
                *s = String::from_utf8_lossy(&out).into_owned();
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(item, finder)?;
                }
            }
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    if finder.is_match(key.as_bytes()) {
                        return Err(Error::Usage("configured secret in a metadata key".into()));
                    }
                    walk(value, finder)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut v = serde_json::to_value(value)?;
    let finder = Redactor::new(patterns.to_vec())?;
    walk(&mut v, &finder.finder)?;
    Ok(v)
}

pub struct Redactor {
    finder: aho_corasick::AhoCorasick,
    pending: Vec<u8>,
    longest: usize,
}

impl Redactor {
    pub fn new(mut patterns: Vec<Vec<u8>>) -> Result<Self> {
        if patterns.len() > 128 || patterns.iter().any(|p| p.len() < 4 || p.len() > 1536) {
            return Err(Error::Policy("redaction pattern bounds exceeded".into()));
        }
        patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
        patterns.dedup();
        let longest = patterns.iter().map(Vec::len).max().unwrap_or(1);
        let finder = aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build(&patterns)
            .map_err(|e| Error::Policy(format!("redaction automaton: {e}")))?;
        Ok(Self {
            finder,
            pending: Vec::with_capacity(longest + 64 * 1024),
            longest,
        })
    }
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes.len() > 64 * 1024 {
            return Err(Error::Policy("redaction chunk exceeds 64 KiB".into()));
        }
        self.pending.extend_from_slice(bytes);
        Ok(self.drain(false))
    }
    pub fn finish(mut self) -> Vec<u8> {
        self.drain(true)
    }
    fn drain(&mut self, final_chunk: bool) -> Vec<u8> {
        let len = self.pending.len();
        let start_limit = if final_chunk {
            len
        } else {
            len.saturating_sub(self.longest.saturating_sub(1))
        };
        let mut output = Vec::with_capacity(len);
        let mut offset = 0;
        for mat in self.finder.find_iter(&self.pending) {
            if mat.start() >= start_limit {
                break;
            }
            output.extend_from_slice(&self.pending[offset..mat.start()]);
            output.extend_from_slice(b"[REDACTED]");
            offset = mat.end();
        }
        let commit = if final_chunk {
            len
        } else {
            start_limit.max(offset)
        };
        if offset < commit {
            output.extend_from_slice(&self.pending[offset..commit]);
            offset = commit;
        }
        self.pending.drain(..offset);
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    #[test]
    fn longest_overlap_is_redacted() {
        let mut r = Redactor::new(vec![b"secret".to_vec(), b"secret-long".to_vec()]).unwrap();
        let mut out = r.feed(b"secret-long secret").unwrap();
        out.extend(r.finish());
        assert_eq!(out, b"[REDACTED] [REDACTED]");
    }
    #[test]
    fn contains_reports_only_configured_secrets() {
        let patterns = vec![b"PRIVATE-TOKEN-123".to_vec(), Vec::new()];
        assert!(contains(b"key=PRIVATE-TOKEN-123;", &patterns));
        assert!(!contains(b"key=PRIVATE-TOKEN-12;", &patterns));
        assert!(!contains(b"anything", &[]));
    }
    #[test]
    fn json_reuses_the_same_match_policy_for_every_string() {
        let value = serde_json::json!({"items": ["secret-long", "secret", "safe"]});
        let patterns = vec![b"secret".to_vec(), b"secret-long".to_vec()];
        assert_eq!(
            json(&value, &patterns).unwrap(),
            serde_json::json!({"items": ["[REDACTED]", "[REDACTED]", "safe"]})
        );
    }
    proptest! {
        #[test]
        fn chunking_never_exposes_a_configured_secret(split in 0usize..40) {
            let input=b"prefix PRIVATE-TOKEN-123 suffix";
            let split=split.min(input.len());
            let mut r=Redactor::new(vec![b"PRIVATE-TOKEN-123".to_vec()]).unwrap();
            let mut output=r.feed(&input[..split]).unwrap();
            output.extend(r.feed(&input[split..]).unwrap()); output.extend(r.finish());
            prop_assert_eq!(output,b"prefix [REDACTED] suffix");
        }
    }
}
