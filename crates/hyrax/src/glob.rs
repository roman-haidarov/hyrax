//! Path patterns, matched all at once. The audited repository chooses both the patterns and the
//! file names, so there is no backtracking: every byte of a path costs the same, about one machine
//! word for 64 bytes of patterns.
//!
//! `*` and `?` stay within one component, `**` stands for any number of whole components. A pattern
//! without a slash is compared with the last component. `?` is one byte.

/// A nondeterministic automaton as a set of bits, one for each position in a pattern. The position
/// after the last byte of a component waits for the slash; every component of a path ends with one.
pub struct PathSet {
    words: usize,
    /// For each byte, the positions that it moves one further.
    moves: Vec<u64>,
    /// Positions at a `*` or `**`, which stay there on any byte but a slash.
    stays: Vec<u64>,
    /// Positions at a `**`, which stay there on a slash too.
    deep: Vec<u64>,
    first: Vec<u64>,
    last: Vec<u64>,
    active: Vec<u64>,
}

impl PathSet {
    pub fn new<'a>(patterns: impl IntoIterator<Item = &'a str> + Clone) -> Self {
        let size = |pattern: &str| pattern.len() + 4;
        let bits: usize = patterns.clone().into_iter().map(size).sum();
        let words = bits.div_ceil(64);
        let mut set = Self {
            words,
            moves: vec![0; 256 * words],
            stays: vec![0; words],
            deep: vec![0; words],
            first: vec![0; words],
            last: vec![0; words],
            active: vec![0; words],
        };
        let mut at = 0;
        for pattern in patterns {
            mark(&mut set.first, at);
            if pattern.contains('/') {
                let mut skipping = false;
                for part in components(pattern) {
                    if part != "**" {
                        at = set.component(at, part);
                    } else if !skipping {
                        at = set.any_components(at);
                    }
                    skipping = part == "**";
                }
            } else {
                at = set.any_components(at);
                at = set.component(at, pattern);
            }
            mark(&mut set.last, at);
            at += 1;
        }
        set
    }

    fn any_components(&mut self, at: usize) -> usize {
        mark(&mut self.stays, at);
        mark(&mut self.deep, at);
        self.moved_by(b'/', at);
        at + 1
    }

    fn component(&mut self, mut at: usize, part: &str) -> usize {
        for byte in part.bytes() {
            match byte {
                b'*' => {
                    mark(&mut self.stays, at);
                    continue;
                }
                b'?' => (0..=255)
                    .filter(|b| *b != b'/')
                    .for_each(|b| self.moved_by(b, at)),
                _ => self.moved_by(byte, at),
            }
            at += 1;
        }
        self.moved_by(b'/', at);
        at + 1
    }

    fn moved_by(&mut self, byte: u8, at: usize) {
        let row = usize::from(byte) * self.words;
        mark(&mut self.moves[row..], at);
    }

    /// Whether any of the patterns matches.
    pub fn matches(&mut self, path: &str) -> bool {
        self.active.copy_from_slice(&self.first);
        self.enter();
        for part in components(path) {
            for byte in part.bytes() {
                step(
                    &mut self.active,
                    &self.moves[usize::from(byte) * self.words..],
                    &self.stays,
                );
            }
            step(
                &mut self.active,
                &self.moves[usize::from(b'/') * self.words..],
                &self.deep,
            );
            self.enter();
        }
        self.active
            .iter()
            .zip(&self.last)
            .any(|(active, last)| active & last != 0)
    }

    /// `**` may stand for nothing: at the start of a component, go on behind it as well.
    fn enter(&mut self) {
        let mut carry = 0;
        for (active, deep) in self.active.iter_mut().zip(&self.deep) {
            let skipped = *active & deep;
            *active |= (skipped << 1) + carry;
            carry = skipped >> 63;
        }
    }
}

fn step(active: &mut [u64], moves: &[u64], stays: &[u64]) {
    let mut carry = 0;
    for ((active, moves), stays) in active.iter_mut().zip(moves).zip(stays) {
        let moved = *active & moves;
        *active = ((moved << 1) + carry) | (*active & stays);
        carry = moved >> 63;
    }
}

fn mark(bits: &mut [u64], at: usize) {
    bits[at / 64] |= 1 << (at % 64);
}

fn components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|part| !part.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same rules, one pattern and one component at a time.
    fn plain(pattern: &str, path: &str) -> bool {
        fn within(pattern: &[u8], name: &[u8]) -> bool {
            let mut row = vec![false; name.len() + 1];
            row[0] = true;
            for byte in pattern {
                let above = std::mem::replace(&mut row, vec![false; name.len() + 1]);
                row[0] = *byte == b'*' && above[0];
                for (i, other) in name.iter().enumerate() {
                    row[i + 1] = match byte {
                        b'*' => above[i + 1] || row[i],
                        b'?' => above[i],
                        _ => above[i] && byte == other,
                    };
                }
            }
            row[name.len()]
        }
        fn across(pattern: &[&str], path: &[&str]) -> bool {
            match (pattern.split_first(), path.split_first()) {
                (None, _) => path.is_empty(),
                (Some((&"**", rest)), _) => (0..=path.len()).any(|n| across(rest, &path[n..])),
                (Some((one, rest)), Some((name, path))) => {
                    within(one.as_bytes(), name.as_bytes()) && across(rest, path)
                }
                (Some(_), None) => false,
            }
        }
        let names: Vec<_> = components(path).collect();
        if pattern.contains('/') {
            across(&components(pattern).collect::<Vec<_>>(), &names)
        } else {
            names
                .last()
                .is_some_and(|name| within(pattern.as_bytes(), name.as_bytes()))
        }
    }

    fn matches(pattern: &str, path: &str) -> bool {
        PathSet::new([pattern]).matches(path)
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2_000))]
        #[test]
        fn a_set_matches_like_its_patterns_one_by_one(
            patterns in proptest::collection::vec("([ab?*/é]|\\*\\*/|/\\*\\*){0,9}", 0..12),
            path in "[ab*/é]{0,14}",
        ) {
            let expected = patterns.iter().any(|pattern| plain(pattern, &path));
            let mut set = PathSet::new(patterns.iter().map(String::as_str));
            proptest::prop_assert_eq!(set.matches(&path), expected);
            proptest::prop_assert_eq!(set.matches(&path), expected, "nothing is left of the last path");
        }
    }

    #[test]
    fn globs() {
        assert!(matches(".env*", "config/.env.local"));
        assert!(matches("db/migrate/**", "db/migrate/2024/x.rb"));
        assert!(matches("**/*.pem", "a/b/c.pem"));
        assert!(matches("*.pem", "c.pem"));
        assert!(!matches("db/*.rb", "db/migrate/x.rb"));
        assert!(matches("src/*.rs", "src/main.rs"));
        assert!(!matches("src/?.rs", "src/ab.rs"));
    }

    #[test]
    fn a_star_in_a_file_name_does_not_get_past_a_pattern() {
        assert!(matches("*.pem", "keys/*backup.pem"));
        assert!(matches("**/id_*", "home/id_*rsa"));
        assert!(!matches("*.pem", "keys/*backup.txt"));
    }

    #[test]
    fn a_hostile_repository_cannot_make_matching_slow() {
        let started = std::time::Instant::now();
        let path = "a/".repeat(60) + "b";
        assert!(!matches(&("**/".repeat(170) + "c"), &path));
        assert!(matches(&("**/a/".repeat(60) + "**/b"), &path));
        assert!(!matches(&("**/a/".repeat(61) + "b"), &path));
        // Every pattern almost matches every name, many times over.
        let patterns: Vec<_> = (0..120)
            .map(|i| format!("*{}b{i:03}*", "a".repeat(120)))
            .collect();
        let mut set = PathSet::new(patterns.iter().map(String::as_str));
        let name = "a".repeat(250);
        assert!((0..500).all(|_| !set.matches(&name)));
        assert!(set.matches(&(name + "b007")));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
