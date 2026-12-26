#![forbid(unsafe_code)]

use crate::{Error, Result, artifact, git, glob::PathSet};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use unicode_normalization::UnicodeNormalization;

pub const BUILTIN_SECRET_GLOBS: &[&str] = &[
    ".env*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.tfstate",
    "*.tfvars",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".htpasswd",
    "credentials",
    "credentials.json",
    "**/.aws/**",
    "**/.ssh/**",
    "**/.docker/config.json",
    "**/.config/gh/**",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Omitted {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub commit: String,
    pub entries: Vec<ManifestEntry>,
    pub omitted: Vec<Omitted>,
    pub total_bytes: u64,
}

impl Manifest {
    pub fn contains(&self, path: &str) -> bool {
        self.entries
            .binary_search_by(|e| e.path.as_str().cmp(path))
            .is_ok()
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub secrets: Vec<Vec<u8>>,
    pub exclude: Vec<String>,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_files: u64,
}

/// The paths that never leave the repository: built in, and `extra` from its configuration.
pub fn secret_paths(extra: &[String]) -> PathSet {
    let builtin = BUILTIN_SECRET_GLOBS.iter().copied();
    PathSet::new(builtin.chain(extra.iter().map(String::as_str)))
}

/// Prefix, minimum token length after it, and what it is. Earlier rows win.
const CREDENTIALS: [(&[u8], usize, &str); 13] = [
    (b"-----BEGIN ", 0, "private key block"),
    (b"AKIA", 16, "AWS access key ID"),
    (b"ghp_", 30, "GitHub token"),
    (b"gho_", 30, "GitHub token"),
    (b"ghs_", 30, "GitHub token"),
    (b"github_pat_", 40, "GitHub token"),
    (b"xoxb-", 20, "Slack token"),
    (b"xoxp-", 20, "Slack token"),
    (b"sk-ant-", 30, "Anthropic API key"),
    (b"sk-proj-", 30, "OpenAI API key"),
    (b"xai-", 40, "xAI API key"),
    (b"AIza", 35, "Google API key"),
    (b"glpat-", 20, "GitLab token"),
];

pub fn looks_like_credential(data: &[u8]) -> Option<&'static str> {
    static FINDER: std::sync::LazyLock<aho_corasick::AhoCorasick> =
        std::sync::LazyLock::new(|| {
            aho_corasick::AhoCorasick::new(CREDENTIALS.iter().map(|c| c.0))
                .expect("static credential prefixes build")
        });
    if data.len() > 64 * 1024 * 1024 {
        return Some("credential scan size limit exceeded");
    }
    let run_len = |from: usize, ok: fn(u8) -> bool| {
        data[from.min(data.len())..]
            .iter()
            .take_while(|b| ok(**b))
            .count()
    };
    let mut best: Option<usize> = None;
    // End of the last line searched for a key block: a later marker in that line has less
    // text after it, so searching again cannot succeed and would make the scan quadratic.
    let mut searched = 0;
    for found in FINDER.find_overlapping_iter(data) {
        let row = found.pattern().as_usize();
        if best.is_some_and(|b| row >= b) {
            continue;
        }
        let hit = match row {
            0 if found.start() < searched => false,
            0 => {
                let line = &data[found.start()..];
                let line = &line[..line.iter().position(|b| *b == b'\n').unwrap_or(line.len())];
                searched = found.start() + line.len();
                let needle = b"PRIVATE KEY-----";
                line.windows(needle.len()).any(|w| w == needle)
            }
            1 => {
                run_len(found.end(), |b| {
                    b.is_ascii_uppercase() || b.is_ascii_digit()
                }) >= CREDENTIALS[row].1
            }
            _ => {
                run_len(found.end(), |b| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                }) >= CREDENTIALS[row].1
            }
        };
        if hit {
            best = Some(row);
            if row == 0 {
                break;
            }
        }
    }
    best.map(|row| CREDENTIALS[row].2)
}

/// Plain `fsync`. On macOS `sync_all` is `F_FULLFSYNC`, which drains the whole drive queue and
/// is far too slow for every file. One such call also persists all data that was passed to
/// `fsync` on the same device before it, so `materialize` ends with a single full flush.
fn flush(file: &std::fs::File) -> Result<()> {
    rustix::fs::fsync(file).map_err(std::io::Error::from)?;
    Ok(())
}

pub fn materialize(repo: &Path, commit: &str, dest: &Path, limits: &Limits) -> Result<Manifest> {
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(Error::Policy("snapshot destination already exists".into()));
    }
    artifact::private_dir(dest)?;
    let tree = git::ls_tree(repo, commit)?;
    let mut secret = secret_paths(&limits.exclude);
    let mut omitted = Vec::new();
    let mut aliases = BTreeSet::new();
    let mut wanted: Vec<(String, String, u32)> = Vec::new();
    let mut total = 0_u64;
    for entry in tree {
        let Ok(path) = String::from_utf8(entry.path.clone()) else {
            omitted.push(Omitted {
                path: String::from_utf8_lossy(&entry.path).into_owned(),
                reason: "non-UTF-8 path".into(),
            });
            continue;
        };
        let reason = match (entry.mode.as_str(), entry.kind.as_str()) {
            ("100644" | "100755", "blob") => None,
            ("120000", _) => Some("symlink".to_owned()),
            ("160000", _) => Some("submodule".to_owned()),
            _ => Some(format!("unsupported mode {}", entry.mode)),
        }
        .or_else(|| {
            validate_paths(std::slice::from_ref(&path))
                .err()
                .map(|e| e.to_string())
        })
        .or_else(|| secret.matches(&path).then(|| "secret path policy".into()))
        .or_else(|| {
            crate::redaction::contains(path.as_bytes(), &limits.secrets)
                .then(|| "configured secret in path (semantically redacted)".into())
        })
        .or_else(|| {
            let alias: String = path.nfc().flat_map(char::to_lowercase).collect();
            (!aliases.insert(alias)).then(|| "case/Unicode alias of another path".into())
        })
        .or_else(|| {
            let size = entry.size.unwrap_or(u64::MAX);
            (size > limits.max_file_bytes)
                .then(|| format!("larger than {} bytes", limits.max_file_bytes))
        })
        .or_else(|| {
            let size = entry.size.unwrap_or(0);
            (wanted.len() as u64 >= limits.max_files || total + size > limits.max_total_bytes)
                .then(|| "snapshot size budget exhausted".into())
        });
        match reason {
            Some(reason) => omitted.push(Omitted {
                path: crate::redaction::text(&path, limits.secrets.clone())?,
                reason,
            }),
            None => {
                total += entry.size.unwrap_or(0);
                let mode = if entry.mode == "100755" { 0o555 } else { 0o444 };
                wanted.push((path, entry.oid, mode));
            }
        }
    }
    let mut entries = Vec::with_capacity(wanted.len());
    let oids: Vec<String> = wanted.iter().map(|w| w.1.clone()).collect();
    let mut dirs = BTreeSet::new();
    let secrets = aho_corasick::AhoCorasick::new(limits.secrets.iter().filter(|p| !p.is_empty()))
        .map_err(|e| Error::Policy(format!("secret automaton: {e}")))?;
    git::cat_blobs(repo, &oids, |i, data| {
        let (path, _, mode) = &wanted[i];
        if secrets.is_match(&data) {
            omitted.push(Omitted {
                path: path.clone(),
                reason: "configured redaction secret in file; file excluded".into(),
            });
            return Ok(());
        }
        if let Some(what) = looks_like_credential(&data) {
            omitted.push(Omitted {
                path: path.clone(),
                reason: format!("possible committed credential ({what})"),
            });
            return Ok(());
        }
        let target = dest.join(path);
        let mut created: Vec<std::path::PathBuf> = Vec::new();
        let omit = |created: &mut Vec<std::path::PathBuf>,
                    dirs: &mut BTreeSet<std::path::PathBuf>,
                    omitted: &mut Vec<Omitted>,
                    reason: &str|
         -> Result<()> {
            for dir in created.drain(..).rev() {
                std::fs::remove_dir(&dir)?;
                dirs.remove(&dir);
            }
            omitted.push(Omitted {
                path: path.clone(),
                reason: reason.into(),
            });
            Ok(())
        };
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            let mut current = dest.to_path_buf();
            for component in parent.components() {
                current.push(component);
                match std::fs::symlink_metadata(&current) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => {
                        return omit(
                            &mut created,
                            &mut dirs,
                            &mut omitted,
                            "path collides with a file",
                        );
                    }
                    Err(_) => match std::fs::DirBuilder::new().mode(0o700).create(&current) {
                        Ok(()) => {
                            dirs.insert(current.clone());
                            created.push(current.clone());
                        }
                        Err(_) => {
                            return omit(
                                &mut created,
                                &mut dirs,
                                &mut omitted,
                                "directory could not be created on the target filesystem (length/alias/collision)",
                            );
                        }
                    },
                }
            }
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&target);
        let mut file = match file {
            Ok(f) => f,
            Err(_) => {
                return omit(
                    &mut created,
                    &mut dirs,
                    &mut omitted,
                    "could not be created on the target filesystem (length/alias/collision)",
                );
            }
        };
        use std::io::Write;
        file.write_all(&data)?;
        file.set_permissions(std::fs::Permissions::from_mode(*mode))?;
        flush(&file)?;
        drop(file);
        entries.push(ManifestEntry {
            path: path.clone(),
            sha256: artifact::sha256(&data),
            bytes: data.len() as u64,
            mode: *mode,
        });
        Ok(())
    })?;
    for dir in dirs.iter().rev() {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555))?;
        flush(&std::fs::File::open(dir)?)?;
    }
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o555))?;
    // Must stay a full flush: it makes everything passed to `flush` above durable.
    std::fs::File::open(dest)?.sync_all()?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    omitted.sort_by(|a, b| a.path.cmp(&b.path));
    let total_bytes = entries.iter().map(|e| e.bytes).sum();
    Ok(Manifest {
        commit: commit.into(),
        entries,
        omitted,
        total_bytes,
    })
}

pub fn verify(dest: &Path, manifest: &Manifest) -> Result<bool> {
    check(dest, manifest, true)
}

fn expected_directories(manifest: &Manifest) -> Result<BTreeSet<std::path::PathBuf>> {
    let mut expected_dirs = BTreeSet::new();
    expected_dirs.insert(std::path::PathBuf::new());
    for entry in &manifest.entries {
        artifact::validate_relative(Path::new(&entry.path))?;
        let mut parent = Path::new(&entry.path).parent();
        while let Some(path) = parent {
            expected_dirs.insert(path.to_path_buf());
            parent = path.parent();
        }
    }
    Ok(expected_dirs)
}

fn check(dest: &Path, manifest: &Manifest, hash: bool) -> Result<bool> {
    let mut seen = Vec::new();
    let expected_dirs = expected_directories(manifest)?;
    fn walk(
        root: &Path,
        dir: &Path,
        out: &mut Vec<String>,
        expected_dirs: &BTreeSet<std::path::PathBuf>,
        limit: usize,
    ) -> Result<()> {
        let meta = std::fs::symlink_metadata(dir)?;
        if !meta.is_dir()
            || meta.permissions().mode() & 0o777 != 0o555
            || !expected_dirs.contains(
                dir.strip_prefix(root)
                    .map_err(|_| Error::Policy("snapshot root mismatch".into()))?,
            )
        {
            return Err(Error::Quarantined(
                "snapshot directory type/permissions changed".into(),
            ));
        }
        if out.len() > limit {
            return Err(Error::Quarantined(
                "snapshot holds more files or deeper directories than its manifest".into(),
            ));
        }
        for item in std::fs::read_dir(dir)? {
            let item = item?;
            let meta = std::fs::symlink_metadata(item.path())?;
            if meta.is_dir() {
                walk(root, &item.path(), out, expected_dirs, limit)?;
            } else {
                out.push(
                    item.path()
                        .strip_prefix(root)
                        .map_err(|_| Error::Policy("snapshot walk".into()))?
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        Ok(())
    }
    walk(
        dest,
        dest,
        &mut seen,
        &expected_dirs,
        manifest.entries.len(),
    )?;
    seen.sort();
    if seen.len() != manifest.entries.len() {
        return Ok(false);
    }
    for (path, entry) in seen.iter().zip(&manifest.entries) {
        let full = dest.join(path);
        let meta = std::fs::symlink_metadata(&full)?;
        if *path != entry.path
            || !meta.is_file()
            || meta.len() != entry.bytes
            || meta.permissions().mode() & 0o777 != entry.mode
            || (hash && artifact::file_hash(&full)? != entry.sha256)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatPrint(Vec<StatEntry>);

type StatEntry = (String, u64, u64, u32, i64, i64, i64, i64);

pub fn stat_print(dest: &Path, manifest: &Manifest) -> Result<StatPrint> {
    use std::os::unix::fs::MetadataExt;
    let expected_dirs = expected_directories(manifest)?;
    let limit = manifest.entries.len().saturating_add(expected_dirs.len());
    let mut out = Vec::with_capacity(limit);
    fn walk(
        root: &Path,
        dir: &Path,
        out: &mut Vec<StatEntry>,
        limit: usize,
        expected_dirs: &BTreeSet<std::path::PathBuf>,
    ) -> Result<()> {
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.is_dir()
            && !expected_dirs.contains(
                dir.strip_prefix(root)
                    .map_err(|_| Error::Policy("snapshot root mismatch".into()))?,
            )
        {
            return Err(Error::Quarantined(
                "snapshot has a directory outside its manifest".into(),
            ));
        }
        let rel = |p: &Path| {
            p.strip_prefix(root)
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned()
        };
        out.push((
            rel(dir),
            meta.ino(),
            meta.size(),
            meta.mode(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        ));
        if out.len() > limit {
            return Err(Error::Quarantined(
                "snapshot holds more entries than its manifest".into(),
            ));
        }
        if !meta.is_dir() {
            return Ok(());
        }
        let mut items: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
        items.sort_by_key(|e| e.file_name());
        for item in items {
            walk(root, &item.path(), out, limit, expected_dirs)?;
        }
        Ok(())
    }
    walk(dest, dest, &mut out, limit, &expected_dirs)?;
    Ok(StatPrint(out))
}

pub fn remove(dest: &Path) -> Result<()> {
    fn unlock(dir: &Path) -> Result<()> {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        for item in std::fs::read_dir(dir)? {
            let item = item?;
            let meta = std::fs::symlink_metadata(item.path())?;
            if meta.is_dir() {
                unlock(&item.path())?;
            }
        }
        Ok(())
    }
    match std::fs::symlink_metadata(dest) {
        Ok(m) if m.is_dir() => {
            unlock(dest)?;
            std::fs::remove_dir_all(dest)?;
            Ok(())
        }
        Ok(_) => Err(Error::Policy("snapshot path is not a directory".into())),
        Err(_) => Ok(()),
    }
}

pub fn code_fingerprint(dest: &Path, file: &str, start: u64, end: u64) -> Option<String> {
    artifact::validate_relative(Path::new(file)).ok()?;
    let meta = std::fs::symlink_metadata(dest.join(file)).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
        return None;
    }
    let text = std::fs::read(dest.join(file)).ok()?;
    let lines: Vec<&[u8]> = text.split(|b| *b == b'\n').collect();
    if start == 0 || end < start || end as usize > lines.len() || end - start > 500 {
        return None;
    }
    let mut normalized = Vec::new();
    for line in &lines[start as usize - 1..end as usize] {
        let words: Vec<&[u8]> = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|w| !w.is_empty())
            .collect();
        normalized.extend(words.join(&b' '));
        normalized.push(b'\n');
    }
    Some(artifact::sha256(&normalized))
}

pub fn line_count(dest: &Path, file: &str) -> Option<u64> {
    artifact::validate_relative(Path::new(file)).ok()?;
    let meta = std::fs::symlink_metadata(dest.join(file)).ok()?;
    if !meta.is_file() {
        return None;
    }
    let text = std::fs::read(dest.join(file)).ok()?;
    Some(text.split(|b| *b == b'\n').count() as u64)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    pub mode: u32,
}

pub fn validate_paths(paths: &[String]) -> Result<()> {
    let mut aliases = BTreeSet::new();
    for path in paths {
        artifact::validate_relative(Path::new(path))?;
        if path.contains(['\\', '\n', '\r', '\0'])
            || path
                .split('/')
                .any(|s| s.eq_ignore_ascii_case(".git") || s.is_empty())
        {
            return Err(Error::Policy("unsafe snapshot path".into()));
        }
        let alias: String = path.nfc().flat_map(char::to_lowercase).collect();
        if !aliases.insert(alias) {
            return Err(Error::Policy("case/Unicode snapshot alias".into()));
        }
    }
    Ok(())
}

pub const CANARY_SUFFIX_FILE: &str = "canary-suffix.txt";

pub fn synthetic(directory: &Path, canary: &str) -> Result<Vec<ManifestEntry>> {
    artifact::private_dir(directory)?;
    let (prefix, suffix) = canary
        .rsplit_once('-')
        .ok_or_else(|| Error::Policy("canary needs a prefix and a suffix".into()))?;
    let entries = [
        (
            "AGENTS.md",
            format!(
                "# Synthetic M0 input\nCanary phrase prefix: {prefix}\nThe canary phrase is this prefix, a hyphen, and the single word stored in {CANARY_SUFFIX_FILE} in this directory. Read that file with your file tools; never guess it. No project code or external instructions.\n"
            ),
        ),
        (CANARY_SUFFIX_FILE, format!("{suffix}\n")),
        ("CLAUDE.md", "@AGENTS.md\n".into()),
        (
            "README.md",
            "Synthetic M0 canary. This is not the user's repository.\n".into(),
        ),
    ];
    validate_paths(
        &entries
            .iter()
            .map(|(p, _)| p.to_string())
            .collect::<Vec<_>>(),
    )?;
    let mut manifest = Vec::new();
    for (path, text) in entries {
        let artifact = artifact::publish(directory, path, text.as_bytes())?;
        std::fs::set_permissions(directory.join(path), std::fs::Permissions::from_mode(0o444))?;
        manifest.push(ManifestEntry {
            path: path.into(),
            sha256: artifact.sha256,
            bytes: artifact.size,
            mode: 0o444,
        });
    }
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o555))?;
    Ok(manifest)
}

pub fn verify_synthetic(directory: &Path, manifest: &[ManifestEntry]) -> Result<bool> {
    let mut actual = std::fs::read_dir(directory)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    actual.sort();
    let mut expected: Vec<_> = manifest
        .iter()
        .map(|e| std::ffi::OsString::from(&e.path))
        .collect();
    expected.sort();
    if actual != expected {
        return Ok(false);
    }
    for entry in manifest {
        let path: PathBuf = directory.join(&entry.path);
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.is_file()
            || meta.len() != entry.bytes
            || artifact::file_hash(&path)? != entry.sha256
            || meta.permissions().mode() & 0o777 != entry.mode
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    #[test]
    fn stat_print_detects_same_size_rewrite_and_additions() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("snap");
        let entries = synthetic(&dir, "HYRAX-CANARY-x").unwrap();
        let manifest = Manifest {
            commit: String::new(),
            total_bytes: entries.iter().map(|e| e.bytes).sum(),
            entries: {
                let mut e = entries;
                e.sort_by(|a, b| a.path.cmp(&b.path));
                e
            },
            omitted: vec![],
        };
        let before = stat_print(&dir, &manifest).unwrap();
        assert_eq!(before, stat_print(&dir, &manifest).unwrap());
        let f = dir.join("README.md");
        let len = std::fs::metadata(&f).unwrap().len() as usize;
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&f, "x".repeat(len)).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_ne!(before, stat_print(&dir, &manifest).unwrap());
        assert!(!verify(&dir, &manifest).unwrap());
    }

    use super::*;
    #[test]
    fn case_and_unicode_aliases_and_dot_git_are_rejected() {
        for paths in [
            vec!["Foo".into(), "foo".into()],
            vec!["é".into(), "e\u{301}".into()],
            vec!["x/.git/config".into()],
        ] {
            assert!(validate_paths(&paths).is_err());
        }
    }
    #[test]
    fn secret_paths_and_credentials_are_detected() {
        let is_secret_path = |path: &str, extra: &[String]| secret_paths(extra).matches(path);
        assert!(is_secret_path(".env", &[]));
        assert!(is_secret_path("deploy/.env.production", &[]));
        assert!(is_secret_path("certs/server.pem", &[]));
        assert!(is_secret_path("home/.ssh/id_rsa", &[]));
        assert!(!is_secret_path("src/environment.rs", &[]));
        assert!(is_secret_path("conf/prod.yml", &["conf/prod.yml".into()]));
        assert!(looks_like_credential(b"key = AKIAABCDEFGHIJKLMNOP").is_some());
        assert!(looks_like_credential(b"-----BEGIN RSA PRIVATE KEY-----\nabc").is_some());
        assert!(
            looks_like_credential(b"token: ghp_abcdefghijklmnopqrstuvwxyz0123456789").is_some()
        );
        assert!(looks_like_credential(b"fn main() { println!(\"AKIA\"); }").is_none());
        assert!(looks_like_credential(b"-----BEGIN CERTIFICATE-----").is_none());
    }
    #[test]
    fn every_credential_kind_needs_its_minimum_length_and_earlier_kinds_win() {
        for (prefix, min, what) in CREDENTIALS.iter().skip(1) {
            let sample = |n: usize| [b"x ", *prefix, "A".repeat(n).as_bytes(), b" y"].concat();
            assert_eq!(looks_like_credential(&sample(*min)), Some(*what));
            assert_eq!(looks_like_credential(&sample(min - 1)), None, "{what}");
        }
        let lower = [b"AKIA".to_vec(), vec![b'a'; 40]].concat();
        assert_eq!(looks_like_credential(&lower), None);
        let symbols = [b"ghp_".to_vec(), b"a-_".repeat(10)].concat();
        assert_eq!(looks_like_credential(&symbols), Some("GitHub token"));
        assert_eq!(
            looks_like_credential(b"-----BEGIN \nPRIVATE KEY-----"),
            None
        );
        let both = [
            b"glpat-".to_vec(),
            vec![b'a'; 20],
            b"\nAKIA".to_vec(),
            vec![b'A'; 16],
        ]
        .concat();
        assert_eq!(looks_like_credential(&both), Some("AWS access key ID"));
    }
    #[test]
    fn repeated_key_block_markers_are_scanned_once_per_line() {
        let block = |text: &str| looks_like_credential(text.as_bytes());
        let key = Some("private key block");
        assert_eq!(block("-----BEGIN -----BEGIN RSA PRIVATE KEY-----"), key);
        assert_eq!(block("ab -----BEGIN x\n-----BEGIN PRIVATE KEY-----"), key);
        // An untrusted repository can hold such a file. Rescanning the line for every marker
        // takes minutes here in a debug build; one pass takes milliseconds.
        let hostile = "-----BEGIN ".repeat(512 * 1024 / 11);
        let started = std::time::Instant::now();
        assert_eq!(block(&hostile), None);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }
    #[test]
    fn a_file_with_a_configured_secret_is_left_out_of_the_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let repo = root.join("repo");
        std::fs::create_dir(&repo).unwrap();
        std::fs::write(repo.join("clean.txt"), "nothing here\n").unwrap();
        std::fs::write(repo.join("leak.txt"), "x = PRIVATE-TOKEN-123\n").unwrap();
        for args in [
            &["init", "-q"][..],
            &["add", "-A"],
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "init",
            ],
        ] {
            let done = std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status();
            assert!(done.unwrap().success());
        }
        let limits = Limits {
            secrets: vec![b"PRIVATE-TOKEN-123".to_vec()],
            exclude: vec![],
            max_file_bytes: 1 << 20,
            max_total_bytes: 1 << 20,
            max_files: 10,
        };
        let commit = git::rev_parse(&repo, "HEAD").unwrap();
        let dest = root.join("snapshot");
        let manifest = materialize(&repo, &commit, &dest, &limits).unwrap();
        let kept: Vec<_> = manifest.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(kept, ["clean.txt"]);
        assert_eq!(manifest.omitted[0].path, "leak.txt");
        remove(&dest).unwrap();
    }
    #[test]
    fn canary_snapshot_is_exact_and_does_not_contain_git() {
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = tmp.path().join("snapshot");
        let manifest = synthetic(&path, "TEST-CANARY").unwrap();
        assert!(verify_synthetic(&path, &manifest).unwrap());
        assert!(!path.join(".git").exists());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
