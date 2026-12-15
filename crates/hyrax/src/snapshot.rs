#![forbid(unsafe_code)]

use crate::{Error, Result, artifact, config::glob_match, git};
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

pub fn is_secret_path(path: &str, extra: &[String]) -> bool {
    BUILTIN_SECRET_GLOBS.iter().any(|g| glob_match(g, path))
        || extra.iter().any(|g| glob_match(g, path))
}

pub fn looks_like_credential(data: &[u8]) -> Option<&'static str> {
    fn find<'a>(h: &'a [u8], n: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
        h.windows(n.len())
            .enumerate()
            .filter(move |(_, w)| *w == n)
            .map(|(i, _)| i)
    }
    fn run_len(h: &[u8], from: usize, ok: impl Fn(u8) -> bool) -> usize {
        h[from.min(h.len())..]
            .iter()
            .take_while(|b| ok(**b))
            .count()
    }
    let token = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    if data.len() > 64 * 1024 * 1024 {
        return Some("credential scan size limit exceeded");
    }
    for at in find(data, b"-----BEGIN ") {
        let line_end = data[at..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(data.len(), |p| at + p);
        if find(&data[at..line_end], b"PRIVATE KEY-----")
            .next()
            .is_some()
        {
            return Some("private key block");
        }
    }
    for at in find(data, b"AKIA") {
        if run_len(data, at + 4, |b| {
            b.is_ascii_uppercase() || b.is_ascii_digit()
        }) >= 16
        {
            return Some("AWS access key ID");
        }
    }
    for (prefix, min, what) in [
        (&b"ghp_"[..], 30, "GitHub token"),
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
    ] {
        for at in find(data, prefix) {
            if run_len(data, at + prefix.len(), token) >= min {
                return Some(what);
            }
        }
    }
    None
}

pub fn materialize(repo: &Path, commit: &str, dest: &Path, limits: &Limits) -> Result<Manifest> {
    if std::fs::symlink_metadata(dest).is_ok() {
        return Err(Error::Policy("snapshot destination already exists".into()));
    }
    artifact::private_dir(dest)?;
    let tree = git::ls_tree(repo, commit)?;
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
        .or_else(|| is_secret_path(&path, &limits.exclude).then(|| "secret path policy".into()))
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
    git::cat_blobs(repo, &oids, |i, data| {
        let (path, _, mode) = &wanted[i];
        if crate::redaction::contains(&data, &limits.secrets) {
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
        file.sync_all()?;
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
        std::fs::File::open(dir)?.sync_all()?;
    }
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o555))?;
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
    fn canary_snapshot_is_exact_and_does_not_contain_git() {
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = tmp.path().join("snapshot");
        let manifest = synthetic(&path, "TEST-CANARY").unwrap();
        assert!(verify_synthetic(&path, &manifest).unwrap());
        assert!(!path.join(".git").exists());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
