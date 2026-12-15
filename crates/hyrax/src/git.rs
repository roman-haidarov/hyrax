#![forbid(unsafe_code)]

use crate::{Error, Result};
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const OUTPUT_LIMIT: usize = 64 * 1024 * 1024;

fn base(repo: &Path) -> Command {
    let mut c = Command::new("git");
    c.env_clear();
    for key in ["PATH", "HOME", "TMPDIR", "LANG"] {
        if let Some(v) = std::env::var_os(key) {
            c.env(key, v);
        }
    }
    c.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "protocol.allow=never",
            "-c",
            "core.quotePath=false",
        ])
        .stdin(Stdio::null());
    c
}

pub fn run(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let mut command = base(repo);
    command.args(args);
    let (status, out, err) =
        crate::command::run(command, &[], OUTPUT_LIMIT, Duration::from_secs(120))?;
    if !status.success() {
        return Err(Error::Usage(format!(
            "git {} failed: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&err).trim()
        )));
    }
    Ok(out)
}

pub fn toplevel(path: &Path) -> Result<PathBuf> {
    let out = run(path, &["rev-parse", "--show-toplevel"])
        .map_err(|_| Error::Usage(format!("{} is not inside a git repository", path.display())))?;
    let text =
        String::from_utf8(out).map_err(|_| Error::Policy("non-UTF-8 repository path".into()))?;
    Ok(PathBuf::from(text.trim_end_matches('\n')))
}

pub fn is_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn rev_parse(repo: &Path, rev: &str) -> Result<String> {
    if rev.is_empty() || rev.starts_with('-') || rev.len() > 256 || rev.contains(['\0', '\n']) {
        return Err(Error::Usage(format!("invalid revision: {rev}")));
    }
    let spec = format!("{rev}^{{commit}}");
    let out = run(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ],
    )
    .map_err(|_| Error::Usage(format!("unknown revision: {rev}")))?;
    let sha = String::from_utf8_lossy(&out).trim().to_owned();
    if !is_sha(&sha) {
        return Err(Error::Usage(format!("cannot resolve {rev} to a commit")));
    }
    Ok(sha)
}

#[derive(Debug, Clone)]
pub struct TreeEntry {
    pub mode: String,
    pub kind: String,
    pub oid: String,
    pub size: Option<u64>,
    pub path: Vec<u8>,
}

pub fn ls_tree(repo: &Path, sha: &str) -> Result<Vec<TreeEntry>> {
    if !is_sha(sha) {
        return Err(Error::Policy("ls-tree requires an exact SHA".into()));
    }
    let out = run(repo, &["ls-tree", "-r", "-z", "-l", "--full-tree", sha])?;
    let mut entries = Vec::new();
    for record in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| Error::Policy("malformed ls-tree record".into()))?;
        let meta = std::str::from_utf8(&record[..tab])
            .map_err(|_| Error::Policy("malformed ls-tree metadata".into()))?;
        let mut fields = meta.split_ascii_whitespace();
        let (Some(mode), Some(kind), Some(oid), Some(size)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(Error::Policy("malformed ls-tree metadata".into()));
        };
        entries.push(TreeEntry {
            mode: mode.into(),
            kind: kind.into(),
            oid: oid.into(),
            size: size.parse().ok(),
            path: record[tab + 1..].to_vec(),
        });
    }
    Ok(entries)
}

pub fn cat_blobs(
    repo: &Path,
    oids: &[String],
    mut f: impl FnMut(usize, Vec<u8>) -> Result<()>,
) -> Result<()> {
    if oids.is_empty() {
        return Ok(());
    }
    if oids.iter().any(|oid| !is_sha(oid)) {
        return Err(Error::Policy("cat-file requires exact object IDs".into()));
    }
    let list = oids.join("\n") + "\n";
    let mut command = base(repo);
    command.args(["cat-file", "--batch"]);
    let mut pending = Vec::new();
    let mut index = 0;
    let mut blob_size = None;
    let (status, _) = crate::command::stream(
        command,
        list.as_bytes(),
        544 * 1024 * 1024,
        Duration::from_secs(120),
        |chunk| {
            pending.extend_from_slice(chunk);
            loop {
                if blob_size.is_none() {
                    let Some(end) = pending.iter().position(|b| *b == b'\n') else {
                        if pending.len() > 256 {
                            return Err(Error::Policy("cat-file header too large".into()));
                        }
                        break;
                    };
                    if end > 256 || index >= oids.len() {
                        return Err(Error::Policy("unexpected cat-file header".into()));
                    }
                    let header = std::str::from_utf8(&pending[..end])
                        .map_err(|_| Error::Policy("invalid cat-file header".into()))?;
                    let parts: Vec<_> = header.split_ascii_whitespace().collect();
                    if parts.len() != 3 || parts[0] != oids[index] || parts[1] != "blob" {
                        return Err(Error::Policy("cat-file object/type/order mismatch".into()));
                    }
                    let size: usize = parts[2]
                        .parse()
                        .map_err(|_| Error::Policy("cat-file size".into()))?;
                    if size > 64 * 1024 * 1024 {
                        return Err(Error::Policy("blob exceeds 64 MiB".into()));
                    }
                    blob_size = Some(size);
                    pending.drain(..=end);
                }
                let size = blob_size.unwrap_or(0);
                if pending.len() < size + 1 {
                    break;
                }
                if pending[size] != b'\n' {
                    return Err(Error::Policy("cat-file blob terminator".into()));
                }
                let data = pending[..size].to_vec();
                pending.drain(..=size);
                f(index, data)?;
                index += 1;
                blob_size = None;
            }
            Ok(())
        },
    )?;
    if !status.success() || index != oids.len() || blob_size.is_some() || !pending.is_empty() {
        return Err(Error::Policy("git cat-file failed or truncated".into()));
    }
    Ok(())
}

pub fn diff_names(repo: &Path, base: &str, head: &str) -> Result<Vec<(char, Vec<u8>)>> {
    if !is_sha(base) || !is_sha(head) {
        return Err(Error::Policy("diff requires exact SHAs".into()));
    }
    let out = run(
        repo,
        &[
            "diff",
            "--name-status",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            base,
            head,
        ],
    )?;
    let mut parts = out.split(|b| *b == 0).filter(|p| !p.is_empty());
    let mut names = Vec::new();
    while let Some(status) = parts.next() {
        let path = parts
            .next()
            .ok_or_else(|| Error::Policy("malformed diff --name-status".into()))?;
        names.push((*status.first().unwrap_or(&b'?') as char, path.to_vec()));
    }
    Ok(names)
}

pub fn diff_path(repo: &Path, base: &str, head: &str, path: &str) -> Result<Vec<u8>> {
    if !is_sha(base) || !is_sha(head) {
        return Err(Error::Policy("diff requires exact SHAs".into()));
    }
    run(
        repo,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--no-renames",
            base,
            head,
            "--",
            &format!(":(literal){path}"),
        ],
    )
}

pub fn fingerprint_state(repo: &Path) -> Result<String> {
    let status = run(
        repo,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?;
    let refs = run(repo, &["for-each-ref", "--format=%(refname) %(objectname)"])?;
    let head = run(repo, &["rev-parse", "HEAD"]).unwrap_or_default();
    let mut all = status;
    all.extend(refs);
    all.extend(head);
    Ok(crate::artifact::sha256(&all))
}
