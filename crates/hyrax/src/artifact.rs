#![forbid(unsafe_code)]

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn file_hash(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hex(&hash.finalize()))
}

pub fn nonce() -> Result<String> {
    let mut bytes = [0_u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(hex(&bytes))
}

pub fn validate_relative(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || !path.components().all(|c| matches!(c, Component::Normal(_)))
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || path
            .as_os_str()
            .as_encoded_bytes()
            .split(|b| *b == b'/')
            .any(|part| part.is_empty() || part == b"." || part == b"..")
    {
        return Err(Error::Policy("expected a canonical relative path".into()));
    }
    Ok(())
}

fn platform_directory_alias(path: &Path) -> Option<PathBuf> {
    let expected = match path.to_str() {
        Some("/tmp") => Path::new("/private/tmp"),
        Some("/var") => Path::new("/private/var"),
        _ => return None,
    };
    let raw = std::fs::read_link(path).ok()?;
    let joined = if raw.is_absolute() {
        raw
    } else {
        path.parent()?.join(raw)
    };
    let mut resolved = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(_) => return None,
            Component::RootDir => resolved = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if resolved.as_os_str() == "/" || !resolved.pop() {
                    return None;
                }
            }
            Component::Normal(part) => resolved.push(part),
        }
    }
    if resolved != expected {
        return None;
    }
    let meta = std::fs::symlink_metadata(&resolved).ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return None;
    }
    Some(resolved)
}

pub fn private_dir(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        if matches!(component, Component::ParentDir | Component::CurDir) {
            return Err(Error::Policy("private paths must be canonical".into()));
        }
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(m) if m.file_type().is_symlink() => {
                current = platform_directory_alias(&current)
                    .ok_or_else(|| Error::Policy("symlink/non-directory in private path".into()))?;
            }
            Ok(m) if !m.is_dir() => {
                return Err(Error::Policy(
                    "symlink/non-directory in private path".into(),
                ));
            }
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new().mode(0o700).create(&current)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let meta = std::fs::symlink_metadata(path)?;
    if meta.uid() != rustix::process::getuid().as_raw() || meta.permissions().mode() & 0o077 != 0 {
        return Err(Error::Policy(
            "private output directory must be owned by you with mode 0700".into(),
        ));
    }
    Ok(())
}

use std::os::unix::fs::DirBuilderExt;

pub fn publish(directory: &Path, name: &str, bytes: &[u8]) -> Result<Artifact> {
    validate_relative(Path::new(name))?;
    if Path::new(name).components().count() != 1 || bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::Policy("artifact name/size exceeds M0 policy".into()));
    }
    private_dir(directory)?;
    let final_path = directory.join(name);
    if std::fs::symlink_metadata(&final_path).is_ok() {
        return Err(Error::Policy(format!("evidence already exists: {name}")));
    }
    let temporary = directory.join(format!(".{}-{}.tmp", name, nonce()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&temporary, &final_path)?;
    File::open(directory)?.sync_all()?;
    Ok(Artifact {
        name: name.into(),
        sha256: sha256(bytes),
        size: bytes.len() as u64,
    })
}

pub const PURGE_MARKER: &str = "purge-in-progress";

pub struct OwnerLock {
    _file: File,
}
impl OwnerLock {
    pub fn acquire(directory: &Path) -> Result<Self> {
        let lock = Self::acquire_for_purge(directory)?;
        match std::fs::symlink_metadata(directory.join(PURGE_MARKER)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(lock),
            Ok(_) => Err(Error::Preflight(format!(
                "an interrupted purge is in progress ({}); finish it with `install.sh --purge`",
                directory.join(PURGE_MARKER).display()
            ))),
            Err(e) => Err(e.into()),
        }
    }
    pub fn acquire_for_purge(directory: &Path) -> Result<Self> {
        private_dir(directory)?;
        let path = directory.join("owner.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.permissions().mode() & 0o077 != 0
        {
            return Err(Error::Policy("unsafe owner lock".into()));
        }
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(Error::OwnerActive),
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hashes_match_the_published_sha256_vector() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256(b"abc"), expected);
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"abc").unwrap();
        assert_eq!(file_hash(tmp.path()).unwrap(), expected);
    }
    #[test]
    fn immutable_publication_and_owner_exclusion() {
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard = OwnerLock::acquire(tmp.path()).unwrap();
        assert!(matches!(
            OwnerLock::acquire(tmp.path()),
            Err(Error::OwnerActive)
        ));
        let artifact = publish(tmp.path(), "answer.json", b"{}").unwrap();
        assert_eq!(artifact.sha256, sha256(b"{}"));
        assert!(publish(tmp.path(), "answer.json", b"different").is_err());
        drop(guard);
        assert!(OwnerLock::acquire(tmp.path()).is_ok());
    }
    #[test]
    fn traversal_and_symlink_are_rejected() {
        assert!(validate_relative(Path::new("../escape")).is_err());
        let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        std::os::unix::fs::symlink("/tmp", tmp.path().join("alias")).unwrap();
        assert!(private_dir(&tmp.path().join("alias/sub")).is_err());
    }
    #[test]
    fn system_temp_directory_is_private_but_a_later_symlink_is_not() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        private_dir(tmp.path()).unwrap();
        std::os::unix::fs::symlink("elsewhere", tmp.path().join("alias")).unwrap();
        assert!(private_dir(&tmp.path().join("alias")).is_err());
    }
}
