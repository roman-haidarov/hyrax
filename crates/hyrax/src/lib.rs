#![forbid(unsafe_code)]

#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("test-support is prohibited in optimized/release builds");

pub mod command;
pub mod resources;

pub mod artifact;
pub mod boundary;
pub mod config;
pub mod doctor;
pub mod domain;
pub mod egress;
pub mod engine;
pub mod feedback;
pub mod git;
pub mod glob;
pub mod init;
pub mod parser;
pub mod process;
pub mod providers;
pub mod purge;
pub mod recovery;
pub mod redaction;
pub mod report;
pub mod retention;
pub mod roles;
pub mod sandbox;
pub mod snapshot;
pub mod store;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Policy(String),
    #[error("{0}")]
    Usage(String),
    #[error("preflight failed: {0}")]
    Preflight(String),
    #[error("another owner is active")]
    OwnerActive,
    #[error("quarantined resource: {0}")]
    Quarantined(String),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("task join: {0}")]
    Join(#[from] tokio::task::JoinError),
}

pub type Result<T> = std::result::Result<T, Error>;
