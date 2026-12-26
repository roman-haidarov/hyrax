use serde_json::{Value, json};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Instant,
};

const PINS: &str = include_str!("../../dev-tools.toml");

/// Why a check did not pass. A check that could not run must never look like one that did, so
/// each reason has a name in the report and an exit code of its own.
#[derive(Debug, PartialEq, Eq)]
pub enum Fail {
    Failed(String),
    Broken(String),
    Unverified(String),
}

pub type Check = Result<Value, Fail>;

impl Fail {
    pub const fn status(&self) -> (&'static str, u8) {
        match self {
            Self::Failed(_) => ("failed", 1),
            Self::Broken(_) => ("broken", 2),
            Self::Unverified(_) => ("unverified", 3),
        }
    }
    pub fn reason(&self) -> &str {
        match self {
            Self::Failed(text) | Self::Broken(text) | Self::Unverified(text) => text,
        }
    }
}

impl From<String> for Fail {
    fn from(reason: String) -> Self {
        Self::Broken(reason)
    }
}

impl From<&str> for Fail {
    fn from(reason: &str) -> Self {
        Self::Broken(reason.into())
    }
}

pub fn pin(tool: &str) -> Result<String, String> {
    let table: toml::Table = PINS.parse().map_err(|e| format!("dev-tools.toml: {e}"))?;
    table
        .get("tools")
        .and_then(|tools| tools.get(tool))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("dev-tools.toml does not pin {tool}"))
}

/// The pinned tools come first, so another version elsewhere on PATH is never picked up.
fn search_path() -> OsString {
    let pinned = std::env::var_os("HYRAX_DEVTOOLS")
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".cache/hyrax-devtools")))
        .map(|root| root.join("bin"));
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    std::env::join_paths(pinned.into_iter().chain(std::env::split_paths(&inherited)))
        .unwrap_or(inherited)
}

pub fn command(program: &str, args: &[&str], root: &Path) -> Command {
    // Resolve here: whether spawn() searches the parent's or the child's PATH is platform specific.
    let resolved = std::env::split_paths(&search_path())
        .map(|dir| dir.join(program))
        .find(|path| path.is_file())
        .unwrap_or_else(|| program.into());
    let mut command = Command::new(resolved);
    command
        .args(args)
        .current_dir(root)
        .env("PATH", search_path());
    command
}

pub fn target_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), |dir| root.join(dir))
}

pub fn require(tool: &str, root: &Path) -> Result<(), Fail> {
    let expected = pin(tool)?;
    let missing = || {
        Fail::Unverified(format!(
            "{tool} {expected} is required; run scripts/devtools.py install {tool}"
        ))
    };
    let (program, args) = match tool.strip_prefix("cargo-") {
        Some(subcommand) => ("cargo", vec![subcommand, "--version"]),
        None => (tool, vec!["--version"]),
    };
    let out = command(program, &args, root)
        .output()
        .map_err(|_| missing())?;
    let text = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && text.split_whitespace().any(|word| word == expected) {
        Ok(())
    } else {
        Err(missing())
    }
}

pub fn require_system(program: &str, probe: &[&str], root: &Path) -> Result<(), Fail> {
    match command(program, probe, root).output() {
        Ok(out) if out.status.success() => Ok(()),
        _ => Err(Fail::Unverified(format!(
            "{program} does not work here; scripts/devtools.py doctor says what is missing"
        ))),
    }
}

/// Its output goes to standard error, because standard output is the JSON result of xtask.
pub fn run(program: &str, args: &[&str], root: &Path) -> Check {
    let start = Instant::now();
    let status = command(program, args, root)
        .stdout(std::io::stderr())
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    if !status.success() {
        let line = args.join(" ");
        return Err(Fail::Failed(format!("{program} {line} failed: {status}")));
    }
    let elapsed = start.elapsed().as_millis();
    let argv: Vec<_> = std::iter::once(&program).chain(args).collect();
    Ok(json!({"argv":argv,"elapsed_ms":elapsed,"passed":true}))
}

pub fn cargo(args: &[&str], root: &Path) -> Check {
    run("cargo", args, root)
}

pub fn capture(program: &str, args: &[&str], root: &Path) -> Result<Output, String> {
    command(program, args, root)
        .output()
        .map_err(|e| format!("{program}: {e}"))
}

pub fn git(args: &[&str], root: &Path) -> Result<String, Fail> {
    text(command("git", args, root))
}

/// Git with an index and new objects of its own: nothing in the repository of the user changes.
pub fn git_apart(args: &[&str], root: &Path, index: &Path) -> Result<String, Fail> {
    let place = [
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "objects",
    ];
    let objects = index.with_extension("objects");
    std::fs::create_dir_all(&objects).map_err(|e| format!("{}: {e}", objects.display()))?;
    let mut command = command("git", args, root);
    command
        .env("GIT_INDEX_FILE", index)
        .env("GIT_OBJECT_DIRECTORY", &objects)
        .env(
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            git(&place, root)?.trim(),
        );
    text(command)
}

/// The files of a revision, or of the working tree, in a directory of their own. Not `git
/// worktree`: it would register the directory in the repository, and pruning it inside a container
/// drops every other worktree of the user.
pub fn checkout(root: &Path, commit: Option<&str>, directory: &Path) -> Result<(), Fail> {
    fresh_directory(directory)?;
    let apart = directory.with_extension("git");
    fresh_directory(&apart)?;
    let index = apart.join("index");
    let prefix = format!("--prefix={}/", directory.display());
    git_apart(&["read-tree", commit.unwrap_or("HEAD")], root, &index)?;
    if commit.is_none() {
        git_apart(&["add", "--all"], root, &index)?;
    }
    git_apart(&["checkout-index", "--all", &prefix], root, &index).map(drop)
}

pub fn text(mut command: Command) -> Result<String, Fail> {
    let out = command
        .output()
        .map_err(|e| format!("{}: {e}", command.get_program().display()))?;
    if !out.status.success() {
        let line: Vec<_> = std::iter::once(command.get_program())
            .chain(command.get_args())
            .map(|word| word.to_string_lossy())
            .collect();
        let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(format!("{}: {reason}", line.join(" ")).into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn merge_base(root: &Path, base: &str) -> Result<String, Fail> {
    git(&["merge-base", base, "HEAD"], root)
        .map(|commit| commit.trim().to_owned())
        .map_err(|error| {
            let reason = error.reason();
            format!("{reason}\nfetch {base}, or name another revision with --base").into()
        })
}

/// A directory of this tool under target/, emptied: an old report must not pass for a new one.
pub fn fresh_directory(path: &Path) -> Result<(), Fail> {
    if path.exists() {
        std::fs::remove_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    std::fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()).into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_pin_is_an_exact_version_and_unknown_tools_are_refused() {
        for tool in ["cargo-nextest", "ast-grep", "jscpd", "gungraun-runner"] {
            assert_eq!(super::pin(tool).unwrap().split('.').count(), 3, "{tool}");
        }
        assert!(super::pin("no-such-tool").is_err());
    }
}
