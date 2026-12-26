use crate::tools::{self, Check, Fail};
use clap::ValueEnum;
use serde_json::json;
use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Sanitizer {
    /// Panics, hangs and failed assertions; fast
    None,
    /// Also memory errors in the dependencies; not leaks, and no target reaches SQLite
    Address,
}

/// The committed fuzz/seeds/<target> are replayed one by one, so an input that once broke
/// something is tried every time. New inputs and crashes stay under target/fuzz.
pub fn fuzz(root: &Path, only: Option<&str>, seconds: u32, sanitizer: Sanitizer) -> Check {
    tools::require("cargo-fuzz", root)?;
    let known = tools::text(tools::command("cargo", &["fuzz", "list"], root))?;
    let targets: Vec<&str> = known
        .lines()
        .filter(|target| only.is_none_or(|name| name == *target))
        .collect();
    if targets.is_empty() {
        return Err(format!("no such fuzz target; there are: {known:?}").into());
    }
    let host = tools::text(tools::command("rustc", &["--print", "host-tuple"], root))?;
    let output = tools::target_dir(root).join("fuzz");
    let (flavor, build) = match sanitizer {
        Sanitizer::None => ("none", "build"),
        Sanitizer::Address => ("address", "build-address"),
    };
    let build = output.join(build).to_string_lossy().into_owned();
    let options = [
        "--sanitizer",
        flavor,
        "--target",
        host.trim(),
        "--target-dir",
        &build,
    ];
    let cargo = |action: &str, rest: &[&str]| {
        let args = [&["fuzz", action], &options[..], rest].concat();
        let mut command = tools::command("cargo", &args, root);
        if sanitizer == Sanitizer::Address {
            // cargo-fuzz takes this for a nightly compiler. The flag is unstable, but the compiler
            // is the pinned one that builds Hyrax, and its toolchain brings the runtime along.
            command.env("RUSTC_BOOTSTRAP", "1");
            // Finding leaks needs ptrace, which containers do not allow.
            command.env("ASAN_OPTIONS", "detect_leaks=0");
        }
        command
    };
    // cargo-fuzz has no --locked.
    let lock = root.join("fuzz/Cargo.lock");
    let locked = std::fs::read(&lock).map_err(|e| e.to_string())?;
    let mut done = Vec::new();
    for target in &targets {
        let built = cargo("build", &[target])
            .stdout(std::io::stderr())
            .status()
            .map_err(|e| format!("cargo fuzz: {e}"))?;
        if !built.success() {
            return Err(format!("the fuzz target {target} does not build: {built}").into());
        }
        let crashes = output.join("crashes").join(target);
        let corpus = output.join("corpus").join(target);
        for directory in [&corpus, &crashes] {
            std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
        }
        let prefix = format!("-artifact_prefix={}/", crashes.display());
        let failed = |status: ExitStatus, place: &Path| {
            let place = place.display();
            Fail::Failed(format!(
                "{target}: {status}; the input is in {place}, the reason is above. A new one \
                 belongs into fuzz/seeds/{target}"
            ))
        };
        let seeds = seeds(&root.join("fuzz/seeds").join(target))?;
        let files: Vec<_> = seeds.iter().map(|path| path.to_string_lossy()).collect();
        let mut args = vec![*target];
        args.extend(files.iter().map(AsRef::as_ref));
        args.extend(["--", "-timeout=5", &prefix]);
        let (status, log) = watched(cargo("run", &args))?;
        if !status.success() {
            return Err(failed(status, &root.join("fuzz/seeds").join(target)));
        }
        let replayed = log
            .iter()
            .filter(|line| line.starts_with("Executed "))
            .count();
        if replayed != seeds.len() {
            return Err(format!("{target}: {replayed} of {} seeds were run", seeds.len()).into());
        }
        let (corpus, duration) = (
            corpus.to_string_lossy(),
            format!("-max_total_time={seconds}"),
        );
        let seeds = root.join("fuzz/seeds").join(target);
        let mut args = vec![*target, &corpus];
        let seeds = seeds.to_string_lossy();
        args.extend([&seeds, "--", "-seed=1", "-timeout=5", "-max_len=4096"]);
        args.extend(["-print_final_stats=1", &duration, &prefix]);
        let (status, log) = watched(cargo("run", &args))?;
        if !status.success() {
            return Err(failed(status, &crashes));
        }
        let executed = executed(&log);
        if executed == 0 {
            return Err(format!("{target}: libFuzzer did not run a single input").into());
        }
        done.push(json!({"target":target,"seeds":replayed,"inputs":executed}));
    }
    if std::fs::read(&lock).map_err(|e| e.to_string())? != locked {
        return Err("cargo fuzz changed fuzz/Cargo.lock: it did not fit, or was edited".into());
    }
    Ok(json!({"sanitizer":flavor,"seconds_each":seconds,"targets":done}))
}

fn seeds(directory: &Path) -> Result<Vec<PathBuf>, String> {
    let entries =
        std::fs::read_dir(directory).map_err(|e| format!("{}: {e}", directory.display()))?;
    let paths = entries.map(|entry| entry.map(|entry| entry.path()));
    let mut paths = paths
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    paths.sort();
    if paths.is_empty() {
        return Err(format!("{} has no seeds", directory.display()));
    }
    Ok(paths)
}

fn watched(mut command: std::process::Command) -> Result<(ExitStatus, Vec<String>), String> {
    let mut child = command
        .stdout(std::io::stderr())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cargo fuzz: {e}"))?;
    let stderr = child.stderr.take().ok_or("cargo fuzz: no stderr")?;
    let mut log = Vec::new();
    for line in BufReader::new(stderr).split(b'\n') {
        let line = line.map_err(|e| format!("cargo fuzz: {e}"))?;
        let line = String::from_utf8_lossy(&line).into_owned();
        eprintln!("{line}");
        log.push(line);
    }
    Ok((child.wait().map_err(|e| e.to_string())?, log))
}

fn executed(log: &[String]) -> u64 {
    let stat = |line: &String| {
        let count = line.strip_prefix("stat::number_of_executed_units:")?;
        count.trim().parse().ok()
    };
    log.iter().find_map(stat).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_run_without_inputs_is_noticed() {
        let log =
            |text: &str| super::executed(&text.lines().map(str::to_owned).collect::<Vec<_>>());
        assert_eq!(
            log("INFO: x\nstat::number_of_executed_units: 512\nstat::x: 1"),
            512
        );
        assert_eq!(log("Done 0 runs in 0 second(s)"), 0);
        assert_eq!(log("stat::number_of_executed_units: many"), 0);
    }
}
