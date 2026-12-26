#![forbid(unsafe_code)]
mod coverage;
mod fuzz;
mod lint;
mod mutants;
mod perf;
mod source;
mod tools;

use clap::{Parser, Subcommand};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tools::{Check, Fail, cargo, require};

#[derive(Parser)]
#[command(
    about = "Reproducible development checks. Release gates remain blocked.",
    after_help = "Exit codes: 0 passed, or not applicable to this change; 1 failed; 2 the check \
                  itself broke; 3 it could not run here."
)]
struct Cli {
    /// The revision that this work started from; what it has is trusted
    #[arg(long, global = true, default_value = "origin/main")]
    base: String,
    #[command(subcommand)]
    command: Task,
}
#[derive(Subcommand)]
enum Task {
    /// After every edit: lint and the unit tests
    Quick,
    Test,
    /// Formatting, Clippy, architecture rules, unused dependencies and copied code
    Lint,
    /// Remove old findings that are gone from the list that lint tolerates
    Baseline {
        /// Also tolerate new findings; lint still fails until the owner has merged that
        #[arg(long)]
        accept_increase: bool,
    },
    /// Licenses, advisories and sources of the dependencies, and the age of new ones
    Deny,
    /// Fresh line coverage, matched to the executed nextest inventory
    Coverage,
    /// Change the changed lines and see whether a test notices
    Mutants {
        /// Give the survivors of the unit tests to every other test as well (slow)
        #[arg(long)]
        all_tests: bool,
        /// Test only part K of N
        #[arg(long, value_name = "K/N", default_value = "1/1")]
        shard: mutants::Shard,
    },
    /// Feed random input to the parsers, the glob matcher, redaction and hyrax.toml
    Fuzz {
        target: Option<String>,
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..=86_400))]
        seconds: u32,
        #[arg(long, default_value = "none")]
        sanitizer: fuzz::Sanitizer,
    },
    Schemas {
        #[arg(long)]
        write: bool,
    },
    FaultTest,
    Bench,
    /// Count instructions and allocations of the hot paths before and after (Linux)
    Instructions,
    /// Profile a complete audit with the fake CLIs, optimized
    Profile {
        #[arg(long)]
        kind: perf::Kind,
    },
    BenchE2e,
    BinarySize,
    Dependencies,
    PerfReport,
    ReleaseCheck,
}

/// More than most machines have cores: the end-to-end tests mostly wait for processes.
const THREADS: &str = "8";
const FAULT_TESTS: &str = "\
    binary(supervisor) | binary(container_ownership) | binary(utility_process) | \
    binary(review_regressions) | binary(round3_regressions) | binary(final_regressions) | \
    binary(installer_safety) | binary(package_archive) | test(purge::tests) | \
    test(sqlite_full) | test(checkpoint_reports) | \
    (binary(e2e) & (test(killed) | test(cancel) | test(rate_limit) | test(malformed) | \
    test(second_owner) | test(escape) | test(ignores) | test(regressions)))";

fn nextest(selection: &[&str], root: &Path) -> Check {
    require("cargo-nextest", root)?;
    let run = ["nextest", "run", "--locked", "--no-tests=fail"];
    cargo(&[&run, selection].concat(), root)
}

fn schemas(root: &Path, write: bool) -> Check {
    let canary = schemars::schema_for!(hyrax::domain::CanaryAnswer);
    let mut all = vec![(
        "m0-canary.json".to_owned(),
        serde_json::to_vec_pretty(&canary).map_err(|e| e.to_string())?,
    )];
    for (role, _) in hyrax::roles::SCHEMA_ROLES {
        let schema = hyrax::roles::schema_for(role);
        let bytes = serde_json::to_vec_pretty(&schema).map_err(|e| e.to_string())?;
        all.push((format!("{}.json", role.as_str()), bytes));
    }
    let mut names = Vec::new();
    for (name, mut bytes) in all {
        bytes.push(b'\n');
        let path = root.join("schemas").join(&name);
        if write {
            std::fs::create_dir_all(path.parent().ok_or("schema parent missing")?)
                .and_then(|()| std::fs::write(path, bytes))
                .map_err(|e| e.to_string())?;
        } else if std::fs::read(&path).map_err(|e| format!("{name}: {e}"))? != bytes {
            return Err(Fail::Failed(format!(
                "stale schema {name}; run cargo xtask schemas --write and review"
            )));
        }
        names.push(name);
    }
    Ok(json!({"schemas":names,"write":write,"remote_resolution":false}))
}

fn release_binary(root: &Path) -> Result<PathBuf, Fail> {
    cargo(&["build", "--locked", "--release", "--bin", "hyrax"], root)?;
    Ok(tools::target_dir(root).join("release/hyrax"))
}

fn bench_e2e(root: &Path) -> Check {
    let binary = release_binary(root)?;
    let binary = binary.to_string_lossy();
    let mut samples = Vec::new();
    for _ in 0..10 {
        let status = tools::command(&binary, &["version"], root)
            .stdout(std::process::Stdio::null())
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("warmup failed".into());
        }
    }
    for _ in 0..100 {
        let mut command = tools::command(&binary, &["version"], root);
        let start = Instant::now();
        let out = command.output().map_err(|e| e.to_string())?;
        if !out.status.success() || !out.stdout.starts_with(b"hyrax ") {
            return Err("version correctness failed".into());
        }
        samples.push(start.elapsed().as_nanos() as u64);
    }
    let mut sorted = samples.clone();
    sorted.sort_unstable();
    let note = "Supplemental native harness; pinned hyperfine is also required on the \
                reference Mac. No shared-runner performance gate.";
    Ok(
        json!({"benchmark":"startup-v1","os":std::env::consts::OS,"arch":std::env::consts::ARCH,
        "warm":true,"samples_ns":samples,"p50_ns":sorted[49],"p95_ns":sorted[94],
        "reference_mac_gate":false,"note":note}),
    )
}

fn binary_size(root: &Path) -> Check {
    let binary = release_binary(root)?;
    let bytes = std::fs::metadata(&binary).map_err(|e| e.to_string())?.len();
    let sha256 = hyrax::artifact::file_hash(&binary).map_err(|e| e.to_string())?;
    Ok(
        json!({"profile":"release","os":std::env::consts::OS,"arch":std::env::consts::ARCH,
        "binary_bytes":bytes,"sha256":sha256,"darwin_arm64_baseline":false}),
    )
}

fn execute(root: &Path, base: &str, task: Task) -> Check {
    let features = ["--features", "hyrax/test-support"];
    match task {
        Task::Quick => {
            let lint = lint::lint(root, base)?;
            let unit = nextest(
                &[&["--workspace", "--lib", "--bins"], &features[..]].concat(),
                root,
            )?;
            Ok(json!({"lint":lint,"unit":unit}))
        }
        Task::Test => {
            let options = ["--workspace", "--test-threads", THREADS, "--no-fail-fast"];
            let nextest = nextest(
                &[&options[..], &features, &["--all-targets"]].concat(),
                root,
            )?;
            let docs = cargo(&["test", "--locked", "--workspace", "--doc"], root)?;
            Ok(json!({"nextest":nextest,"doctests":docs}))
        }
        Task::Lint => lint::lint(root, base),
        Task::Baseline { accept_increase } => lint::baseline(root, accept_increase),
        Task::Deny => {
            require("cargo-deny", root)?;
            let deny = cargo(&["deny", "--locked", "check"], root)?;
            for manifest in ["dev/benchmarks/Cargo.toml", "fuzz/Cargo.toml"] {
                let mut args = vec!["deny", "--locked", "--config", "deny.toml"];
                args.extend(["--manifest-path", manifest, "check"]);
                // Not their licenses: they are never distributed.
                args.extend(["advisories", "bans", "sources"]);
                cargo(&args, root)?;
            }
            // Not in Rust: it asks the registry, and nothing here speaks HTTP.
            let script = ["-B", "scripts/devtools.py", "locks", "--base"];
            let locks = tools::run("python3", &[&script[..], &[base]].concat(), root)?;
            Ok(json!({"deny":deny,"locks":locks}))
        }
        Task::Coverage => coverage::coverage(root),
        Task::Mutants { all_tests, shard } => mutants::mutants(root, base, all_tests, shard),
        Task::Fuzz {
            target,
            seconds,
            sanitizer,
        } => fuzz::fuzz(root, target.as_deref(), seconds, sanitizer),
        Task::FaultTest => {
            let options = [
                "--package",
                "hyrax",
                "--test-threads",
                THREADS,
                "-E",
                FAULT_TESTS,
            ];
            nextest(
                &[&options[..], &["--features", "test-support"]].concat(),
                root,
            )
        }
        Task::Schemas { write } => schemas(root, write),
        Task::Bench => cargo(
            &[
                "bench",
                "--locked",
                "--package",
                "hyrax",
                "--bench",
                "parser",
            ],
            root,
        ),
        Task::Instructions => perf::instructions(root, base),
        Task::Profile { kind } => perf::profile(root, kind),
        Task::BenchE2e => bench_e2e(root),
        Task::BinarySize => binary_size(root),
        Task::Dependencies => {
            let args = ["tree", "--locked", "-e", "features"];
            print!("{}", tools::text(tools::command("cargo", &args, root))?);
            Ok(json!({"features":true}))
        }
        Task::PerfReport => Ok(json!({"milestone":"0.1.0 (audit/review on fake CLIs)",
            "darwin_baseline":"not measured","profiling_cycles_completed":0,
            "resource_gates":"not measured; not claimed passed"})),
        Task::ReleaseCheck => Err(Fail::Failed(
            "release blocked: live provider/profile matrix with real CLIs, \
            reference Mac baseline, M3/M4, profiling iterations and soaks are incomplete"
                .into(),
        )),
    }
}
fn main() -> ExitCode {
    let args = Cli::parse();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace parent")
        .to_path_buf();
    let start = Instant::now();
    let result = execute(&root, &args.base, args.command);
    let (status, code) = match &result {
        Ok(value) if value["not_applicable"].is_string() => ("not_applicable", 0),
        Ok(_) => ("passed", 0),
        Err(error) => error.status(),
    };
    // Neither yes nor no where the check did not apply.
    let passed = (status != "not_applicable").then_some(code == 0);
    let payload = match &result {
        Ok(value) => json!({"passed":passed,"status":status,"result":value}),
        Err(error) => json!({"passed":false,"status":status,"error":error.reason()}),
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("UTC clock")
        .as_nanos();
    let directory = root
        .join("perf/results/local")
        .join(format!("{stamp}-{}", std::process::id()));
    let written = hyrax::artifact::private_dir(&directory).and_then(|_| {
        let bytes = serde_json::to_vec_pretty(
            &json!({"format_version":1,"elapsed_ms":start.elapsed().as_millis(),"outcome":payload}),
        )?;
        hyrax::artifact::publish(&directory, "result.json", &bytes)?;
        let summary = format!(
            "# M0 development check\n\nStatus: {status}\n\nElapsed: {} ms\n\n{}\n",
            start.elapsed().as_millis(),
            result
                .as_ref()
                .err()
                .map(Fail::reason)
                .unwrap_or("See result.json. No live providers were contacted.")
        );
        hyrax::artifact::publish(&directory, "summary.md", summary.as_bytes())?;
        Ok(())
    });
    if let Err(error) = written {
        eprintln!("xtask: unable to persist diagnostics: {error}");
        return 2.into();
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&payload).expect("result JSON")
    );
    code.into()
}
