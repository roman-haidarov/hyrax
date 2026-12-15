#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(about = "Reproducible development checks. Release gates remain blocked.")]
struct Cli {
    #[command(subcommand)]
    command: Task,
}
#[derive(Subcommand)]
enum Task {
    Test,
    Lint,
    Deny,
    Coverage,
    Schemas {
        #[arg(long)]
        write: bool,
    },
    FaultTest,
    Bench,
    BenchE2e,
    BinarySize,
    Dependencies,
    PerfReport,
    ReleaseCheck,
}
fn run(args: &[&str], root: &Path) -> Result<Value, String> {
    let start = Instant::now();
    let status = Command::new("cargo")
        .args(args)
        .current_dir(root)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("cargo {} failed: {status}", args.join(" ")));
    }
    Ok(json!({"argv":args,"elapsed_ms":start.elapsed().as_millis(),"passed":true}))
}
fn tool(name: &str, expected: &str, root: &Path) -> Result<(), String> {
    let out = Command::new("cargo")
        .args([name, "--version"])
        .current_dir(root)
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || !text.split_whitespace().any(|s| s == expected) {
        return Err(format!(
            "cargo {name} {expected} is required; install the exact dev-tools.toml pin"
        ));
    }
    Ok(())
}
fn execute(root: &Path, task: Task) -> Result<Value, String> {
    match task {
        Task::Test=>{
            tool("nextest","0.9.152",root)?;
            let nextest=run(&["nextest","run","--locked","--workspace","--all-targets","--features","hyrax/test-support","--test-threads","4","--no-fail-fast"],root)?;
            let docs=run(&["test","--locked","--workspace","--doc"],root)?;
            Ok(json!({"nextest":nextest,"doctests":docs}))
        },
        Task::Lint=>{
            let fmt=run(&["fmt","--all","--","--check"],root)?;
            let clippy=run(&["clippy","--locked","--workspace","--all-targets","--features","hyrax/test-support","--","-D","warnings"],root)?;
            Ok(json!({"fmt":fmt,"clippy":clippy}))
        },
        Task::Deny=>{tool("deny","0.22.3",root)?;run(&["deny","check"],root)},
        Task::Coverage=>{
            tool("llvm-cov","0.6.21",root)?;tool("nextest","0.9.152",root)?;
            run(&["llvm-cov","nextest","--locked","--workspace","--features","hyrax/test-support","--no-fail-fast","--lcov","--output-path","target/coverage.lcov"],root)
        },
        Task::FaultTest=>{
            tool("nextest","0.9.152",root)?;
            run(&["nextest","run","--locked","--package","hyrax","--features","test-support","--test-threads","4","-E","binary(supervisor) | binary(container_ownership) | binary(utility_process) | binary(review_regressions) | binary(round3_regressions) | binary(final_regressions) | binary(installer_safety) | binary(package_archive) | test(purge::tests) | test(sqlite_full) | test(checkpoint_reports) | (binary(e2e) & (test(killed) | test(cancel) | test(rate_limit) | test(malformed) | test(second_owner) | test(escape) | test(ignores) | test(regressions)))"],root)
        },
        Task::Schemas{write}=>{
            let mut all=vec![("m0-canary.json".to_owned(),serde_json::to_vec_pretty(&schemars::schema_for!(hyrax::domain::CanaryAnswer)).map_err(|e|e.to_string())?)];
            for (role,_) in hyrax::roles::SCHEMA_ROLES {all.push((format!("{}.json",role.as_str()),serde_json::to_vec_pretty(&hyrax::roles::schema_for(role)).map_err(|e|e.to_string())?));}
            let mut names=Vec::new();
            for (name,mut bytes) in all {
                bytes.push(b'\n');let path=root.join("schemas").join(&name);
                if write {std::fs::create_dir_all(path.parent().ok_or("schema parent missing")?).map_err(|e|e.to_string())?;std::fs::write(path,bytes).map_err(|e|e.to_string())?;}
                else if std::fs::read(&path).map_err(|e|format!("{name}: {e}"))?!=bytes {return Err(format!("stale schema {name}; run cargo xtask schemas --write and review"));}
                names.push(name);
            }
            Ok(json!({"schemas":names,"write":write,"remote_resolution":false}))
        },
        Task::Bench=>run(&["bench","--locked","--package","hyrax","--bench","parser"],root),
        Task::BenchE2e=>{
            run(&["build","--locked","--release","--bin","hyrax"],root)?;
            let binary=root.join("target/release/hyrax");
            let mut samples=Vec::new();
            for _ in 0..10 {let status=Command::new(&binary).arg("version").stdout(std::process::Stdio::null()).status().map_err(|e|e.to_string())?;if !status.success(){return Err("warmup failed".into());}}
            for _ in 0..100 {
                let start=Instant::now();let out=Command::new(&binary).arg("version").output().map_err(|e|e.to_string())?;
                if !out.status.success() || !out.stdout.starts_with(b"hyrax "){return Err("version correctness failed".into());}
                samples.push(start.elapsed().as_nanos() as u64);
            }
            let mut sorted=samples.clone();sorted.sort_unstable();
            Ok(json!({"benchmark":"startup-v1","os":std::env::consts::OS,"arch":std::env::consts::ARCH,
                "warm":true,"samples_ns":samples,"p50_ns":sorted[49],"p95_ns":sorted[94],"reference_mac_gate":false,
                "note":"Supplemental native harness; pinned hyperfine is also required on the reference Mac. No shared-runner performance gate."}))
        },
        Task::BinarySize=>{
            run(&["build","--locked","--release","--bin","hyrax"],root)?;
            let binary=root.join("target/release/hyrax");
            Ok(json!({"profile":"release","os":std::env::consts::OS,"arch":std::env::consts::ARCH,"binary_bytes":std::fs::metadata(&binary).map_err(|e|e.to_string())?.len(),
                "sha256":hyrax::artifact::file_hash(&binary).map_err(|e|e.to_string())?,"darwin_arm64_baseline":false}))
        },
        Task::Dependencies=>run(&["tree","--locked","-e","features"],root),
        Task::PerfReport=>Ok(json!({"milestone":"0.1.0 (audit/review on fake CLIs)","darwin_baseline":"not measured","profiling_cycles_completed":0,"resource_gates":"not measured; not claimed passed"})),
        Task::ReleaseCheck=>Err("release blocked: live provider/profile matrix with real CLIs, reference Mac baseline, M3/M4, profiling iterations and soaks are incomplete".into()),
    }
}
fn main() -> ExitCode {
    let args = Cli::parse();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace parent")
        .to_path_buf();
    let start = Instant::now();
    let result = execute(&root, args.command);
    let passed = result.is_ok();
    let payload = match &result {
        Ok(value) => json!({"passed":true,"result":value}),
        Err(error) => json!({"passed":false,"error":error}),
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
            "# M0 development check\n\nPassed: {passed}\n\nElapsed: {} ms\n\n{}\n",
            start.elapsed().as_millis(),
            result
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or("See result.json. No live providers were contacted.")
        );
        hyrax::artifact::publish(&directory, "summary.md", summary.as_bytes())?;
        Ok(())
    });
    if let Err(error) = written {
        eprintln!("xtask: unable to persist diagnostics: {error}");
        return 1.into();
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&payload).expect("result JSON")
    );
    if passed { ExitCode::SUCCESS } else { 1.into() }
}
