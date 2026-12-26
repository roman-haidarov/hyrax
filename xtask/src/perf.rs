use crate::tools::{self, Check, Fail};
use clap::ValueEnum;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// The specification asks to investigate a slowdown over 5 % and allocation growth over 10 %.
const LIMITS: [(&str, &str, u64); 3] = [
    ("Callgrind", "Ir", 5),
    ("DHAT", "TotalBytes", 10),
    ("DHAT", "TotalBlocks", 10),
];
/// What decides how a benchmark is measured. The lockfile is not in it: the versions of the
/// dependencies belong to the library that is measured.
const SUITE: [&str; 3] = [
    "dev/benchmarks/Cargo.toml",
    "dev/benchmarks/benches",
    "tests/fixtures",
];
const LOCK: &str = "dev/benchmarks/Cargo.lock";
const PIPELINE: &str = "audit_end_to_end_finds_seeded_defects_and_leaves_repository_untouched";

#[derive(Clone, Copy, ValueEnum)]
pub enum Kind {
    /// Where CPU time goes: perf on Linux, samply on macOS
    Cpu,
    /// System calls (fsync, exec, file access) of every process; Linux only
    System,
}

/// Count instructions and allocations of the hot paths, before and after. The benchmarks of the
/// base judge both revisions, so a change cannot make its own measurement easier. If the working
/// tree has other benchmarks, they run as well, and are compared if the old library builds them.
pub fn instructions(root: &Path, base: &str) -> Check {
    if !cfg!(target_os = "linux") {
        return Err(Fail::Unverified(
            "Valgrind needs Linux: scripts/devtools.py docker cargo xtask instructions".into(),
        ));
    }
    tools::require("gungraun-runner", root)?;
    tools::require_system("valgrind", &["--version"], root)?;
    let commit = tools::merge_base(root, base)?;
    let output = tools::target_dir(root).join("instructions");
    let report = output.join("report.json");
    if report.exists() {
        std::fs::remove_file(&report).map_err(|e| e.to_string())?;
    }
    let (old, new) = (Side::new(&output, "before"), Side::new(&output, "after"));
    tools::checkout(root, Some(&commit), &old.tree)?;
    tools::checkout(root, None, &new.tree)?;
    let (trusted, current) = (suite(&old.tree)?, suite(root)?);
    let mut rows = Vec::new();
    let mut not_compared = BTreeSet::new();
    if !trusted.is_empty() {
        install(&old.tree, &new.tree)?;
        let unverified = |error| match error {
            Fail::Failed(reason) => Fail::Unverified(format!(
                "{reason}\nthe benchmarks of {commit} do not build with both revisions; if a \
                 function in them had to change, the owner has to accept that"
            )),
            other => other,
        };
        old.build().and_then(|()| new.build()).map_err(unverified)?;
        rows = compare(&old.run(None)?, &new.run(Some(&old))?)?;
    }
    if trusted != current {
        let known = names(&rows);
        install(root, &old.tree)?;
        install(root, &new.tree)?;
        new.build()?;
        let after = if old.build().is_ok() {
            let compared = compare(&old.run(None)?, &new.run(Some(&old))?)?;
            let all = names(&compared);
            // Where both versions of a benchmark were measured, the trusted one counts.
            let more = compared.into_iter();
            rows.extend(more.filter(|row| !known.contains(&row.benchmark)));
            all
        } else {
            let all: BTreeSet<_> = benchmarks(&new.run(None)?)?.into_keys().collect();
            not_compared.extend(all.difference(&known).cloned());
            all
        };
        let removed: Vec<_> = known.difference(&after).collect();
        if !removed.is_empty() {
            let reason = format!("benchmarks were removed: {removed:?}");
            return Err(Fail::Failed(reason));
        }
    }
    let version = |program, args: &[&str]| tools::text(tools::command(program, args, root));
    let record = json!({
        "base":commit,"compared":rows,"not_compared":not_compared,"suite":trusted,
        "locks":{"before":old.lock()?,"after":new.lock()?},
        "rustc":version("rustc", &["-vV"])?,"valgrind":version("valgrind", &["--version"])?,
    });
    let bytes = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
    std::fs::write(&report, bytes).map_err(|e| format!("{}: {e}", report.display()))?;
    let worse: Vec<_> = rows.iter().filter_map(Row::problem).collect();
    if !worse.is_empty() {
        return Err(Fail::Failed(format!(
            "slower than {commit}, all numbers are in {}:\n{}",
            report.display(),
            worse.join("\n")
        )));
    }
    let mut result = json!({"base":commit,"comparisons":rows.len(),"not_compared":not_compared,
        "report":report});
    if rows.is_empty() {
        result["not_applicable"] = json!(format!("{commit} has nothing to compare with"));
    }
    Ok(result)
}

/// One of the two revisions, in a checkout and a target directory of its own: Cargo tells two
/// checkouts of a package apart by file times only, and could take the build of one for the other.
struct Side {
    tree: PathBuf,
    build: PathBuf,
    results: PathBuf,
}

impl Side {
    fn new(output: &Path, name: &str) -> Self {
        Self {
            tree: output.join(name),
            build: output.join(format!("{name}-build")),
            results: output.join(format!("{name}-results")),
        }
    }

    fn cargo(&self, extra: &[&str]) -> std::process::Command {
        let manifest = ["--manifest-path", SUITE[0]];
        let bench = ["bench", "--locked", "--bench", "instructions"];
        let args = [&bench, &manifest[..], extra].concat();
        let mut command = tools::command("cargo", &args, &self.tree);
        command.env("CARGO_TARGET_DIR", &self.build);
        command
    }

    fn build(&self) -> Result<(), Fail> {
        let built = self
            .cargo(&["--no-run"])
            .stdout(std::io::stderr())
            .status()
            .map_err(|e| format!("cargo bench: {e}"))?;
        if built.success() {
            return Ok(());
        }
        let tree = self.tree.display();
        Err(Fail::Failed(format!(
            "cargo bench --no-run in {tree}: {built}"
        )))
    }

    fn run(&self, against: Option<&Self>) -> Result<String, Fail> {
        let (results, mode) = match against {
            Some(other) => (&other.results, "--baseline=base"),
            None => (&self.results, "--save-baseline=base"),
        };
        if against.is_none() {
            tools::fresh_directory(results)?;
        }
        let home = format!("--home={}", results.display());
        let text = tools::text(self.cargo(&["--", &home, "--output-format=json", mode]))?;
        let source = self.tree.join("dev/benchmarks/benches/instructions.rs");
        let source = std::fs::read_to_string(source).map_err(|e| e.to_string())?;
        let written = source.matches("#[bench::").count();
        let ran = benchmarks(&text)?.len();
        if ran != written {
            return Err(format!("{ran} benchmarks ran, the source has {written}").into());
        }
        Ok(text)
    }

    fn lock(&self) -> Result<String, String> {
        hyrax::artifact::file_hash(&self.tree.join(LOCK)).map_err(|e| format!("{LOCK}: {e}"))
    }
}

fn suite(tree: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut hashes = BTreeMap::new();
    if !tree.join(SUITE[0]).exists() {
        return Ok(hashes);
    }
    for path in SUITE {
        for file in files(&tree.join(path))? {
            let name = file.strip_prefix(tree).map_err(|e| e.to_string())?;
            let hash = hyrax::artifact::file_hash(&file).map_err(|e| e.to_string())?;
            hashes.insert(name.to_string_lossy().into_owned(), hash);
        }
    }
    Ok(hashes)
}

fn files(path: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_file() {
        return Ok(vec![path.to_owned()]);
    }
    let mut all = Vec::new();
    for entry in std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))? {
        all.extend(files(&entry.map_err(|e| e.to_string())?.path())?);
    }
    Ok(all)
}

fn install(from: &Path, to: &Path) -> Result<(), String> {
    let mut wanted = Vec::new();
    for path in SUITE {
        if to.join(path).is_dir() {
            std::fs::remove_dir_all(to.join(path)).map_err(|e| format!("{path}: {e}"))?;
        }
        wanted.extend(files(&from.join(path))?);
    }
    if !to.join(LOCK).exists() {
        wanted.push(from.join(LOCK));
    }
    for file in wanted {
        let target = to.join(file.strip_prefix(from).map_err(|e| e.to_string())?);
        std::fs::create_dir_all(target.parent().ok_or("no parent")?)
            .and_then(|()| std::fs::copy(&file, &target))
            .map_err(|e| format!("{}: {e}", target.display()))?;
    }
    Ok(())
}

#[derive(Debug, serde::Serialize)]
struct Row {
    benchmark: String,
    metric: &'static str,
    before: u64,
    after: u64,
    limit: u64,
}

impl Row {
    fn problem(&self) -> Option<String> {
        let (before, after, limit) = (self.before, self.after, self.limit);
        let over = u128::from(after) * 100 > u128::from(before) * u128::from(100 + limit);
        let what = format!("{}: {}", self.benchmark, self.metric);
        over.then(|| format!("{what} {before} -> {after}, the limit is +{limit} %"))
    }
}

fn names(rows: &[Row]) -> BTreeSet<String> {
    rows.iter().map(|row| row.benchmark.clone()).collect()
}

/// Compare here, not in Gungraun: without a baseline it only prints what it measured and exits
/// with 0. What it says about the base has to be what the base itself reported.
fn compare(before: &str, after: &str) -> Result<Vec<Row>, Fail> {
    let (before, after) = (benchmarks(before)?, benchmarks(after)?);
    if after.is_empty() || !before.keys().eq(after.keys()) {
        let (one, two) = (before.keys(), after.keys());
        return Err(format!("different benchmarks ran: {one:?} and {two:?}").into());
    }
    let mut rows = Vec::new();
    for (name, benchmark) in &after {
        for (tool, metric, limit) in LIMITS {
            let old = metric_value(&before[name], tool, metric, "new");
            let repeated = metric_value(benchmark, tool, metric, "old");
            let new = metric_value(benchmark, tool, metric, "new");
            let (Some(old), Some(repeated), Some(new)) = (old, repeated, new) else {
                return Err(format!("{name}: {metric} was not compared").into());
            };
            if old != repeated {
                let reason = format!("{name}: {metric} of the base is both {old} and {repeated}");
                return Err(reason.into());
            }
            rows.push(Row {
                benchmark: name.clone(),
                metric,
                before: old,
                after: new,
                limit,
            });
        }
    }
    Ok(rows)
}

fn metric_value(benchmark: &Value, tool: &str, metric: &str, side: &str) -> Option<u64> {
    let profiles = benchmark["profiles"].as_array()?;
    let mut of_tool = profiles.iter().filter(|profile| profile["tool"] == tool);
    let (Some(profile), None) = (of_tool.next(), of_tool.next()) else {
        return None;
    };
    profile["data"]["total"]["metrics"][metric]["values"][side].as_u64()
}

fn benchmarks(output: &str) -> Result<BTreeMap<String, Value>, String> {
    let mut all = BTreeMap::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let benchmark: Value = serde_json::from_str(line).map_err(|e| format!("gungraun: {e}"))?;
        let function = benchmark["function_name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or("gungraun: missing function_name")?;
        let id = benchmark["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or("gungraun: missing benchmark id")?;
        let name = format!("{function}.{id}");
        if all.insert(name.clone(), benchmark).is_some() {
            return Err(format!("gungraun: {name} is there twice"));
        }
    }
    Ok(all)
}

pub fn profile(root: &Path, kind: Kind) -> Check {
    let directory = tools::target_dir(root).join("profile");
    tools::fresh_directory(&directory)?;
    let place = |name: &str| directory.join(name).to_string_lossy().into_owned();
    match kind {
        Kind::Cpu if cfg!(target_os = "macos") => {
            tools::require("samply", root)?;
            let output = place("cpu.json.gz");
            let options = [
                "record",
                "--save-only",
                "--unstable-presymbolicate",
                "-o",
                &output,
            ];
            traced(root, "samply", &options)?;
            let bytes = std::fs::metadata(&output)
                .map_err(|e| format!("samply: {e}"))?
                .len();
            if bytes == 0 {
                return Err("samply wrote an empty profile".into());
            }
            Ok(json!({"kind":"cpu","profile":output,"open":format!("samply load {output}")}))
        }
        Kind::Cpu => {
            tools::require_system("perf", &["version"], root)?;
            let (data, report) = (place("cpu.perf"), place("cpu.txt"));
            // The software clock also works in virtual machines without hardware counters.
            let options = [
                "record",
                "-e",
                "cpu-clock:u",
                "-F",
                "1999",
                "-g",
                "-o",
                &data,
            ];
            traced(root, "perf", &options)?;
            let mut args = vec!["report", "-i", &data, "--stdio", "--no-children"];
            args.extend(["-g", "none", "--percent-limit", "1"]);
            let text = tools::text(tools::command("perf", &args, root))?;
            std::fs::write(&report, &text).map_err(|e| e.to_string())?;
            let top = hottest(&text)?;
            Ok(json!({"kind":"cpu","profile":data,"report":report,"top":top}))
        }
        Kind::System if !cfg!(target_os = "linux") => Err(Fail::Unverified(
            "strace needs Linux: scripts/devtools.py docker cargo xtask profile --kind system"
                .into(),
        )),
        Kind::System => {
            tools::require_system("strace", &["-V"], root)?;
            let trace = place("system.strace");
            let filter = "trace=%file,%process,fsync,fdatasync,sync,ftruncate";
            traced(root, "strace", &["-f", "-qq", "-o", &trace, "-e", filter])?;
            let text = std::fs::read_to_string(&trace).map_err(|e| e.to_string())?;
            let calls = syscalls(&text);
            if calls.is_empty() {
                return Err("strace recorded no system calls".into());
            }
            Ok(json!({"kind":"system","trace":trace,"calls":calls}))
        }
    }
}

/// A test binary that finds no test also exits with 0.
fn traced(root: &Path, program: &str, options: &[&str]) -> Result<(), Fail> {
    let binary = pipeline_binary(root)?;
    let args = [options, &["--", &binary, "--exact", PIPELINE]].concat();
    let out = tools::command(program, &args, &root.join("crates/hyrax"))
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(Fail::Failed(format!("{program}: {}\n{text}", out.status)));
    }
    if !text.contains("test result: ok. 1 passed; 0 failed") {
        return Err(format!("the pipeline did not run as one test:\n{text}").into());
    }
    Ok(())
}

/// `perf report` exits with 0 even when nothing was sampled.
fn hottest(report: &str) -> Result<Vec<String>, String> {
    let lines = report
        .lines()
        .filter(|line| line.contains('%') && !line.starts_with('#'));
    let words = lines.map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "));
    let top: Vec<_> = words.take(15).collect();
    if top.is_empty() {
        Err("perf recorded no samples".into())
    } else {
        Ok(top)
    }
}

/// Counts, unlike times, survive strace's own overhead.
fn syscalls(trace: &str) -> Vec<(String, usize)> {
    let mut counts = BTreeMap::<String, usize>::new();
    for line in trace.lines() {
        // "1234 openat(...": skip the pid; "<... wait4 resumed>" is the second half of a call.
        let call = line
            .split_once(' ')
            .map_or("", |(_, rest)| rest.trim_start());
        if let Some((name, _)) = call.split_once('(')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            *counts.entry(name.to_owned()).or_default() += 1;
        }
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    counts
}

fn pipeline_binary(root: &Path) -> Result<String, Fail> {
    let args = [
        "test",
        "--locked",
        "--workspace",
        "--features",
        "hyrax/test-support",
        "--profile",
        "pipeline",
        "--no-run",
        "--message-format=json",
    ];
    let mut command = tools::command("cargo", &args, root);
    let out = command
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(Fail::Failed(format!(
            "building the pipeline: {}",
            out.status
        )));
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|artifact| artifact["target"]["name"] == "e2e")
        .and_then(|artifact| artifact["executable"].as_str().map(str::to_owned))
        .ok_or_else(|| "cargo did not report the e2e test binary".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measured(name: &str, old: Option<u64>, new: u64) -> String {
        let values = |scale: u64| match old {
            Some(old) => json!({"values":{"old":old * scale,"new":new * scale}}),
            None => json!({"values":{"new":new * scale}}),
        };
        let total = |metrics: Value| json!({"total":{"metrics":metrics}});
        json!({"function_name":name,"id":"x","profiles":[
            {"tool":"Callgrind","data":total(json!({"Ir":values(100)}))},
            {"tool":"DHAT","data":total(json!({"TotalBytes":values(8),"TotalBlocks":values(1)}))},
        ]})
        .to_string()
    }

    #[test]
    fn only_a_real_comparison_can_pass() {
        let pair = |old, one, two| {
            let (a, b) = (measured("a", old, one), measured("b", old, two));
            format!("{a}\n{b}\n")
        };
        let problems = |before: &str, after: &str| {
            let rows = compare(before, after).unwrap();
            assert_eq!(rows.len(), names(&rows).len() * 3);
            rows.iter().filter_map(Row::problem).collect::<Vec<_>>()
        };
        let base = pair(None, 100, 100);
        assert!(problems(&base, &pair(Some(100), 100, 104)).is_empty());
        assert_eq!(
            problems(&base, &pair(Some(100), 100, 106)),
            ["b.x: Ir 10000 -> 10600, the limit is +5 %"]
        );
        let from_nothing = problems(&measured("a", None, 0), &measured("a", Some(0), 1));
        assert_eq!(from_nothing.len(), 3);
        let alone = measured("a", None, 100);
        let other = measured("a", Some(1_000), 200);
        for (before, after) in [
            (&alone, &*alone),
            (&alone, &other),
            (&base, &alone),
            (&String::new(), ""),
            (&alone, "{"),
        ] {
            let result = compare(before, after);
            assert!(matches!(result, Err(Fail::Broken(_))), "{after}");
        }
    }

    #[test]
    fn an_empty_profile_is_noticed() {
        assert!(hottest("# Samples: 0  of event 'cpu-clock:u'\n#\n\n").is_err());
        let report = "# Overhead  Command\n    12.50%  e2e  libc.so  [.] memcpy\n";
        assert_eq!(hottest(report).unwrap(), ["12.50% e2e libc.so [.] memcpy"]);
    }

    #[test]
    fn system_calls_are_counted_once_each() {
        let trace = "10 openat(AT_FDCWD, \"a\") = 3\n10 fsync(3 <unfinished ...>\n\
                     11 openat(AT_FDCWD, \"b(c\") = 4\n10 <... fsync resumed>) = 0\n\
                     11 +++ exited with 0 +++\n11 --- SIGCHLD {si_signo=SIGCHLD} ---\n";
        let expected = [("openat".to_owned(), 2), ("fsync".to_owned(), 1)];
        assert_eq!(syscalls(trace), expected);
    }
}
