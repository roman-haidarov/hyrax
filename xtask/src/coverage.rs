use crate::{
    source::Items,
    tools::{self, Check, Fail},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// However good the total looks, these must have been run: file, function.
const SCENARIOS: [(&str, &str, &str); 9] = [
    (
        "cancellation and process cleanup",
        "process.rs",
        "stop_child",
    ),
    ("cancelled helper commands", "command.rs", "stop"),
    ("recovery after a crash", "recovery.rs", "reconcile"),
    ("quarantine", "recovery.rs", "ensure_no_quarantine"),
    ("purge", "purge.rs", "clear_locked"),
    (
        "container ownership",
        "sandbox.rs",
        "OwnedContainer::cleanup",
    ),
    ("snapshot integrity", "snapshot.rs", "verify"),
    ("credential scan", "snapshot.rs", "looks_like_credential"),
    ("redaction", "redaction.rs", "Redactor::feed"),
];

type Lines = BTreeMap<String, BTreeMap<usize, u64>>;

/// What `cargo llvm-cov nextest` sets for itself. With it, listing and running the tests share one
/// build instead of two.
fn environment(root: &Path, build: &Path) -> Result<Vec<(String, String)>, Fail> {
    let mut command = tools::command("cargo", &["llvm-cov", "show-env"], root);
    command.env("CARGO_TARGET_DIR", build);
    let text = tools::text(command)?;
    let variables: Option<Vec<_>> = text.lines().map(variable).collect();
    let variables = variables.ok_or("cargo llvm-cov show-env: a line is not NAME=value")?;
    if variables
        .iter()
        .any(|(name, _)| name == "LLVM_PROFILE_FILE")
    {
        return Ok(variables);
    }
    Err("cargo llvm-cov show-env does not say where the profiles go".into())
}

fn variable(line: &str) -> Option<(String, String)> {
    let (name, value) = line.split_once('=')?;
    let quoted = value
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''));
    let value = quoted.unwrap_or(value);
    (!value.contains('\'')).then(|| (name.to_owned(), value.to_owned()))
}

pub fn coverage(root: &Path) -> Check {
    tools::require("cargo-llvm-cov", root)?;
    tools::require("cargo-nextest", root)?;
    let directory = tools::target_dir(root).join("coverage-check");
    tools::fresh_directory(&directory)?;
    let report = directory.join("coverage.lcov");
    let build = tools::target_dir(root).join("llvm-cov-target");
    let environment = environment(root, &build)?;
    let instrumented = |args: &[&str]| {
        let mut command = tools::command("cargo", args, root);
        command
            .env("CARGO_TARGET_DIR", &build)
            .envs(environment.iter().cloned());
        command
    };
    // Profiles of earlier runs would count as well.
    tools::text(instrumented(&["llvm-cov", "clean", "--workspace"]))?;
    strays(root, |path| std::fs::remove_file(path))?;
    let options = [
        "--locked",
        "--workspace",
        "--all-targets",
        "--features",
        "hyrax/test-support",
    ];
    let list = ["nextest", "list", "--message-format", "json"];
    let inventory = tools::text(instrumented(&[&list[..], &options].concat()))?;
    let expected = expected_tests(&inventory)?;
    let run = [
        "nextest",
        "run",
        "--no-tests=fail",
        "--no-fail-fast",
        "--test-threads",
        crate::THREADS,
        "--message-format",
        "libtest-json-plus",
    ];
    let run = instrumented(&[&run[..], &options].concat())
        .env("NEXTEST_EXPERIMENTAL_LIBTEST_JSON", "1")
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("cargo nextest: {e}"))?;
    if !run.status.success() {
        return Err(Fail::Failed(format!("the tests: {}", run.status)));
    }
    let executed = String::from_utf8_lossy(&run.stdout);
    std::fs::write(directory.join("inventory.json"), &inventory).map_err(|e| e.to_string())?;
    std::fs::write(directory.join("executed.jsonl"), &*executed).map_err(|e| e.to_string())?;
    let actual = completed_tests(&executed)?;
    verify_tests(&expected, &actual)?;
    // Hyrax starts its children with an empty environment, so they do not hear where to put their
    // counts and leave them where they stand. Without them a fifth of the code looks untested.
    let children = strays(root, |path| {
        let name = path.file_name().unwrap_or_default();
        std::fs::copy(path, build.join(name)).and_then(|_| std::fs::remove_file(path))
    })?;
    let path = report.to_string_lossy();
    // Files under tests/ are left out by default, and with them the proof that they ran.
    let filter = "--no-default-ignore-filename-regex";
    let args = [
        "llvm-cov",
        "report",
        filter,
        "--lcov",
        "--output-path",
        &path,
    ];
    tools::text(instrumented(&args))?;
    let text =
        std::fs::read_to_string(&report).map_err(|e| format!("{}: {e}", report.display()))?;
    let lines = parse(&text, root)?;
    let targets = targets(root)?;
    let missing = missing_coverage(&lines, &targets, &expected);
    if !missing.is_empty() {
        return Err(format!("these tests are not in the coverage report: {missing:?}").into());
    }
    let scenarios = scenarios(root, &lines)?;
    let shipped = lines
        .iter()
        .filter(|(file, _)| file.starts_with("crates/hyrax/src/"));
    let mut production = Vec::new();
    for (file, covered) in shipped {
        let text = std::fs::read_to_string(root.join(file)).map_err(|e| e.to_string())?;
        let items = Items::parse(&text).map_err(|e| e.to_string())?;
        production.extend(
            covered
                .iter()
                .filter(|(line, _)| !items.in_tests(**line))
                .map(|(_, count)| *count),
        );
    }
    let shipped = production;
    let covered = shipped.iter().filter(|count| **count > 0).count();
    if children == 0 {
        return Err(
            "no child process left its counts; coverage.rs looks in the wrong place".into(),
        );
    }
    Ok(json!({
        "tests_executed": actual.len(), "report": report, "children": children, "files_with_tests": targets.len(),
        "scenarios": scenarios, "lines": shipped.len(), "covered_lines": covered,
    }))
}

fn strays(root: &Path, each: impl Fn(&Path) -> std::io::Result<()>) -> Result<usize, String> {
    let mut count = 0;
    for package in std::fs::read_dir(root.join("crates")).map_err(|e| e.to_string())? {
        let package = package.map_err(|e| e.to_string())?.path();
        if !package.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&package).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "profraw")
            {
                each(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                count += 1;
            }
        }
    }
    Ok(count)
}

fn parse(lcov: &str, root: &Path) -> Result<Lines, String> {
    let mut all = Lines::new();
    let mut file = String::new();
    for line in lcov.lines() {
        if let Some(path) = line.strip_prefix("SF:") {
            let path = Path::new(path);
            file = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .into_owned();
        } else if let Some(entry) = line.strip_prefix("DA:") {
            let mut parts = entry.split(',');
            let mut next = || parts.next().and_then(|n| n.parse::<u64>().ok());
            let (Some(number), Some(count)) = (next(), next()) else {
                return Err(format!("the coverage report is damaged: {line:?}"));
            };
            let number = usize::try_from(number).map_err(|e| e.to_string())?;
            *all.entry(file.clone())
                .or_default()
                .entry(number)
                .or_default() += count;
        }
    }
    if all.is_empty() {
        return Err("the coverage report is empty".into());
    }
    Ok(all)
}

fn expected_tests(text: &str) -> Result<BTreeSet<String>, Fail> {
    let inventory: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let suites = inventory["rust-suites"]
        .as_object()
        .ok_or("nextest has no suites")?;
    let mut tests = BTreeSet::new();
    for suite in suites.values() {
        let package = suite["package-name"]
            .as_str()
            .ok_or("nextest suite has no package")?;
        let binary = suite["binary-name"]
            .as_str()
            .ok_or("nextest suite has no binary")?;
        let cases = suite["testcases"]
            .as_object()
            .ok_or("nextest suite has no cases")?;
        for (name, case) in cases {
            if case["ignored"]
                .as_bool()
                .ok_or("nextest case has no ignored flag")?
            {
                continue;
            }
            if !tests.insert(format!("{package}::{binary}${name}")) {
                return Err("ambiguous nextest test name".into());
            }
        }
    }
    if tests.is_empty() {
        return Err("nextest listed zero active tests".into());
    }
    Ok(tests)
}

fn completed_tests(text: &str) -> Result<BTreeSet<String>, Fail> {
    let mut tests = BTreeSet::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let entry: Value = serde_json::from_str(line).map_err(|e| format!("nextest event: {e}"))?;
        if entry["type"] == "test" && entry["event"] == "ok" {
            let name = entry["name"].as_str().ok_or("nextest event lacks a name")?;
            if !tests.insert(name.into()) {
                return Err(format!("nextest reported {name} twice").into());
            }
        }
    }
    Ok(tests)
}

fn verify_tests(expected: &BTreeSet<String>, actual: &BTreeSet<String>) -> Result<(), Fail> {
    if expected != actual {
        let missing: Vec<_> = expected.difference(actual).collect();
        let extra: Vec<_> = actual.difference(expected).collect();
        return Err(format!(
            "nextest test inventory mismatch: missing {missing:?}, extra {extra:?}"
        )
        .into());
    }
    Ok(())
}

fn targets(root: &Path) -> Result<BTreeMap<String, Items>, String> {
    let mut files = Vec::new();
    for directory in [
        "crates/hyrax/tests",
        "crates/hyrax-fakecli/tests",
        "crates/hyrax/src",
        "crates/hyrax-fakecli/src",
        "xtask/src",
    ] {
        crate::lint::rust_files(&root.join(directory), &mut files).map_err(|e| e.to_string())?;
    }
    let mut targets = BTreeMap::new();
    for path in files {
        let name = path
            .strip_prefix(root)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))?;
        if text.contains("#[test]") || text.contains("#[tokio::test") || text.contains("proptest!")
        {
            let items = Items::parse(&text).map_err(|e| format!("{name}: {e}"))?;
            targets.insert(name, items);
        }
    }
    Ok(targets)
}

fn matches_test(file: &str, name: &str, expected: &str) -> bool {
    let package = if file.starts_with("xtask/") {
        "xtask"
    } else if file.starts_with("crates/hyrax-fakecli/") {
        "hyrax-fakecli"
    } else {
        "hyrax"
    };
    let Some((binary, test)) = expected.split_once('$') else {
        return false;
    };
    binary.starts_with(&format!("{package}::"))
        && (test == name
            || test
                .strip_suffix(name)
                .is_some_and(|prefix| prefix.ends_with("::")))
}

fn missing_coverage(
    lines: &Lines,
    targets: &BTreeMap<String, Items>,
    expected: &BTreeSet<String>,
) -> Vec<String> {
    let mut missing = Vec::new();
    for (file, items) in targets {
        for (name, first, last) in items.test_cases() {
            if expected.iter().any(|test| matches_test(file, name, test)) {
                let ran = lines
                    .get(file)
                    .is_some_and(|lines| lines.range(first..=last).any(|(_, count)| *count > 0));
                if !ran {
                    missing.push(format!("{file}:{name}"));
                }
            }
        }
    }
    missing
}

fn scenarios(root: &Path, lines: &Lines) -> Result<BTreeMap<&'static str, Value>, Fail> {
    let mut shares = BTreeMap::new();
    let mut weak = Vec::new();
    for (scenario, file, function) in SCENARIOS {
        let file = format!("crates/hyrax/src/{file}");
        let text = std::fs::read_to_string(root.join(&file)).map_err(|e| format!("{file}: {e}"))?;
        let items = Items::parse(&text).map_err(|e| format!("{file}: {e}"))?;
        let Some((first, last)) = items.functions(function).next() else {
            return Err(format!("{scenario}: {file} has no {function}; update coverage.rs").into());
        };
        let ran = lines
            .get(&file)
            .map(|lines| lines.range(first..=last).map(|(_, count)| *count));
        let ran: Vec<u64> = ran.into_iter().flatten().collect();
        let share = ran.iter().filter(|count| **count > 0).count() * 100 / ran.len().max(1);
        shares.insert(scenario, json!(share));
        if share < 50 {
            weak.push(format!("{scenario}: {share} % of {function} in {file}"));
        }
    }
    if weak.is_empty() {
        return Ok(shares);
    }
    Err(Fail::Failed(format!("the tests do not reach {weak:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_test_file_and_missing_nextest_event_are_not_a_pass() {
        let source = "fn shipped() {}\n#[cfg(test)]\nmod tests {\n #[test]\n fn one() {}\n #[test]\n fn two() {}\n}\n";
        let items = Items::parse(source).unwrap();
        let file = "crates/hyrax/src/a.rs".to_owned();
        let targets = [(file.clone(), items)].into_iter().collect();
        let inventory = [
            "hyrax::hyrax$a::tests::one".into(),
            "hyrax::hyrax$a::tests::two".into(),
        ]
        .into_iter()
        .collect();
        let text = format!("SF:/w/{file}\nDA:1,7\nDA:5,1\nDA:7,0\nend_of_record\n");
        let lines = parse(&text, Path::new("/w")).unwrap();
        assert_eq!(
            missing_coverage(&lines, &targets, &inventory),
            [format!("{file}:tests::two")]
        );
        let only = completed_tests(
            "{\"type\":\"test\",\"event\":\"ok\",\"name\":\"hyrax::hyrax$a::tests::one\"}",
        )
        .unwrap();
        assert!(verify_tests(&inventory, &only).is_err());
    }

    #[test]
    fn the_variables_of_cargo_llvm_cov_are_read() {
        let pair = |name: &str, value: &str| Some((name.to_owned(), value.to_owned()));
        assert_eq!(variable("A='/x y/%p'"), pair("A", "/x y/%p"));
        assert_eq!(variable("B=--cfg=c"), pair("B", "--cfg=c"));
        for line in ["export", "A='it'\\''s'", "A='open"] {
            assert_eq!(variable(line), None, "{line}");
        }
    }

    #[test]
    fn an_empty_or_damaged_report_is_refused() {
        for text in [
            "",
            "SF:/w/a.rs\n",
            "SF:/w/a.rs\nDA:x,1\n",
            "SF:/w/a.rs\nDA:1\n",
        ] {
            assert!(parse(text, Path::new("/w")).is_err(), "{text:?}");
        }
    }
}
