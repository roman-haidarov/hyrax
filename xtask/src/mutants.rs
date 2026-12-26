use crate::tools::{self, Check, Fail};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::ExitStatus,
};

const SOURCES: [&str; 2] = [
    ":(glob)crates/*/src/**/*.rs",
    ":(glob,exclude)crates/hyrax-fakecli/**",
];
const UNIT_TESTS: [&str; 2] = ["--", "--lib"];
const ALL_TESTS: [&str; 3] = ["--", "--test-threads", crate::THREADS];
/// For the whole run of the tests. .config/nextest.toml ends a single test that hangs long before
/// that, and the mutant counts as caught by it; what still runs into this limit is not explained.
const SECONDS: &str = "900";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Caught,
    Missed,
    Timeout,
    Unviable,
}

type Outcomes = BTreeMap<String, Outcome>;

struct Run<'a> {
    root: &'a Path,
    patch: String,
    output: PathBuf,
    /// Never the target directory of the project. cargo-mutants builds a copy of the tree, and to
    /// Cargo that is the same package: the next `cargo test` would run the last mutant.
    build: PathBuf,
}

impl Run<'_> {
    fn command(&self, extra: &[&str]) -> std::process::Command {
        let output = self.output.to_string_lossy();
        let mut args = vec!["mutants", "--in-diff", &self.patch, "--output", &output];
        args.extend(["--features", "hyrax/test-support", "--test-tool", "nextest"]);
        args.extend(["--cargo-arg=--locked", "--timeout", SECONDS]);
        // Exclusions in .cargo/mutants.toml would make the list shorter without a word.
        args.extend(["--no-config", "--colors", "never"]);
        args.extend(extra);
        let mut command = tools::command("cargo", &args, self.root);
        // Mutants are built once and thrown away; debug information only slows the linker.
        command
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .env("CARGO_PROFILE_TEST_DEBUG", "0")
            .env("CARGO_TARGET_DIR", &self.build);
        command
    }

    /// Keep the dependencies, but nothing that an earlier run built from a mutant.
    fn clean(&self) -> Result<(), Fail> {
        let mut command = tools::command("cargo", &["clean", "--locked", "--workspace"], self.root);
        command.env("CARGO_TARGET_DIR", &self.build);
        tools::text(command).map(drop)
    }

    fn list(&self) -> Result<BTreeSet<String>, Fail> {
        let text = tools::text(self.command(&["--list", "--json"]))?;
        // Where there is nothing to mutate it prints nothing, not an empty list.
        let text = if text.trim().is_empty() { "[]" } else { &text };
        let all: Vec<Value> =
            serde_json::from_str(text).map_err(|e| format!("the list of mutants: {e}"))?;
        let names = all
            .iter()
            .map(|mutant| mutant["name"].as_str().map(str::to_owned));
        let names: Option<BTreeSet<_>> = names.collect();
        let names = names.ok_or("the list of mutants has one without a name")?;
        if names.len() != all.len() {
            return Err("the list of mutants contains duplicate names".into());
        }
        Ok(names)
    }

    fn test(&self, expected: &BTreeSet<String>, tests: &[&str]) -> Result<Outcomes, Fail> {
        self.clean()?;
        let names: Vec<_> = expected.iter().map(|name| exactly(name)).collect();
        let mut args: Vec<_> = names.iter().flat_map(|name| ["--re", name]).collect();
        args.extend(tests);
        let status = self
            .command(&args)
            .stdout(std::io::stderr())
            .status()
            .map_err(|e| format!("cargo mutants: {e}"))?;
        let path = self.output.join("mutants.out/outcomes.json");
        let bytes = std::fs::read(&path)
            .map_err(|e| format!("cargo mutants ({status}) left no {}: {e}", path.display()))?;
        let outcomes = read(&bytes, &self.output.join("mutants.out"))?;
        agree(status, &outcomes, expected)?;
        Ok(outcomes)
    }
}

fn exactly(name: &str) -> String {
    let mut pattern = String::from("^");
    for c in name.chars() {
        if c.is_ascii() && !c.is_ascii_alphanumeric() && !"<>".contains(c) {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern + "$"
}

fn read(bytes: &[u8], directory: &Path) -> Result<Outcomes, Fail> {
    let report: Value = serde_json::from_slice(bytes).map_err(|e| format!("outcomes.json: {e}"))?;
    let mut outcomes = Outcomes::new();
    let mut baseline = false;
    for entry in report["outcomes"]
        .as_array()
        .ok_or("outcomes.json has no outcomes")?
    {
        let summary = entry["summary"].as_str().unwrap_or_default();
        if entry["scenario"] == "Baseline" {
            if baseline {
                return Err("duplicate mutation baseline".into());
            }
            if summary != "Success" {
                return Err(Fail::Failed(format!(
                    "the tests fail without a mutant: {summary}"
                )));
            }
            let phases = entry["phase_results"].as_array();
            baseline = phases.is_some_and(|all| all.iter().any(|phase| phase["phase"] == "Test"));
            continue;
        }
        let name = entry["scenario"]["Mutant"]["name"]
            .as_str()
            .ok_or("a mutant has no name")?;
        let outcome = match summary {
            "CaughtMutant" => Outcome::Caught,
            "MissedMutant" => Outcome::Missed,
            "Timeout" => Outcome::Timeout,
            "Unviable" => {
                let log = entry["log_path"].as_str().unwrap_or_default();
                let log = std::fs::read_to_string(directory.join(log));
                // "error[E0277]": the compiler refused the mutant. A full disk also ends here.
                if !log.is_ok_and(|text| text.contains("error[E")) {
                    return Err(format!("{name} was not built, for no reason of its own").into());
                }
                Outcome::Unviable
            }
            other => return Err(format!("{name}: unknown outcome {other:?}").into()),
        };
        if outcomes.insert(name.to_owned(), outcome).is_some() {
            return Err(format!("duplicate mutant outcome: {name}").into());
        }
    }
    if !baseline {
        return Err("the tests were not run without a mutant".into());
    }
    Ok(outcomes)
}

fn agree(status: ExitStatus, outcomes: &Outcomes, expected: &BTreeSet<String>) -> Result<(), Fail> {
    let absent: Vec<_> = expected
        .iter()
        .filter(|name| !outcomes.contains_key(*name))
        .collect();
    if !absent.is_empty() || outcomes.len() != expected.len() {
        let (got, want) = (outcomes.len(), expected.len());
        return Err(format!("{got} mutants in the report, {want} expected: {absent:?}").into());
    }
    let has = |outcome| outcomes.values().any(|found| *found == outcome);
    // 3 hides 2, so the code alone never says that nothing survived.
    let consistent = match status.code() {
        Some(0) => !has(Outcome::Missed) && !has(Outcome::Timeout),
        Some(2) => has(Outcome::Missed) && !has(Outcome::Timeout),
        Some(3) => has(Outcome::Timeout),
        _ => false,
    };
    if consistent {
        Ok(())
    } else {
        Err(format!("{status} contradicts the report").into())
    }
}

fn changes(root: &Path, base: &str, index: &Path) -> Result<String, Fail> {
    let git = |args: &[&str]| tools::git_apart(args, root, index);
    git(&["read-tree", base])?;
    git(&[&["add", "--intent-to-add", "--force", "--"], &SOURCES[..]].concat())?;
    // Spelled out, because the configuration of the user can change each of them.
    let form = [
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
    ];
    let prefixes = ["--src-prefix=a/", "--dst-prefix=b/", base, "--"];
    git(&[&["diff"], &form[..], &prefixes, &SOURCES].concat())
}

fn unknown_files(root: &Path, patch: &str) -> Result<Vec<String>, Fail> {
    let mut args = vec!["mutants", "--list-files", "--json", "--no-config"];
    args.extend(["--colors", "never"]);
    let text = tools::text(tools::command("cargo", &args, root))?;
    let listed: Vec<Value> = serde_json::from_str(&text).map_err(|e| format!("files: {e}"))?;
    let listed: BTreeSet<_> = listed
        .iter()
        .filter_map(|file| file["path"].as_str())
        .collect();
    let changed = patch.lines().filter_map(|line| line.strip_prefix("+++ b/"));
    // Modules that are nothing but tests have no mutants.
    let tests = |file: &&str| file.ends_with("/tests.rs") || file.contains("/tests/");
    let unknown = changed.filter(|file| !tests(file) && !listed.contains(file));
    Ok(unknown.map(str::to_owned).collect())
}

#[derive(Clone, Copy)]
pub struct Shard {
    index: usize,
    count: usize,
}

impl std::str::FromStr for Shard {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let numbers = text.split_once('/').map(|(k, n)| (k.parse(), n.parse()));
        match numbers {
            Some((Ok(index), Ok(count))) if (1..=count).contains(&index) => {
                Ok(Self { index, count })
            }
            _ => Err("expected K/N with K from 1 to N".into()),
        }
    }
}

impl Shard {
    fn of(self, names: BTreeSet<String>) -> BTreeSet<String> {
        names
            .into_iter()
            .skip(self.index - 1)
            .step_by(self.count)
            .collect()
    }
}

pub fn mutants(root: &Path, base: &str, all_tests: bool, shard: Shard) -> Check {
    tools::require("cargo-mutants", root)?;
    tools::require("cargo-nextest", root)?;
    let base = tools::merge_base(root, base)?;
    let output = tools::target_dir(root).join("mutants");
    tools::fresh_directory(&output)?;
    let patch = changes(root, &base, &output.join("index"))?;
    let nothing = |reason: &str| Ok(json!({"not_applicable":reason,"base":base}));
    if patch.is_empty() {
        return nothing("no source changes");
    }
    let unknown = unknown_files(root, &patch)?;
    if !unknown.is_empty() {
        return Err(Fail::Failed(format!("no module includes {unknown:?}")));
    }
    let path = output.join("changes.diff");
    std::fs::write(&path, &patch).map_err(|e| e.to_string())?;
    let run = Run {
        root,
        patch: path.to_string_lossy().into_owned(),
        output,
        build: tools::target_dir(root).join("mutants-build"),
    };
    let expected = shard.of(run.list()?);
    if expected.is_empty() {
        // Comments, types and constants; every file was found, and the list was readable.
        return nothing("nothing in the changed lines can be mutated");
    }
    let mut outcomes = run.test(&expected, &UNIT_TESTS)?;
    let open: BTreeSet<_> = select(&outcomes, &[Outcome::Missed, Outcome::Timeout]).collect();
    if all_tests && !open.is_empty() {
        let open = open.into_iter().cloned().collect();
        outcomes.extend(run.test(&open, &ALL_TESTS)?);
    }
    verdict(&base, &outcomes)
}

fn select<'a>(outcomes: &'a Outcomes, kinds: &'a [Outcome]) -> impl Iterator<Item = &'a String> {
    let selected = outcomes
        .iter()
        .filter(|(_, outcome)| kinds.contains(outcome));
    selected.map(|(name, _)| name)
}

fn verdict(base: &str, outcomes: &Outcomes) -> Check {
    let names = |outcome| select(outcomes, &[outcome]).cloned().collect::<Vec<_>>();
    let (caught, unviable) = (names(Outcome::Caught).len(), names(Outcome::Unviable));
    let (missed, slow) = (names(Outcome::Missed), names(Outcome::Timeout));
    if !missed.is_empty() {
        return Err(Fail::Failed(format!(
            "{} mutants survived, {caught} were caught; add a test for each, or tell the owner why \
             it changes nothing:\n{}",
            missed.len(),
            missed.join("\n")
        )));
    }
    if !slow.is_empty() {
        return Err(Fail::Unverified(format!(
            "with these mutants the tests did not end in {SECONDS} seconds, and no single test was \
             to blame:\n{}",
            slow.join("\n")
        )));
    }
    let mut result = json!({"base":base,"mutants":outcomes.len(),"caught":caught,
        "unviable":unviable});
    if caught == 0 {
        result["not_applicable"] = json!("the compiler refuses every mutant of these lines");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn report(entries: &[(&str, &str)]) -> Vec<u8> {
        let mutants = entries.iter().map(|(name, summary)| {
            json!({"scenario":{"Mutant":{"name":name}},"summary":summary,"log_path":"log"})
        });
        let test = json!([{"phase":"Test","duration":1.5}]);
        let baseline = json!({"scenario":"Baseline","summary":"Success","phase_results":test});
        let all: Vec<_> = std::iter::once(baseline).chain(mutants).collect();
        serde_json::to_vec(&json!({ "outcomes": all })).unwrap()
    }

    fn outcomes(entries: &[(&str, &str)]) -> Outcomes {
        read(&report(entries), Path::new("/nonexistent")).unwrap()
    }

    fn ended(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    #[test]
    fn only_a_complete_report_that_agrees_with_the_exit_code_counts() {
        let names = |all: &[&str]| all.iter().map(|name| (*name).to_owned()).collect();
        let one = outcomes(&[("a", "CaughtMutant"), ("b", "MissedMutant")]);
        assert_eq!(agree(ended(2), &one, &names(&["a", "b"])), Ok(()));
        for code in [0, 1, 3, 4, 70] {
            assert!(
                agree(ended(code), &one, &names(&["a", "b"])).is_err(),
                "{code}"
            );
        }
        assert!(
            agree(ended(2), &one, &names(&["a", "b", "c"])).is_err(),
            "one is absent"
        );
        assert!(
            agree(ended(2), &one, &names(&["a"])).is_err(),
            "one from another run"
        );
        assert!(agree(ended(2), &one, &names(&["a", "c"])).is_err());
        let slow = outcomes(&[("a", "Timeout"), ("b", "MissedMutant")]);
        assert_eq!(agree(ended(3), &slow, &names(&["a", "b"])), Ok(()));
        assert!(agree(ended(2), &slow, &names(&["a", "b"])).is_err());
    }

    #[test]
    fn a_damaged_report_is_not_a_pass() {
        let read = |bytes: &[u8]| read(bytes, Path::new("/nonexistent"));
        for bytes in [&b""[..], b"{", b"{}", b"{\"outcomes\":[]}"] {
            assert!(matches!(read(bytes), Err(Fail::Broken(_))));
        }
        assert!(matches!(
            read(&report(&[("a", "Success")])),
            Err(Fail::Broken(_))
        ));
        assert!(matches!(
            read(&report(&[("a", "Unviable")])),
            Err(Fail::Broken(_))
        ));
        let failing = String::from_utf8(report(&[]))
            .unwrap()
            .replace("Success", "Failure");
        assert!(matches!(read(failing.as_bytes()), Err(Fail::Failed(_))));
    }

    #[test]
    fn only_a_caught_mutant_is_a_pass() {
        let all = |entries: &[(&str, Outcome)]| {
            let entries = entries
                .iter()
                .map(|(name, outcome)| ((*name).to_owned(), *outcome));
            verdict("base", &entries.collect())
        };
        let caught = ("a", Outcome::Caught);
        let passed = all(&[caught, ("b", Outcome::Unviable)]).unwrap();
        assert_eq!(
            (&passed["caught"], &passed["not_applicable"]),
            (&json!(1), &json!(null))
        );
        let refused = all(&[("b", Outcome::Unviable)]).unwrap();
        assert!(refused["not_applicable"].is_string());
        let survivor = all(&[caught, ("b.rs:1", Outcome::Missed), ("c", Outcome::Timeout)]);
        assert!(matches!(survivor, Err(Fail::Failed(text)) if text.contains("b.rs:1")));
        assert!(matches!(
            all(&[caught, ("b", Outcome::Timeout)]),
            Err(Fail::Unverified(_))
        ));
    }

    #[test]
    fn the_shards_together_are_every_mutant_once() {
        let names: BTreeSet<_> = (0..10).map(|n| format!("m{n}")).collect();
        let shard = |text: &str| text.parse::<Shard>().unwrap().of(names.clone());
        let parts = [shard("1/3"), shard("2/3"), shard("3/3")];
        assert_eq!(parts.iter().map(BTreeSet::len).sum::<usize>(), 10);
        assert_eq!(parts.into_iter().flatten().collect::<BTreeSet<_>>(), names);
        for text in ["0/3", "4/3", "1/0", "1", "a/b"] {
            assert!(text.parse::<Shard>().is_err(), "{text}");
        }
    }

    #[test]
    fn a_name_is_not_read_as_a_pattern() {
        assert_eq!(exactly("a.rs: + -> V<u8>"), r"^a\.rs\:\ \+\ \->\ V<u8>$");
    }
}
