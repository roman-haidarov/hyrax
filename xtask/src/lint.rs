//! Static analysis with a ratchet. Debt that already exists is recorded in
//! dev/quality-baseline.json, one entry per finding; anything else fails. The baseline itself is
//! compared with that of the base revision, so it cannot be raised to make a finding pass.
use crate::{
    source::{Foreign, Items},
    tools::{self, Check, Fail},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
};

const BASELINE: &str = "dev/quality-baseline.json";
const RULES: &str = "dev/ast-grep/sgconfig.yml";
const RATCHETED: [&str; 10] = [
    "clippy::cognitive_complexity",
    "clippy::disallowed_methods",
    "clippy::expect_used",
    "clippy::inefficient_to_string",
    "clippy::large_futures",
    "clippy::large_stack_arrays",
    "clippy::needless_pass_by_value",
    "clippy::redundant_clone",
    "clippy::too_many_lines",
    "clippy::unwrap_used",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Error,
    Debt,
    Advice,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Finding {
    kind: Kind,
    rule: String,
    file: String,
    line: usize,
    last_line: usize,
    offset: usize,
    item: String,
    code: String,
    size: usize,
    message: String,
}

impl Finding {
    fn at(kind: Kind, rule: &str, file: &str, line: usize, message: String) -> Self {
        Self {
            kind,
            rule: rule.into(),
            file: file.into(),
            line,
            last_line: line,
            offset: 0,
            item: String::new(),
            code: String::new(),
            size: 0,
            message,
        }
    }

    /// Survives edits elsewhere in the file, unlike a line number, and does not let a new finding
    /// take the place of an old one, unlike a count.
    fn fingerprint(&self) -> String {
        let parts = [&self.rule, &self.file, &self.item, &self.code];
        parts.map(String::as_str).join(" | ")
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Allowed {
    count: usize,
    size: usize,
}

type Baseline = BTreeMap<String, Allowed>;

struct Sources(BTreeMap<String, (String, Items)>);

impl Sources {
    fn read(root: &Path) -> Result<Self, String> {
        let mut files = Vec::new();
        for directory in ["crates/hyrax/src", "crates/hyrax-fakecli/src", "xtask/src"] {
            rust_files(&root.join(directory), &mut files)
                .map_err(|e| format!("{directory}: {e}"))?;
        }
        let mut sources = BTreeMap::new();
        for path in files {
            let name = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))?;
            // Code that does not parse is the compiler's to report.
            let items = Items::parse(&text).unwrap_or_default();
            sources.insert(name.into_owned(), (text, items));
        }
        Ok(Self(sources))
    }

    fn around(&self, file: &str, line: usize) -> &str {
        self.0.get(file).map_or("", |(_, items)| items.around(line))
    }

    fn counts(&self, file: &str, line: usize) -> bool {
        (file.starts_with("crates/hyrax/src/") || file.starts_with("xtask/src/"))
            && !self
                .0
                .get(file)
                .is_some_and(|(_, items)| items.in_tests(line))
    }
}

pub(crate) fn rust_files(directory: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            rust_files(&path, files)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    Ok(())
}

/// The hash keeps two long snippets apart.
fn normalized(code: &str) -> String {
    let code = code.split_whitespace().collect::<Vec<_>>().join(" ");
    match code.char_indices().nth(100) {
        Some((end, _)) => {
            let hash = hyrax::artifact::sha256(code.as_bytes());
            format!("{}… {}", &code[..end], &hash[..8])
        }
        None => code,
    }
}

fn number(value: &Value) -> usize {
    value.as_u64().and_then(|n| n.try_into().ok()).unwrap_or(0)
}

fn string(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_owned()
}

fn fmt(root: &Path, findings: &mut BTreeSet<Finding>) -> Result<(), Fail> {
    let out = tools::capture("cargo", &["fmt", "--all", "--", "--check"], root)?;
    let text = String::from_utf8_lossy(&out.stdout);
    let before = findings.len();
    let places = text
        .lines()
        .filter_map(|line| line.strip_prefix("Diff in "));
    for place in places {
        let (path, line) = place
            .trim_end_matches(':')
            .rsplit_once(':')
            .ok_or("rustfmt: no line")?;
        let line = line.parse().map_err(|_| format!("rustfmt: {place}"))?;
        let file = path.strip_prefix(&*root.to_string_lossy()).unwrap_or(path);
        let file = file.trim_start_matches('/');
        let message = "run cargo fmt --all".into();
        findings.insert(Finding::at(Kind::Error, "rustfmt", file, line, message));
    }
    agree("rustfmt", &out, findings.len() - before)
}

fn agree(tool: &str, out: &std::process::Output, errors: usize) -> Result<(), Fail> {
    if out.status.success() == (errors == 0) {
        return Ok(());
    }
    let reason = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    Err(format!(
        "{tool}: {}, but {errors} errors in its report\n{reason}",
        out.status
    )
    .into())
}

fn shear(root: &Path, findings: &mut BTreeSet<Finding>) -> Result<(), Fail> {
    tools::require("cargo-shear", root)?;
    let args = ["shear", "--locked", "--deny-warnings", "--format=json"];
    let out = tools::capture("cargo", &args, root)?;
    let report: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "cargo-shear: {e}\n{}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
    })?;
    let found = report["findings"]
        .as_array()
        .ok_or("cargo-shear: no findings in the report")?;
    for finding in found {
        let text = |key: &str| string(&finding[key]);
        let found = Finding::at(
            Kind::Error,
            &text("code"),
            &text("file"),
            0,
            text("message"),
        );
        findings.insert(found);
    }
    agree("cargo-shear", &out, found.len())
}

fn measured(rule: &str, message: &str) -> usize {
    if !["clippy::cognitive_complexity", "clippy::too_many_lines"].contains(&rule) {
        return 0;
    }
    let inside = message.rsplit_once('(').map_or("", |(_, rest)| rest);
    inside
        .split('/')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

fn clippy(root: &Path, sources: &Sources, findings: &mut BTreeSet<Finding>) -> Result<(), Fail> {
    let mut production = BTreeSet::new();
    let release = ["--release", "--package", "hyrax", "--lib", "--bins"];
    clippy_config(root, sources, &mut production, &release)?;
    let development = [
        "--workspace",
        "--all-targets",
        "--features",
        "hyrax/test-support",
    ];
    clippy_config(root, sources, findings, &development)?;
    // A warning in both configurations is one finding, not two. Keep the worse size.
    for item in production {
        let same = findings
            .iter()
            .find(|old| same_clippy_site(old, &item))
            .cloned();
        if let Some(old) = same {
            if old.size < item.size {
                findings.remove(&old);
                findings.insert(item);
            }
        } else {
            findings.insert(item);
        }
    }
    Ok(())
}

fn same_clippy_site(one: &Finding, two: &Finding) -> bool {
    one.kind == two.kind
        && one.rule == two.rule
        && one.file == two.file
        && one.offset == two.offset
        && one.item == two.item
        && one.code == two.code
}

fn clippy_config(
    root: &Path,
    sources: &Sources,
    findings: &mut BTreeSet<Finding>,
    configuration: &[&str],
) -> Result<(), Fail> {
    let mut args = vec!["clippy", "--locked"];
    args.extend_from_slice(configuration);
    args.extend(["--message-format=json", "--"]);
    args.extend(RATCHETED.iter().flat_map(|lint| ["-W", *lint]));
    let mut command = tools::command("cargo", &args, root);
    let out = command
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cargo clippy: {e}"))?;
    let mut finished = None;
    let mut errors = 0;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line: Value = serde_json::from_str(line).map_err(|e| format!("cargo clippy: {e}"))?;
        if line["reason"] == "build-finished" {
            finished = line["success"].as_bool();
        }
        if line["reason"] != "compiler-message" {
            continue;
        }
        let message = &line["message"];
        errors += usize::from(message["level"] == "error");
        let rule = message["code"]["code"].as_str().unwrap_or("rustc");
        let spans = message["spans"].as_array();
        let span = spans.and_then(|all| all.iter().find(|span| span["is_primary"] == true));
        let text = string(&message["message"]);
        let Some(span) = span else {
            // "3 warnings emitted" has no place; neither has an error of the linker.
            if message["level"] == "error" && !text.starts_with("aborting due to") {
                let text = string(&message["rendered"]);
                findings.insert(Finding::at(Kind::Error, rule, "", 0, text));
            }
            continue;
        };
        let file = string(&span["file_name"]);
        let first = number(&span["line_start"]);
        let offset = number(&span["byte_start"]);
        let debt = RATCHETED.contains(&rule);
        if debt && !sources.counts(&file, first) {
            continue;
        }
        let size = measured(rule, &text);
        let source = sources.0.get(&file).map_or("", |(text, _)| text);
        let code = source
            .get(offset..number(&span["byte_end"]))
            .unwrap_or_default();
        findings.insert(Finding {
            kind: if debt { Kind::Debt } else { Kind::Error },
            rule: rule.into(),
            item: sources.around(&file, first).into(),
            line: first,
            last_line: number(&span["line_end"]),
            offset,
            code: if size == 0 {
                normalized(code)
            } else {
                String::new()
            },
            size,
            message: if debt {
                text
            } else {
                string(&message["rendered"])
            },
            file,
        });
    }
    if finished != Some(out.status.success()) {
        return Err(format!("cargo clippy stopped early: {}", out.status).into());
    }
    if out.status.success() {
        Ok(())
    } else {
        agree("cargo clippy", &out, errors)
    }
}

fn ast_grep(root: &Path, sources: &Sources, findings: &mut BTreeSet<Finding>) -> Result<(), Fail> {
    tools::require("ast-grep", root)?;
    let tests = ["test", "-c", RULES, "--skip-snapshot-tests"];
    let tested = tools::capture("ast-grep", &tests, root)?;
    if !tested.status.success() {
        let text = String::from_utf8_lossy(&tested.stdout).into_owned();
        return Err(format!("the rules in dev/ast-grep fail their own tests:\n{text}").into());
    }
    let args = [
        "scan",
        "-c",
        RULES,
        "--json=stream",
        "crates/hyrax/src",
        "xtask/src",
    ];
    let out = tools::capture("ast-grep", &args, root)?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let found: Value = serde_json::from_str(line).map_err(|e| format!("ast-grep: {e}"))?;
        let file = string(&found["file"]);
        let first = number(&found["range"]["start"]["line"]) + 1;
        if !sources.counts(&file, first) {
            continue;
        }
        findings.insert(Finding {
            kind: Kind::Debt,
            rule: string(&found["ruleId"]),
            item: sources.around(&file, first).into(),
            line: first,
            last_line: number(&found["range"]["end"]["line"]) + 1,
            offset: number(&found["range"]["byteOffset"]["start"]),
            code: normalized(found["text"].as_str().unwrap_or_default()),
            size: 0,
            message: string(&found["message"]),
            file,
        });
    }
    // Every rule is a warning, so a scan that worked exits with 0.
    agree("ast-grep", &out, 0)
}

fn jscpd(root: &Path, sources: &Sources, findings: &mut BTreeSet<Finding>) -> Result<(), Fail> {
    tools::require("jscpd", root)?;
    let output = report_directory(root).join("jscpd");
    tools::fresh_directory(&output)?;
    let directory = output.to_string_lossy();
    let scanned = "crates/hyrax/src";
    let mut args = vec![scanned, "--min-tokens", "80", "--min-lines", "8"];
    args.extend([
        "--reporters",
        "json",
        "--fail-on-empty",
        "--output",
        &directory,
    ]);
    let out = tools::capture("jscpd", &args, root)?;
    agree("jscpd", &out, 0)?;
    let bytes =
        std::fs::read(output.join("jscpd-report.json")).map_err(|e| format!("jscpd: {e}"))?;
    let found: Value = serde_json::from_slice(&bytes).map_err(|e| format!("jscpd: {e}"))?;
    for pair in found["duplicates"]
        .as_array()
        .ok_or("jscpd: no duplicates in the report")?
    {
        let place = |side: &str| {
            let file = format!("{scanned}/{}", string(&pair[side]["name"]));
            (
                file,
                number(&pair[side]["start"]),
                number(&pair[side]["end"]),
            )
        };
        let (mut one, mut two) = (place("firstFile"), place("secondFile"));
        if two < one {
            std::mem::swap(&mut one, &mut two);
        }
        // A copy usually starts at the end of the previous function; its middle says more.
        let around = |(file, first, last): &(String, usize, usize)| {
            sources
                .around(file, usize::midpoint(*first, *last))
                .to_owned()
        };
        findings.insert(Finding {
            kind: Kind::Debt,
            rule: "jscpd".into(),
            item: around(&one),
            code: format!("{} | {}", two.0, around(&two)),
            line: one.1,
            last_line: one.2,
            offset: two.1,
            size: number(&pair["lines"]),
            message: format!("{} lines also at {}:{}", pair["lines"], two.0, two.1),
            file: one.0,
        });
    }
    Ok(())
}

/// rustfmt leaves a whole statement alone when it cannot fit one long literal in it, and
/// `--check` still passes. Indent every line by one more space: whatever rustfmt does not
/// put back is code that it no longer formats.
fn rustfmt_gaps(
    root: &Path,
    sources: &Sources,
    findings: &mut BTreeSet<Finding>,
) -> Result<(), Fail> {
    for (file, (text, _)) in &sources.0 {
        let Ok(foreign) = Foreign::parse(text) else {
            continue;
        };
        let mut shifted = String::with_capacity(text.len() * 2);
        for (line, number) in text.split_inclusive('\n').zip(1..) {
            if line.starts_with(' ') && !foreign.literal.contains(&number) {
                shifted.push(' ');
            }
            shifted.push_str(line);
        }
        // Without `--check` in between, code that does not parse ends up here.
        let Some(formatted) = rustfmt(root, shifted)? else {
            continue;
        };
        for ((was, now), line) in text.lines().zip(formatted.lines()).zip(1..) {
            let expected = foreign.literal.contains(&line) || foreign.macros.contains(&line);
            if was != now && !expected {
                let message = "rustfmt skips this line; shorten the long literal near it".into();
                findings.insert(Finding::at(
                    Kind::Advice,
                    "rustfmt-gaps",
                    file,
                    line,
                    message,
                ));
            }
        }
    }
    Ok(())
}

fn rustfmt(root: &Path, text: String) -> Result<Option<String>, String> {
    let args = ["--edition", "2024", "--emit", "stdout"];
    let mut child = tools::command("rustfmt", &args, root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("rustfmt: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("rustfmt: no stdin")?;
    // rustfmt reads everything before it writes, but do not depend on that.
    let writer = std::thread::spawn(move || stdin.write_all(text.as_bytes()));
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let written = writer.join().is_ok_and(|result| result.is_ok());
    let formatted = String::from_utf8(out.stdout).ok();
    Ok(formatted.filter(|_| written && out.status.success()))
}

fn analyze(root: &Path) -> Result<BTreeSet<Finding>, Fail> {
    let sources = Sources::read(root)?;
    let mut findings = BTreeSet::new();
    fmt(root, &mut findings)?;
    shear(root, &mut findings)?;
    clippy(root, &sources, &mut findings)?;
    ast_grep(root, &sources, &mut findings)?;
    jscpd(root, &sources, &mut findings)?;
    rustfmt_gaps(root, &sources, &mut findings)?;
    Ok(findings)
}

fn debt(findings: &BTreeSet<Finding>) -> Baseline {
    let mut all = Baseline::new();
    for finding in findings.iter().filter(|f| f.kind == Kind::Debt) {
        let entry = all.entry(finding.fingerprint()).or_default();
        entry.count += 1;
        entry.size = entry.size.max(finding.size);
    }
    all
}

fn total(baseline: &Baseline) -> usize {
    baseline.values().map(|allowed| allowed.count).sum()
}

/// What `now` has that `allowed` does not. An old long function may grow by a tenth, or no line
/// could be added to it; the baseline keeps the old size, so this does not add up.
fn growth<'a>(allowed: &Baseline, now: &'a Baseline) -> Vec<&'a str> {
    let grown = now.iter().filter(|(fingerprint, found)| {
        let limit = allowed.get(*fingerprint).copied().unwrap_or_default();
        found.count > limit.count || found.size > limit.size + limit.size / 10
    });
    grown.map(|(fingerprint, _)| fingerprint.as_str()).collect()
}

/// The allowance itself must never increase; the tolerance is for code, not the allowance.
fn raised<'a>(trusted: &Baseline, candidate: &'a Baseline) -> Vec<&'a str> {
    candidate
        .iter()
        .filter(|(key, found)| {
            let allowed = trusted.get(*key).copied().unwrap_or_default();
            !trusted.contains_key(*key) || found.count > allowed.count || found.size > allowed.size
        })
        .map(|(key, _)| key.as_str())
        .collect()
}

fn parse(bytes: &[u8]) -> Result<Baseline, Fail> {
    serde_json::from_slice(bytes).map_err(|e| format!("{BASELINE}: {e}").into())
}

fn recorded(root: &Path) -> Result<Baseline, Fail> {
    let bytes = std::fs::read(root.join(BASELINE)).map_err(|e| format!("{BASELINE}: {e}"))?;
    parse(&bytes)
}

/// The baseline of the base revision; none before the revision that introduces the file.
fn trusted(root: &Path, base: &str) -> Result<(String, Option<Baseline>), Fail> {
    let commit = tools::merge_base(root, base)?;
    let listed = tools::git(&["ls-tree", "--name-only", &commit, "--", BASELINE], root)?;
    let baseline = match listed.trim() {
        "" => None,
        _ => {
            let text = tools::git(&["show", &format!("{commit}:{BASELINE}")], root)?;
            Some(parse(text.as_bytes())?)
        }
    };
    Ok((commit, baseline))
}

fn report_directory(root: &Path) -> PathBuf {
    tools::target_dir(root).join("lint")
}

#[derive(Serialize)]
struct Report<'a> {
    base: &'a str,
    baseline_checked: bool,
    new_debt: Vec<&'a str>,
    raised_baseline: Vec<&'a str>,
    findings: &'a BTreeSet<Finding>,
}

pub fn lint(root: &Path, base: &str) -> Check {
    let directory = report_directory(root);
    tools::fresh_directory(&directory)?;
    let recorded = recorded(root)?;
    let (commit, trusted) = trusted(root, base)?;
    let findings = analyze(root)?;
    let now = debt(&findings);
    let report = Report {
        base: &commit,
        baseline_checked: trusted.is_some(),
        new_debt: growth(&recorded, &now),
        raised_baseline: trusted
            .as_ref()
            .map_or_else(Vec::new, |old| raised(old, &recorded)),
        findings: &findings,
    };
    let path = directory.join("report.json");
    let bytes = serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?;
    std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let bad = |finding: &&Finding| match finding.kind {
        Kind::Error => true,
        Kind::Debt => report.new_debt.contains(&finding.fingerprint().as_str()),
        Kind::Advice => false,
    };
    let mut rules = BTreeSet::new();
    for finding in findings.iter().filter(bad) {
        let Finding {
            rule,
            file,
            line,
            message,
            ..
        } = finding;
        eprintln!("\nerror: {rule} at {file}:{line}\n{message}");
        rules.insert(rule);
    }
    for fingerprint in &report.raised_baseline {
        eprintln!("\nerror: {BASELINE} was raised since {commit}: {fingerprint}");
    }
    if !rules.is_empty() || !report.raised_baseline.is_empty() {
        let raised = report.raised_baseline.len();
        return Err(Fail::Failed(format!(
            "new findings of {rules:?}; {raised} entries added to the baseline; see {}",
            path.display()
        )));
    }
    let gone = total(&recorded).saturating_sub(total(&now));
    if gone > 0 {
        eprintln!("{gone} old findings are gone; run `cargo xtask baseline` to lock that in");
    }
    let advice = findings.iter().filter(|f| f.kind == Kind::Advice).count();
    Ok(json!({
        "report": path, "base": commit, "baseline_checked": report.baseline_checked,
        "debt": total(&now), "fixed_since_baseline": gone, "advice": advice,
    }))
}

/// Lower the baseline to what is there now. Raising it takes a flag here, and still fails `lint`
/// until the owner has the change in the base revision.
pub fn baseline(root: &Path, accept_increase: bool) -> Check {
    let findings = analyze(root)?;
    if findings.iter().any(|finding| finding.kind == Kind::Error) {
        return Err(Fail::Failed(
            "fix the errors of `cargo xtask lint` first".into(),
        ));
    }
    let old = if root.join(BASELINE).exists() {
        recorded(root)?
    } else {
        Baseline::new()
    };
    let mut now = debt(&findings);
    let grown: Vec<String> = growth(&old, &now).into_iter().map(str::to_owned).collect();
    if !grown.is_empty() && !accept_increase {
        return Err(Fail::Failed(format!(
            "the baseline may only shrink; new: {grown:#?}"
        )));
    }
    for (fingerprint, found) in &mut now {
        if let Some(limit) = old
            .get(fingerprint)
            .filter(|_| !grown.contains(fingerprint))
        {
            found.size = found.size.min(limit.size);
        }
    }
    // One line per entry, so that a diff shows what was added.
    let line = |(fingerprint, found): (&String, &Allowed)| {
        let found = serde_json::to_string(found)?;
        Ok(format!(
            "  {}: {found}",
            serde_json::to_string(fingerprint)?
        ))
    };
    let lines: Result<Vec<_>, serde_json::Error> = now.iter().map(line).collect();
    let text = format!(
        "{{\n{}\n}}\n",
        lines.map_err(|e| e.to_string())?.join(",\n")
    );
    std::fs::write(root.join(BASELINE), text).map_err(|e| e.to_string())?;
    Ok(json!({"before":total(&old),"after":total(&now),"added":grown}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(item: &str, code: &str, size: usize, offset: usize) -> Finding {
        Finding {
            offset,
            item: item.into(),
            code: code.into(),
            size,
            ..Finding::at(Kind::Debt, "clippy::expect_used", "a.rs", 1, String::new())
        }
    }

    fn all(findings: impl IntoIterator<Item = Finding>) -> Baseline {
        debt(&findings.into_iter().collect())
    }

    #[test]
    fn a_new_finding_cannot_take_the_place_of_an_old_one() {
        let old = all([
            finding("one", "x.expect(\"a\")", 0, 1),
            finding("two", "y.unwrap()", 0, 9),
        ]);
        assert!(growth(&old, &old).is_empty());
        let fewer = all([finding("one", "x.expect(\"a\")", 0, 700)]);
        assert!(growth(&old, &fewer).is_empty(), "moved down and one fixed");
        let swapped = all([
            finding("one", "x.expect(\"a\")", 0, 1),
            finding("three", "z.unwrap()", 0, 9),
        ]);
        assert_eq!(
            growth(&old, &swapped),
            ["clippy::expect_used | a.rs | three | z.unwrap()"]
        );
        let twice = all([1, 2, 9].map(|at| finding("one", "x.expect(\"a\")", 0, at)));
        assert_eq!(growth(&old, &twice).len(), 1);
    }

    #[test]
    fn a_long_function_may_change_but_not_keep_growing() {
        let old = all([finding("long", "", 200, 1)]);
        assert!(growth(&old, &all([finding("long", "", 220, 1)])).is_empty());
        assert_eq!(growth(&old, &all([finding("long", "", 221, 1)])).len(), 1);
        assert_eq!(raised(&old, &all([finding("long", "", 201, 1)])).len(), 1);
        assert!(raised(&old, &all([finding("long", "", 199, 1)])).is_empty());
    }

    #[test]
    fn code_is_compared_without_its_layout() {
        assert_eq!(normalized("a\n    .b( c )"), "a .b( c )");
        let (one, two) = (normalized(&"x".repeat(200)), normalized(&"x".repeat(201)));
        assert!(one != two && one.chars().count() < 120);
        let text = "this function has too many lines (112/100)";
        assert_eq!(measured("clippy::too_many_lines", text), 112);
        assert_eq!(measured("clippy::unwrap_used", text), 0);
    }

    #[test]
    fn a_damaged_baseline_and_a_contradicting_exit_code_are_not_a_pass() {
        assert!(matches!(parse(b"{"), Err(Fail::Broken(_))));
        assert!(matches!(parse(b"{\"a\":1}"), Err(Fail::Broken(_))));
        let ended = |code: i32| std::process::Output {
            status: std::os::unix::process::ExitStatusExt::from_raw(code << 8),
            stdout: vec![],
            stderr: vec![],
        };
        assert!(agree("t", &ended(0), 0).is_ok() && agree("t", &ended(1), 2).is_ok());
        assert!(matches!(agree("t", &ended(1), 0), Err(Fail::Broken(_))));
        assert!(matches!(agree("t", &ended(0), 1), Err(Fail::Broken(_))));
    }
}
