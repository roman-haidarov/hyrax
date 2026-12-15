#![forbid(unsafe_code)]

use crate::{
    Error, Result, artifact,
    domain::{Category, ProviderName, Role, Severity},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Done,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MapOutput {
    pub status: Status,
    pub summary: String,
    pub decisions: Vec<String>,
    pub requests: Vec<String>,
    pub areas: Vec<Area>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Area {
    pub id: String,
    pub title: String,
    pub paths: Vec<String>,
    pub problem_classes: Vec<Category>,
    pub critical: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanOutput {
    pub status: Status,
    pub summary: String,
    pub decisions: Vec<String>,
    pub requests: Vec<String>,
    pub findings: Vec<ScanFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanFinding {
    pub title: String,
    pub category: Category,
    pub severity: Severity,
    pub file: String,
    pub line_start: u32,
    pub line_end: u32,
    pub evidence: String,
    pub reasoning: String,
    pub reproduction_idea: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AggregateOutput {
    pub status: Status,
    pub summary: String,
    pub decisions: Vec<String>,
    pub requests: Vec<String>,
    pub groups: Vec<AggregateGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AggregateGroup {
    pub source_ids: Vec<String>,
    pub title: String,
    pub category: Category,
    pub severity: Severity,
    pub file: String,
    pub line_start: u32,
    pub line_end: u32,
    pub evidence: String,
    pub reasoning: String,
    pub reproduction_idea: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Supported,
    Refuted,
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyOutput {
    pub status: Status,
    pub summary: String,
    pub decisions: Vec<String>,
    pub requests: Vec<String>,
    pub verdict: Verdict,
    pub code_path: Vec<String>,
    pub evidence: String,
    pub reasoning: String,
}

pub fn schema_for(role: Role) -> Value {
    let schema = match role {
        Role::Planner => schemars::schema_for!(MapOutput),
        Role::Scanner => schemars::schema_for!(ScanOutput),
        Role::Aggregator => schemars::schema_for!(AggregateOutput),
        Role::Verifier => schemars::schema_for!(VerifyOutput),
        _ => schemars::schema_for!(ScanOutput),
    };
    let mut value = serde_json::to_value(schema).unwrap_or(Value::Null);
    strip_formats(&mut value);
    value
}

fn strip_formats(v: &mut Value) {
    match v {
        Value::Object(map) => {
            map.remove("format");
            map.values_mut().for_each(strip_formats);
        }
        Value::Array(items) => items.iter_mut().for_each(strip_formats),
        _ => {}
    }
}

pub const SCHEMA_ROLES: [(Role, &str); 4] = [
    (Role::Planner, "planner"),
    (Role::Scanner, "scanner"),
    (Role::Aggregator, "aggregator"),
    (Role::Verifier, "verifier"),
];

pub fn embedded_prompt(role: Role) -> &'static str {
    match role {
        Role::Planner => include_str!("../../../prompts/planner.md"),
        Role::Scanner => include_str!("../../../prompts/scanner.md"),
        Role::Aggregator => include_str!("../../../prompts/aggregator.md"),
        Role::Verifier => include_str!("../../../prompts/verifier.md"),
        _ => include_str!("../../../prompts/scanner.md"),
    }
}

pub const RULES: &str = include_str!("../../../prompts/rules.md");
pub const CODEX_RULES: &str = include_str!("../../../prompts/rules-codex.md");

pub fn load_prompt(config_dir: &Path, role: Role) -> Result<String> {
    let path = config_dir
        .join("prompts")
        .join(format!("{}.md", role.as_str()));
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.is_file() && m.len() <= 64 * 1024 => Ok(std::fs::read_to_string(path)?),
        Ok(_) => Err(Error::Usage(format!(
            "{}: prompt override must be a regular file of at most 64 KiB",
            path.display()
        ))),
        Err(_) => Ok(embedded_prompt(role).to_owned()),
    }
}

pub fn render(
    template: &str,
    role: Role,
    provider: ProviderName,
    card: &Value,
    schema: &Value,
) -> String {
    let card = serde_json::to_string_pretty(card).unwrap_or_default();
    let schema = serde_json::to_string(schema).unwrap_or_default();
    let rules = if provider == ProviderName::Codex {
        CODEX_RULES
    } else {
        RULES
    };
    template
        .replace("{{role}}", role.as_str())
        .replace("{{rules}}", rules)
        .replace("{{task}}", &card)
        .replace("{{schema}}", &schema)
}

fn check_text(field: &str, s: &str, max: usize, allow_empty: bool) -> Result<()> {
    if (!allow_empty && s.trim().is_empty()) || s.len() > max || s.contains('\0') {
        return Err(Error::Policy(format!(
            "{field}: {} bytes (allowed {}..={max})",
            s.len(),
            if allow_empty { 0 } else { 1 }
        )));
    }
    Ok(())
}

fn check_common(summary: &str, decisions: &[String], requests: &[String]) -> Result<()> {
    check_text("summary", summary, 8 * 1024, true)?;
    if decisions.len() > 64 || requests.len() > 64 {
        return Err(Error::Policy("at most 64 decisions/requests".into()));
    }
    for d in decisions.iter().chain(requests) {
        check_text("decision/request", d, 2048, false)?;
    }
    Ok(())
}

pub fn check_relative(path: &str) -> Result<()> {
    if path.len() > 1024 || path.contains(['\\', '\n', '\r']) {
        return Err(Error::Policy(format!("invalid path: {path}")));
    }
    artifact::validate_relative(Path::new(path))
}

pub fn clamp_evidence(s: &str) -> String {
    let mut out: String = s.lines().take(20).collect::<Vec<_>>().join("\n");
    if out.len() > 4096 {
        let mut cut = 4096;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

fn check_location(file: &str, start: u32, end: u32) -> Result<()> {
    check_relative(file)?;
    if start == 0 || end < start || end - start > 2000 {
        return Err(Error::Policy(format!(
            "invalid line range {start}..{end} in {file}"
        )));
    }
    Ok(())
}

pub fn parse_map(v: &Value, max_areas: usize) -> Result<MapOutput> {
    let o: MapOutput = serde_json::from_value(v.clone())?;
    check_common(&o.summary, &o.decisions, &o.requests)?;
    if o.status == Status::Done && o.areas.is_empty() {
        return Err(Error::Policy("map returned no areas".into()));
    }
    if o.areas.len() > max_areas {
        return Err(Error::Policy(format!(
            "map returned more than {max_areas} areas"
        )));
    }
    for a in &o.areas {
        check_text("area.id", &a.id, 64, false)?;
        check_text("area.title", &a.title, 300, false)?;
        if a.paths.is_empty() || a.paths.len() > 500 {
            return Err(Error::Policy("area paths: 1..=500".into()));
        }
        for p in &a.paths {
            check_relative(p.trim_end_matches('/'))?;
        }
    }
    Ok(o)
}

pub fn parse_scan(v: &Value) -> Result<ScanOutput> {
    let mut o: ScanOutput = serde_json::from_value(v.clone())?;
    check_common(&o.summary, &o.decisions, &o.requests)?;
    if o.findings.len() > 100 {
        return Err(Error::Policy("at most 100 findings per scan".into()));
    }
    for f in &mut o.findings {
        check_text("finding.title", &f.title, 300, false)?;
        check_location(&f.file, f.line_start, f.line_end)?;
        check_text("finding.reasoning", &f.reasoning, 8 * 1024, false)?;
        check_text(
            "finding.reproduction_idea",
            &f.reproduction_idea,
            4 * 1024,
            true,
        )?;
        f.evidence = clamp_evidence(&f.evidence);
    }
    Ok(o)
}

pub fn parse_aggregate(v: &Value, sources: &[String]) -> Result<AggregateOutput> {
    let mut o: AggregateOutput = serde_json::from_value(v.clone())?;
    check_common(&o.summary, &o.decisions, &o.requests)?;
    let mut seen = std::collections::BTreeSet::new();
    for g in &mut o.groups {
        if g.source_ids.is_empty() {
            return Err(Error::Policy("aggregate group without sources".into()));
        }
        for id in &g.source_ids {
            if !sources.contains(id) {
                return Err(Error::Policy(format!("aggregate references unknown {id}")));
            }
            if !seen.insert(id.clone()) {
                return Err(Error::Policy(format!("{id} appears in two groups")));
            }
        }
        check_text("group.title", &g.title, 300, false)?;
        check_location(&g.file, g.line_start, g.line_end)?;
        check_text("group.reasoning", &g.reasoning, 8 * 1024, false)?;
        check_text(
            "group.reproduction_idea",
            &g.reproduction_idea,
            4 * 1024,
            true,
        )?;
        g.evidence = clamp_evidence(&g.evidence);
    }
    if seen.len() != sources.len() {
        let missing: Vec<_> = sources.iter().filter(|s| !seen.contains(*s)).collect();
        return Err(Error::Policy(format!(
            "aggregate dropped source findings: {missing:?}"
        )));
    }
    Ok(o)
}

pub fn parse_verify(v: &Value) -> Result<VerifyOutput> {
    let mut o: VerifyOutput = serde_json::from_value(v.clone())?;
    check_common(&o.summary, &o.decisions, &o.requests)?;
    if o.code_path.len() > 64 {
        return Err(Error::Policy("code_path: at most 64 steps".into()));
    }
    for step in &o.code_path {
        check_text("code_path step", step, 1024, false)?;
    }
    check_text("verify.reasoning", &o.reasoning, 8 * 1024, true)?;
    o.evidence = clamp_evidence(&o.evidence);
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn codex_can_read_snapshot_without_allowing_project_execution() {
        let template = embedded_prompt(Role::Scanner);
        let card = json!({"files": ["src/total.py"]});
        let schema = schema_for(Role::Scanner);
        let codex = render(template, Role::Scanner, ProviderName::Codex, &card, &schema);
        let claude = render(
            template,
            Role::Scanner,
            ProviderName::Claude,
            &card,
            &schema,
        );
        assert!(codex.contains("Use only static file-inspection commands"));
        assert!(codex.contains("Never execute project code"));
        assert!(claude.contains("never run shell commands"));
        assert!(!claude.contains("Use only static file-inspection commands"));
    }
    #[test]
    fn schemas_compile_without_remote_references() {
        for (role, _) in SCHEMA_ROLES {
            let schema = schema_for(role);
            jsonschema::draft202012::new(&schema).unwrap();
            assert!(!schema.to_string().contains("\"format\""));
        }
    }
    #[test]
    fn aggregate_must_keep_every_source() {
        let group = json!({"source_ids":["F-1"],"title":"t","category":"security","severity":"high","file":"a.rs","line_start":1,"line_end":2,"evidence":"x","reasoning":"r","reproduction_idea":""});
        let out =
            json!({"status":"done","summary":"","decisions":[],"requests":[],"groups":[group]});
        assert!(parse_aggregate(&out, &["F-1".into()]).is_ok());
        assert!(parse_aggregate(&out, &["F-1".into(), "F-2".into()]).is_err());
        let dup = json!({"status":"done","summary":"","decisions":[],"requests":[],"groups":[group, group]});
        assert!(parse_aggregate(&dup, &["F-1".into()]).is_err());
    }
    #[test]
    fn scan_paths_and_evidence_are_bounded() {
        let mk = |file: &str| json!({"status":"done","summary":"","decisions":[],"requests":[],"findings":[{"title":"t","category":"correctness","severity":"low","file":file,"line_start":1,"line_end":1,"evidence":"1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\n21\n22","reasoning":"r","reproduction_idea":""}]});
        assert!(parse_scan(&mk("../etc/passwd")).is_err());
        assert!(parse_scan(&mk("/etc/passwd")).is_err());
        let ok = parse_scan(&mk("src/a.rs")).unwrap();
        assert_eq!(ok.findings[0].evidence.lines().count(), 20);
        assert!(parse_scan(&json!({"status":"done","summary":"","decisions":[],"requests":[],"findings":[],"extra":1})).is_err());
    }
}
