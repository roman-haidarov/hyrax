#![forbid(unsafe_code)]

use crate::{
    Result,
    domain::{Mode, RunStatus, run_label},
    engine,
    store::{self, FindingRow},
};
use rusqlite::Connection;
use serde_json::Value;
use std::{collections::BTreeMap, fmt::Write, path::Path};

fn inline(s: &str) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    flat.replace('|', "\\|")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('`', "'")
        .trim()
        .to_owned()
}

fn block(s: &str) -> String {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    let longest = clean.split(|c| c != '~').map(str::len).max().unwrap_or(0);
    let fence = "~".repeat(longest.max(3) + 1);
    format!("{fence}\n{clean}\n{fence}\n")
}

fn loc(f: &FindingRow) -> String {
    format!(
        "{}:{}-{}",
        f.location["file"].as_str().unwrap_or("?"),
        f.location["line_start"].as_u64().unwrap_or(0),
        f.location["line_end"].as_u64().unwrap_or(0)
    )
}

fn duration(run: &store::RunRow) -> String {
    let start = run
        .started_at
        .as_deref()
        .or(Some(run.created_at.as_str()))
        .and_then(store::parse_time);
    let end = run
        .finished_at
        .as_deref()
        .and_then(store::parse_time)
        .unwrap_or_else(time::OffsetDateTime::now_utc);
    match start {
        Some(s) => crate::config::format_duration(std::time::Duration::from_secs(
            (end - s).whole_seconds().max(0) as u64,
        )),
        None => "unknown".into(),
    }
}

pub fn render(c: &Connection, run_id: i64, run_dir: &Path) -> Result<String> {
    let run = store::get_run(c, run_id)?;
    let tasks = store::tasks(c, run_id)?;
    let attempts = store::attempts(c, run_id)?;
    let findings = store::findings(c, run_id)?;
    let frozen = engine::load_frozen(run_dir).ok();
    let manifest = engine::load_manifest(run_dir).ok();
    let events = store::events_after(c, run_id, 0, 100_000)?;
    let suppressions = store::suppressions(c, &run.project_path)?;
    let label = run_label(run_id);
    let merged: Vec<&FindingRow> = findings.iter().filter(|f| f.is_merged).collect();
    let mut t = String::new();

    let goal_line = run
        .goal
        .as_deref()
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let _ = writeln!(t, "# {label} — {}: {}\n", run.mode, inline(goal_line));
    let outcome = match run.status {
        RunStatus::Completed => "completed".to_owned(),
        s => format!(
            "{}{}",
            s,
            run.stop_reason
                .as_ref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default()
        ),
    };
    let by_class = |c: &str| {
        merged
            .iter()
            .filter(|f| f.class.as_deref() == Some(c) && f.suppression_id.is_none())
            .count()
    };
    let _ = writeln!(
        t,
        "**Outcome: {outcome}.** Mode `{}`, profile `{}`, duration {}, {} findings: {} likely, {} unconfirmed, {} refuted, {} suppressed.\n",
        run.mode,
        run.profile.as_str(),
        duration(&run),
        merged.len(),
        by_class("likely"),
        by_class("unconfirmed"),
        by_class("refuted"),
        merged.iter().filter(|f| f.suppression_id.is_some()).count()
    );
    let _ = writeln!(
        t,
        "Project `{}` at `{}`{}. Run directory `{}`.\n",
        inline(&run.project_path.to_string_lossy()),
        run.head_sha
            .as_deref()
            .or(run.base_sha.as_deref())
            .unwrap_or("?"),
        if run.mode == Mode::Review {
            format!(
                " (review of `{}`..`{}`)",
                run.base_sha.as_deref().unwrap_or("?"),
                run.head_sha.as_deref().unwrap_or("?")
            )
        } else {
            String::new()
        },
        inline(&run_dir.to_string_lossy())
    );
    if run.profile.is_readonly() {
        let _ = writeln!(
            t,
            "> Analysis-only profile: no reproducer was executed, so no finding can be Confirmed. Findings are Likely (a second agent traced a concrete code path), Unconfirmed or Refuted.\n"
        );
    }
    if run.profile == crate::domain::Profile::HostReadonly {
        let _ = writeln!(
            t,
            "> Host read-only profile (explicit opt-in): read restrictions depend on each CLI's own deny rules and are not a security boundary.\n"
        );
    }

    let _ = writeln!(t, "## Results\n");
    for (class, title) in [
        ("confirmed", "Confirmed"),
        ("likely", "Likely"),
        ("unconfirmed", "Unconfirmed"),
    ] {
        let mut list: Vec<&&FindingRow> = merged
            .iter()
            .filter(|f| f.class.as_deref() == Some(class) && f.suppression_id.is_none())
            .collect();
        list.sort_by_key(|f| (severity_rank(&f.severity), f.id));
        let _ = writeln!(t, "### {title} ({})\n", list.len());
        if list.is_empty() {
            let _ = writeln!(t, "None.\n");
        }
        for f in list {
            finding(&mut t, f);
        }
    }

    let _ = writeln!(t, "## Needs your decision\n");
    let parked: Vec<_> = tasks
        .iter()
        .filter(|x| {
            matches!(
                x.status,
                crate::domain::TaskStatus::Parked | crate::domain::TaskStatus::Blocked
            )
        })
        .collect();
    let quarantines = store::open_quarantines(c)?;
    if parked.is_empty() && quarantines.is_empty() && by_class("unconfirmed") == 0 {
        let _ = writeln!(t, "Nothing.\n");
    }
    for task in &parked {
        let _ = writeln!(
            t,
            "- **T-{}** {} — {}: {}. Question: retry with `hyrax iterate {label}`, change the configuration, or accept the coverage gap?",
            task.id,
            inline(&task.title),
            task.status,
            inline(task.park_reason.as_deref().unwrap_or("no reason recorded"))
        );
    }
    for (id, r, reason) in &quarantines {
        if r.is_none_or(|r| r == run_id) {
            let _ = writeln!(
                t,
                "- **Q-{id}** quarantined resource: {}. Verify and run `hyrax reconcile {label}`.",
                inline(reason)
            );
        }
    }
    if by_class("unconfirmed") > 0 {
        let _ = writeln!(
            t,
            "- {} Unconfirmed finding(s) need human attention (races and environment-dependent bugs often cannot be reproduced). Mark false positives in feedback: `F-<id>: false positive`.",
            by_class("unconfirmed")
        );
    }
    t.push('\n');

    let _ = writeln!(t, "## Plan\n");
    match run.mode {
        Mode::Audit => {
            let map = tasks.iter().find(|x| x.stage == "map");
            if events.iter().any(|e| e.kind == "map_fallback") {
                let _ = writeln!(
                    t,
                    "The planner did not produce a valid map; Hyrax split the snapshot deterministically by directory.\n"
                );
            }
            if let Some(areas) = map
                .and_then(|m| m.result.as_ref())
                .and_then(|r| r.get("areas"))
                .and_then(Value::as_array)
            {
                let _ = writeln!(
                    t,
                    "| Area | Title | Critical | Paths |\n| --- | --- | --- | --- |"
                );
                for a in areas {
                    let paths: Vec<String> = a["paths"]
                        .as_array()
                        .map(|p| {
                            p.iter()
                                .filter_map(Value::as_str)
                                .take(8)
                                .map(inline)
                                .collect()
                        })
                        .unwrap_or_default();
                    let _ = writeln!(
                        t,
                        "| {} | {} | {} | {} |",
                        inline(a["id"].as_str().unwrap_or("")),
                        inline(a["title"].as_str().unwrap_or("")),
                        a["critical"].as_bool().unwrap_or(false),
                        paths.join(", ")
                    );
                }
                t.push('\n');
            }
        }
        _ => {
            let groups = tasks.iter().filter(|x| x.stage == "scan").count();
            let _ = writeln!(
                t,
                "Hyrax split the diff into file groups; {groups} scan task(s) were created.\n"
            );
        }
    }
    let _ = writeln!(
        t,
        "| Task | Stage | Provider | Status | Attempts |\n| --- | --- | --- | --- | --- |"
    );
    for task in &tasks {
        let provider: Vec<String> = attempts
            .iter()
            .filter(|a| a.task_id == task.id)
            .map(|a| a.provider.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let _ = writeln!(
            t,
            "| T-{} {} | {} | {} | {} | {} |",
            task.id,
            inline(&truncate(&task.title, 70)),
            task.stage,
            provider.join(", "),
            task.status,
            task.attempts_used
        );
    }
    t.push('\n');

    let _ = writeln!(t, "## Assumptions the agents made\n");
    let mut any = false;
    for task in &tasks {
        if let Some(ds) = task
            .result
            .as_ref()
            .and_then(|r| r.get("decisions"))
            .and_then(Value::as_array)
        {
            for d in ds.iter().filter_map(Value::as_str).take(20) {
                let _ = writeln!(t, "- T-{}: {}", task.id, inline(d));
                any = true;
            }
        }
        if let Some(rs) = task
            .result
            .as_ref()
            .and_then(|r| r.get("requests"))
            .and_then(Value::as_array)
        {
            for d in rs.iter().filter_map(Value::as_str).take(20) {
                let _ = writeln!(t, "- T-{} request: {}", task.id, inline(d));
                any = true;
            }
        }
    }
    if !any {
        let _ = writeln!(t, "None recorded.");
    }
    t.push('\n');

    let _ = writeln!(t, "## Checks\n");
    let _ = writeln!(
        t,
        "- Profile: `{}`. Snapshot of `{}`; the original repository is only read through Git plumbing.",
        run.profile.as_str(),
        manifest.as_ref().map(|m| m.commit.as_str()).unwrap_or("?")
    );
    if let Some(m) = &manifest {
        let _ = writeln!(
            t,
            "- Snapshot: {} files, {} bytes, {} path(s) omitted (coverage gap).",
            m.entries.len(),
            m.total_bytes,
            m.omitted.len()
        );
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        for o in &m.omitted {
            *reasons
                .entry(o.reason.split(" (").next().unwrap_or(&o.reason).to_owned())
                .or_default() += 1;
        }
        for (reason, n) in reasons {
            let _ = writeln!(t, "  - {n} × {}", inline(&reason));
        }
    }
    if let Some(f) = &frozen {
        for note in &f.notes {
            let _ = writeln!(t, "- Warning: {}", inline(note));
        }
        let _ = writeln!(
            t,
            "- Durability: synchronous=FULL, WAL, fullfsync {}.",
            if f.config.policy.durability == "strict" {
                "on"
            } else {
                "off"
            }
        );
    }
    for e in events.iter().filter(|e| {
        matches!(
            e.kind.as_str(),
            "coverage_gap"
                | "adapter_note"
                | "map_fallback"
                | "clock_jump"
                | "clock_jump_admissions_stopped"
                | "resource_pressure"
                | "wal_checkpoint_pressure"
                | "run_paused"
                | "retention_preserved"
                | "attempt_stalled"
                | "budget_exhausted"
                | "stale_result"
                | "finding_dropped"
                | "provider_unavailable"
                | "suppression_partial"
        )
    }) {
        let _ = writeln!(
            t,
            "- {}: {}",
            e.kind,
            inline(&truncate(&e.payload.to_string(), 300))
        );
    }
    if let Some(e) = events.iter().find(|e| e.kind == "stage_aggregated")
        && e.payload.get("fallback").is_some_and(|f| !f.is_null())
    {
        let _ = writeln!(
            t,
            "- Aggregation fell back to deterministic grouping: {}",
            inline(&e.payload["fallback"].to_string())
        );
    }
    let same_vendor = merged
        .iter()
        .filter(|f| {
            f.verdict
                .as_ref()
                .is_some_and(|v| v["verifier"]["same_vendor_as_reporter"] == Value::Bool(true))
        })
        .count();
    if same_vendor > 0 {
        let _ = writeln!(
            t,
            "- {same_vendor} finding(s) were verified by the same vendor that reported them (no independent vendor was available)."
        );
    }
    let invalid = merged.iter().filter(|f| !f.location_valid).count();
    if invalid > 0 {
        let _ = writeln!(
            t,
            "- {invalid} finding(s) point at a location that is not in the snapshot; treat them with extra care."
        );
    }
    let _ = writeln!(t, "\n### Suppressions\n");
    if suppressions.is_empty() {
        let _ = writeln!(t, "None.");
    }
    for s in &suppressions {
        let _ = writeln!(
            t,
            "- S-{} {} — from {} on {}{}",
            s.id,
            inline(&s.title),
            inline(&s.source_finding),
            s.created_at,
            s.revoked_at
                .as_ref()
                .map(|r| format!(", revoked {r}"))
                .unwrap_or_default()
        );
    }
    let suppressed: Vec<&&FindingRow> = merged
        .iter()
        .filter(|f| f.suppression_id.is_some())
        .collect();
    if !suppressed.is_empty() {
        let _ = writeln!(t, "\nSuppressed in this run (matching code fingerprint):\n");
        for f in suppressed {
            let _ = writeln!(
                t,
                "- F-{} {} at `{}` (S-{})",
                f.id,
                inline(&f.title),
                inline(&loc(f)),
                f.suppression_id.unwrap_or(0)
            );
            for h in f.sources["hidden_with"].as_array().into_iter().flatten() {
                let l = &h["location"];
                let _ = writeln!(
                    t,
                    "  - hidden with it, from the same group: {} at `{}:{}-{}`",
                    inline(h["id"].as_str().unwrap_or("?")),
                    inline(l["file"].as_str().unwrap_or("?")),
                    l["line_start"].as_u64().unwrap_or(0),
                    l["line_end"].as_u64().unwrap_or(0)
                );
            }
        }
    }
    t.push('\n');

    let _ = writeln!(t, "## Spend\n");
    let _ = writeln!(
        t,
        "| Provider | Attempts | Passed | Input tokens | Output tokens | Cost USD |\n| --- | --- | --- | --- | --- | --- |"
    );
    type Spend = (u64, u64, Option<u64>, Option<u64>, Option<f64>);
    let mut per: BTreeMap<String, Spend> = BTreeMap::new();
    for a in &attempts {
        let e = per.entry(a.provider.clone()).or_default();
        e.0 += 1;
        if a.status == crate::domain::AttemptStatus::Passed {
            e.1 += 1;
        }
        if let Some(u) = &a.usage {
            let input = u.get("input_tokens").and_then(Value::as_u64);
            let output = u.get("output_tokens").and_then(Value::as_u64);
            if let Some(i) = input {
                e.2 = Some(e.2.unwrap_or(0) + i);
            }
            if let Some(o) = output {
                e.3 = Some(e.3.unwrap_or(0) + o);
            }
            if let Some(cost) = u.get("total_cost_usd").and_then(Value::as_f64) {
                e.4 = Some(e.4.unwrap_or(0.0) + cost);
            }
        }
    }
    let nr = |v: Option<u64>| {
        v.map(|v| v.to_string())
            .unwrap_or_else(|| "not reported".into())
    };
    for (p, (n, ok, i, o, cost)) in &per {
        let _ = writeln!(
            t,
            "| {p} | {n} | {ok} | {} | {} | {} |",
            nr(*i),
            nr(*o),
            cost.map(|c| format!("{c:.4}"))
                .unwrap_or_else(|| "not reported".into())
        );
    }
    if per.is_empty() {
        let _ = writeln!(t, "| — | 0 | 0 | — | — | — |");
    }
    let _ = writeln!(
        t,
        "\nTimeouts are not monetary caps; subscription usage is not inferred.\n"
    );

    let _ = writeln!(t, "## Next\n");
    if run.status.resumable() {
        let _ = writeln!(t, "- Continue this run: `hyrax resume {label}`");
    }
    let _ = writeln!(
        t,
        "- Write feedback (one item per line, e.g. `F-12: false positive`, `T-6: scan the billing module more deeply`) and attach it: `hyrax feedback {label} feedback.md`"
    );
    let _ = writeln!(
        t,
        "- Start the next iteration with that feedback: `hyrax iterate {label}`"
    );
    let _ = writeln!(
        t,
        "- Fixing findings needs `hyrax run --mode fix --from {label}`, which requires the writing profile of a later milestone and is not available in this version."
    );
    if !refuted_list(&merged).is_empty() {
        let _ = writeln!(t, "\n## Appendix: Refuted findings\n");
        for f in refuted_list(&merged) {
            finding(&mut t, f);
        }
    }
    Ok(t)
}

fn refuted_list<'a>(merged: &'a [&'a FindingRow]) -> Vec<&'a FindingRow> {
    merged
        .iter()
        .copied()
        .filter(|f| f.class.as_deref() == Some("refuted") && f.suppression_id.is_none())
        .collect()
}

fn severity_rank(s: &str) -> u8 {
    crate::domain::Severity::parse(s)
        .map(|s| s.rank())
        .unwrap_or(9)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

fn finding(t: &mut String, f: &FindingRow) {
    let _ = writeln!(
        t,
        "#### F-{} [{}/{}] {}\n",
        f.id,
        f.severity,
        f.category,
        inline(&f.title)
    );
    let sources = f.sources["sources"].as_array().cloned().unwrap_or_default();
    let reporters: Vec<String> = sources
        .iter()
        .map(|s| {
            format!(
                "{} ({})",
                s["provider"].as_str().unwrap_or("?"),
                s["actual_model"].as_str().unwrap_or("model not reported")
            )
        })
        .collect();
    let members: Vec<String> = f.sources["members"]
        .as_array()
        .map(|m| {
            m.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let _ = writeln!(
        t,
        "- Location: `{}`{}\n- Reported by: {} — {} distinct vendor(s); source findings {}",
        inline(&loc(f)),
        if f.location_valid {
            if f.location["side"] == "base" {
                " (base revision; file deleted in head)"
            } else {
                ""
            }
        } else {
            " (not found in the snapshot)"
        },
        inline(&reporters.join(", ")),
        f.vendors.len(),
        members.join(", ")
    );
    let partly: Vec<String> = f.sources["suppressed_sources"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|s| {
                    format!(
                        "{} (S-{})",
                        inline(s["id"].as_str().unwrap_or("?")),
                        s["suppression"].as_i64().unwrap_or(0)
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if !partly.is_empty() {
        let _ = writeln!(
            t,
            "- Partly suppressed: source finding(s) {} match a suppression, but other sources grouped with them do not, so this finding stays visible",
            partly.join(", ")
        );
    }
    if let Some(v) = &f.verdict {
        let _ = writeln!(
            t,
            "- Verifier: {} ({}) — verdict **{}**",
            v["verifier"]["provider"].as_str().unwrap_or("?"),
            v["verifier"]["actual_model"]
                .as_str()
                .unwrap_or("model not reported"),
            v["verdict"].as_str().unwrap_or("?")
        );
        if let Some(steps) = v["code_path"].as_array()
            && !steps.is_empty()
        {
            let _ = writeln!(t, "- Code path:");
            for s in steps.iter().filter_map(Value::as_str) {
                let _ = writeln!(t, "  1. {}", inline(s));
            }
        }
    }
    let _ = writeln!(t, "\nEvidence:\n");
    t.push_str(&block(&f.evidence));
    let _ = writeln!(t, "\nReasoning: {}\n", inline(&f.reasoning));
    if !f.reproduction.trim().is_empty() {
        let _ = writeln!(t, "Reproduction idea: {}\n", inline(&f.reproduction));
    }
    if let Some(v) = &f.verdict
        && let Some(r) = v["reasoning"].as_str()
        && !r.is_empty()
    {
        let _ = writeln!(t, "Verifier reasoning: {}\n", inline(r));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn untrusted_text_cannot_break_out() {
        assert_eq!(inline("a|b<script>`x`\n"), "a\\|b&lt;script&gt;'x'");
        let b = block("~~~~\nrm -rf /\n~~~~");
        assert!(b.starts_with("~~~~~\n"));
    }
}
