#![forbid(unsafe_code)]

use crate::{
    Error, Result, artifact,
    domain::run_label,
    store::{self, Store},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Finding(i64),
    Task(i64),
    Suppression(i64),
}

#[derive(Debug, Clone)]
pub struct Item {
    pub target: Option<Target>,
    pub text: String,
}

const FALSE_POSITIVE: &[&str] = &[
    "false positive",
    "false-positive",
    "false alarm",
    "fp",
    "not a bug",
    "not an issue",
    "ложное срабатывание",
    "ложная тревога",
    "ложноположительное",
    "не баг",
    "не ошибка",
    "не проблема",
];
const REVOKE: &[&str] = &["revoke", "unsuppress", "отозвать", "отменить подавление"];

fn intent(text: &str, phrases: &[&str]) -> bool {
    let t = text.trim().to_lowercase();
    phrases.iter().any(|p| {
        t.strip_prefix(p).is_some_and(|rest| {
            let rest = rest.trim_start();
            rest.is_empty()
                || rest.starts_with(['.', ',', ';', ':', '!', '—', '–', '-', '('])
                    && !rest.starts_with("-positive")
        })
    })
}

impl Item {
    pub fn false_positive(&self) -> bool {
        intent(&self.text, FALSE_POSITIVE)
    }
    pub fn revoke(&self) -> bool {
        intent(&self.text, REVOKE)
    }
}

pub fn parse(content: &str) -> Vec<Item> {
    content
        .lines()
        .map(|l| l.trim().trim_start_matches(['-', '*']).trim())
        .filter(|l| !l.is_empty())
        .map(|line| {
            let target = line.split_once(':').and_then(|(id, _)| {
                let id = id.trim();
                let num = |p: &str| {
                    id.strip_prefix(p)
                        .and_then(|n| n.parse::<i64>().ok())
                        .filter(|n| *n > 0)
                };
                num("F-")
                    .map(Target::Finding)
                    .or_else(|| num("T-").map(Target::Task))
                    .or_else(|| num("S-").map(Target::Suppression))
            });
            let text = match target {
                Some(_) => line
                    .split_once(':')
                    .map(|(_, t)| t.trim())
                    .unwrap_or("")
                    .to_owned(),
                None => line.to_owned(),
            };
            Item { target, text }
        })
        .collect()
}

/// Feedback as agents see it: suppression and revocation instructions (`F-12: false positive`,
/// `S-3: revoke`) are removed. Hyrax applies suppressions itself, deterministically, and lists
/// them in the report; an agent told that a finding is false would stop reporting it, so the
/// suppression could no longer be shown or checked, and it might skip nearby real defects too.
pub fn for_agents(content: &str) -> Option<String> {
    let kept: Vec<&str> = content
        .lines()
        .filter(|line| {
            !parse(line).iter().any(|item| match item.target {
                Some(Target::Finding(_)) => item.false_positive() || item.revoke(),
                Some(Target::Suppression(_)) => item.revoke(),
                _ => false,
            })
        })
        .collect();
    let text = kept.join("\n");
    (!text.trim().is_empty()).then_some(text)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Evidence {
    pub file: String,
    pub category: String,
    pub line_start: u64,
    pub line_end: u64,
    pub line_hashes: Vec<String>,
    pub excerpt: String,
    #[serde(default)]
    pub context: Option<Context>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Context {
    pub line_hashes: Vec<String>,
    pub flagged_offset: usize,
    pub flagged_len: usize,
}

impl Evidence {
    pub fn capture(
        snap: &Path,
        file: &str,
        category: &str,
        start: u64,
        end: u64,
        excerpt: &str,
    ) -> Self {
        let context = window(snap, file, start, end, 5).map(|win| Context {
            flagged_offset: (start - win[0].0) as usize,
            flagged_len: (end - start + 1) as usize,
            line_hashes: win.into_iter().map(|(_, h)| h).collect(),
        });
        Self {
            file: file.into(),
            category: category.into(),
            line_start: start,
            line_end: end,
            line_hashes: line_hashes(snap, file, start, end, excerpt),
            excerpt: crate::roles::clamp_evidence(excerpt),
            context,
        }
    }
}

fn normalize(line: &str) -> Option<String> {
    let n: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
    (n.len() >= 4).then_some(n)
}

pub fn line_hashes(snap: &Path, file: &str, start: u64, end: u64, excerpt: &str) -> Vec<String> {
    let from_file = (|| {
        crate::artifact::validate_relative(Path::new(file)).ok()?;
        let meta = std::fs::symlink_metadata(snap.join(file)).ok()?;
        if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
            return None;
        }
        let text = String::from_utf8_lossy(&std::fs::read(snap.join(file)).ok()?).into_owned();
        let lines: Vec<&str> = text.lines().collect();
        if start == 0 || start as usize > lines.len() {
            return None;
        }
        let end = (end as usize).min(lines.len()).min(start as usize + 200);
        Some(
            lines[start as usize - 1..end]
                .iter()
                .filter_map(|l| normalize(l))
                .collect::<Vec<_>>(),
        )
    })();
    let lines = match from_file {
        Some(l) if !l.is_empty() => l,
        _ => excerpt.lines().filter_map(normalize).collect(),
    };
    lines
        .iter()
        .map(|l| artifact::sha256(l.as_bytes()))
        .collect()
}

pub fn matches(e: &Evidence, file: &str, hashes: &[String]) -> bool {
    if e.file != file || e.line_hashes.is_empty() {
        return false;
    }
    e.line_hashes == hashes
}

pub async fn attach(store: &Store, run: i64, path: &Path, content: String) -> Result<Vec<String>> {
    let frozen = crate::engine::load_frozen(&crate::engine::Paths::from_env()?.run_dir(run))?;
    let content = crate::redaction::text(&content, frozen.config.redactions()?)?;
    let items = parse(&content);
    let path_s = crate::redaction::text(&path.to_string_lossy(), frozen.config.redactions()?)?;
    store
        .call(move |c| {
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let r = store::get_run(&tx, run)?;
            if !r.status.is_final() {
                return Err(Error::Usage(format!(
                    "{} is {}; feedback is attached to finished runs",
                    run_label(run),
                    r.status
                )));
            }
            let snap = crate::engine::Paths::from_env()?.run_dir(run).join("snapshot");
            tx.execute(
                "INSERT INTO feedback(run_id, path, content, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![run, path_s, content, store::now()],
            )?;
            let feedback_id = tx.last_insert_rowid();
            let mut lines = vec![format!("feedback #{feedback_id} stored for {}", run_label(run))];
            for item in &items {
                match (&item.target, item.false_positive(), item.revoke()) {
                    (Some(Target::Finding(fid)), true, false) => {
                        let row: Option<(String, String, String, String, i64)> = tx
                            .query_row(
                                "SELECT title, category, location_json, evidence, is_merged FROM findings WHERE id = ?1 AND run_id = ?2",
                                params![fid, run],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                            )
                            .optional()?;
                        let Some((title, category, location, excerpt, _)) = row else {
                            lines.push(format!("F-{fid}: not a finding of {}; ignored", run_label(run)));
                            continue;
                        };
                        let loc: serde_json::Value = serde_json::from_str(&location)?;
                        let file = loc["file"].as_str().unwrap_or("").to_owned();
                        let (start, end) = (loc["line_start"].as_u64().unwrap_or(0), loc["line_end"].as_u64().unwrap_or(0));
                        let evidence = Evidence::capture(&snap, &file, &category, start, end, &excerpt);
                        let fingerprint = artifact::sha256(serde_json::to_string(&evidence.line_hashes)?.as_bytes());
                        let project = r.project_path.to_string_lossy().into_owned();
                        tx.execute(
                            "INSERT INTO suppressions(project_path, fingerprint, scope, evidence, title, source_finding, created_at) VALUES (?1, ?2, 'context-fragment-v3', ?3, ?4, ?5, ?6)",
                            params![project, fingerprint, serde_json::to_string(&evidence)?, title, format!("{}/F-{fid}: {}", run_label(run), item.text), store::now()],
                        )?;
                        let sid = tx.last_insert_rowid();
                        store::event(&tx, Some(run), None, None, "suppressed", json!({"finding": fid, "suppression": sid}))?;
                        lines.push(format!("F-{fid}: marked false positive (S-{sid})"));
                    }
                    (Some(Target::Suppression(sid)), _, true) => {
                        let n = tx.execute(
                            "UPDATE suppressions SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL AND project_path = ?3",
                            params![sid, store::now(), r.project_path.to_string_lossy()],
                        )?;
                        lines.push(if n == 1 { format!("S-{sid}: revoked") } else { format!("S-{sid}: not an active suppression of this project") });
                    }
                    (Some(Target::Finding(fid)), _, true) => {
                        let n = tx.execute(
                            "UPDATE suppressions SET revoked_at = ?2 WHERE revoked_at IS NULL AND source_finding LIKE ?1",
                            params![format!("{}/F-{fid}:%", run_label(run)), store::now()],
                        )?;
                        lines.push(format!("F-{fid}: {n} suppression(s) revoked"));
                    }
                    (Some(Target::Finding(fid)), _, _) => lines.push(format!(
                        "F-{fid}: not a suppression instruction; kept as feedback for the next iteration (write `F-{fid}: false positive — reason` to suppress)"
                    )),
                    (Some(Target::Suppression(sid)), _, _) => lines.push(format!(
                        "S-{sid}: instruction not recognised; write `S-{sid}: revoke`"
                    )),
                    _ => {}
                }
            }
            tx.commit()?;
            Ok(lines)
        })
        .await
}

pub fn active(c: &rusqlite::Connection, project: &Path) -> Result<Vec<(i64, Evidence)>> {
    Ok(store::suppressions(c, project)?
        .into_iter()
        .filter(|s| s.revoked_at.is_none() && s.scope == "context-fragment-v3")
        .filter_map(|s| Some((s.id, serde_json::from_str(&s.evidence).ok()?)))
        .collect())
}

fn window(snap: &Path, file: &str, start: u64, end: u64, pad: u64) -> Option<Vec<(u64, String)>> {
    crate::artifact::validate_relative(Path::new(file)).ok()?;
    let meta = std::fs::symlink_metadata(snap.join(file)).ok()?;
    if !meta.is_file()
        || meta.len() > 64 * 1024 * 1024
        || start == 0
        || end < start
        || end - start >= 200
    {
        return None;
    }
    let text = String::from_utf8_lossy(&std::fs::read(snap.join(file)).ok()?).into_owned();
    let lines: Vec<&str> = text.lines().collect();
    if end > lines.len() as u64 {
        return None;
    }
    let from = start.saturating_sub(pad).max(1);
    let to = end
        .max(start)
        .saturating_add(pad)
        .min(lines.len() as u64)
        .min(from + 600);
    Some(
        (from..=to)
            .map(|n| (n, artifact::sha256(lines[n as usize - 1].as_bytes())))
            .collect(),
    )
}

pub fn matches_near(e: &Evidence, file: &str, start: u64, end: u64, win: &[(u64, String)]) -> bool {
    let Some(context) = &e.context else {
        return false;
    };
    let n = context.line_hashes.len();
    if e.file != file
        || e.line_hashes.is_empty()
        || n == 0
        || n > 600
        || win.len() < n
        || context.flagged_len == 0
        || context
            .flagged_offset
            .checked_add(context.flagged_len)
            .is_none_or(|end| end > n)
        || start == 0
        || end < start
    {
        return false;
    }
    win.windows(n).any(|w| {
        w.iter().zip(&context.line_hashes).all(|((_, h), s)| h == s)
            && w[0].0 <= start
            && end <= w[n - 1].0
            && w[context.flagged_offset].0 <= end
            && w[context.flagged_offset + context.flagged_len - 1].0 >= start
    })
}

pub fn suppression_for(
    list: &[(i64, Evidence)],
    snap: &Path,
    file: &str,
    start: u64,
    end: u64,
    _excerpt: &str,
    category: &str,
) -> Option<i64> {
    list.iter()
        .filter(|(_, e)| e.category == category && e.file == file)
        .find(|(_, e)| {
            let pad = (e.context.as_ref().map_or(0, |c| c.line_hashes.len()) as u64)
                .saturating_mul(2)
                .saturating_add(5)
                .min(200);
            match window(snap, file, start, end, pad) {
                Some(win) => matches_near(e, file, start, end, &win),
                None => false,
            }
        })
        .map(|(id, _)| *id)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn agents_never_see_suppression_instructions() {
        let text = "F-12: false positive\n- F-4: ложное срабатывание — проверено\nS-3: revoke\nT-6: scan the billing module more deeply\nfree text about F-12 being risky";
        let seen = for_agents(text).unwrap();
        assert_eq!(
            seen,
            "T-6: scan the billing module more deeply\nfree text about F-12 being risky"
        );
        assert_eq!(for_agents("F-12: false positive\n\nS-1: revoke\n"), None);
    }
    #[test]
    fn unchanged_call_does_not_reuse_consent_after_control_flow_changes() {
        let dir = tempfile::tempdir().unwrap();
        let original = "if authenticated(user) {\n    grant_access();\n}\n";
        std::fs::write(dir.path().join("auth.rs"), original).unwrap();
        let evidence = Evidence::capture(dir.path(), "auth.rs", "security", 2, 2, "");
        assert!(evidence.context.is_some());
        let list = vec![(1, evidence.clone())];
        assert_eq!(
            suppression_for(&list, dir.path(), "auth.rs", 1, 2, "", "security"),
            Some(1)
        );
        for changed in [
            original.replace("authenticated(user)", "true"),
            original.replace("    grant_access();", "grant_access();"),
            original.replace("grant_access();", "grant_access(); "),
            original.replace("\n}", "\n}}"),
        ] {
            std::fs::write(dir.path().join("auth.rs"), changed).unwrap();
            assert_eq!(
                suppression_for(&list, dir.path(), "auth.rs", 2, 2, "", "security"),
                None
            );
        }
        std::fs::write(dir.path().join("auth.rs"), original).unwrap();
        let mut legacy = evidence;
        legacy.context = None;
        assert_eq!(
            suppression_for(&[(2, legacy)], dir.path(), "auth.rs", 2, 2, "", "security"),
            None
        );
    }

    #[test]
    fn a_new_range_outside_the_saved_context_is_not_authorised() {
        let dir = tempfile::tempdir().unwrap();
        let code = format!(
            "{}grant_access();\n{}",
            "before();\n".repeat(20),
            "after();\n".repeat(20)
        );
        std::fs::write(dir.path().join("a.rs"), code).unwrap();
        let e = Evidence::capture(dir.path(), "a.rs", "security", 21, 21, "");
        let list = vec![(1, e)];
        assert_eq!(
            suppression_for(&list, dir.path(), "a.rs", 20, 22, "", "security"),
            Some(1)
        );
        assert_eq!(
            suppression_for(&list, dir.path(), "a.rs", 1, 41, "", "security"),
            None
        );
    }

    #[test]
    fn parse_targets_and_intents() {
        let items = parse(
            "F-12: false positive\n- T-6: embed the Inter font\nS-3: revoke\nF-4: ложное срабатывание\nfree text",
        );
        assert_eq!(items[0].target, Some(Target::Finding(12)));
        assert!(items[0].false_positive());
        assert_eq!(items[1].target, Some(Target::Task(6)));
        assert!(!items[1].false_positive());
        assert!(items[2].revoke());
        assert!(items[3].false_positive());
        assert_eq!(items[4].target, None);
    }
    #[test]
    fn intents_accept_reasons_and_punctuation_but_not_negations() {
        let fp = |t: &str| {
            Item {
                target: None,
                text: t.into(),
            }
            .false_positive()
        };
        for yes in [
            "false positive",
            "False positive.",
            "false positive — validated upstream",
            "false positive - checked by the parser",
            "FP: input is trusted",
            "ложное срабатывание.",
            "ложное срабатывание — проверено выше",
            "не баг, так задумано",
            "ложная тревога",
        ] {
            assert!(fp(yes), "{yes}");
        }
        for no in [
            "not a false positive; keep this finding",
            "false positive?",
            "false positives are common here but this one is real",
            "fpga timing issue",
            "не баг ли это?",
            "keep",
            "",
        ] {
            assert!(!fp(no), "{no}");
        }
    }
    #[test]
    fn suppression_tolerates_range_jitter_but_lapses_when_code_changes() {
        let dir = tempfile::tempdir().unwrap();
        let code = "fn a() {\n    let x = query(input);\n    run(x);\n    log(x);\n}\n";
        std::fs::write(dir.path().join("a.rs"), code).unwrap();
        let e = Evidence::capture(dir.path(), "a.rs", "security", 2, 3, "");
        assert_eq!(e.line_hashes.len(), 2);
        let list = vec![(7, e)];
        for (s, t) in [(2, 3), (2, 2), (3, 3), (1, 5), (2, 4)] {
            assert_eq!(
                suppression_for(&list, dir.path(), "a.rs", s, t, "", "security"),
                Some(7),
                "{s}-{t}"
            );
        }
        assert_eq!(
            suppression_for(&list, dir.path(), "a.rs", 2, 3, "", "memory"),
            None
        );
        std::fs::write(dir.path().join("a.rs"), format!("// header\n\n{code}")).unwrap();
        assert_eq!(
            suppression_for(&list, dir.path(), "a.rs", 4, 4, "", "security"),
            Some(7)
        );
        std::fs::write(
            dir.path().join("a.rs"),
            code.replace("run(x)", "run(x + 1)"),
        )
        .unwrap();
        assert_eq!(
            suppression_for(&list, dir.path(), "a.rs", 2, 3, "", "security"),
            None
        );
    }
    #[test]
    fn suppression_survives_line_shift_but_lapses_when_code_changes() {
        let e = Evidence {
            file: "a.rs".into(),
            category: "security".into(),
            line_start: 10,
            line_end: 11,
            line_hashes: vec![
                artifact::sha256(b"let x = query(input);"),
                artifact::sha256(b"run(x);"),
            ],
            excerpt: String::new(),
            context: None,
        };
        let shifted = vec![
            artifact::sha256(b"let x = query(input);"),
            artifact::sha256(b"run(x);"),
        ];
        assert!(matches(&e, "a.rs", &shifted));
        assert!(!matches(&e, "b.rs", &shifted));
        let changed = vec![artifact::sha256(b"let x = query(sanitize(input));")];
        assert!(!matches(&e, "a.rs", &changed));
    }
}
