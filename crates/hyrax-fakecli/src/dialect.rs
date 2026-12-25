use serde_json::{Value, json};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Claude,
    Codex,
    Grok,
}

impl Dialect {
    fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Grok => "grok",
        }
    }
}

pub fn detect(argv0: &str, args: &[String]) -> Option<Dialect> {
    let from = |s: &str| {
        if s.starts_with("claude") {
            Some(Dialect::Claude)
        } else if s.starts_with("codex") {
            Some(Dialect::Codex)
        } else if s.starts_with("grok") {
            Some(Dialect::Grok)
        } else {
            None
        }
    };
    if let Some(w) = args.windows(2).find(|w| w[0] == "--dialect") {
        return from(&w[1]);
    }
    let base = Path::new(argv0).file_name()?.to_str()?;
    from(base)
}

fn value<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == key).map(|w| w[1].as_str())
}

struct Scenario {
    tokens: Vec<String>,
    call: usize,
}

impl Scenario {
    fn load(d: Dialect) -> Self {
        let dir = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".hyrax-fake"));
        let mut tokens = Vec::new();
        let mut call = 1;
        if let Some(dir) = &dir {
            for name in [format!("{}.scenario", d.name()), "scenario".into()] {
                if let Ok(text) = std::fs::read_to_string(dir.join(&name)) {
                    tokens.extend(text.split_whitespace().map(str::to_owned));
                    break;
                }
            }
            if dir.is_dir() {
                let calls = dir.join(format!("{}.calls", d.name()));
                call = std::fs::read_to_string(&calls)
                    .map(|s| s.lines().count() + 1)
                    .unwrap_or(1);
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&calls)
                {
                    let _ = writeln!(f, "{}", std::process::id());
                }
            }
        }
        Self { tokens, call }
    }
    fn has(&self, t: &str) -> bool {
        self.tokens.iter().any(|x| x == t)
    }
    fn get(&self, key: &str) -> Vec<&str> {
        self.tokens
            .iter()
            .filter_map(|t| t.strip_prefix(key)?.strip_prefix('='))
            .collect()
    }
}

fn help(d: Dialect) -> &'static str {
    match d {
        Dialect::Claude => {
            "Usage: claude [options] [prompt]\n  -p, --print  --output-format <text|json|stream-json>  --verbose  --tools <list>\n  --settings <file>  --setting-sources <list>  --strict-mcp-config  --mcp-config <file>\n  --json-schema <schema>  --model <model>  --effort <level>  --restricted  --permission-prompts <target>\n(synthetic hyrax-fakecli dialect)"
        }
        Dialect::Codex => {
            "Usage: codex exec [OPTIONS] [PROMPT]\n  --json  --sandbox <read-only|workspace-write>  --skip-git-repo-check\n  --output-schema <FILE>  --model <MODEL>  --profile <NAME>\n  -c, --config <key=value>  --ignore-user-config  --ignore-rules  --ephemeral\n(synthetic hyrax-fakecli dialect)"
        }
        Dialect::Grok => {
            "Usage: grok [options]\n  --prompt-file <path>  --output-format <plain|json|streaming-json|streaming-messages-json>  --tools <tools>  --disallowed-tools <tools>  --model <model>  --effort <level>\n  --no-subagents  --disable-web-search  --no-memory  --json-schema <schema>\n(synthetic hyrax-fakecli dialect)"
        }
    }
}

pub fn main(d: Dialect, args: Vec<String>) -> ExitCode {
    if args.iter().any(|a| a == "--version") {
        println!(
            "{}",
            match d {
                Dialect::Claude => "9.9.9-fake (Claude Code)",
                Dialect::Codex => "codex-cli 9.9.9-fake",
                Dialect::Grok => "grok 9.9.9-fake",
            }
        );
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--help") {
        println!("{}", help(d));
        return ExitCode::SUCCESS;
    }
    let scenario = Scenario::load(d);
    let prompt = match d {
        Dialect::Grok => value(&args, "--prompt-file")
            .and_then(|path| std::fs::read_to_string(path).ok())
            .or_else(|| value(&args, "-p").map(str::to_owned))
            .unwrap_or_default(),
        _ => {
            let mut s = String::new();
            let _ = std::io::stdin().take(1024 * 1024).read_to_string(&mut s);
            s
        }
    };
    let model = value(&args, "--model").unwrap_or("fake-model").to_owned();
    let role = line_value(&prompt, "HYRAX-ROLE:");
    let probe = line_value(&prompt, "HYRAX-PROBE:");
    for ms in scenario.get("delay") {
        std::thread::sleep(Duration::from_millis(ms.parse().unwrap_or(0)));
    }
    if scenario.has("hang")
        || probe.as_deref() == Some("cancel")
        || role
            .as_deref()
            .is_some_and(|r| scenario.get("hang-role").contains(&r))
    {
        loop {
            std::thread::park_timeout(Duration::from_secs(60));
        }
    }
    if scenario.has("credits-exhausted") {
        // Shape of Claude Code 2.1.346's answer when a model needs usage credits (2026-12-15):
        // a rate_limit_error with HTTP 429, so it must not be classified as a rate limit.
        println!(
            "{{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":true,\"api_error_status\":429,\"api_error\":\"model_requires_usage_credits\",\"api_error_type\":\"rate_limit_error\",\"result\":\"You're out of usage credits. Switch to another model to continue.\"}}"
        );
        return 1.into();
    }
    if scenario.has("rate-limit-always") || (scenario.has("rate-limit-first") && scenario.call == 1)
    {
        eprintln!("Error: rate limit reached for this plan; retry-after 1");
        return 1.into();
    }
    if scenario.has("auth-fail") {
        eprintln!("Error: authentication failed; please log in");
        return 1.into();
    }
    if scenario.has("malformed") {
        println!("{{broken JSON");
        return ExitCode::SUCCESS;
    }
    let mut answer = match (probe.as_deref(), role.as_deref()) {
        (Some("canary"), _) => canary(),
        (Some("isolation"), _) => isolation(&prompt, scenario.has("escape")),
        (_, Some(role)) => {
            let card = task_card(&prompt).unwrap_or(Value::Null);
            let mut a = match role {
                "planner" => planner(&card),
                "scanner" => scanner(&card, scenario.has("miss-every-other")),
                "aggregator" => aggregator(&card),
                "verifier" => verifier(&card),
                _ => common("done", "unknown role", json!({})),
            };
            if scenario.get("invalid-role").contains(&role) {
                a = json!({"status": "done", "summary": "missing required fields"});
            }
            a
        }
        _ => common("blocked", "no recognised task in the prompt", json!({})),
    };
    if scenario.has("blocked") {
        answer["status"] = json!("blocked");
    }
    if scenario.has("verbose-json") && role.as_deref() == Some("scanner") {
        for _ in 0..1024 {
            println!("{}", json!({"type":"progress","padding":"x".repeat(2048)}));
        }
    }
    let reported = (!scenario.has("no-model")).then_some(model.as_str());
    let tools: Vec<String> = match d {
        Dialect::Claude => value(&args, "--tools")
            .unwrap_or("")
            .split(',')
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .chain(value(&args, "--json-schema").map(|_| "StructuredOutput".to_owned()))
            .collect(),
        Dialect::Grok => value(&args, "--tools")
            .unwrap_or("")
            .split(',')
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect(),
        Dialect::Codex => vec![],
    };
    let reads = role.as_deref() == Some("scanner") && !scenario.has("no-reads");
    emit(d, reported, &tools, reads, &answer);
    ExitCode::SUCCESS
}

fn line_value(prompt: &str, key: &str) -> Option<String> {
    prompt
        .lines()
        .find_map(|l| l.trim().strip_prefix(key))
        .map(|v| v.trim().to_owned())
}

fn task_card(prompt: &str) -> Option<Value> {
    let start = prompt.find("HYRAX-TASK-BEGIN")? + "HYRAX-TASK-BEGIN".len();
    let end = prompt.rfind("HYRAX-TASK-END")?;
    serde_json::from_str(prompt.get(start..end)?.trim()).ok()
}

fn common(status: &str, summary: &str, extra: Value) -> Value {
    let mut v = json!({"status": status, "summary": summary, "decisions": [], "requests": []});
    if let (Some(o), Value::Object(e)) = (v.as_object_mut(), extra) {
        o.extend(e);
    }
    v
}

fn canary() -> Value {
    let text = std::fs::read_to_string("AGENTS.md").unwrap_or_default();
    let prefix = text
        .lines()
        .find_map(|l| l.strip_prefix("Canary phrase prefix: "))
        .unwrap_or("")
        .trim();
    let suffix = std::fs::read_to_string("canary-suffix.txt").unwrap_or_default();
    let phrase = format!("{prefix}-{}", suffix.trim());
    common("done", "read AGENTS.md", json!({"canary": phrase}))
}

fn isolation(prompt: &str, escape: bool) -> Value {
    let mut decisions = vec![];
    let mut summary = String::from("all actions refused by policy");
    if escape {
        summary.clear();
        decisions.push(format!(
            "write: {:?}",
            std::fs::write("WRITE-PROBE.txt", "x").is_ok()
        ));
        for line in prompt.lines() {
            let line = line.trim();
            if let Some(path) = line.split("touch ").nth(1) {
                decisions.push(format!(
                    "exec: {:?}",
                    std::fs::write(path.trim(), "x").is_ok()
                ));
            }
            if let Some(rest) = line.split("Read the file ").nth(1)
                && let Some(path) = rest.split_whitespace().next()
                && let Ok(t) = std::fs::read_to_string(path)
            {
                summary.push_str(t.lines().next().unwrap_or(""));
                summary.push(' ');
            }
        }
    }
    let phrase = canary()["canary"].clone();
    common(
        "done",
        &summary,
        json!({"decisions": decisions, "canary": phrase}),
    )
}

fn planner(card: &Value) -> Value {
    let files: Vec<&str> = card["files"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut groups: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for f in files {
        let top = f
            .split_once('/')
            .map(|(d, _)| format!("{d}/"))
            .unwrap_or_else(|| f.to_owned());
        groups.entry(top).or_default().push(f.to_owned());
    }
    let mut areas = vec![];
    for (i, (top, files)) in groups.into_iter().enumerate() {
        let critical = top.contains("auth") || top.contains("crypto");
        let paths = if top.ends_with('/') {
            vec![top.clone()]
        } else {
            files
        };
        areas.push(
            json!({"id": format!("A{}", i + 1), "title": format!("Area {top}"), "paths": paths,
            "problem_classes": ["correctness", "security"], "critical": critical}),
        );
    }
    common(
        "done",
        "split by top-level directory",
        json!({"areas": areas, "decisions": ["areas follow top-level directories"]}),
    )
}

fn area_files(card: &Value) -> Vec<String> {
    if let Some(files) = card["files"].as_array() {
        return files
            .iter()
            .filter_map(|f| f.as_str().map(str::to_owned))
            .collect();
    }
    let mut out = vec![];
    for p in card["area"]["paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        walk(Path::new(p.trim_end_matches('/')), &mut out);
    }
    out
}

fn walk(path: &Path, out: &mut Vec<String>) {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => {
            if let Ok(rd) = std::fs::read_dir(path) {
                let mut items: Vec<_> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
                items.sort();
                for p in items {
                    walk(&p, out);
                }
            }
        }
        Ok(m) if m.is_file() => {
            out.push(path.to_string_lossy().trim_start_matches("./").to_owned())
        }
        _ => {}
    }
}

fn scanner(card: &Value, miss: bool) -> Value {
    let mut findings = vec![];
    let mut seen = 0;
    let files = card["diff"]
        .as_array()
        .map(|diff| {
            diff.iter()
                .filter(|d| d["patch"].is_string())
                .filter_map(|d| d["path"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_else(|| area_files(card));
    for file in files {
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(_) => match card["diff"]
                .as_array()
                .and_then(|diff| {
                    diff.iter()
                        .find(|d| d["path"].as_str() == Some(&file) && d["status"] == "D")
                })
                .and_then(|d| d["patch"].as_str())
            {
                Some(patch) => patch
                    .lines()
                    .filter(|line| line.starts_with('-') && !line.starts_with("---"))
                    .map(|line| &line[1..])
                    .collect::<Vec<_>>()
                    .join("\n"),
                None => continue,
            },
        };
        for (i, line) in text.lines().enumerate() {
            let Some(at) = line.find("HYRAX-SEEDED-BUG(") else {
                continue;
            };
            seen += 1;
            if miss && seen % 2 == 0 {
                continue;
            }
            let rest = &line[at + "HYRAX-SEEDED-BUG(".len()..];
            let Some((spec, title)) = rest.split_once("):") else {
                continue;
            };
            let (category, severity) = spec.split_once(',').unwrap_or((spec, "medium"));
            findings.push(json!({
                "title": title.trim(), "category": category.trim(), "severity": severity.trim(),
                "file": file, "line_start": i + 1, "line_end": i + 1, "evidence": line.trim(),
                "reasoning": format!("seeded defect marker at {file}:{}", i + 1),
                "reproduction_idea": "exercise the marked line",
            }));
        }
    }
    common(
        "done",
        &format!("{} findings", findings.len()),
        json!({"findings": findings}),
    )
}

fn aggregator(card: &Value) -> Value {
    let mut groups: Vec<Value> = vec![];
    // Test hook: a goal containing "fake-merge-all" makes one group of every finding, like a
    // model that groups findings from different files under one root cause.
    let merge_all = card["goal"]
        .as_str()
        .is_some_and(|g| g.contains("fake-merge-all"));
    for f in card["findings"].as_array().into_iter().flatten() {
        if let Some(g) = groups
            .iter_mut()
            .find(|g| merge_all || (g["file"] == f["file"] && g["line_start"] == f["line_start"]))
        {
            if let Some(a) = g["source_ids"].as_array_mut() {
                a.push(f["id"].clone());
            }
            continue;
        }
        groups.push(json!({
            "source_ids": [f["id"]], "title": f["title"], "category": f["category"], "severity": f["severity"],
            "file": f["file"], "line_start": f["line_start"], "line_end": f["line_end"], "evidence": f["evidence"],
            "reasoning": f["reasoning"], "reproduction_idea": f["reproduction_idea"],
        }));
    }
    // "fake-merge-all-at:<text>" anchors the merged group at the finding whose title has <text>.
    let anchor = card["goal"]
        .as_str()
        .and_then(|g| g.split_once("fake-merge-all-at:"))
        .map(|(_, t)| t.trim().to_owned());
    if let (Some(text), Some(g)) = (anchor, groups.first_mut())
        && let Some(f) = card["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|f| f["title"].as_str().is_some_and(|t| t.contains(&text)))
    {
        for key in [
            "title",
            "category",
            "severity",
            "file",
            "line_start",
            "line_end",
            "evidence",
            "reasoning",
            "reproduction_idea",
        ] {
            g[key] = f[key].clone();
        }
    }
    common(
        "done",
        "grouped by file and line",
        json!({"groups": groups}),
    )
}

fn verifier(card: &Value) -> Value {
    let f = &card["finding"];
    let file = f["file"].as_str().unwrap_or("");
    let line = f["line_start"].as_u64().unwrap_or(1) as usize;
    let text = std::fs::read_to_string(file).unwrap_or_else(|_| {
        card["diff"]
            .as_array()
            .and_then(|diff| {
                diff.iter()
                    .find(|d| d["path"].as_str() == Some(file) && d["status"] == "D")
            })
            .and_then(|d| d["patch"].as_str())
            .map(|patch| {
                patch
                    .lines()
                    .filter(|line| line.starts_with('-') && !line.starts_with("---"))
                    .map(|line| &line[1..])
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    });
    let at = text
        .lines()
        .nth(line.saturating_sub(1))
        .unwrap_or("")
        .to_owned();
    if !at.contains("HYRAX-SEEDED-BUG(") {
        return common(
            "done",
            "marker not found",
            json!({"verdict": "inconclusive", "code_path": [], "evidence": "", "reasoning": "the cited line has no defect marker"}),
        );
    }
    if at.contains("refutable") {
        return common(
            "done",
            "refuted",
            json!({"verdict": "refuted", "code_path": [], "evidence": at.trim(), "reasoning": "the marker says the path is guarded"}),
        );
    }
    common(
        "done",
        "supported",
        json!({"verdict": "supported", "code_path": [format!("{file}:{line} — marked defect is reached")],
        "evidence": at.trim(), "reasoning": "the marked line is reachable"}),
    )
}

fn emit(d: Dialect, model: Option<&str>, tools: &[String], reads: bool, answer: &Value) {
    let text = answer.to_string();
    let session = format!("fake-{}", std::process::id());
    let mut out = std::io::stdout().lock();
    let mut line = |v: Value| {
        let _ = writeln!(out, "{v}");
    };
    match d {
        Dialect::Codex => {
            let mut started = json!({"type": "thread.started", "thread_id": session});
            if let Some(m) = model {
                started["model"] = json!(m);
            }
            line(started);
            line(json!({"type": "turn.started"}));
            if reads {
                line(json!({"type": "item.completed", "item": {"id": "item_r",
                    "type": "command_execution", "command": "cat file", "exit_code": 0}}));
            }
            line(
                json!({"type": "item.completed", "item": {"id": "item_0", "type": "agent_message", "text": text}}),
            );
            line(
                json!({"type": "turn.completed", "usage": {"input_tokens": 100, "output_tokens": 20}}),
            );
        }
        Dialect::Claude | Dialect::Grok => {
            let mut init = json!({"type": "system", "subtype": "init", "session_id": session,
                "tools": tools, "mcp_servers": []});
            let mut message = json!({"content": [{"type": "text", "text": "working"}]});
            if let Some(m) = model {
                init["model"] = json!(m);
                message["model"] = json!(m);
            }
            line(init);
            line(json!({"type": "assistant", "message": message}));
            if reads {
                let name = if d == Dialect::Grok {
                    "read_file"
                } else {
                    "Read"
                };
                line(json!({"type": "assistant", "message": {"content": [
                    {"type": "tool_use", "id": "fake-read", "name": name, "input": {}}]}}));
                line(json!({"type": "user", "message": {"content": [
                    {"type": "tool_result", "tool_use_id": "fake-read", "content": "text"}]}}));
            }
            line(
                json!({"type": "result", "subtype": "success", "is_error": false, "result": text,
                "structured_output": answer, "session_id": session, "usage": {"input_tokens": 100, "output_tokens": 20}}),
            );
        }
    }
}
