#![forbid(unsafe_code)]

use crate::{
    Error, Result,
    domain::{Profile, ProviderName, Role, StopReason},
    parser::{JsonlParser, OutputParser},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Request {
    pub role: Role,
    pub profile: Profile,
    pub binary: PathBuf,
    pub workdir: PathBuf,
    pub cfg_dir: PathBuf,
    pub report_dir: PathBuf,
    pub model: String,
    pub effort: Option<String>,
    pub prompt: String,
    pub schema: Value,
    pub help: String,
    pub effort_profiles: BTreeMap<String, String>,
    pub read_tools: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Invocation {
    pub spec: CommandSpec,
    pub files: Vec<(String, Vec<u8>)>,
    pub stdin: Option<Vec<u8>>,
    pub notes: Vec<String>,
}

pub trait Provider: Send + Sync {
    fn name(&self) -> ProviderName;
    fn version_command(&self, binary: PathBuf, cwd: PathBuf) -> CommandSpec;
    fn help_args(&self) -> Vec<OsString>;
    fn required_flags(&self) -> &'static [&'static str];
    fn command(&self, request: &Request) -> Result<Invocation>;
    fn parser(&self) -> Box<dyn OutputParser>;
}

pub struct HeadlessProvider(pub ProviderName);

pub fn adapter(name: ProviderName) -> HeadlessProvider {
    HeadlessProvider(name)
}

const CLAUDE_SETTINGS: &str = r#"{
  "permissions": {
    "deny": ["Bash", "Write", "Edit", "MultiEdit", "NotebookEdit", "Agent", "Task", "WebFetch", "WebSearch",
             "Read(~/.ssh/**)", "Read(~/.aws/**)", "Read(~/.config/gh/**)", "Read(~/.netrc)",
             "Read(~/.docker/config.json)", "Read(~/Library/Keychains/**)", "Read(**/.env*)"]
  },
  "disableAllHooks": true,
  "enableAllProjectMcpServers": false
}"#;

pub const CODEX_FEATURES_MARKER: &str = "\n[hyrax: codex features list]\n";

pub const CODEX_DISABLED_FEATURES: &[&str] = &[
    "apps",
    "plugins",
    "remote_plugin",
    "browser_use",
    "browser_use_external",
    "computer_use",
    "in_app_browser",
    "image_generation",
    "multi_agent",
    "multi_agent_v2",
    "hooks",
    "memories",
];

pub fn codex_features(help: &str) -> std::collections::BTreeSet<&str> {
    help.split_once(CODEX_FEATURES_MARKER)
        .map(|(_, list)| {
            list.lines()
                .filter_map(|l| l.split_whitespace().next())
                .filter(|n| {
                    n.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
                .collect()
        })
        .unwrap_or_default()
}

pub const GROK_DEFAULT_READ_TOOLS: &[&str] = &["read_file", "grep", "list_dir"];
pub const GROK_DISALLOWED_TOOLS: &str =
    "run_terminal_cmd,search_replace,web_search,web_fetch,Agent,use_tool,search_tool";

pub fn grok_read_tools(configured: &[String]) -> Vec<String> {
    if configured.is_empty() {
        GROK_DEFAULT_READ_TOOLS
            .iter()
            .map(|t| (*t).to_owned())
            .collect()
    } else {
        configured.to_vec()
    }
}

pub const CLAUDE_ENV: &[(&str, &str)] = &[
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
    ("DISABLE_AUTOUPDATER", "1"),
];

pub fn wire_schema(schema: &Value) -> Value {
    let mut wire = schema.clone();
    if let Some(object) = wire.as_object_mut() {
        object.remove("$schema");
    }
    wire
}

impl Provider for HeadlessProvider {
    fn name(&self) -> ProviderName {
        self.0
    }
    fn version_command(&self, binary: PathBuf, cwd: PathBuf) -> CommandSpec {
        CommandSpec {
            program: binary,
            args: vec!["--version".into()],
            env: vec![],
            cwd,
        }
    }
    fn help_args(&self) -> Vec<OsString> {
        match self.0 {
            ProviderName::Codex => vec!["exec".into(), "--help".into()],
            _ => vec!["--help".into()],
        }
    }
    fn required_flags(&self) -> &'static [&'static str] {
        match self.0 {
            ProviderName::Claude => &[
                "--print",
                "--tools",
                "--output-format",
                "--settings",
                "--setting-sources",
                "--strict-mcp-config",
                "--mcp-config",
                "--json-schema",
                "--model",
                "--restricted",
                "--permission-prompts",
            ],
            ProviderName::Codex => &[
                "--json",
                "--sandbox",
                "--output-schema",
                "--model",
                "--skip-git-repo-check",
                "--ignore-user-config",
                "--ignore-rules",
                "--ephemeral",
            ],
            ProviderName::Grok => &[
                "--output-format",
                "--tools",
                "--model",
                "--no-subagents",
                "--disable-web-search",
                "--no-memory",
                "--prompt-file",
                "--json-schema",
            ],
        }
    }
    fn parser(&self) -> Box<dyn OutputParser> {
        Box::new(JsonlParser::new(self.0))
    }
    fn command(&self, r: &Request) -> Result<Invocation> {
        if !r.profile.is_readonly() {
            return Err(Error::Policy(
                "writing profiles are not available in this version; no unsafe fallback".into(),
            ));
        }
        if r.prompt.len() > 256 * 1024 {
            return Err(Error::Policy("prompt exceeds 256 KiB".into()));
        }
        if let Some(missing) = self.required_flags().iter().find(|f| !r.help.contains(**f)) {
            return Err(Error::Preflight(format!(
                "{}: candidate flag {missing} is absent from the installed --help",
                self.0.as_str()
            )));
        }
        let schema = serde_json::to_vec(&wire_schema(&r.schema))?;
        let mut notes = Vec::new();
        let mut files = vec![
            ("schema.json".to_owned(), schema.clone()),
            ("prompt.txt".to_owned(), r.prompt.clone().into_bytes()),
        ];
        let cfg = |name: &str| r.cfg_dir.join(name).into_os_string();
        let mut stdin = Some(r.prompt.clone().into_bytes());
        let mut args: Vec<OsString> = match self.0 {
            ProviderName::Claude => {
                files.push((
                    "claude-settings.json".into(),
                    CLAUDE_SETTINGS.as_bytes().to_vec(),
                ));
                files.push(("mcp.json".into(), br#"{"mcpServers":{}}"#.to_vec()));
                vec![
                    "--print".into(),
                    "--restricted".into(),
                    "--permission-prompts".into(),
                    "none".into(),
                    "--output-format".into(),
                    "stream-json".into(),
                    "--verbose".into(),
                    "--tools".into(),
                    "Read,Grep,Glob".into(),
                    "--settings".into(),
                    cfg("claude-settings.json"),
                    "--setting-sources".into(),
                    "".into(),
                    "--strict-mcp-config".into(),
                    "--mcp-config".into(),
                    cfg("mcp.json"),
                    "--json-schema".into(),
                    String::from_utf8(schema)
                        .map_err(|_| Error::Policy("schema".into()))?
                        .into(),
                    "--model".into(),
                    r.model.clone().into(),
                ]
            }
            ProviderName::Codex => {
                let mut a: Vec<OsString> = vec![
                    "exec".into(),
                    "--ignore-user-config".into(),
                    "--ignore-rules".into(),
                    "--ephemeral".into(),
                    "--json".into(),
                    "--sandbox".into(),
                    "read-only".into(),
                    "--skip-git-repo-check".into(),
                    "--output-schema".into(),
                    cfg("schema.json"),
                    "--model".into(),
                    r.model.clone().into(),
                ];
                if let Some(effort) = &r.effort {
                    match r.effort_profiles.get(effort) {
                        Some(profile) if r.help.contains("--profile") => {
                            a.extend(["--profile".into(), profile.into()]);
                        }
                        None if r.help.contains("--config <") => {
                            a.extend([
                                "-c".into(),
                                format!("model_reasoning_effort=\"{effort}\"").into(),
                            ]);
                        }
                        _ => notes.push(format!(
                            "codex effort {effort} not applied: neither a usable profile nor --config is advertised"
                        )),
                    }
                }
                let features = codex_features(&r.help);
                for feature in CODEX_DISABLED_FEATURES {
                    if features.contains(feature) {
                        a.extend(["--disable".into(), (*feature).into()]);
                    }
                }
                if !features.is_empty() {
                    a.extend(["-c".into(), "web_search=\"disabled\"".into()]);
                }
                a.push("-".into());
                a
            }
            ProviderName::Grok => {
                let format = if r.help.contains("streaming-messages-json") {
                    "streaming-messages-json"
                } else if r.help.contains("stream-json") {
                    "stream-json"
                } else {
                    return Err(Error::Preflight(
                        "Grok output format unresolved: neither streaming-messages-json nor stream-json is advertised".into(),
                    ));
                };
                let tools = grok_read_tools(&r.read_tools);
                if tools
                    .iter()
                    .any(|t| !GROK_DEFAULT_READ_TOOLS.contains(&t.as_str()))
                {
                    return Err(Error::Policy(
                        "Grok read_tools contains a tool outside the supported read-only set"
                            .into(),
                    ));
                }
                stdin = None;
                let mut a: Vec<OsString> = vec![
                    "--prompt-file".into(),
                    cfg("prompt.txt"),
                    "--output-format".into(),
                    format.into(),
                    "--tools".into(),
                    tools.join(",").into(),
                ];
                if r.help.contains("--disallowed-tools") {
                    a.extend(["--disallowed-tools".into(), GROK_DISALLOWED_TOOLS.into()]);
                }
                a.extend([
                    "--no-subagents".into(),
                    "--disable-web-search".into(),
                    "--no-memory".into(),
                    "--json-schema".into(),
                    String::from_utf8(schema)
                        .map_err(|_| Error::Policy("schema".into()))?
                        .into(),
                    "--model".into(),
                    r.model.clone().into(),
                ]);
                a
            }
        };
        if self.0 == ProviderName::Claude && r.help.contains("--disable-slash-commands") {
            args.push("--disable-slash-commands".into());
        }
        if let Some(effort) = &r.effort
            && self.0 != ProviderName::Codex
        {
            if r.help.contains("--effort") {
                args.extend(["--effort".into(), effort.into()]);
            } else {
                notes.push(format!("effort {effort} not applied: flag not advertised"));
            }
        }
        let env = match self.0 {
            ProviderName::Claude => CLAUDE_ENV
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            ProviderName::Grok => vec![("GROK_MEMORY".into(), "0".into())],
            ProviderName::Codex => vec![],
        };
        Ok(Invocation {
            spec: CommandSpec {
                program: r.binary.clone(),
                args,
                env,
                cwd: r.workdir.clone(),
            },
            files,
            stdin,
            notes,
        })
    }
}

/// Output patterns that classify a failed call, per provider (configurable).
#[derive(Debug, Clone, Default)]
pub struct StopPatterns {
    pub unavailable: Vec<String>,
    pub rate: Vec<String>,
    pub auth: Vec<String>,
}

pub fn classify(
    cancelled: bool,
    timed_out: bool,
    exit_code: Option<i32>,
    parsed_ok: bool,
    tail: &str,
    patterns: &StopPatterns,
) -> StopReason {
    let lower = tail.to_ascii_lowercase();
    let hit = |p: &[String]| p.iter().any(|p| lower.contains(&p.to_ascii_lowercase()));
    if cancelled {
        StopReason::Killed
    } else if timed_out {
        StopReason::Timeout
    } else if exit_code == Some(0) && parsed_ok {
        StopReason::Completed
    } else if hit(&patterns.unavailable) {
        StopReason::Unavailable
    } else if hit(&patterns.rate) {
        StopReason::RateLimited
    } else if hit(&patterns.auth) {
        StopReason::Auth
    } else if exit_code == Some(0) {
        StopReason::InvalidOutput
    } else {
        StopReason::Crashed
    }
}

/// The CLI's own words around the first listed pattern found in `tail` (patterns are tried in
/// order), on one line and at most about 300 bytes.
pub fn excerpt(tail: &str, patterns: &[String]) -> Option<String> {
    let lower = tail.to_ascii_lowercase();
    let (at, len) = patterns.iter().find_map(|p| {
        let p = p.to_ascii_lowercase();
        (!p.is_empty())
            .then(|| lower.find(&p).map(|at| (at, p.len())))
            .flatten()
    })?;
    let mut start = at.saturating_sub(120);
    while !tail.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (at + len + 180).min(tail.len());
    while !tail.is_char_boundary(end) {
        end += 1;
    }
    let text: String = tail[start..end]
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    Some(text.split_whitespace().collect::<Vec<_>>().join(" "))
}

pub fn retry_after(tail: &str) -> Option<u64> {
    let lower = tail.to_ascii_lowercase();
    for key in ["retry-after", "retry after", "retry_after"] {
        if let Some(at) = lower.find(key) {
            let rest = lower[at + key.len()..].trim_start_matches([':', ' ', '=', '"']);
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = digits.parse::<u64>()
                && n > 0
                && n <= 86_400
            {
                return Some(n);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(profile: Profile, help: &str) -> Request {
        Request {
            role: Role::Scanner,
            profile,
            binary: "cli".into(),
            workdir: "/w".into(),
            cfg_dir: "/c".into(),
            report_dir: "/r".into(),
            model: "example".into(),
            effort: Some("high".into()),
            prompt: "$(touch /tmp/x); no shell".into(),
            schema: serde_json::json!({}),
            help: help.into(),
            effort_profiles: BTreeMap::new(),
            read_tools: vec!["read_file".into(), "grep".into()],
        }
    }
    #[test]
    fn writing_profiles_and_missing_flags_are_refused() {
        for name in ProviderName::ALL {
            assert!(
                HeadlessProvider(name)
                    .command(&request(Profile::ContainerWrite, ""))
                    .is_err()
            );
            assert!(
                HeadlessProvider(name)
                    .command(&request(Profile::HostReadonly, ""))
                    .is_err()
            );
        }
    }
    #[test]
    fn prompt_is_literal_data_and_codex_reads_stdin() {
        let help = "--json --sandbox --output-schema --model --skip-git-repo-check --ignore-user-config --ignore-rules --ephemeral";
        let inv = HeadlessProvider(ProviderName::Codex)
            .command(&request(Profile::ContainerReadonly, help))
            .unwrap();
        assert_eq!(inv.spec.args.last().unwrap(), "-");
        assert_eq!(
            inv.stdin.as_deref(),
            Some(b"$(touch /tmp/x); no shell".as_slice())
        );
        assert!(inv.notes.iter().any(|n| n.contains("effort")));
        assert!(inv.spec.args.iter().any(|a| a == "read-only"));
        for flag in ["--ignore-user-config", "--ignore-rules", "--ephemeral"] {
            assert!(inv.spec.args.iter().any(|a| a == flag));
        }
    }
    #[test]
    fn codex_effort_uses_the_config_override_unless_a_profile_is_mapped() {
        let base = "--json --sandbox --output-schema --model --skip-git-repo-check --ignore-user-config --ignore-rules --ephemeral --strict-config";
        let build = |r: &Request| HeadlessProvider(ProviderName::Codex).command(r).unwrap();
        let has = |inv: &Invocation, pair: [&str; 2]| inv.spec.args.windows(2).any(|w| w == pair);
        let override_arg = ["-c", "model_reasoning_effort=\"high\""];

        let help = format!("{base} --profile <NAME> -c, --config <key=value>");
        let mut r = request(Profile::ContainerReadonly, &help);
        let inv = build(&r);
        assert!(has(&inv, override_arg));
        assert!(inv.notes.is_empty());
        assert_eq!(inv.spec.args.last().unwrap(), "-");

        r.effort_profiles.insert("high".into(), "deep".into());
        let inv = build(&r);
        assert!(has(&inv, ["--profile", "deep"]));
        assert!(!has(&inv, override_arg));

        r.effort = None;
        assert!(!build(&r).spec.args.iter().any(|a| a == "-c"));

        let inv = build(&request(Profile::ContainerReadonly, base));
        assert!(!has(&inv, override_arg));
        assert!(inv.notes.iter().any(|n| n.contains("not applied")));
    }
    #[test]
    fn read_only_commands_use_advertised_restrictions() {
        let claude = HeadlessProvider(ProviderName::Claude)
            .command(&request(
                Profile::ContainerReadonly,
                "--print --tools --output-format --settings --setting-sources --strict-mcp-config --mcp-config --json-schema --model --restricted --permission-prompts",
            ))
            .unwrap();
        assert!(claude.spec.args.iter().any(|a| a == "--restricted"));
        assert!(
            claude
                .spec
                .args
                .windows(2)
                .any(|w| w == ["--permission-prompts", "none"])
        );

        let grok = HeadlessProvider(ProviderName::Grok)
            .command(&request(
                Profile::ContainerReadonly,
                "--output-format stream-json --tools --model --no-subagents --disable-web-search --no-memory --prompt-file --json-schema",
            ))
            .unwrap();
        assert!(
            grok.spec
                .args
                .windows(2)
                .any(|w| w == ["--tools", "read_file,grep"])
        );
        let mut unconfigured = request(
            Profile::ContainerReadonly,
            "--output-format stream-json --tools --model --no-subagents --disable-web-search --no-memory --prompt-file --json-schema",
        );
        unconfigured.read_tools.clear();
        let mut executable = unconfigured.clone();
        executable.read_tools = vec!["run_terminal_cmd".into()];
        assert!(
            HeadlessProvider(ProviderName::Grok)
                .command(&executable)
                .is_err()
        );
        let defaulted = HeadlessProvider(ProviderName::Grok)
            .command(&unconfigured)
            .unwrap();
        assert!(
            defaulted
                .spec
                .args
                .windows(2)
                .any(|w| w == ["--tools", "read_file,grep,list_dir"]),
            "an empty list falls back to Grok's documented read-only tool IDs"
        );
        let mut messages = unconfigured.clone();
        messages.help = "--output-format <plain|json|streaming-json|streaming-messages-json> --tools --disallowed-tools --model --no-subagents --disable-web-search --no-memory --prompt-file --json-schema".into();
        let messages = HeadlessProvider(ProviderName::Grok)
            .command(&messages)
            .unwrap();
        let args = &messages.spec.args;
        assert!(
            args.windows(2)
                .any(|w| w == ["--output-format", "streaming-messages-json"])
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--disallowed-tools", GROK_DISALLOWED_TOOLS])
        );
        for tool in ["use_tool", "search_tool"] {
            assert!(
                GROK_DISALLOWED_TOOLS
                    .split(',')
                    .any(|denied| denied == tool),
                "Grok must deny implicit dynamic tools even with a read-only --tools list"
            );
        }
        assert!(
            messages
                .spec
                .env
                .iter()
                .any(|(k, v)| k == "GROK_MEMORY" && v == "0")
        );
        let mut xai_native = unconfigured.clone();
        xai_native.help = "--output-format <plain|json|streaming-json> --tools --model --no-subagents --disable-web-search --no-memory --prompt-file --json-schema".into();
        assert!(
            HeadlessProvider(ProviderName::Grok)
                .command(&xai_native)
                .is_err(),
            "streaming-json is a different event set and is never selected"
        );
        assert!(
            grok.spec
                .args
                .windows(2)
                .any(|w| w == ["--prompt-file", "/c/prompt.txt"])
        );
        assert!(!grok.spec.args.iter().any(|a| a == "--deny"));
        assert!(
            !grok
                .spec
                .args
                .iter()
                .any(|a| a == "$(touch /tmp/x); no shell")
        );
    }
    #[test]
    fn exhausted_credits_and_unknown_models_are_not_rate_limits() {
        let config = crate::config::Config::default();
        // Claude Code 2.1.346, 2026-12-15: credits for the configured model ran out.
        let claude = r#"{"error":"rate_limit","api_error_status":429,"api_error":"model_requires_usage_credits","rate_limit_info":{"status":"rejected","overageDisabledReason":"out_of_credits"},"api_error_type":"rate_limit_error","result":"You're out of usage credits. Switch to another model to continue.","type":"result"}"#;
        // Grok 1.0.112, same day: the model left the account's catalog.
        let grok = "warning: grok-4.7 isn't in the model catalog; ignoring --effort/--reasoning-effort xhigh\nError: Couldn't set model 'grok-4.7': Invalid params: \"unknown model id\". Run 'grok models' to see available models.";
        for (provider, tail, said) in [
            (
                ProviderName::Claude,
                claude,
                "You're out of usage credits. Switch to another model to continue.",
            ),
            (
                ProviderName::Grok,
                grok,
                "Couldn't set model 'grok-4.7': Invalid params: \"unknown model id\".",
            ),
        ] {
            let patterns = config.stop_patterns(provider);
            assert_eq!(
                classify(false, false, Some(1), false, tail, &patterns),
                StopReason::Unavailable
            );
            let excerpt = excerpt(tail, &patterns.unavailable).unwrap();
            assert!(excerpt.contains(said), "{excerpt}");
            assert!(excerpt.len() <= 320, "{excerpt}");
        }
        // An ordinary limit is still a rate limit, and a success is never reclassified.
        let patterns = config.stop_patterns(ProviderName::Claude);
        assert_eq!(
            classify(
                false,
                false,
                Some(1),
                false,
                "429 Too Many Requests",
                &patterns
            ),
            StopReason::RateLimited
        );
        assert_eq!(
            classify(false, false, Some(0), true, claude, &patterns),
            StopReason::Completed
        );
        assert_eq!(
            excerpt("ünïcödé out of usage credits ✓", &patterns.unavailable).as_deref(),
            Some("ünïcödé out of usage credits ✓")
        );
    }
    #[test]
    fn classification() {
        let pats = StopPatterns {
            unavailable: vec!["out of usage credits".to_string()],
            rate: vec!["rate limit".to_string()],
            auth: vec!["not logged in".to_string()],
        };
        assert_eq!(
            classify(false, false, Some(0), true, "", &pats),
            StopReason::Completed
        );
        assert_eq!(
            classify(false, false, Some(1), false, "Rate Limit reached", &pats),
            StopReason::RateLimited
        );
        assert_eq!(
            classify(false, false, Some(1), false, "Not logged in", &pats),
            StopReason::Auth
        );
        assert_eq!(
            classify(false, false, Some(0), false, "", &pats),
            StopReason::InvalidOutput
        );
        assert_eq!(
            classify(true, false, None, false, "", &pats),
            StopReason::Killed
        );
        assert_eq!(retry_after("error: retry-after: 300"), Some(300));
        assert_eq!(retry_after("nothing"), None);
    }

    #[test]
    fn schemas_reach_vendor_clis_without_the_dialect_uri() {
        for text in [
            include_str!("../../../schemas/scanner.json"),
            include_str!("../../../schemas/planner.json"),
            include_str!("../../../schemas/m0-canary.json"),
        ] {
            let full: Value = serde_json::from_str(text).unwrap();
            let wire = wire_schema(&full);
            assert!(full.get("$schema").is_some());
            assert!(wire.get("$schema").is_none());
            let mut expected = full.as_object().unwrap().clone();
            expected.remove("$schema");
            assert_eq!(wire.as_object().unwrap(), &expected);
        }
    }
}
