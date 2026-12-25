#![forbid(unsafe_code)]

use crate::{Error, Result, domain::ProviderName};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;
pub const MAX_TOTAL: usize = 16 * 1024 * 1024;
pub const MAX_EVENTS: usize = 10_000;

#[derive(Debug, Clone, Copy)]
pub enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Parsed {
    pub session_id: Option<String>,
    pub actual_model: Option<String>,
    pub final_message: Option<String>,
    pub structured: Option<Value>,
    pub usage: Option<Value>,
    pub terminal_success: bool,
    pub events: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<usize>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub command_executions: usize,
    /// Successful reads of file contents through the CLI's own Read/Grep tools.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub file_reads: usize,
}

impl Parsed {
    /// Whether the CLI opened anything in its workspace. Codex reads files with commands.
    pub fn looked_at_files(&self) -> bool {
        self.file_reads + self.command_executions > 0
    }
}

const READ_TOOLS: &[&str] = &["Read", "Grep", "read_file", "grep"];

fn is_zero(n: &usize) -> bool {
    *n == 0
}

pub const SYNTHETIC_MODEL: &str = "<synthetic>";
pub const UNKNOWN_MODEL: &str = "unknown";
const MAX_TOOLS: usize = 256;

pub trait OutputParser: Send {
    fn feed(&mut self, stream: Stream, chunk: &[u8]) -> Result<()>;
    fn finish(self: Box<Self>) -> Result<Parsed>;
}

pub struct JsonlParser {
    provider: ProviderName,
    pending: Vec<u8>,
    total: usize,
    parsed: Parsed,
    failed: bool,
    open_reads: std::collections::BTreeSet<String>,
}

impl JsonlParser {
    pub fn new(provider: ProviderName) -> Self {
        Self {
            provider,
            pending: Vec::new(),
            total: 0,
            parsed: Parsed::default(),
            failed: false,
            open_reads: Default::default(),
        }
    }
    /// Counts tool results that answer an earlier read call and are not errors.
    fn count_reads(&mut self, event: &Value) {
        let blocks = event.pointer("/message/content").and_then(Value::as_array);
        for block in blocks.into_iter().flatten() {
            let text = |key: &str| block.get(key).and_then(Value::as_str);
            match text("type") {
                Some("tool_use") if text("name").is_some_and(|n| READ_TOOLS.contains(&n)) => {
                    if let Some(id) = text("id").filter(|id| id.len() <= 256)
                        && self.open_reads.len() < MAX_EVENTS
                    {
                        self.open_reads.insert(id.to_owned());
                    }
                }
                Some("tool_result") => {
                    let answered = text("tool_use_id").is_some_and(|id| self.open_reads.remove(id));
                    if answered && block.get("is_error") != Some(&Value::Bool(true)) {
                        self.parsed.file_reads += 1;
                    }
                }
                _ => {}
            }
        }
    }
    fn event(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(());
        }
        if self.parsed.events >= MAX_EVENTS {
            return Err(Error::Policy("event count exceeded".into()));
        }
        validate_json_bounds(bytes)?;
        let event: Value = serde_json::from_slice(bytes)?;
        if !event.is_object() {
            return Err(Error::Policy("event is not an object".into()));
        }
        self.parsed.events += 1;
        self.parse_event(&event)?;
        Ok(())
    }
    fn parse_event(&mut self, event: &Value) -> Result<()> {
        let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
        let init = kind == "system"
            && event.get("subtype").and_then(Value::as_str) == Some("init")
            && matches!(self.provider, ProviderName::Claude | ProviderName::Grok);
        if init {
            self.start_up(event)?;
        } else if let Some(model) = event
            .pointer("/message/model")
            .or_else(|| event.get("model"))
            .and_then(Value::as_str)
            && model != SYNTHETIC_MODEL
            && model != UNKNOWN_MODEL
        {
            if model.len() > 256 {
                return Err(Error::Policy("model field too long".into()));
            }
            if self
                .parsed
                .actual_model
                .as_ref()
                .is_some_and(|old| old != model)
            {
                return Err(Error::Policy(
                    "model identity changed during the probe".into(),
                ));
            }
            self.parsed.actual_model = Some(model.into());
        }
        if let Some(session) = event
            .get("session_id")
            .or_else(|| event.get("thread_id"))
            .and_then(Value::as_str)
        {
            if session.len() > 256 {
                return Err(Error::Policy("session field too long".into()));
            }
            self.parsed.session_id = Some(session.into());
        }
        if self.provider != ProviderName::Codex {
            self.count_reads(event);
        }
        match self.provider {
            ProviderName::Claude => {
                if kind == "result" {
                    self.parsed.terminal_success = event.get("is_error")
                        == Some(&Value::Bool(false))
                        && event.get("subtype").and_then(Value::as_str) == Some("success");
                    self.failed |= !self.parsed.terminal_success;
                    self.parsed.final_message = event
                        .get("result")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    self.parsed.structured = event.get("structured_output").cloned();
                    self.parsed.usage = event.get("usage").cloned();
                    self.model_from_usage(event);
                }
            }
            ProviderName::Codex => {
                if kind == "item.completed"
                    && event.pointer("/item/type").and_then(Value::as_str) == Some("agent_message")
                {
                    self.parsed.final_message = event
                        .pointer("/item/text")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                }
                if kind == "item.completed"
                    && event.pointer("/item/type").and_then(Value::as_str)
                        == Some("command_execution")
                {
                    self.parsed.command_executions += 1;
                }
                if kind == "turn.completed" {
                    self.parsed.terminal_success = true;
                    self.parsed.usage = event.get("usage").cloned();
                }
                if kind == "turn.failed" || kind == "error" {
                    self.failed = true;
                }
            }
            ProviderName::Grok => {
                if kind == "result" {
                    self.parsed.terminal_success = event.get("is_error")
                        == Some(&Value::Bool(false))
                        && event.get("subtype").and_then(Value::as_str) == Some("success");
                    self.failed |= !self.parsed.terminal_success;
                    self.parsed.final_message = event
                        .get("result")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    self.parsed.structured = event.get("structured_output").cloned();
                    self.parsed.usage = event.get("usage").cloned();
                }
            }
        }
        Ok(())
    }

    fn start_up(&mut self, event: &Value) -> Result<()> {
        if let Some(model) = event.get("model").and_then(Value::as_str) {
            if model.len() > 256 {
                return Err(Error::Policy("model field too long".into()));
            }
            self.parsed.requested_model = Some(model.into());
        }
        if let Some(tools) = event.get("tools") {
            let list = tools
                .as_array()
                .filter(|a| a.len() <= MAX_TOOLS)
                .ok_or_else(|| Error::Policy("start-up tool list is malformed".into()))?;
            let mut names = Vec::with_capacity(list.len());
            for tool in list {
                let name = tool
                    .as_str()
                    .filter(|n| !n.is_empty() && n.len() <= 128)
                    .ok_or_else(|| Error::Policy("start-up tool name is malformed".into()))?;
                names.push(name.to_owned());
            }
            if self.parsed.tools.as_ref().is_some_and(|old| *old != names) {
                return Err(Error::Policy(
                    "the CLI reported two different tool sets".into(),
                ));
            }
            self.parsed.tools = Some(names);
        }
        if let Some(servers) = event.get("mcp_servers") {
            let count = servers
                .as_array()
                .ok_or_else(|| Error::Policy("start-up MCP server list is malformed".into()))?
                .len();
            if self.parsed.mcp_servers.is_some_and(|old| old != count) {
                return Err(Error::Policy(
                    "the CLI reported two different MCP server counts".into(),
                ));
            }
            self.parsed.mcp_servers = Some(count);
        }
        Ok(())
    }

    fn model_from_usage(&mut self, event: &Value) {
        if self.parsed.actual_model.is_some() {
            return;
        }
        if let Some(usage) = event.get("modelUsage").and_then(Value::as_object)
            && usage.len() == 1
            && let Some(model) = usage.keys().next()
            && model.len() <= 256
            && model != SYNTHETIC_MODEL
            && model != UNKNOWN_MODEL
        {
            self.parsed.actual_model = Some(model.clone());
        }
    }
}

impl OutputParser for JsonlParser {
    fn feed(&mut self, stream: Stream, chunk: &[u8]) -> Result<()> {
        if chunk.len() > 64 * 1024 {
            return Err(Error::Policy("parser chunk exceeds 64 KiB".into()));
        }
        if matches!(stream, Stream::Stderr) {
            return Ok(());
        }
        self.total = self
            .total
            .checked_add(chunk.len())
            .ok_or_else(|| Error::Policy("output size overflow".into()))?;
        if self.total > MAX_TOTAL {
            return Err(Error::Policy("cumulative decoded output exceeded".into()));
        }
        let mut remaining = chunk;
        while !remaining.is_empty() {
            let size = remaining
                .iter()
                .position(|b| *b == b'\n')
                .map_or(remaining.len(), |i| i + 1);
            if self.pending.len() + size > MAX_MESSAGE {
                return Err(Error::Policy("JSON message exceeds 8 MiB".into()));
            }
            self.pending.extend_from_slice(&remaining[..size]);
            if self.pending.last() == Some(&b'\n') {
                let line = std::mem::take(&mut self.pending);
                self.event(&line)?;
                self.pending = line;
                self.pending.clear();
            }
            remaining = &remaining[size..];
        }
        Ok(())
    }
    fn finish(mut self: Box<Self>) -> Result<Parsed> {
        if !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.event(&line)?;
        }
        if self.failed || !self.parsed.terminal_success {
            return Err(Error::Policy(
                "no successful terminal provider event".into(),
            ));
        }
        if self.parsed.structured.is_none()
            && let Some(text) = &self.parsed.final_message
        {
            validate_json_bounds(text.as_bytes())?;
            self.parsed.structured = Some(serde_json::from_str(text)?);
        }
        if self.parsed.structured.is_none() {
            return Err(Error::Policy("missing final structured answer".into()));
        }
        Ok(self.parsed)
    }
}

pub fn validate_json_bounds(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_MESSAGE {
        return Err(Error::Policy("JSON size exceeded".into()));
    }
    let mut depth = 0_i32;
    let mut quoted = false;
    let mut escaped = false;
    let mut fields = 0;
    for &b in bytes {
        if quoted {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = false;
            }
        } else {
            match b {
                b'"' => quoted = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > 64 {
                        return Err(Error::Policy("JSON nesting exceeds 64".into()));
                    }
                }
                b'}' | b']' => depth -= 1,
                b':' => {
                    fields += 1;
                    if fields > 16_384 {
                        return Err(Error::Policy("JSON field count exceeded".into()));
                    }
                }
                _ => (),
            }
        }
        if depth < 0 {
            return Err(Error::Policy("unbalanced JSON".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    const CODEX: &[u8] = include_bytes!("../../../tests/fixtures/codex.synthetic.jsonl");
    #[test]
    fn synthetic_codex_contract() {
        let mut p = JsonlParser::new(ProviderName::Codex);
        p.feed(Stream::Stdout, CODEX).unwrap();
        let out = Box::new(p).finish().unwrap();
        insta::assert_json_snapshot!("codex_synthetic", out);
    }
    #[test]
    fn truncated_failed_and_deep_streams_fail_closed() {
        for bytes in [
            b"{\"type\":\"turn.completed\"".as_slice(),
            b"{\"type\":\"turn.failed\"}\n".as_slice(),
            b"{}\n".as_slice(),
        ] {
            let mut p = JsonlParser::new(ProviderName::Codex);
            if p.feed(Stream::Stdout, bytes).is_ok() {
                assert!(Box::new(p).finish().is_err());
            }
        }
        assert!(validate_json_bounds("[".repeat(65).as_bytes()).is_err());
    }
    #[test]
    fn stderr_and_stdout_have_independent_framing() {
        let mut p = JsonlParser::new(ProviderName::Codex);
        p.feed(Stream::Stderr, b"not JSON {").unwrap();
        p.feed(Stream::Stdout, CODEX).unwrap();
        assert!(Box::new(p).finish().is_ok());
    }
    proptest! {
        #[test]
        fn arbitrary_chunk_boundaries_preserve_utf8_and_final_answer(size in 1usize..128) {
            let mut p=JsonlParser::new(ProviderName::Codex);
            for chunk in CODEX.chunks(size) { p.feed(Stream::Stdout,chunk).unwrap(); }
            let out=Box::new(p).finish().unwrap();
            let structured=out.structured.unwrap();
            prop_assert_eq!(structured["summary"].as_str(),Some("Проверка ✓"));
        }
        #[test]
        fn random_input_never_panics(input in proptest::collection::vec(any::<u8>(),0..4096)) {
            let mut p=JsonlParser::new(ProviderName::Claude);
            let _=p.feed(Stream::Stdout,&input); let _=Box::new(p).finish();
        }
    }
}

#[cfg(test)]
mod dialect_tests {
    use super::*;
    #[test]
    fn all_synthetic_dialects_preserve_the_final_answer() {
        for (provider, fixture) in [
            (
                ProviderName::Claude,
                include_bytes!("../../../tests/fixtures/claude.synthetic.jsonl").as_slice(),
            ),
            (
                ProviderName::Grok,
                include_bytes!("../../../tests/fixtures/grok.synthetic.jsonl").as_slice(),
            ),
        ] {
            let mut p = JsonlParser::new(provider);
            for chunk in fixture.chunks(3) {
                p.feed(Stream::Stdout, chunk).unwrap();
            }
            let parsed = Box::new(p).finish().unwrap();
            assert_eq!(parsed.structured.unwrap()["canary"], "SYNTHETIC-CANARY");
        }
    }
    #[test]
    fn maximum_message_is_enforced_without_waiting_for_newline() {
        let mut p = JsonlParser::new(ProviderName::Codex);
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..128 {
            p.feed(Stream::Stdout, &chunk).unwrap();
        }
        assert!(p.feed(Stream::Stdout, b"x").is_err());
    }
    #[test]
    fn contradictory_models_cannot_be_independent_evidence() {
        let mut p = JsonlParser::new(ProviderName::Claude);
        assert!(p.feed(Stream::Stdout,b"{\"type\":\"system\",\"model\":\"claude-one\"}\n{\"type\":\"system\",\"model\":\"gpt-two\"}\n").is_err());
    }
    const CLAUDE_REAL_START: &str = r#"{"type":"active_goal","value":null,"session_id":"s"}
{"type":"system","subtype":"init","cwd":"/work","session_id":"s","tools":["Glob","Grep","Read","StructuredOutput"],"mcp_servers":[],"model":"claude-sonnet-4-5","apiKeySource":"none"}
{"type":"system","subtype":"status","status":"requesting","session_id":"s"}
"#;

    #[test]
    fn claude_start_up_names_the_request_and_tools_not_the_identity() {
        let mut p = JsonlParser::new(ProviderName::Claude);
        p.feed(Stream::Stdout, CLAUDE_REAL_START.as_bytes())
            .unwrap();
        p.feed(Stream::Stdout, br#"{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"Authentication error"}]},"session_id":"s"}
{"type":"assistant","message":{"model":"claude-sonnet-4-5-20250929","content":[]},"session_id":"s"}
{"type":"assistant","message":{"model":"claude-sonnet-4-5-20250929","content":[]},"session_id":"s"}
{"type":"result","subtype":"success","is_error":false,"result":"","structured_output":{"a":"b"},"modelUsage":{"claude-sonnet-4-5-20250929":{},"claude-haiku-4-5":{}}}
"#).unwrap();
        let parsed = Box::new(p).finish().unwrap();
        assert_eq!(parsed.requested_model.as_deref(), Some("claude-sonnet-4-5"));
        assert_eq!(
            parsed.actual_model.as_deref(),
            Some("claude-sonnet-4-5-20250929")
        );
        assert_eq!(
            parsed.tools.as_deref(),
            Some(
                ["Glob", "Grep", "Read", "StructuredOutput"]
                    .map(String::from)
                    .as_slice()
            )
        );
        assert_eq!(parsed.mcp_servers, Some(0));
    }

    #[test]
    fn a_real_claude_stream_without_login_parses_and_fails_closed() {
        let real = include_bytes!("../../../tests/fixtures/claude-2.1.346-nologin.jsonl");
        let mut p = JsonlParser::new(ProviderName::Claude);
        for chunk in real.chunks(4096) {
            p.feed(Stream::Stdout, chunk).unwrap();
        }
        assert_eq!(
            p.parsed.tools.as_deref(),
            Some(
                ["Glob", "Grep", "Read", "StructuredOutput"]
                    .map(String::from)
                    .as_slice()
            )
        );
        assert_eq!(p.parsed.mcp_servers, Some(0));
        assert_eq!(p.parsed.actual_model, None);
        assert!(Box::new(p).finish().is_err());
    }

    #[test]
    fn a_single_billed_model_names_the_identity_when_no_message_did() {
        let mut p = JsonlParser::new(ProviderName::Claude);
        p.feed(Stream::Stdout, CLAUDE_REAL_START.as_bytes())
            .unwrap();
        p.feed(Stream::Stdout, br#"{"type":"result","subtype":"success","is_error":false,"result":"","structured_output":{"a":"b"},"modelUsage":{"claude-opus-4-1-20250805":{}}}
"#).unwrap();
        let parsed = Box::new(p).finish().unwrap();
        assert_eq!(
            parsed.actual_model.as_deref(),
            Some("claude-opus-4-1-20250805")
        );
    }

    #[test]
    fn a_malformed_or_changing_tool_list_is_rejected() {
        for second in [
            r#"{"type":"system","subtype":"init","tools":["Read","Bash"]}"#,
            r#"{"type":"system","subtype":"init","tools":"Read"}"#,
            r#"{"type":"system","subtype":"init","tools":[1]}"#,
            r#"{"type":"system","subtype":"init","mcp_servers":["unexpected"]}"#,
        ] {
            let mut p = JsonlParser::new(ProviderName::Claude);
            p.feed(Stream::Stdout, CLAUDE_REAL_START.as_bytes())
                .unwrap();
            assert!(
                p.feed(Stream::Stdout, format!("{second}\n").as_bytes())
                    .is_err()
            );
        }
    }

    #[test]
    fn codex_command_executions_are_counted() {
        let mut p = JsonlParser::new(ProviderName::Codex);
        p.feed(
            Stream::Stdout,
            br#"{"type":"item.completed","item":{"type":"command_execution","command":"cat a"}}
{"type":"item.completed","item":{"type":"agent_message","text":"{\"a\":\"b\"}"}}
{"type":"turn.completed","usage":{}}
"#,
        )
        .unwrap();
        let parsed = Box::new(p).finish().unwrap();
        assert_eq!(parsed.command_executions, 1);
        assert_eq!(parsed.actual_model, None);
    }

    #[test]
    fn only_successful_file_reads_count_as_looking_at_files() {
        let reads = |blocks: &str| {
            let mut p = JsonlParser::new(ProviderName::Grok);
            let stream = format!(
                "{{\"type\":\"assistant\",\"message\":{{\"content\":[{blocks}]}}}}\n{}\n",
                r#"{"type":"result","subtype":"success","is_error":false,"structured_output":{}}"#
            );
            p.feed(Stream::Stdout, stream.as_bytes()).unwrap();
            Box::new(p).finish().unwrap()
        };
        let call = |name: &str| format!(r#"{{"type":"tool_use","id":"c1","name":"{name}"}}"#);
        let ok = r#"{"type":"tool_result","tool_use_id":"c1","content":"x","is_error":false}"#;
        let failed = r#"{"type":"tool_result","tool_use_id":"c1","content":"x","is_error":true}"#;
        for name in ["read_file", "grep", "Read", "Grep"] {
            assert_eq!(reads(&format!("{},{ok}", call(name))).file_reads, 1);
        }
        for blocks in [
            r#"{"type":"text","text":"Reading the files first."}"#.to_owned(),
            call("read_file"),
            format!("{},{failed}", call("read_file")),
            format!("{},{ok}", call("list_dir")),
            ok.to_owned(),
        ] {
            assert!(!reads(&blocks).looked_at_files(), "{blocks}");
        }
    }

    #[test]
    fn remote_schema_resolution_is_disabled() {
        let schema = serde_json::json!({"$ref":"https://example.invalid/not-a-real-schema.json"});
        assert!(jsonschema::draft202012::new(&schema).is_err());
    }
}
