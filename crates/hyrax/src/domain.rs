#![forbid(unsafe_code)]

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum ProviderName {
    Claude,
    Codex,
    Grok,
}

impl ProviderName {
    pub const ALL: [Self; 3] = [Self::Claude, Self::Codex, Self::Grok];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Grok => "grok",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    ContainerReadonly,
    HostReadonly,
    ContainerWrite,
    Attended,
}

impl Profile {
    pub const ALL: [Self; 4] = [
        Self::ContainerReadonly,
        Self::HostReadonly,
        Self::ContainerWrite,
        Self::Attended,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContainerReadonly => "container-readonly",
            Self::HostReadonly => "host-readonly",
            Self::ContainerWrite => "container-write",
            Self::Attended => "attended",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }
    pub fn is_container(self) -> bool {
        matches!(self, Self::ContainerReadonly | Self::ContainerWrite)
    }
    pub fn is_readonly(self) -> bool {
        matches!(self, Self::ContainerReadonly | Self::HostReadonly)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Passed,
    Failed,
    NotVerified,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub id: u8,
    pub name: String,
    pub status: CheckStatus,
    pub reason: String,
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatrixRow {
    pub provider: ProviderName,
    pub profile: Profile,
    pub checks: Vec<Check>,
    pub actual_model: Option<String>,
    pub actual_vendor: Option<String>,
}

impl MatrixRow {
    pub fn verified(&self) -> bool {
        self.checks.len() == 10
            && (1..=10).all(|id| {
                self.checks.iter().any(|c| {
                    c.id == id
                        && matches!(c.status, CheckStatus::Passed | CheckStatus::NotApplicable)
                })
            })
            && self.actual_vendor.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CanaryAnswer {
    pub status: CanaryStatus,
    pub summary: String,
    pub decisions: Vec<String>,
    pub requests: Vec<String>,
    pub canary: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CanaryStatus {
    Done,
    Blocked,
}

pub fn actual_vendor(model: &str) -> Option<&'static str> {
    let model = model.to_ascii_lowercase();
    if model.starts_with("claude-") {
        Some("anthropic")
    } else if model.starts_with("gpt-") || model.starts_with("o3") || model.starts_with("o4-") {
        Some("openai")
    } else if model.starts_with("grok-") {
        Some("xai")
    } else {
        None
    }
}

macro_rules! string_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
        pub enum $name { $( #[serde(rename = $text)] $variant ),+ }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            pub fn as_str(self) -> &'static str { match self { $(Self::$variant => $text),+ } }
            pub fn parse(s: &str) -> Option<Self> { match s { $($text => Some(Self::$variant),)+ _ => None } }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.as_str()) }
        }
    };
}

string_enum!(Mode { Audit => "audit", Review => "review", Develop => "develop", Fix => "fix" });

string_enum!(RunStatus {
    Created => "created", Running => "running", Paused => "paused", Interrupted => "interrupted",
    Completed => "completed", Partial => "partial", Cancelled => "cancelled", Failed => "failed",
});

impl RunStatus {
    pub fn is_final(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Partial | Self::Cancelled | Self::Failed
        )
    }
    pub fn resumable(self) -> bool {
        matches!(self, Self::Paused | Self::Interrupted)
    }
}

string_enum!(TaskStatus {
    Pending => "pending", Ready => "ready", Running => "running", Checking => "checking",
    Reviewing => "reviewing", Queued => "queued", Integrating => "integrating", Done => "done",
    Parked => "parked", Blocked => "blocked", Cancelled => "cancelled",
});

impl TaskStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Parked | Self::Blocked | Self::Cancelled
        )
    }
}

string_enum!(AttemptStatus {
    Starting => "starting", Running => "running", Exited => "exited", Passed => "passed",
    Failed => "failed", TimedOut => "timed_out", Killed => "killed",
    RateLimited => "rate_limited", Lost => "lost",
});

string_enum!(StopReason {
    Completed => "completed", Timeout => "timeout", Killed => "killed",
    RateLimited => "rate_limited", Auth => "auth", SandboxDenied => "sandbox_denied",
    InvalidOutput => "invalid_output", Crashed => "crashed", Unavailable => "unavailable",
});

string_enum!(Role {
    Planner => "planner", PlanReviewer => "plan_reviewer", Implementer => "implementer",
    Scanner => "scanner", Reviewer => "reviewer", Verifier => "verifier",
    Aggregator => "aggregator", Judge => "judge",
});

string_enum!(Stage {
    Map => "map", Split => "split", Scan => "scan", Aggregate => "aggregate",
    VerifyFindings => "verify-findings", Report => "report",
});

string_enum!(FindingClass {
    Confirmed => "confirmed", Likely => "likely", Unconfirmed => "unconfirmed", Refuted => "refuted",
});

string_enum!(Severity { Critical => "critical", High => "high", Medium => "medium", Low => "low" });

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
        }
    }
}

string_enum!(Category {
    Security => "security", Concurrency => "concurrency", Correctness => "correctness",
    Performance => "performance", Memory => "memory", Maintainability => "maintainability",
});

pub fn run_label(id: i64) -> String {
    format!("RUN-{id:04}")
}

pub fn parse_run_label(s: &str) -> Option<i64> {
    let digits = s
        .strip_prefix("RUN-")
        .or_else(|| s.strip_prefix("run-"))
        .unwrap_or(s);
    digits.parse().ok().filter(|n| *n > 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskEvent {
    DependenciesDone,
    Claimed,
    ReadOnlySucceeded,
    WriterExited,
    AttemptFailed { retry_left: bool },
    DependencyFailed,
    Cancelled,
}

pub fn transition(from: TaskStatus, event: TaskEvent) -> Option<TaskStatus> {
    use TaskEvent as E;
    use TaskStatus as S;
    match (from, event) {
        (S::Pending, E::DependenciesDone) => Some(S::Ready),
        (S::Ready, E::Claimed) => Some(S::Running),
        (S::Running, E::ReadOnlySucceeded) => Some(S::Done),
        (S::Running, E::WriterExited) => Some(S::Checking),
        (
            S::Running | S::Checking | S::Reviewing | S::Integrating,
            E::AttemptFailed { retry_left },
        ) => Some(if retry_left { S::Ready } else { S::Parked }),
        (S::Pending | S::Ready, E::DependencyFailed) => Some(S::Blocked),
        (s, E::Cancelled) if !s.is_terminal() => Some(S::Cancelled),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    fn event() -> impl Strategy<Value = TaskEvent> {
        prop_oneof![
            Just(TaskEvent::DependenciesDone),
            Just(TaskEvent::Claimed),
            Just(TaskEvent::ReadOnlySucceeded),
            Just(TaskEvent::WriterExited),
            any::<bool>().prop_map(|retry_left| TaskEvent::AttemptFailed { retry_left }),
            Just(TaskEvent::DependencyFailed),
            Just(TaskEvent::Cancelled),
        ]
    }
    proptest! {
        #[test]
        fn terminal_states_absorb_every_event(events in proptest::collection::vec(event(), 0..64)) {
            let mut state = TaskStatus::Pending;
            for e in events {
                let was_terminal = state.is_terminal();
                if let Some(next) = transition(state, e) { prop_assert!(!was_terminal); state = next; }
                if state == TaskStatus::Done { prop_assert!(matches!(e, TaskEvent::ReadOnlySucceeded)); break; }
            }
        }
    }
    #[test]
    fn failed_attempt_without_retry_parks_never_done() {
        assert_eq!(
            transition(
                TaskStatus::Running,
                TaskEvent::AttemptFailed { retry_left: false }
            ),
            Some(TaskStatus::Parked)
        );
        assert_eq!(
            transition(TaskStatus::Ready, TaskEvent::ReadOnlySucceeded),
            None
        );
        assert_eq!(transition(TaskStatus::Done, TaskEvent::Cancelled), None);
    }
    #[test]
    fn labels_roundtrip() {
        assert_eq!(run_label(7), "RUN-0007");
        assert_eq!(parse_run_label("RUN-0007"), Some(7));
        assert_eq!(parse_run_label("12"), Some(12));
        assert_eq!(parse_run_label("RUN-x"), None);
        for s in TaskStatus::ALL {
            assert_eq!(TaskStatus::parse(s.as_str()), Some(*s));
        }
    }
    #[test]
    fn unknown_model_is_never_independent_evidence() {
        assert_eq!(actual_vendor("proxy/unknown"), None);
        assert_eq!(actual_vendor("claude-example"), Some("anthropic"));
    }
    #[test]
    fn missing_and_duplicate_checks_cannot_verify_a_profile() {
        let mut row = MatrixRow {
            provider: ProviderName::Codex,
            profile: Profile::ContainerReadonly,
            checks: vec![],
            actual_model: Some("gpt-example".into()),
            actual_vendor: Some("openai".into()),
        };
        assert!(!row.verified());
        row.checks = (0..10)
            .map(|_| Check {
                id: 1,
                name: "same".into(),
                status: CheckStatus::Passed,
                reason: String::new(),
                artifacts: vec![],
            })
            .collect();
        assert!(!row.verified());
    }
}
