#![forbid(unsafe_code)]

use crate::{Error, Result, artifact, domain::ProviderName};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_CONFIG_BYTES: u64 = 128 * 1024;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub limits: Limits,
    pub policy: Policy,
    pub providers: BTreeMap<String, ProviderConfig>,
    pub roles: BTreeMap<String, RoleConfig>,
    pub audit: AuditConfig,
    pub review: ReviewConfig,
    pub redaction: RedactionConfig,
    pub container: ContainerConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub workers: u32,
    pub attempt_timeout: String,
    pub stall_timeout: String,
    pub max_attempts: u32,
    pub max_infra_retries: u32,
    pub run_budget: String,
    pub deadline_reserve: String,
    pub max_log_mib: u64,
    pub run_disk_quota: String,
    pub keep_failed: u32,
    pub keep_completed: u32,
    pub max_replans: u32,
    pub max_card_files: u32,
    pub max_cards: u32,
    pub max_model_calls: u32,
    pub tokio_workers: u32,
    pub max_blocking_jobs: u32,
    pub workspace_quota: String,
    pub retained_quota: String,
    pub min_free_space: String,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            workers: 2,
            attempt_timeout: "45m".into(),
            stall_timeout: "10m".into(),
            max_attempts: 3,
            max_infra_retries: 3,
            run_budget: "6h".into(),
            deadline_reserve: "15m".into(),
            max_log_mib: 50,
            run_disk_quota: "1GiB".into(),
            keep_failed: 10,
            keep_completed: 10,
            max_replans: 2,
            max_card_files: 15,
            max_cards: 200,
            max_model_calls: 500,
            tokio_workers: 2,
            max_blocking_jobs: 2,
            workspace_quota: "10GiB".into(),
            retained_quota: "30GiB".into(),
            min_free_space: "5GiB".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub durability: String,
    pub host_readonly: bool,
    pub allow_same_vendor_review: bool,
    pub secret_globs: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            durability: "full".into(),
            host_readonly: false,
            allow_same_vendor_review: false,
            secret_globs: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    pub binary: PathBuf,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default = "one")]
    pub max_concurrent: u32,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
    #[serde(default)]
    pub effort_profiles: BTreeMap<String, String>,
    #[serde(default)]
    pub read_tools: Vec<String>,
    #[serde(default)]
    pub rate_limit_patterns: Vec<String>,
    #[serde(default)]
    pub auth_patterns: Vec<String>,
    /// Messages meaning the configured model cannot be used for the rest of the run: credits
    /// exhausted, or a model the account does not offer. Waiting does not help.
    #[serde(default)]
    pub unavailable_patterns: Vec<String>,
    #[serde(default)]
    pub container: Option<ProviderContainer>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderContainer {
    pub image: String,
    pub binary: String,
    #[serde(default = "default_home")]
    pub home: String,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub egress_allow: Vec<String>,
    #[serde(default)]
    pub secret_env: BTreeMap<String, PathBuf>,
}

impl ProviderContainer {
    pub fn allowlist(&self, provider: ProviderName) -> Vec<String> {
        if self.egress_allow.is_empty() {
            crate::egress::default_allow(provider)
        } else {
            self.egress_allow.clone()
        }
    }

    pub fn secret_files(&self, home: &Path) -> BTreeMap<String, PathBuf> {
        self.secret_env
            .iter()
            .map(|(k, v)| {
                let path = v
                    .strip_prefix("~")
                    .map(|rest| home.join(rest))
                    .unwrap_or_else(|_| v.clone());
                (k.clone(), path)
            })
            .collect()
    }
}

fn default_home() -> String {
    "/home/hyrax".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub source: PathBuf,
    pub target: String,
    #[serde(default = "yes")]
    pub readonly: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoleConfig {
    pub rule: Option<String>,
    #[serde(rename = "use")]
    pub uses: Vec<RoleUse>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoleUse {
    pub provider: String,
    pub model: String,
    #[serde(default)]
    pub effort: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    pub scan_fanout: u32,
    pub max_areas: u32,
    pub fallback_area_files: u32,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            scan_fanout: 2,
            max_areas: 24,
            fallback_area_files: 40,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReviewConfig {
    pub group_size: u32,
    pub scan_fanout: u32,
    pub max_diff_bytes: u64,
}

impl Default for ReviewConfig {
    fn default() -> Self {
        Self {
            group_size: 8,
            scan_fanout: 1,
            max_diff_bytes: 256 * 1024,
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactionConfig {
    pub env: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContainerConfig {
    pub runtime: PathBuf,
    pub network: String,
    pub proxy: Option<String>,
    pub egress_image: String,
    pub egress_uplink: String,
    pub memory: String,
    pub cpus: String,
    pub pids_limit: u32,
    pub tmp_size: String,
}

impl Default for ContainerConfig {
    fn default() -> Self {
        Self {
            runtime: "docker".into(),
            network: crate::sandbox::EGRESS.into(),
            proxy: None,
            egress_image: "hyrax-egress:local".into(),
            egress_uplink: "bridge".into(),
            memory: "4g".into(),
            cpus: "2".into(),
            pids_limit: 512,
            tmp_size: "256m".into(),
        }
    }
}

pub const ROLES: [&str; 8] = [
    "planner",
    "plan_reviewer",
    "implementer",
    "reviewer",
    "scanner",
    "aggregator",
    "verifier",
    "judge",
];

fn bounded_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.contains(['\n', '\r', '\0'])
}

fn valid_effort(s: &str) -> bool {
    ["low", "medium", "high", "xhigh"].contains(&s)
}

fn read_bounded_file(path: &Path) -> Result<String> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return Err(Error::Policy(format!(
            "{}: config must be a regular file of at most 128 KiB",
            path.display()
        )));
    }
    Ok(std::fs::read_to_string(path)?)
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let config: Self = toml::from_str(&read_bounded_file(path)?)?;
        config.validate()?;
        Ok(config)
    }

    pub fn load_default(home: &Path, explicit: Option<&Path>) -> Result<Self> {
        let default = home.join(".config/hyrax/config.toml");
        match explicit {
            Some(path) => Self::load(path),
            None if default.exists() => Self::load(&default),
            None => Ok(Self::default()),
        }
    }

    pub fn validate(&self) -> Result<()> {
        for (name, p) in &self.providers {
            if ProviderName::parse(name).is_none() {
                return Err(Error::Policy(format!("unknown provider: {name}")));
            }
            if p.binary.as_os_str().is_empty()
                || p.version.len() > 128
                || p.version.contains(['\n', '\r', '\0'])
                || p.model.as_ref().is_some_and(|s| !bounded_text(s, 256))
                || p.effort.as_ref().is_some_and(|s| !valid_effort(s))
                || p.max_concurrent == 0
                || p.max_concurrent > 16
                || p.rate_limit_patterns.len() > 32
                || p.auth_patterns.len() > 32
                || p.unavailable_patterns.len() > 32
                || p.rate_limit_patterns
                    .iter()
                    .chain(&p.auth_patterns)
                    .chain(&p.unavailable_patterns)
                    .any(|s| !bounded_text(s, 128))
                || p.effort_profiles
                    .iter()
                    .any(|(k, v)| !valid_effort(k) || !safe_name(v))
                || p.read_tools.len() > 16
                || p.read_tools.iter().any(|t| !safe_name(t))
                || (name == "grok"
                    && p.read_tools
                        .iter()
                        .any(|t| !crate::providers::GROK_DEFAULT_READ_TOOLS.contains(&t.as_str())))
            {
                return Err(Error::Policy(format!("invalid provider fields: {name}")));
            }
            if let Some(c) = &p.container {
                if !bounded_text(&c.image, 256)
                    || !c.binary.starts_with('/')
                    || !c.home.starts_with('/')
                    || c.mounts.len() > 16
                    || c.mounts.iter().any(|m| {
                        !m.source.is_absolute()
                            || !m.target.starts_with('/')
                            || m.target.contains([',', '\n', '\0', ':'])
                            || m.source.as_os_str().as_encoded_bytes().contains(&b',')
                    })
                    || c.env
                        .iter()
                        .any(|(k, v)| !safe_env_name(k) || v.contains('\0'))
                {
                    return Err(Error::Policy(format!(
                        "invalid container settings for provider {name}"
                    )));
                }
                let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
                    .canonicalize()
                    .map_err(|_| Error::Policy("HOME must exist".into()))?;
                for m in &c.mounts {
                    let source = m.source.canonicalize().map_err(|_| {
                        Error::Policy(format!("{name}: auth mount source must exist"))
                    })?;
                    if source == home || home.starts_with(&source) {
                        return Err(Error::Policy(format!(
                            "{name}: mounting the whole home directory is forbidden; mount the minimal auth files"
                        )));
                    }
                    if source.starts_with(home.join("Library/Keychains"))
                        || source.starts_with(home.join(".ssh"))
                    {
                        return Err(Error::Policy(format!(
                            "{name}: keychains and SSH material are never mounted"
                        )));
                    }
                    let meta = std::fs::symlink_metadata(&source)?;
                    let allowed = match name.as_str() {
                        "claude" => [".claude/.credentials.json", ".claude.json"].as_slice(),
                        "codex" => [".codex/auth.json"].as_slice(),
                        "grok" => [".grok/auth.json", ".config/grok/auth.json"].as_slice(),
                        _ => [].as_slice(),
                    };
                    if !meta.is_file()
                        || !m.readonly
                        || !allowed.iter().any(|p| source == home.join(p))
                    {
                        return Err(Error::Policy(format!(
                            "{name}: auth mount must be an explicitly supported minimal read-only credential file under HOME"
                        )));
                    }
                    let target = std::path::Path::new(&m.target);
                    if !target.starts_with(&c.home)
                        || target == std::path::Path::new(&c.home)
                        || target.components().any(|p| {
                            matches!(
                                p,
                                std::path::Component::ParentDir | std::path::Component::CurDir
                            )
                        })
                    {
                        return Err(Error::Policy(format!(
                            "{name}: auth mount target must be a canonical file below the container home"
                        )));
                    }
                }
            }
        }
        for (role, r) in &self.roles {
            if !ROLES.contains(&role.as_str()) {
                return Err(Error::Policy(format!("unknown role: {role}")));
            }
            if r.rule.as_deref().is_some_and(|s| s != "other-vendor") {
                return Err(Error::Policy(format!(
                    "roles.{role}.rule: only \"other-vendor\" is supported"
                )));
            }
            if r.uses.len() > 8 {
                return Err(Error::Policy(format!("roles.{role}: at most 8 entries")));
            }
            for u in &r.uses {
                if ProviderName::parse(&u.provider).is_none()
                    || !bounded_text(&u.model, 256)
                    || u.effort.as_ref().is_some_and(|e| !valid_effort(e))
                {
                    return Err(Error::Policy(format!("roles.{role}: invalid entry")));
                }
            }
        }
        if self.redaction.env.len() > 32 || self.redaction.env.iter().any(|s| !safe_env_name(s)) {
            return Err(Error::Policy(
                "redaction.env: at most 32 environment variable names".into(),
            ));
        }
        if !["full", "strict"].contains(&self.policy.durability.as_str()) {
            return Err(Error::Policy(
                "policy.durability must be \"full\" or \"strict\"; synchronous is never lowered"
                    .into(),
            ));
        }
        let l = &self.limits;
        if !(1..=16).contains(&l.workers)
            || !(1..=10).contains(&l.max_attempts)
            || l.max_infra_retries > 10
            || l.max_log_mib == 0
            || l.max_log_mib > 50
            || l.max_cards == 0
            || l.max_cards > 10_000
            || l.max_model_calls == 0
            || l.max_model_calls > 10_000
            || !(1..=8).contains(&l.tokio_workers)
            || !(1..=8).contains(&l.max_blocking_jobs)
        {
            return Err(Error::Policy("limits out of the supported range".into()));
        }
        for d in [
            &l.attempt_timeout,
            &l.stall_timeout,
            &l.run_budget,
            &l.deadline_reserve,
        ] {
            parse_duration(d)?;
        }
        for s in [
            &l.run_disk_quota,
            &l.workspace_quota,
            &l.retained_quota,
            &l.min_free_space,
        ] {
            parse_size(s)?;
        }
        if self.audit.scan_fanout == 0
            || self.audit.scan_fanout > 3
            || self.audit.max_areas == 0
            || self.audit.max_areas > 200
            || self.audit.fallback_area_files == 0
            || self.review.group_size == 0
            || self.review.group_size > 100
            || self.review.scan_fanout == 0
            || self.review.scan_fanout > 3
            || self.review.max_diff_bytes > 4 * 1024 * 1024
        {
            return Err(Error::Policy("audit/review settings out of range".into()));
        }
        let c = &self.container;
        if c.network.is_empty()
            || !safe_name(&c.network)
            || c.proxy.as_ref().is_some_and(|p| !bounded_text(p, 256))
            || !safe_name(&c.memory)
            || !c.cpus.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || c.pids_limit == 0
            || !safe_name(&c.tmp_size)
            || !bounded_text(&c.egress_image, 256)
            || c.egress_image.contains(char::is_whitespace)
            || c.egress_image.starts_with('-')
            || !safe_name(&c.egress_uplink)
        {
            return Err(Error::Policy("invalid [container] settings".into()));
        }
        for (name, p) in &self.providers {
            let Some(pc) = &p.container else { continue };
            if let Some(bad) = pc
                .egress_allow
                .iter()
                .find(|h| !crate::egress::valid_entry(h))
            {
                return Err(Error::Policy(format!(
                    "providers.{name}.container.egress_allow: {bad:?} is not a lowercase DNS name or .suffix"
                )));
            }
            if pc.egress_allow.len() > 64 || pc.secret_env.len() > 8 {
                return Err(Error::Policy(format!(
                    "providers.{name}.container: too many egress_allow or secret_env entries"
                )));
            }
            for key in pc.secret_env.keys() {
                if key.is_empty()
                    || key.len() > 64
                    || !key
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                    || pc.env.contains_key(key)
                {
                    return Err(Error::Policy(format!(
                        "providers.{name}.container.secret_env: invalid or duplicated variable {key}"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn provider(&self, name: ProviderName) -> ProviderConfig {
        self.providers
            .get(name.as_str())
            .cloned()
            .unwrap_or_else(|| ProviderConfig {
                binary: PathBuf::from(name.as_str()),
                version: String::new(),
                channel: None,
                max_concurrent: 1,
                model: None,
                effort: None,
                effort_profiles: BTreeMap::new(),
                read_tools: vec![],
                rate_limit_patterns: vec![],
                auth_patterns: vec![],
                unavailable_patterns: vec![],
                container: None,
            })
    }

    pub fn role(&self, role: &str) -> Vec<RoleUse> {
        if let Some(r) = self.roles.get(role)
            && !r.uses.is_empty()
        {
            return r.uses.clone();
        }
        ProviderName::ALL
            .iter()
            .filter_map(|p| {
                let c = self.providers.get(p.as_str())?;
                Some(RoleUse {
                    provider: p.as_str().into(),
                    model: c.model.clone()?,
                    effort: c.effort.clone(),
                })
            })
            .collect()
    }

    pub fn rate_limit_patterns(&self, name: ProviderName) -> Vec<String> {
        let p = self.provider(name);
        if p.rate_limit_patterns.is_empty() {
            [
                "rate limit",
                "rate_limit",
                "usage limit",
                "too many requests",
                "quota exceeded",
                "429",
            ]
            .map(String::from)
            .to_vec()
        } else {
            p.rate_limit_patterns
        }
    }

    pub fn stop_patterns(&self, name: ProviderName) -> crate::providers::StopPatterns {
        crate::providers::StopPatterns {
            unavailable: self.unavailable_patterns(name),
            rate: self.rate_limit_patterns(name),
            auth: self.auth_patterns(name),
        }
    }

    /// Checked before the rate-limit patterns: Claude reports exhausted credits as a
    /// `rate_limit_error` with HTTP 429, which would otherwise be retried until the deadline.
    /// Human-readable phrases come first, so the report quotes the CLI's own sentence.
    pub fn unavailable_patterns(&self, name: ProviderName) -> Vec<String> {
        let p = self.provider(name);
        if p.unavailable_patterns.is_empty() {
            [
                "out of usage credits",
                "unknown model id",
                "isn't in the model catalog",
                "model is not supported",
                "not supported when using codex",
                "model not found",
                "model_requires_usage_credits",
                "credits_required",
                "out_of_credits",
                "model_not_found",
            ]
            .map(String::from)
            .to_vec()
        } else {
            p.unavailable_patterns
        }
    }

    pub fn auth_patterns(&self, name: ProviderName) -> Vec<String> {
        let p = self.provider(name);
        if p.auth_patterns.is_empty() {
            [
                "not logged in",
                "authentication failed",
                "authentication_error",
                "unauthorized",
                "please log in",
                "invalid api key",
                "401",
            ]
            .map(String::from)
            .to_vec()
        } else {
            p.auth_patterns
        }
    }

    pub fn redactions(&self) -> Result<Vec<Vec<u8>>> {
        let mut patterns = Vec::new();
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        let secret_values = self
            .providers
            .values()
            .filter_map(|p| p.container.as_ref())
            .flat_map(|pc| pc.secret_files(&home).into_values())
            .filter_map(|path| {
                let meta = std::fs::symlink_metadata(&path).ok()?;
                (meta.is_file() && meta.len() <= 16 * 1024)
                    .then(|| std::fs::read_to_string(&path).ok())
                    .flatten()
            })
            .map(|text| std::ffi::OsString::from(text.trim()))
            .filter(|v| !v.is_empty());
        let env_values = self
            .redaction
            .env
            .iter()
            .filter_map(std::env::var_os)
            .collect::<Vec<_>>();
        for value in env_values.into_iter().chain(secret_values) {
            {
                let bytes = value.as_encoded_bytes().to_vec();
                if bytes.len() < 4 || bytes.len() > 256 {
                    return Err(Error::Policy(
                        "redaction secrets must contain 4..=256 bytes".into(),
                    ));
                }
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    let escaped = serde_json::to_string(text)?;
                    let escaped = escaped.as_bytes()[1..escaped.len() - 1].to_vec();
                    if escaped != bytes {
                        patterns.push(escaped);
                    }
                }
                patterns.push(bytes);
            }
        }
        if serde_json::to_vec(&patterns)?.len() > 48 * 1024 {
            return Err(Error::Policy(
                "encoded redaction patterns exceed supervisor frame budget".into(),
            ));
        }
        Ok(patterns)
    }
}

pub fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub fn safe_env_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.starts_with("LD_")
        && !s.starts_with("DYLD_")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectConfig {
    pub base_branch: Option<String>,
    pub protected_paths: Vec<String>,
    pub egress_allow: Vec<String>,
    pub workspace: String,
    pub full_suite_every: u32,
    pub resources: Resources,
    pub gates: BTreeMap<String, String>,
    pub checks: BTreeMap<String, CheckDef>,
    pub snapshot: SnapshotPolicy,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            base_branch: None,
            protected_paths: vec![],
            egress_allow: vec![],
            workspace: "clone".into(),
            full_suite_every: 1,
            resources: Resources::default(),
            gates: BTreeMap::new(),
            checks: BTreeMap::new(),
            snapshot: SnapshotPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Resources {
    pub port_range: Option<[u16; 2]>,
    pub database_template: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckDef {
    pub argv: Vec<String>,
    #[serde(default = "default_check_timeout")]
    pub timeout: String,
}

fn default_check_timeout() -> String {
    "10m".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnapshotPolicy {
    pub exclude: Vec<String>,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_files: u64,
}

impl Default for SnapshotPolicy {
    fn default() -> Self {
        Self {
            exclude: vec![],
            max_file_bytes: 1024 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
            max_files: 50_000,
        }
    }
}

impl ProjectConfig {
    pub fn load(project: &Path) -> Result<Self> {
        let path = project.join("hyrax.toml");
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok(Self::default());
        }
        let config: Self = toml::from_str(&read_bounded_file(&path)?)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if !["clone", "worktree"].contains(&self.workspace.as_str()) {
            return Err(Error::Policy(
                "workspace must be \"clone\" or \"worktree\"".into(),
            ));
        }
        if self.full_suite_every == 0 {
            return Err(Error::Policy("full_suite_every must be at least 1".into()));
        }
        if self.checks.len() > 64 {
            return Err(Error::Policy("at most 64 checks".into()));
        }
        for (id, check) in &self.checks {
            if !safe_name(id)
                || check.argv.is_empty()
                || check.argv.len() > 64
                || check
                    .argv
                    .iter()
                    .any(|a| a.contains('\0') || a.len() > 4096)
            {
                return Err(Error::Policy(format!(
                    "checks.{id}: exact non-empty argv required (no shell strings)"
                )));
            }
            parse_duration(&check.timeout)?;
        }
        for (gate, id) in &self.gates {
            if !self.checks.contains_key(id) {
                return Err(Error::Policy(format!(
                    "gates.{gate} refers to unknown check ID {id}"
                )));
            }
        }
        for g in self
            .protected_paths
            .iter()
            .chain(&self.snapshot.exclude)
            .chain(&self.egress_allow)
        {
            if g.is_empty() || g.len() > 512 || g.contains(['\0', '\n']) {
                return Err(Error::Policy("invalid glob/host entry".into()));
            }
        }
        if self.snapshot.max_file_bytes == 0
            || self.snapshot.max_file_bytes > 64 * 1024 * 1024
            || self.snapshot.max_total_bytes > 8 * 1024 * 1024 * 1024
            || self.snapshot.max_files > 1_000_000
        {
            return Err(Error::Policy("snapshot limits out of range".into()));
        }
        Ok(())
    }

    pub fn policy_hash(&self) -> Result<String> {
        Ok(artifact::sha256(&serde_json::to_vec(self)?))
    }
}

pub fn parse_duration(text: &str) -> Result<Duration> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| Error::Policy(format!("duration needs a unit (s, m, h, d): {text}")))?;
    let (number, unit) = text.split_at(split);
    let n: u64 = number
        .parse()
        .map_err(|_| Error::Policy(format!("invalid duration: {text}")))?;
    let seconds = match unit {
        "s" => n,
        "m" | "min" => n.saturating_mul(60),
        "h" => n.saturating_mul(3600),
        "d" => n.saturating_mul(86_400),
        _ => return Err(Error::Policy(format!("invalid duration unit: {text}"))),
    };
    if seconds == 0 || seconds > 30 * 86_400 {
        return Err(Error::Policy(format!(
            "duration out of range (1s..30d): {text}"
        )));
    }
    Ok(Duration::from_secs(seconds))
}

pub fn parse_size(text: &str) -> Result<u64> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let n: u64 = number
        .parse()
        .map_err(|_| Error::Policy(format!("invalid size: {text}")))?;
    let factor: u64 = match unit {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        _ => return Err(Error::Policy(format!("invalid size unit: {text}"))),
    };
    n.checked_mul(factor)
        .ok_or_else(|| Error::Policy(format!("size overflow: {text}")))
}

pub fn format_duration(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}h{:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m{:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

pub fn glob_match(pattern: &str, path: &str) -> bool {
    fn segs(s: &str) -> Vec<&str> {
        s.split('/').filter(|p| !p.is_empty()).collect()
    }
    fn seg_match(p: &[u8], s: &[u8]) -> bool {
        let (mut pi, mut si) = (0, 0);
        let (mut star, mut mark) = (None, 0);
        while si < s.len() {
            if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
                pi += 1;
                si += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star = Some(pi);
                mark = si;
                pi += 1;
            } else if let Some(st) = star {
                pi = st + 1;
                mark += 1;
                si = mark;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        pi == p.len()
    }
    fn rec(p: &[&str], s: &[&str]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(&"**") => (0..=s.len()).any(|i| rec(&p[1..], &s[i..])),
            Some(seg) => {
                !s.is_empty() && seg_match(seg.as_bytes(), s[0].as_bytes()) && rec(&p[1..], &s[1..])
            }
        }
    }
    let p = segs(pattern);
    let s = segs(path);
    if !pattern.contains('/') {
        return s
            .last()
            .is_some_and(|name| seg_match(pattern.as_bytes(), name.as_bytes()));
    }
    rec(&p, &s)
}

pub fn resolve_binary(binary: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let candidates: Vec<PathBuf> = if binary.is_absolute() {
        vec![binary.into()]
    } else if binary.components().count() != 1 {
        return None;
    } else {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .filter(|p| p.is_absolute())
            .map(|p| p.join(binary))
            .collect()
    };
    candidates.into_iter().find_map(|p| {
        let resolved = p.canonicalize().ok()?;
        let metadata = resolved.metadata().ok()?;
        (metadata.is_file() && metadata.permissions().mode() & 0o111 != 0).then_some(resolved)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privilege_defaults_are_closed() {
        let c: Config = toml::from_str("").unwrap();
        assert!(!c.policy.host_readonly);
        assert!(!c.policy.allow_same_vendor_review);
        assert!(c.provider(ProviderName::Codex).version.is_empty());
        assert!(c.provider(ProviderName::Grok).model.is_none());
        assert!(c.role("scanner").is_empty());
        c.validate().unwrap();
    }
    #[test]
    fn typo_cannot_enable_policy() {
        assert!(toml::from_str::<Config>("[policy]\nhost_read_only=true").is_err());
        assert!(toml::from_str::<ProjectConfig>("[checks.x]\nargv='make test'").is_err());
    }
    #[test]
    fn container_example_parses_and_validates() {
        let text = include_str!("../../../examples/container.toml");
        let mut c: Config = toml::from_str(text).unwrap();
        if let Some(codex) = c
            .providers
            .get_mut("codex")
            .and_then(|p| p.container.as_mut())
        {
            codex.mounts.clear();
        }
        c.validate().unwrap();
        assert_eq!(c.container.network, crate::sandbox::EGRESS);
        let claude = c.providers["claude"].container.as_ref().unwrap();
        let files = claude.secret_files(Path::new("/Users/you"));
        assert_eq!(
            files["CLAUDE_CODE_OAUTH_TOKEN"],
            Path::new("/Users/you/.config/hyrax/claude-oauth-token")
        );
        assert_eq!(
            claude.allowlist(ProviderName::Claude),
            vec!["api.anthropic.com".to_owned()]
        );
    }

    #[test]
    fn invalid_egress_and_secret_settings_are_refused() {
        for bad in [
            "[providers.claude]\nbinary='claude'\n[providers.claude.container]\nimage='i'\nbinary='/b'\negress_allow=['*.anthropic.com']\n",
            "[providers.claude]\nbinary='claude'\n[providers.claude.container]\nimage='i'\nbinary='/b'\negress_allow=['1.1.1.1']\n",
            "[providers.claude]\nbinary='claude'\n[providers.claude.container]\nimage='i'\nbinary='/b'\nsecret_env={ 'bad-name' = '/x' }\n",
            "[container]\negress_image='-rm'\n",
            "[providers.grok]\nbinary='grok'\nread_tools=['run_terminal_cmd']\n",
        ] {
            let c: Config = toml::from_str(bad).unwrap();
            assert!(c.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn specification_example_parses() {
        let text = include_str!("../../../examples/config.toml");
        let c: Config = toml::from_str(text).unwrap();
        c.validate().unwrap();
        assert_eq!(c.role("scanner").len(), 3);
        let p: ProjectConfig =
            toml::from_str(include_str!("../../../examples/hyrax.toml")).unwrap();
        p.validate().unwrap();
    }
    #[test]
    fn role_falls_back_to_provider_models() {
        let c: Config = toml::from_str(
            "[providers.codex]\nbinary='codex'\nmodel='m1'\n[providers.claude]\nbinary='claude'\nmodel='m2'",
        )
        .unwrap();
        let r = c.role("scanner");
        assert_eq!(r[0].provider, "claude");
        assert_eq!(r[1].provider, "codex");
    }
    #[test]
    fn units() {
        assert_eq!(parse_duration("45m").unwrap().as_secs(), 2700);
        assert_eq!(parse_duration("6h").unwrap().as_secs(), 21600);
        assert!(parse_duration("6").is_err());
        assert!(parse_duration("0s").is_err());
        assert_eq!(parse_size("1GiB").unwrap(), 1 << 30);
        assert!(parse_size("1GB").is_err());
    }
    #[test]
    fn globs() {
        assert!(glob_match(".env*", "config/.env.local"));
        assert!(glob_match("db/migrate/**", "db/migrate/2024/x.rb"));
        assert!(glob_match("**/*.pem", "a/b/c.pem"));
        assert!(glob_match("*.pem", "c.pem"));
        assert!(!glob_match("db/*.rb", "db/migrate/x.rb"));
        assert!(glob_match("src/*.rs", "src/main.rs"));
        assert!(!glob_match("src/?.rs", "src/ab.rs"));
    }
    #[test]
    fn unchecked_shell_strings_and_unknown_gates_are_rejected() {
        let p: ProjectConfig = toml::from_str("[gates]\nfull='missing'").unwrap();
        assert!(p.validate().is_err());
        let p: ProjectConfig = toml::from_str("[checks.t]\nargv=[]").unwrap();
        assert!(p.validate().is_err());
    }
}
