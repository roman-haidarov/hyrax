#![forbid(unsafe_code)]

use crate::{
    Error, Result,
    config::{ContainerConfig, ProviderContainer, resolve_binary},
    providers::CommandSpec,
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

pub const WORK: &str = "/work";
pub const CFG: &str = "/hyrax/cfg";
pub const REPORT: &str = "/hyrax/report";
pub const OWNED_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnedContainer {
    pub runtime: PathBuf,
    pub runtime_sha256: String,
    pub daemon_id: String,
    pub env: Vec<(OsString, OsString)>,
    pub name: String,
    pub labels: std::collections::BTreeMap<String, String>,
}
impl OwnedContainer {
    pub fn from_command(spec: &CommandSpec) -> Result<Option<Self>> {
        if spec.args.first().and_then(|v| v.to_str()) != Some("run") {
            return Ok(None);
        }
        let args = &spec.args;
        let mut name = None;
        let mut labels = std::collections::BTreeMap::new();
        for pair in args.windows(2) {
            if pair[0] == "--name" {
                name = pair[1].to_str().map(str::to_owned);
            }
            if pair[0] == "--label"
                && let Some((k, v)) = pair[1].to_str().and_then(|v| v.split_once('='))
            {
                labels.insert(k.into(), v.into());
            }
        }
        let name = name.ok_or_else(|| Error::Policy("owned container has no name".into()))?;
        if !labels.contains_key("hyrax.db") || !labels.contains_key("hyrax.nonce") {
            return Err(Error::Policy(
                "owned container lacks full ownership labels".into(),
            ));
        }
        let mut owned = Self {
            runtime: spec.program.clone(),
            runtime_sha256: crate::artifact::file_hash(&spec.program)?,
            daemon_id: String::new(),
            env: spec.env.clone(),
            name,
            labels,
        };
        let (code, out, _) = owned.command(&["info", "--format", "{{.ID}}"])?;
        if code != 0 || out.trim().is_empty() {
            return Err(Error::Preflight("cannot pin Docker daemon identity".into()));
        }
        owned.daemon_id = out.trim().into();
        Ok(Some(owned))
    }
    fn command(&self, args: &[&str]) -> Result<(i32, String, String)> {
        let mut command = Command::new(&self.runtime);
        command.args(args).env_clear();
        for key in ["HOME", "PATH", "TMPDIR", "LANG"] {
            if let Some(v) = std::env::var_os(key) {
                command.env(key, v);
            }
        }
        command.envs(self.env.iter().cloned());
        let (status, out, err) =
            crate::command::run(command, &[], 1024 * 1024, OWNED_COMMAND_TIMEOUT)?;
        Ok((
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        ))
    }
    fn verified_id(&self) -> Result<Option<String>> {
        if crate::artifact::file_hash(&self.runtime)? != self.runtime_sha256 {
            return Err(Error::Quarantined(
                "container runtime executable changed".into(),
            ));
        }
        let (code, daemon, _) = self.command(&["info", "--format", "{{.ID}}"])?;
        if code != 0 || daemon.trim() != self.daemon_id {
            return Err(Error::Quarantined(
                "Docker daemon/endpoint identity changed".into(),
            ));
        }
        let (code, out, err) = self.command(&["inspect", "--format", "{{json .}}", &self.name])?;
        if code != 0 {
            return if is_absent(&err) {
                Ok(None)
            } else {
                Err(Error::Quarantined(format!(
                    "container state unknown: {}",
                    err.trim()
                )))
            };
        }
        let value: serde_json::Value = serde_json::from_str(&out)?;
        let id = value["Id"]
            .as_str()
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| Error::Quarantined("container ID unavailable".into()))?;
        if value["Name"].as_str() != Some(format!("/{}", self.name).as_str())
            || !self
                .labels
                .iter()
                .all(|(k, v)| value["Config"]["Labels"][k].as_str() == Some(v.as_str()))
        {
            return Err(Error::Quarantined(
                "container ownership labels do not match the launch intent".into(),
            ));
        }
        Ok(Some(id.to_owned()))
    }

    pub fn kill(&self) -> Result<()> {
        if let Some(id) = self.verified_id()? {
            self.command(&["kill", "--signal", "KILL", &id])?;
        }
        Ok(())
    }

    pub fn cleanup(&self) -> Result<bool> {
        let Some(id) = self.verified_id()? else {
            return Ok(true);
        };
        let id = id.as_str();
        const ATTEMPTS: u64 = 6;
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                std::thread::sleep(Duration::from_secs(attempt));
            }
            let removed = self.command(&["rm", "--force", id]);
            let (code, _, err) = match self.command(&["inspect", id]) {
                Ok(r) => r,
                Err(e) if attempt + 1 < ATTEMPTS => {
                    let _ = (removed, e);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if code != 0 && is_absent(&err) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[derive(Debug, Clone)]
pub struct Context {
    pub runtime: PathBuf,
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub config: ContainerConfig,
    pub provider: ProviderContainer,
    pub snapshot: PathBuf,
    pub cfg_dir: PathBuf,
    pub report_dir: PathBuf,
    pub interactive_stdin: bool,
    pub network: String,
    pub egress_proxy: bool,
    pub env_file: Option<PathBuf>,
    pub seccomp_profile: Option<PathBuf>,
}

pub const SECCOMP_USERNS: &str = include_str!("../../../docker/seccomp-userns.json");

pub fn seccomp_profile(dir: &Path) -> Result<PathBuf> {
    crate::artifact::publish(dir, "seccomp-userns.json", SECCOMP_USERNS.as_bytes())?;
    Ok(dir.join("seccomp-userns.json"))
}

fn env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

pub fn secret_env_file(
    secrets: &std::collections::BTreeMap<String, PathBuf>,
    dir: &Path,
) -> Result<Option<(PathBuf, Vec<String>)>> {
    use std::os::unix::fs::PermissionsExt;
    if secrets.is_empty() {
        return Ok(None);
    }
    let mut body = String::new();
    let mut values = Vec::new();
    for (name, source) in secrets {
        if !env_name(name) {
            return Err(Error::Policy(format!(
                "invalid secret variable name {name:?}"
            )));
        }
        let meta = std::fs::symlink_metadata(source).map_err(|e| {
            Error::Preflight(format!("secret file {} for {name}: {e}", source.display()))
        })?;
        if !meta.is_file() || meta.len() > 16 * 1024 || meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Preflight(format!(
                "secret file {} for {name} must be a regular file of at most 16 KiB readable only by you (chmod 600)",
                source.display()
            )));
        }
        let text = std::fs::read_to_string(source)?;
        let value = text.trim();
        if value.is_empty() || value.contains(['\n', '\r', '\0']) {
            return Err(Error::Preflight(format!(
                "secret file {} for {name} must hold exactly one non-empty line",
                source.display()
            )));
        }
        body.push_str(&format!("{name}={value}\n"));
        values.push(value.to_owned());
    }
    crate::artifact::publish(dir, "secret.env", body.as_bytes())?;
    Ok(Some((dir.join("secret.env"), values)))
}

pub fn runtime(config: &ContainerConfig) -> Result<PathBuf> {
    resolve_binary(&config.runtime).ok_or_else(|| {
        Error::Preflight(format!(
            "container runtime {} not found",
            config.runtime.display()
        ))
    })
}

pub fn container_name(db_uuid: &str, attempt: i64, purpose: &str) -> String {
    format!(
        "hyrax-{}-{purpose}-{attempt}",
        &db_uuid[..12.min(db_uuid.len())]
    )
}

pub fn wrap(inner: CommandSpec, ctx: &Context) -> Result<CommandSpec> {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    if uid == 0 {
        return Err(Error::Policy(
            "container profile refuses to run workers as root; run hyrax as an unprivileged user"
                .into(),
        ));
    }
    let c = &ctx.config;
    let p = &ctx.provider;
    let bind = |src: &Path, dst: &str, ro: bool| -> Result<OsString> {
        let s = src
            .to_str()
            .ok_or_else(|| Error::Policy("non-UTF-8 mount path".into()))?;
        if s.contains(',') || dst.contains(',') {
            return Err(Error::Policy("mount path contains a comma".into()));
        }
        Ok(format!(
            "type=bind,src={s},dst={dst}{}",
            if ro { ",readonly" } else { "" }
        )
        .into())
    };
    let mut args: Vec<OsString> = vec!["run".into()];
    args.extend([
        "--label".into(),
        format!("hyrax.nonce={}", crate::artifact::nonce()?).into(),
    ]);
    if ctx.interactive_stdin {
        args.push("-i".into());
    }
    args.extend([
        "--name".into(),
        ctx.name.clone().into(),
        "--init".into(),
        "--network".into(),
        ctx.network.clone().into(),
        "--read-only".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--user".into(),
        format!("{uid}:{gid}").into(),
        "--memory".into(),
        c.memory.clone().into(),
        "--cpus".into(),
        c.cpus.clone().into(),
        "--pids-limit".into(),
        c.pids_limit.to_string().into(),
        "--tmpfs".into(),
        format!("/tmp:rw,size={},mode=1777", c.tmp_size).into(),
        "--tmpfs".into(),
        format!(
            "{}:rw,size={},uid={uid},gid={gid},mode=0700",
            p.home, c.tmp_size
        )
        .into(),
        "--env".into(),
        format!("HOME={}", p.home).into(),
        "--env".into(),
        format!("TASK_FILE={CFG}/task.json").into(),
        "--env".into(),
        format!("REPORT_DIR={REPORT}").into(),
        "--workdir".into(),
        WORK.into(),
        "--mount".into(),
        bind(&ctx.snapshot, WORK, true)?,
        "--mount".into(),
        bind(&ctx.cfg_dir, CFG, true)?,
        "--mount".into(),
        bind(&ctx.report_dir, REPORT, false)?,
    ]);
    for (k, v) in &ctx.labels {
        args.extend(["--label".into(), format!("{k}={v}").into()]);
    }
    if ctx.network == EGRESS && !ctx.egress_proxy {
        return Err(Error::Policy(
            "network egress needs the sidecar's internal network, not the literal name".into(),
        ));
    }
    let proxy = if ctx.egress_proxy {
        Some(format!(
            "http://{}:{}",
            crate::egress::ALIAS,
            crate::egress::PORT
        ))
    } else {
        c.proxy.clone()
    };
    if let Some(proxy) = &proxy {
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
            args.extend(["--env".into(), format!("{key}={proxy}").into()]);
        }
        if ctx.egress_proxy {
            args.extend([
                "--env".into(),
                "NO_PROXY=".into(),
                "--env".into(),
                "no_proxy=".into(),
            ]);
        }
    }
    if let Some(profile) = &ctx.seccomp_profile {
        let profile = profile
            .to_str()
            .ok_or_else(|| Error::Policy("non-UTF-8 seccomp profile path".into()))?;
        args.extend(["--security-opt".into(), format!("seccomp={profile}").into()]);
    }
    if let Some(file) = &ctx.env_file {
        args.extend(["--env-file".into(), file.clone().into_os_string()]);
    }
    for (k, v) in inner
        .env
        .iter()
        .map(|(k, v)| (k.to_string_lossy(), v.to_string_lossy()))
    {
        if !env_name(&k) || v.contains(['\n', '\r', '\0']) {
            return Err(Error::Policy(format!(
                "invalid worker environment variable {k}"
            )));
        }
        args.extend(["--env".into(), format!("{k}={v}").into()]);
    }
    for (k, v) in &p.env {
        args.extend(["--env".into(), format!("{k}={v}").into()]);
    }
    let private_dirs: std::collections::BTreeSet<String> = p
        .mounts
        .iter()
        .filter_map(|m| crate::boundary::auth_private_dir(&p.home, &m.target))
        .collect();
    for dir in &private_dirs {
        if dir.contains([',', ':']) {
            return Err(Error::Policy(
                "credential directory contains ',' or ':'".into(),
            ));
        }
        args.extend([
            "--tmpfs".into(),
            format!("{dir}:rw,size={},uid={uid},gid={gid},mode=0700", c.tmp_size).into(),
        ]);
    }
    for m in &p.mounts {
        let source = m.source.canonicalize()?;
        let meta = std::fs::symlink_metadata(&source)?;
        if !meta.is_file() || !m.readonly {
            return Err(Error::Preflight(format!(
                "container auth mount {} must remain a regular read-only file",
                m.source.display()
            )));
        }
        args.extend(["--mount".into(), bind(&source, &m.target, true)?]);
    }
    args.extend([
        "--entrypoint".into(),
        p.binary.clone().into(),
        p.image.clone().into(),
    ]);
    args.extend(inner.args);
    let mut env = Vec::new();
    for key in [
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "DOCKER_CERT_PATH",
        "DOCKER_TLS_VERIFY",
    ] {
        if let Some(v) = std::env::var_os(key) {
            env.push((key.into(), v));
        }
    }
    Ok(CommandSpec {
        program: ctx.runtime.clone(),
        args,
        env,
        cwd: ctx.report_dir.clone(),
    })
}

pub fn runtime_command(runtime: &Path, args: &[&str], timeout: Duration) -> Result<(i32, String)> {
    runtime_command_full(runtime, args, timeout).map(|(c, o, _)| (c, o))
}

pub fn runtime_command_full(
    runtime: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<(i32, String, String)> {
    let mut command = Command::new(runtime);
    command.args(args);
    let (status, out, err) = crate::command::run(command, &[], 1024 * 1024, timeout)?;
    Ok((
        status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    ))
}

pub const EGRESS: &str = "egress";

pub fn network_is_enforced(
    runtime: &Path,
    network: &str,
    egress_image: &str,
) -> Result<(bool, String)> {
    if network == EGRESS {
        let (code, out) = runtime_command(
            runtime,
            &["image", "inspect", "--format", "{{.Id}}", egress_image],
            Duration::from_secs(30),
        )?;
        if code != 0 {
            return Ok((
                false,
                format!(
                    "egress proxy image {egress_image} is not available locally; build it with `docker build -t {egress_image} -f docker/egress.Dockerfile .` from the Hyrax source"
                ),
            ));
        }
        return Ok((
            true,
            format!(
                "network=egress: each container joins a new --internal network whose only exit is a CONNECT proxy ({egress_image} {}) allowing port 443 of the provider's allowlisted hosts",
                out.trim()
            ),
        ));
    }
    if network == "none" {
        return Ok((true, "network=none: only loopback is up; other devices must be down tunnel fallback devices, with no non-loopback address or route and no CAP_NET_ADMIN/CAP_NET_RAW".into()));
    }
    Ok((
        false,
        format!(
            "network {network}: an enforced vendor endpoint allowlist has not been independently verified; internal bridges and proxy settings alone cannot qualify this profile"
        ),
    ))
}

pub fn remove_owned(runtime: &Path, name: &str, db_uuid: &str) -> Result<bool> {
    let (code, out, err) = runtime_command_full(
        runtime,
        &[
            "inspect",
            "--format",
            "{{index .Config.Labels \"hyrax.db\"}}",
            name,
        ],
        Duration::from_secs(30),
    )?;
    if code != 0 {
        return Ok(is_absent(&err));
    }
    if out.trim() != db_uuid {
        return Err(Error::Quarantined(format!(
            "container {name} exists but is not labelled as owned by this database"
        )));
    }
    Err(Error::Quarantined(
        "legacy container record lacks a nonce/daemon/ID anchor; automatic removal refused".into(),
    ))
}

fn is_absent(stderr: &str) -> bool {
    let e = stderr.to_ascii_lowercase();
    e.contains("no such object") || e.contains("no such container") || e.contains("no such network")
}

pub fn list_owned(runtime: &Path, db_uuid: &str) -> Result<Vec<(String, String)>> {
    let filter = format!("label=hyrax.db={db_uuid}");
    let (code, out) = runtime_command(
        runtime,
        &[
            "ps",
            "--all",
            "--filter",
            &filter,
            "--format",
            "{{.Names}}\t{{.Label \"hyrax.attempt\"}}",
        ],
        Duration::from_secs(30),
    )?;
    if code != 0 {
        return Err(Error::Policy("container runtime listing failed".into()));
    }
    Ok(out
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(n, a)| (n.to_owned(), a.to_owned()))
        .collect())
}

#[derive(Debug, Clone)]
pub struct Sidecar {
    pub runtime: PathBuf,
    pub network: String,
    pub proxy: String,
    nonce: String,
}

impl Sidecar {
    pub fn start(
        runtime: &Path,
        config: &ContainerConfig,
        base: &str,
        labels: &[(String, String)],
        allow: &[String],
    ) -> Result<Self> {
        if allow.is_empty() || !allow.iter().all(|a| crate::egress::valid_entry(a)) {
            return Err(Error::Policy("egress allowlist is empty or invalid".into()));
        }
        let sidecar = Self {
            runtime: runtime.to_owned(),
            network: format!("{base}-net"),
            proxy: format!("{base}-egress"),
            nonce: crate::artifact::nonce()?,
        };
        match sidecar.create(config, labels, allow) {
            Ok(()) => Ok(sidecar),
            Err(e) => match sidecar.stop() {
                Ok(()) => Err(e),
                Err(cleanup) => Err(Error::Quarantined(format!(
                    "{e}; egress sidecar cleanup failed: {cleanup}"
                ))),
            },
        }
    }

    fn run(&self, args: &[&str]) -> Result<(i32, String, String)> {
        runtime_command_full(&self.runtime, args, OWNED_COMMAND_TIMEOUT)
    }

    fn label_args(&self, labels: &[(String, String)]) -> Vec<String> {
        let mut out = vec![
            "--label".into(),
            "hyrax.egress=1".into(),
            "--label".into(),
            format!("hyrax.egress.nonce={}", self.nonce),
        ];
        for (k, v) in labels {
            out.extend(["--label".into(), format!("{k}={v}")]);
        }
        out
    }

    fn create(
        &self,
        config: &ContainerConfig,
        labels: &[(String, String)],
        allow: &[String],
    ) -> Result<()> {
        let mut args: Vec<String> = vec!["network".into(), "create".into(), "--internal".into()];
        args.extend(self.label_args(labels));
        args.push(self.network.clone());
        let (code, _, err) = self.run(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
        if code != 0 {
            return Err(Error::Preflight(format!(
                "cannot create internal network {}: {}",
                self.network,
                err.trim()
            )));
        }
        let (code, internal, _) = self.run(&[
            "network",
            "inspect",
            "--format",
            "{{.Internal}}",
            &self.network,
        ])?;
        if code != 0 || internal.trim() != "true" {
            return Err(Error::Preflight(format!(
                "network {} is not internal",
                self.network
            )));
        }
        let listen = format!("0.0.0.0:{}", crate::egress::PORT);
        let mut args: Vec<String> = vec!["create".into(), "--name".into(), self.proxy.clone()];
        args.extend(self.label_args(labels));
        args.extend(
            [
                "--network",
                &self.network,
                "--network-alias",
                crate::egress::ALIAS,
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--user",
                "65534:65534",
                "--memory",
                "256m",
                "--cpus",
                "1",
                "--pids-limit",
                "256",
                "--entrypoint",
                "/usr/local/bin/hyrax",
                &config.egress_image,
                "__egress-proxy",
                "--listen",
                &listen,
            ]
            .map(String::from),
        );
        for host in allow {
            args.extend(["--allow".into(), host.clone()]);
        }
        let (code, _, err) = self.run(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
        if code != 0 {
            return Err(Error::Preflight(format!(
                "cannot create the egress proxy from {}: {}",
                config.egress_image,
                err.trim()
            )));
        }
        let (code, _, err) =
            self.run(&["network", "connect", &config.egress_uplink, &self.proxy])?;
        if code != 0 {
            return Err(Error::Preflight(format!(
                "cannot attach the egress proxy to {}: {}",
                config.egress_uplink,
                err.trim()
            )));
        }
        let (code, _, err) = self.run(&["start", &self.proxy])?;
        if code != 0 {
            return Err(Error::Preflight(format!(
                "cannot start the egress proxy: {}",
                err.trim()
            )));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let logs = self.logs()?;
            if logs.lines().any(|l| l.contains("\"egress\":\"ready\"")) {
                return Ok(());
            }
            let (_, running, _) =
                self.run(&["inspect", "--format", "{{.State.Running}}", &self.proxy])?;
            if running.trim() != "true" || std::time::Instant::now() >= deadline {
                return Err(Error::Preflight(format!(
                    "the egress proxy did not become ready: {}",
                    logs.chars().take(500).collect::<String>()
                )));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn logs(&self) -> Result<String> {
        let (_, out, _) = self.run(&["logs", &self.proxy])?;
        Ok(out)
    }

    pub fn stop(&self) -> Result<()> {
        let (code, nonce, err) = self.run(&[
            "inspect",
            "--format",
            "{{index .Config.Labels \"hyrax.egress.nonce\"}}",
            &self.proxy,
        ])?;
        if code == 0 {
            if nonce.trim() != self.nonce {
                return Err(Error::Quarantined(format!(
                    "container {} exists but is not this egress sidecar",
                    self.proxy
                )));
            }
            self.run(&["rm", "--force", &self.proxy])?;
            let (code, _, err) = self.run(&["inspect", &self.proxy])?;
            if code == 0 || !is_absent(&err) {
                return Err(Error::Quarantined(format!(
                    "egress proxy {} could not be removed",
                    self.proxy
                )));
            }
        } else if !is_absent(&err) {
            return Err(Error::Quarantined(format!(
                "egress proxy {} state unknown: {}",
                self.proxy,
                err.trim()
            )));
        }
        let (code, nonce, err) = self.run(&[
            "network",
            "inspect",
            "--format",
            "{{index .Labels \"hyrax.egress.nonce\"}}",
            &self.network,
        ])?;
        if code == 0 {
            if nonce.trim() != self.nonce {
                return Err(Error::Quarantined(format!(
                    "network {} exists but is not this egress sidecar's",
                    self.network
                )));
            }
            let (code, _, err) = self.run(&["network", "rm", &self.network])?;
            if code != 0 {
                return Err(Error::Quarantined(format!(
                    "internal network {} could not be removed: {}",
                    self.network,
                    err.trim()
                )));
            }
        } else if !is_absent(&err) && !err.to_ascii_lowercase().contains("not found") {
            return Err(Error::Quarantined(format!(
                "internal network {} state unknown: {}",
                self.network,
                err.trim()
            )));
        }
        Ok(())
    }
}

pub fn allowed_hosts(logs: &str) -> std::collections::BTreeSet<String> {
    logs.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["egress"] == "allow")
        .filter_map(|v| v["host"].as_str().map(str::to_ascii_lowercase))
        .collect()
}

pub fn denied_hosts(logs: &str) -> std::collections::BTreeSet<String> {
    logs.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["egress"] == "deny")
        .filter_map(|v| v["host"].as_str().map(str::to_owned))
        .filter(|h| h != "-" && h != crate::egress::PROBE_DENIED_HOST)
        .collect()
}
