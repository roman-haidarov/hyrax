#![forbid(unsafe_code)]

use crate::providers::Provider;
use crate::{Error, Result, artifact, providers::CommandSpec, redaction::Redactor};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

const FRAME_LIMIT: usize = 64 * 1024;
const REQUEST_LIMIT: u64 = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub pgid: i32,
    pub start: String,
    pub boot: String,
    pub platform: String,
}

#[cfg(target_os = "linux")]
pub fn identity(pid: u32) -> Result<ProcessIdentity> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let rest = stat
        .rsplit_once(')')
        .ok_or_else(|| Error::Policy("invalid proc stat".into()))?
        .1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let pgid = fields
        .get(2)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::Policy("missing PGID".into()))?;
    let start = fields
        .get(19)
        .ok_or_else(|| Error::Policy("missing start time".into()))?
        .to_string();
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    Ok(ProcessIdentity {
        pid,
        pgid,
        start,
        boot,
        platform: "linux-development-only".into(),
    })
}

#[cfg(target_os = "macos")]
pub fn identity(pid: u32) -> Result<ProcessIdentity> {
    use libproc::libproc::{bsd_info::BSDInfo, proc_pid::pidinfo};
    use sysctl::{Ctl, Sysctl};
    let bsd = pidinfo::<BSDInfo>(pid as i32, 0).map_err(Error::Policy)?;
    let boot = Ctl::new("kern.boottime")
        .and_then(|c| c.value())
        .map_err(|e| {
            Error::Policy(format!(
                "cannot read kern.boottime ({e}); Hyrax needs it to verify process identity. A sandboxed agent session can block this sysctl: run Hyrax and its tests from an ordinary terminal"
            ))
        })?;
    Ok(ProcessIdentity {
        pid,
        pgid: bsd.pbi_pgid as i32,
        start: format!("{}:{}", bsd.pbi_start_tvsec, bsd.pbi_start_tvusec),
        boot: format!("{boot:?}"),
        platform: "macos-libproc-kern.boottime-unverified-precision".into(),
    })
}

pub const EXITED_BEFORE_IDENTITY: &str = "exited-before-identity-read";

fn exited_identity(pid: u32) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        pgid: pid as i32,
        start: EXITED_BEFORE_IDENTITY.into(),
        boot: String::new(),
        platform: EXITED_BEFORE_IDENTITY.into(),
    }
}

async fn worker_identity(child: &mut Child, pid: u32) -> Result<ProcessIdentity> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let error = match identity(pid) {
            Ok(found) => return Ok(found),
            Err(error) => error,
        };
        if child.try_wait()?.is_some() {
            return Ok(exited_identity(pid));
        }
        if Instant::now() >= deadline {
            return Err(error);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("M0 supports macOS and Linux development tests only");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeRequest {
    #[serde(default)]
    pub stall_timeout_ms: Option<u64>,
    #[serde(default)]
    pub container: Option<crate::sandbox::OwnedContainer>,
    #[serde(default)]
    pub provider: Option<crate::domain::ProviderName>,
    pub nonce: String,
    pub command: CommandSpec,
    pub output_dir: PathBuf,
    pub timeout_ms: u64,
    pub log_limit: u64,
    #[serde(default)]
    pub stdin_path: Option<PathBuf>,
}

pub const MAX_TIMEOUT_MS: u64 = 24 * 3600 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    #[serde(default)]
    pub parsed: Option<artifact::Artifact>,
    #[serde(default)]
    pub parse_error: Option<String>,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub quarantined: bool,
    pub direct_child_reaped: bool,
    pub stdout: String,
    pub stderr: String,
    pub output_truncated: bool,
    pub elapsed_ms: u64,
    pub stdout_seen: u64,
    pub stderr_seen: u64,
    pub diagnostic: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Message {
    Ready { identity: ProcessIdentity },
    Started { identity: ProcessIdentity },
    Finished { result: ProbeResult },
    Failed { reason: String, quarantined: bool },
}

#[derive(Serialize, Deserialize)]
struct Ack {
    nonce: String,
    redactions: Vec<Vec<u8>>,
}

pub async fn read_frame(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((FRAME_LIMIT + 1) as u64)
        .read_until(b'\n', &mut bytes)
        .await?;
    if bytes.len() > FRAME_LIMIT || bytes.last() != Some(&b'\n') {
        return Err(Error::Policy("closed/oversized supervisor frame".into()));
    }
    Ok(bytes)
}

async fn send(message: &Message) -> Result<()> {
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    if bytes.len() > FRAME_LIMIT {
        return Err(Error::Policy("supervisor frame too large".into()));
    }
    let mut output = tokio::io::stdout();
    output.write_all(&bytes).await?;
    output.flush().await?;
    Ok(())
}

pub async fn probe(
    supervisor: &Path,
    request: ProbeRequest,
    redactions: Vec<Vec<u8>>,
    cancel: CancellationToken,
) -> Result<ProbeResult> {
    if cancel.is_cancelled() {
        return Err(Error::Policy("cancelled before launch".into()));
    }
    validate_request(&request)?;
    let _ = Redactor::new(redactions.clone())?;
    let file_name = format!("{}-request.json", request.nonce);
    let directory = request.output_dir.clone();
    let bytes = serde_json::to_vec(&request)?;
    let native_fields = std::iter::once(request.command.program.as_os_str())
        .chain(request.command.args.iter().map(|s| s.as_os_str()))
        .chain(request.command.env.iter().map(|(_, v)| v.as_os_str()))
        .chain([
            request.command.cwd.as_os_str(),
            request.output_dir.as_os_str(),
        ]);
    if native_fields.clone().any(|field| {
        redactions.iter().any(|secret| {
            field
                .as_encoded_bytes()
                .windows(secret.len())
                .any(|part| part == secret)
        })
    }) || redactions
        .iter()
        .any(|secret| bytes.windows(secret.len()).any(|part| part == secret))
    {
        return Err(Error::Policy(
            "configured secret in diagnostic request; refuse durable plaintext argv/config".into(),
        ));
    }
    if bytes.len() as u64 > REQUEST_LIMIT {
        return Err(Error::Policy(
            "serialized diagnostic request exceeds 128 KiB".into(),
        ));
    }
    let publish_directory = directory.clone();
    let publish_name = file_name.clone();
    tokio::task::spawn_blocking(move || {
        artifact::publish(&publish_directory, &publish_name, &bytes)
    })
    .await??;
    let mut command = Command::new(supervisor);
    command.args([
        "__supervisor".as_ref(),
        directory.join(file_name).as_os_str(),
    ]);
    command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(false);
    for key in ["HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "USER"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let mut child = command.spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| Error::Policy("no supervisor stdin".into()))?;
    let mut output = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| Error::Policy("no supervisor stdout".into()))?,
    );
    let handshake = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut output)).await;
    let ready = match handshake {
        Ok(Ok(bytes)) => serde_json::from_slice::<Message>(&bytes),
        _ => {
            drop(input);
            let _ = child.kill().await;
            return Err(Error::Policy(
                "supervisor did not register; worker not admitted".into(),
            ));
        }
    };
    let actual = match ready {
        Ok(Message::Ready { identity }) if Some(identity.pid) == child.id() => identity,
        _ => {
            drop(input);
            let _ = child.kill().await;
            return Err(Error::Policy("supervisor identity mismatch".into()));
        }
    };
    if identity(actual.pid)? != actual {
        drop(input);
        let _ = child.kill().await;
        return Err(Error::Policy(
            "supervisor identity changed before registration".into(),
        ));
    }
    let identity_dir = directory.clone();
    let identity_name = format!("{}-supervisor.json", request.nonce);
    let identity_bytes = serde_json::to_vec(&actual)?;
    if let Err(e) = tokio::task::spawn_blocking(move || {
        artifact::publish(&identity_dir, &identity_name, &identity_bytes)
    })
    .await?
    {
        drop(input);
        let _ = child.kill().await;
        return Err(e);
    }
    let mut ack = serde_json::to_vec(&Ack {
        nonce: request.nonce.clone(),
        redactions,
    })?;
    ack.push(b'\n');
    input.write_all(&ack).await?;
    input.flush().await?;
    let hard_deadline = tokio::time::Instant::now()
        + Duration::from_millis(request.timeout_ms)
        + Duration::from_secs(15);
    let mut stop_sent = false;
    let result = loop {
        tokio::select! {
            biased;
            _=cancel.cancelled(),if !stop_sent=>{
                input.write_all(b"cancel\n").await?;input.flush().await?;stop_sent=true;
            },
            _=tokio::time::sleep_until(hard_deadline)=>break Err(Error::Policy("supervisor cleanup exceeded deadline; resource requires quarantine".into())),
            frame=read_frame(&mut output)=>{
                match frame.and_then(|bytes|serde_json::from_slice::<Message>(&bytes).map_err(Error::from)) {
                    Ok(Message::Started{identity})=>{
                        let dir=directory.clone();let name=format!("{}-worker.json",request.nonce);
                        let bytes=serde_json::to_vec(&identity)?;
                        if let Err(e)=tokio::task::spawn_blocking(move||artifact::publish(&dir,&name,&bytes)).await? {break Err(e);}
                    },
                    Ok(Message::Finished{result})=>break Ok(result),
                    Ok(Message::Failed{reason,quarantined})=>break Err(if quarantined { Error::Quarantined(reason) } else { Error::Policy(reason) }),
                    Ok(Message::Ready{..})=>break Err(Error::Policy("duplicate supervisor registration".into())),
                    Err(e)=>break Err(e),
                }
            }
        }
    };
    drop(input);
    match tokio::time::timeout(Duration::from_secs(40), child.wait()).await {
        Ok(Ok(status)) if status.success() => result,
        Ok(Ok(_)) => Err(Error::Policy(
            "supervisor failed; inspect private evidence, do not signal persisted PIDs".into(),
        )),
        _ => Err(Error::Policy(
            "supervisor not reaped; quarantined, manual reconciliation required".into(),
        )),
    }
}

fn validate_request(r: &ProbeRequest) -> Result<()> {
    if r.nonce.len() != 32
        || !r.nonce.bytes().all(|b| b.is_ascii_hexdigit())
        || r.timeout_ms == 0
        || r.timeout_ms > MAX_TIMEOUT_MS
        || r.stall_timeout_ms
            .is_some_and(|n| n == 0 || n > MAX_TIMEOUT_MS)
        || r.log_limit == 0
        || r.log_limit > 50 * 1024 * 1024
        || !r.command.program.is_absolute()
        || !r.command.cwd.is_absolute()
        || r.command.args.len() > 512
        || r.command
            .args
            .iter()
            .map(|s| s.as_encoded_bytes().len())
            .sum::<usize>()
            > 512 * 1024
        || r.command.env.len() > 32
        || r.stdin_path.as_ref().is_some_and(|p| !p.is_absolute())
    {
        return Err(Error::Policy("invalid bounded subprocess request".into()));
    }
    if r.command.env.iter().any(|(k, _)| {
        !k.to_str().is_some_and(|k| {
            crate::config::safe_env_name(k) && !["PATH", "HOME", "BASH_ENV", "ENV"].contains(&k)
        })
    }) {
        return Err(Error::Policy(
            "unsafe environment variable in worker request".into(),
        ));
    }
    artifact::private_dir(&r.output_dir)?;
    Ok(())
}

pub async fn supervisor_main(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file()
        || meta.len() > REQUEST_LIMIT
        || meta.uid() != rustix::process::getuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Policy("unsafe supervisor request".into()));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(REQUEST_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    let request: ProbeRequest = serde_json::from_slice(&bytes)?;
    validate_request(&request)?;
    send(&Message::Ready {
        identity: identity(std::process::id())?,
    })
    .await?;
    let mut owner = BufReader::new(tokio::io::stdin());
    let ack = match tokio::time::timeout(Duration::from_secs(5), read_frame(&mut owner)).await {
        Ok(Ok(bytes)) => serde_json::from_slice::<Ack>(&bytes)?,
        _ => return Ok(()),
    };
    if ack.nonce != request.nonce {
        return Err(Error::Policy("supervisor nonce mismatch".into()));
    }
    let _ = Redactor::new(ack.redactions.clone())?;
    let container = request.container.clone();
    let result_dir = request.output_dir.clone();
    let result_name = format!("{}-result.json", request.nonce);
    let mut result = supervise_worker(request, &mut owner, ack.redactions).await;
    if let Some(owned) = container {
        match tokio::task::spawn_blocking(move || owned.cleanup()).await {
            Ok(Ok(true)) => {}
            _ => {
                if let Ok(r) = &mut result {
                    r.quarantined = true;
                    r.diagnostic = Some("owned container cleanup uncertain".into());
                } else {
                    result = Err(Error::Quarantined(
                        "owned container cleanup uncertain".into(),
                    ));
                }
            }
        }
    }
    match result {
        Ok(result) => {
            artifact::publish(&result_dir, &result_name, &serde_json::to_vec(&result)?)?;
            send(&Message::Finished { result }).await
        }
        Err(error) => {
            send(&Message::Failed {
                reason: format!(
                    "diagnostic worker failed; incomplete evidence is not a pass: {error}"
                ),
                quarantined: true,
            })
            .await?;
            Ok(())
        }
    }
}

async fn supervise_worker(
    r: ProbeRequest,
    owner: &mut (impl AsyncBufRead + Unpin),
    secrets: Vec<Vec<u8>>,
) -> Result<ProbeResult> {
    let start = Instant::now();
    let stdout = format!("{}-stdout.log", r.nonce);
    let stderr = format!("{}-stderr.log", r.nonce);
    let out_part = r.output_dir.join(format!("{stdout}.part"));
    let err_part = r.output_dir.join(format!("{stderr}.part"));
    let files = tokio::task::spawn_blocking(move || -> Result<(File, File)> {
        let out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(out_part)?;
        let err = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(err_part)?;
        Ok((out, err))
    })
    .await??;
    let stdin = match &r.stdin_path {
        Some(path) => {
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.is_file() || meta.len() > 1024 * 1024 {
                return Err(Error::Policy("unsafe worker stdin file".into()));
            }
            Stdio::from(File::open(path)?)
        }
        None => Stdio::null(),
    };
    let mut command = Command::new(&r.command.program);
    command
        .args(&r.command.args)
        .current_dir(&r.command.cwd)
        .env_clear()
        .process_group(0)
        .kill_on_drop(true)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in ["HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "USER"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    for (key, value) in &r.command.env {
        command.env(key, value);
    }
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0");
    let mut child = command.spawn()?;
    let pid = child
        .id()
        .ok_or_else(|| Error::Policy("worker PID unavailable".into()))?;
    let worker_identity = worker_identity(&mut child, pid).await?;
    let budget = Arc::new(AtomicU64::new(r.log_limit));
    let parsed_secrets = secrets.clone();
    let activity = Arc::new(AtomicU64::new(0));
    let mut drains = JoinSet::new();
    drains.spawn(drain(
        child
            .stdout
            .take()
            .ok_or_else(|| Error::Policy("no stdout".into()))?,
        files.0,
        budget.clone(),
        secrets.clone(),
        0,
        r.provider,
        activity.clone(),
    ));
    drains.spawn(drain(
        child
            .stderr
            .take()
            .ok_or_else(|| Error::Policy("no stderr".into()))?,
        files.1,
        budget,
        secrets,
        1,
        None,
        activity.clone(),
    ));
    if send(&Message::Started {
        identity: worker_identity.clone(),
    })
    .await
    .is_err()
    {
        let _ = stop_child(&mut child, &worker_identity).await;
        drains.abort_all();
        while drains.join_next().await.is_some() {}
        return Err(Error::Policy(
            "owner disappeared during worker registration".into(),
        ));
    }
    let mut timed_out = false;
    let mut cancelled = false;
    let mut quarantined = false;
    let mut stop_uncertain = false;
    let monitor = async {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last = Instant::now();
        let mut count = 0;
        let mut recorded = false;
        loop {
            tick.tick().await;
            let now = activity.load(Ordering::Acquire);
            if now != count {
                count = now;
                last = Instant::now();
            }
            if !recorded
                && r.stall_timeout_ms
                    .is_some_and(|ms| last.elapsed().as_millis() >= ms as u128)
            {
                let bytes=serde_json::to_vec(&serde_json::json!({"silence_ms":last.elapsed().as_millis(),"diagnostic_only":true})).unwrap_or_default();
                let _ =
                    artifact::publish(&r.output_dir, &format!("{}-stall.json", r.nonce), &bytes);
                recorded = true;
            }
        }
    };
    let stop_now = tokio::select! {
        status=child.wait()=>Some(status?),
        _=tokio::time::sleep(Duration::from_millis(r.timeout_ms))=>{ timed_out=true; None },
        _=read_frame(owner)=>{ cancelled=true; None },
        _=monitor=>unreachable!("diagnostic monitor never terminates the worker"),
    };
    let status = match stop_now {
        Some(status) => status,
        None if let Some(status) = child.try_wait()? => {
            timed_out = false;
            cancelled = false;
            status
        }
        None => {
            if let Some(owned) = r.container.clone() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::task::spawn_blocking(move || owned.kill()),
                )
                .await;
                if let Ok(status) = tokio::time::timeout(Duration::from_secs(3), child.wait()).await
                {
                    status?
                } else {
                    let (status, uncertain) = stop_child(&mut child, &worker_identity).await?;
                    quarantined |= uncertain;
                    stop_uncertain |= uncertain;
                    status
                }
            } else {
                let (status, uncertain) = stop_child(&mut child, &worker_identity).await?;
                quarantined |= uncertain;
                stop_uncertain |= uncertain;
                status
            }
        }
    };
    let mut output_truncated = false;
    let mut seen = [0_u64; 2];
    let mut diagnostic = None;
    let mut parsed_result = None;
    let collect = async {
        while let Some(result) = drains.join_next().await {
            match result {
                Ok(Ok(d)) => {
                    if d.parsed.is_some() {
                        parsed_result = d.parsed;
                    }
                    output_truncated |= d.truncated;
                    seen[d.stream] = d.seen;
                    if d.write_failed {
                        diagnostic = Some("log I/O failed".into());
                    }
                }
                _ => {
                    diagnostic = Some("pipe drain failed".into());
                    quarantined = true;
                }
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(2), collect)
        .await
        .is_err()
    {
        quarantined = true;
        diagnostic = Some("pipe drain deadline: possible escaped descendant".into());
        drains.abort_all();
        while drains.join_next().await.is_some() {}
    }
    if stop_uncertain && diagnostic.is_none() {
        diagnostic = Some(
            "the worker's process group could not be confirmed as ours when stopping it".into(),
        );
    }
    if diagnostic.is_none() {
        let dir = r.output_dir.clone();
        let out = stdout.clone();
        let err = stderr.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            std::fs::rename(dir.join(format!("{out}.part")), dir.join(&out))?;
            std::fs::rename(dir.join(format!("{err}.part")), dir.join(&err))?;
            File::open(dir)?.sync_all()?;
            Ok(())
        })
        .await??;
    }
    let (parsed, parse_error) = match parsed_result {
        Some(Ok(value)) => {
            let dir = r.output_dir.clone();
            let name = format!("{}-parsed.json", r.nonce);
            let parsed = tokio::task::spawn_blocking(move || -> Result<_> {
                let value = crate::redaction::json(&value, &parsed_secrets)?;
                let bytes = serde_json::to_vec(&value)?;
                artifact::publish(&dir, &name, &bytes)
            })
            .await??;
            (Some(parsed), None)
        }
        Some(Err(error)) => (None, Some(error)),
        None => (None, None),
    };
    Ok(ProbeResult {
        parsed,
        parse_error,
        code: status.code(),
        signal: status.signal(),
        timed_out,
        cancelled,
        quarantined,
        direct_child_reaped: true,
        stdout,
        stderr,
        output_truncated,
        elapsed_ms: start.elapsed().as_millis() as u64,
        stdout_seen: seen[0],
        stderr_seen: seen[1],
        diagnostic,
    })
}

const TERM_GRACE: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 3_000 });

async fn stop_child(
    child: &mut Child,
    expected: &ProcessIdentity,
) -> Result<(std::process::ExitStatus, bool)> {
    use rustix::process::{Pid, Signal, kill_process_group};
    if let Some(status) = child.try_wait()? {
        return Ok((status, false));
    }
    let mut uncertain = false;
    let still_owned =
        identity(expected.pid).is_ok_and(|now| now == *expected && now.pgid == expected.pid as i32);
    if still_owned {
        let pgid = Pid::from_raw(expected.pgid)
            .ok_or_else(|| Error::Policy("invalid process group".into()))?;
        if kill_process_group(pgid, Signal::TERM).is_err() {
            if let Some(status) = child.try_wait()? {
                return Ok((status, false));
            }
            uncertain = true;
        }
    } else if let Some(status) = child.try_wait()? {
        return Ok((status, false));
    } else {
        uncertain = true;
        let _ = child.start_kill();
    }
    match tokio::time::timeout(TERM_GRACE, child.wait()).await {
        Ok(status) => Ok((status?, uncertain)),
        Err(_) => {
            if identity(expected.pid)
                .is_ok_and(|now| now == *expected && now.pgid == expected.pid as i32)
            {
                let pgid = Pid::from_raw(expected.pgid)
                    .ok_or_else(|| Error::Policy("invalid PGID".into()))?;
                if kill_process_group(pgid, Signal::KILL).is_err() && child.try_wait()?.is_none() {
                    uncertain = true;
                }
            } else if child.try_wait()?.is_none() {
                uncertain = true;
                let _ = child.start_kill();
            }
            let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
                .await
                .map_err(|_| Error::Policy("direct child reap deadline: quarantine".into()))??;
            Ok((status, uncertain))
        }
    }
}

struct DrainResult {
    parsed: Option<std::result::Result<crate::parser::Parsed, String>>,
    stream: usize,
    seen: u64,
    truncated: bool,
    write_failed: bool,
}

async fn drain(
    mut pipe: impl AsyncRead + Unpin,
    file: File,
    budget: Arc<AtomicU64>,
    patterns: Vec<Vec<u8>>,
    stream: usize,
    provider: Option<crate::domain::ProviderName>,
    activity: Arc<AtomicU64>,
) -> Result<DrainResult> {
    let mut file = tokio::fs::File::from_std(file);
    let mut redactor = Some(Redactor::new(patterns)?);
    let mut buffer = [0_u8; 64 * 1024];
    let mut seen = 0_u64;
    let mut truncated = false;
    let mut write_failed = false;
    let mut parser = provider.map(|p| crate::providers::adapter(p).parser());
    let mut parse_error = None;
    loop {
        let n = pipe.read(&mut buffer).await?;
        let eof = n == 0;
        seen += n as u64;
        if n > 0 {
            activity.fetch_add(n as u64, Ordering::Release);
        }
        let output = if eof {
            redactor
                .take()
                .ok_or_else(|| Error::Policy("redactor already finished".into()))?
                .finish()
        } else {
            redactor
                .as_mut()
                .ok_or_else(|| Error::Policy("redactor already finished".into()))?
                .feed(&buffer[..n])?
        };
        if let Some(parser) = &mut parser {
            for chunk in output.chunks(64 * 1024) {
                if parse_error.is_none()
                    && let Err(error) = parser.feed(crate::parser::Stream::Stdout, chunk)
                {
                    parse_error = Some(error.to_string());
                }
            }
        }
        let previous = budget
            .try_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                Some(remaining.saturating_sub(output.len() as u64))
            })
            .unwrap_or(0);
        let allowed = (previous as usize).min(output.len());
        truncated |= allowed < output.len();
        if !write_failed && file.write_all(&output[..allowed]).await.is_err() {
            write_failed = true;
        }
        if eof {
            break;
        }
    }
    if file.sync_all().await.is_err() {
        write_failed = true;
    }
    Ok(DrainResult {
        parsed: parser.map(|p| match parse_error {
            Some(e) => Err(e),
            None => p.finish().map_err(|e| e.to_string()),
        }),
        stream,
        seen,
        truncated,
        write_failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stopping_an_already_exited_worker_is_not_uncertain() {
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "read line; exit 3"])
            .stdin(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let expected = identity(pid).unwrap();
        drop(child.stdin.take());
        let zombie = || {
            std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                stat.rsplit(')')
                    .next()
                    .is_some_and(|rest| rest.trim_start().starts_with('Z'))
            })
        };
        if cfg!(target_os = "linux") {
            while !zombie() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        } else {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let (status, uncertain) = stop_child(&mut child, &expected).await.unwrap();
        assert_eq!(status.code(), Some(3));
        assert!(!uncertain);
    }
    #[tokio::test]
    async fn a_worker_that_ignores_the_first_signal_is_killed_with_its_group() {
        use std::os::unix::process::ExitStatusExt;
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; sleep 60 & echo $!; wait"])
            .stdout(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let expected = identity(child.id().unwrap()).unwrap();
        let mut line = String::new();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        stdout.read_line(&mut line).await.unwrap();
        let (status, uncertain) = stop_child(&mut child, &expected).await.unwrap();
        assert_eq!(status.signal(), Some(9));
        assert!(!uncertain);
        // The group is gone when the last process that holds the pipe is.
        let end = tokio::time::timeout(Duration::from_secs(5), stdout.read_line(&mut line));
        assert_eq!(
            end.await.unwrap().unwrap(),
            0,
            "the descendant is still running"
        );
    }
}
