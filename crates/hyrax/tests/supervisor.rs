#![forbid(unsafe_code)]
use hyrax::{
    artifact,
    process::{self, ProbeRequest},
    providers::CommandSpec,
};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::Command,
};
use tokio_util::sync::CancellationToken;

fn executable() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_hyrax"))
}
fn private_temp() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    tmp
}
fn request(
    directory: &Path,
    program: &str,
    args: &[&str],
    timeout_ms: u64,
    log_limit: u64,
) -> ProbeRequest {
    ProbeRequest {
        stall_timeout_ms: None,
        container: None,
        provider: None,
        nonce: artifact::nonce().unwrap(),
        command: CommandSpec {
            program: PathBuf::from(program).canonicalize().unwrap(),
            args: args.iter().map(Into::into).collect(),
            env: vec![],
            cwd: directory.into(),
        },
        output_dir: directory.into(),
        timeout_ms,
        log_limit,
        stdin_path: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_registered_before_worker_and_literal_argv() {
    let tmp = private_temp();
    let input = "$(touch unexpected); ; literal input";
    let result = process::probe(
        &executable(),
        request(tmp.path(), "/usr/bin/printf", &["%s", input], 1000, 4096),
        vec![],
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(result.code, Some(0));
    assert!(result.direct_child_reaped);
    assert!(!result.quarantined);
    assert_eq!(
        std::fs::read(tmp.path().join(result.stdout)).unwrap(),
        input.as_bytes()
    );
    assert!(!tmp.path().join("unexpected").exists());
    let names: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|n| n.ends_with("-supervisor.json")));
    assert!(names.iter().any(|n| n.ends_with("-worker.json")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_stops_and_reaps_a_live_direct_child() {
    let tmp = private_temp();
    let cancel = CancellationToken::new();
    let token = cancel.clone();
    let signal = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        token.cancel();
    });
    let result = process::probe(
        &executable(),
        request(tmp.path(), "/bin/sleep", &["30"], 2000, 4096),
        vec![],
        cancel,
    )
    .await
    .unwrap();
    signal.await.unwrap();
    assert!(result.cancelled);
    assert!(result.direct_child_reaped);
    assert!(!result.quarantined);
    assert!(result.elapsed_ms < 1500);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hard_deadline_and_log_cap_keep_draining_without_deadlock() {
    let tmp = private_temp();
    let result = process::probe(
        &executable(),
        request(tmp.path(), "/usr/bin/yes", &["long output"], 200, 16384),
        vec![],
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(result.timed_out);
    assert!(result.output_truncated);
    assert!(result.direct_child_reaped);
    assert!(
        std::fs::metadata(tmp.path().join(result.stdout))
            .unwrap()
            .len()
            + std::fs::metadata(tmp.path().join(result.stderr))
                .unwrap()
                .len()
            <= 16384
    );
    assert!(result.stdout_seen > 16384);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_secret_is_redacted_before_log_publication() {
    let tmp = private_temp();
    let input = tmp.path().join("synthetic-secret-input");
    std::fs::write(&input, b"prefix HYRAX_SECRET_CANARY suffix").unwrap();
    let result = process::probe(
        &executable(),
        request(
            tmp.path(),
            "/bin/cat",
            &[input.to_str().unwrap()],
            1000,
            4096,
        ),
        vec![b"HYRAX_SECRET_CANARY".to_vec()],
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read(tmp.path().join(result.stdout)).unwrap(),
        b"prefix [REDACTED] suffix"
    );
    let all_request = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| {
            let path = e.ok()?.path();
            path.file_name()?
                .to_str()?
                .ends_with("-request.json")
                .then_some(path)
        })
        .next()
        .unwrap();
    assert!(
        !std::fs::read(all_request)
            .unwrap()
            .windows(b"HYRAX_SECRET_CANARY".len())
            .any(|b| b == b"HYRAX_SECRET_CANARY")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_eof_before_ack_never_launches_worker() {
    let tmp = private_temp();
    let marker = tmp.path().join("must-not-exist");
    let r = request(
        tmp.path(),
        "/usr/bin/touch",
        &[marker.to_str().unwrap()],
        1000,
        4096,
    );
    artifact::publish(tmp.path(), "request.json", &serde_json::to_vec(&r).unwrap()).unwrap();
    let mut child = Command::new(executable())
        .arg("__supervisor")
        .arg(tmp.path().join("request.json"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).await.unwrap();
    assert!(ready.contains("ready"));
    drop(child.stdin.take());
    assert!(
        tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(!marker.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_eof_after_ack_stops_the_registered_worker() {
    let tmp = private_temp();
    let r = request(tmp.path(), "/bin/sleep", &["30"], 30000, 4096);
    artifact::publish(tmp.path(), "request.json", &serde_json::to_vec(&r).unwrap()).unwrap();
    let mut child = Command::new(executable())
        .arg("__supervisor")
        .arg(tmp.path().join("request.json"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).await.unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(format!("{}\n", serde_json::json!({"nonce":r.nonce,"redactions":[]})).as_bytes())
        .await
        .unwrap();
    input.flush().await.unwrap();
    line.clear();
    output.read_line(&mut line).await.unwrap();
    assert!(line.contains("started"));
    let started: serde_json::Value = serde_json::from_str(&line).unwrap();
    let pid = started["identity"]["pid"].as_u64().unwrap() as u32;
    drop(input);
    line.clear();
    output.read_line(&mut line).await.unwrap();
    assert!(line.contains("finished"));
    assert!(
        tokio::time::timeout(Duration::from_secs(4), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(process::identity(pid).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_secret_in_argv_is_rejected_before_persistence_or_launch() {
    let tmp = private_temp();
    let result = process::probe(
        &executable(),
        request(
            tmp.path(),
            "/usr/bin/printf",
            &["%s", "SECRET-ARGV-CANARY"],
            1000,
            4096,
        ),
        vec![b"SECRET-ARGV-CANARY".to_vec()],
        CancellationToken::new(),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_registration_evidence_exists_when_worker_starts() {
    let tmp = private_temp();
    let mut r = request(tmp.path(), "/bin/test", &[], 1000, 4096);
    let identity_path = tmp.path().join(format!("{}-supervisor.json", r.nonce));
    r.command.args = vec!["-f".into(), identity_path.into_os_string()];
    let result = process::probe(&executable(), r, vec![], CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result.code, Some(0));
    assert!(result.direct_child_reaped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_wrong_nonce_cannot_launch_worker() {
    let tmp = private_temp();
    let marker = tmp.path().join("must-not-exist");
    let r = request(
        tmp.path(),
        "/usr/bin/touch",
        &[marker.to_str().unwrap()],
        1000,
        4096,
    );
    artifact::publish(tmp.path(), "request.json", &serde_json::to_vec(&r).unwrap()).unwrap();
    let mut child = Command::new(executable())
        .arg("__supervisor")
        .arg(tmp.path().join("request.json"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut ready = String::new();
    output.read_line(&mut ready).await.unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(b"{\"nonce\":\"wrong\",\"redactions\":[]}\n")
        .await
        .unwrap();
    input.flush().await.unwrap();
    drop(input);
    assert_eq!(child.wait().await.unwrap().code(), Some(2));
    assert!(!marker.exists());
}

#[tokio::test]
async fn silence_is_recorded_without_terminating_the_worker() {
    let tmp = private_temp();
    let mut r = request(tmp.path(), "/bin/sleep", &["1.3"], 3000, 1024);
    r.stall_timeout_ms = Some(100);
    let nonce = r.nonce.clone();
    let result = process::probe(&executable(), r, vec![], CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result.code, Some(0));
    assert!(!result.timed_out && !result.cancelled);
    let diag: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join(format!("{nonce}-stall.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(diag["diagnostic_only"], true);
}

#[tokio::test]
async fn decoded_unicode_escapes_are_redacted_before_parsed_artifact_publication() {
    let tmp = private_temp();
    let script = tmp.path().join("escaped.py");
    std::fs::write(
        &script,
        r#"import json
secret='HYRAX_SECRET_CANARY'
answer={'status':'done','summary':secret,'decisions':[],'requests':[]}
event={'type':'item.completed','item':{'type':'agent_message','text':json.dumps(answer)}}
print(json.dumps(event).replace(secret,''.join('\\u%04x'%ord(c) for c in secret)))
print(json.dumps({'type':'turn.completed','usage':{}}))
"#,
    )
    .unwrap();
    let mut r = request(
        tmp.path(),
        "/usr/bin/python3",
        &[script.to_str().unwrap()],
        5000,
        1024 * 1024,
    );
    r.provider = Some(hyrax::domain::ProviderName::Codex);
    let result = process::probe(
        &executable(),
        r,
        vec![b"HYRAX_SECRET_CANARY".to_vec()],
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(result.code, Some(0));
    let artifact = result.parsed.unwrap();
    let bytes = std::fs::read(tmp.path().join(artifact.name)).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("HYRAX_SECRET_CANARY"));
    let parsed: hyrax::parser::Parsed = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed.structured.unwrap()["summary"], "[REDACTED]");
}
