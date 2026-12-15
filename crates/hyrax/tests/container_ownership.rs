#![forbid(unsafe_code)]
use hyrax::{
    artifact,
    process::{self, ProbeRequest},
    providers::CommandSpec,
    sandbox::OwnedContainer,
};
use std::{os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};
use tokio_util::sync::CancellationToken;

struct Fixture {
    _dir: tempfile::TempDir,
    runtime: PathBuf,
    root: PathBuf,
    name: String,
    labels: std::collections::BTreeMap<String, String>,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let root = dir.path().to_path_buf();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = root.join("docker-mock");
        let code = r#"#!/usr/bin/python3
import sys,json,time
from pathlib import Path
root=Path(__ROOT__)
a=sys.argv[1:]
if a[0]=='info': print('daemon-one')
elif a[0]=='inspect':
 if not (root/'container.json').exists():
  print('Error: No such container',file=sys.stderr);sys.exit(1)
 print((root/'container.json').read_text())
elif a[0]=='rm':
 (root/'removed').write_text(a[-1]);(root/'container.json').unlink()
elif a[0]=='ps': print('orphan-container\t99999')
elif a[0]=='run':
 (root/'client-started').write_text('yes')
 while True:time.sleep(1)
else:sys.exit(2)
"#
        .replace(
            "__ROOT__",
            &serde_json::to_string(root.to_str().unwrap()).unwrap(),
        );
        std::fs::write(&runtime, code).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
        let labels = std::collections::BTreeMap::from([
            ("hyrax.db".into(), "database-one".into()),
            ("hyrax.run".into(), "1".into()),
            ("hyrax.attempt".into(), "7".into()),
            ("hyrax.nonce".into(), artifact::nonce().unwrap()),
        ]);
        let name = "hyrax-test-owned".to_owned();
        std::fs::write(root.join("container.json"),serde_json::to_vec(&serde_json::json!({"Id":"a".repeat(64),"Name":format!("/{name}"),"Config":{"Labels":labels}})).unwrap()).unwrap();
        Self {
            _dir: dir,
            runtime,
            root,
            name,
            labels,
        }
    }
    fn command(&self) -> CommandSpec {
        let mut args = vec!["run".into(), "--name".into(), self.name.clone().into()];
        for (k, v) in &self.labels {
            args.extend(["--label".into(), format!("{k}={v}").into()]);
        }
        CommandSpec {
            program: self.runtime.clone(),
            args,
            env: vec![],
            cwd: self.root.clone(),
        }
    }
    fn owned(&self) -> OwnedContainer {
        OwnedContainer::from_command(&self.command())
            .unwrap()
            .unwrap()
    }
}
#[test]
fn cleanup_requires_every_label_and_removes_only_the_inspected_id() {
    let f = Fixture::new();
    let owned = f.owned();
    let mut wrong = owned.clone();
    wrong.labels.insert("hyrax.attempt".into(), "999".into());
    assert!(wrong.cleanup().is_err());
    assert!(!f.root.join("removed").exists());
    assert!(owned.cleanup().unwrap());
    assert_eq!(
        std::fs::read_to_string(f.root.join("removed")).unwrap(),
        "a".repeat(64)
    );
    assert!(owned.cleanup().unwrap());
}
#[test]
fn changed_runtime_and_changed_daemon_cannot_authorize_removal() {
    let f = Fixture::new();
    let mut owned = f.owned();
    owned.daemon_id = "other-daemon".into();
    assert!(owned.cleanup().is_err());
    assert!(!f.root.join("removed").exists());
    let owned = f.owned();
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&f.runtime)
        .unwrap()
        .write_all(b"\n# changed\n")
        .unwrap();
    assert!(owned.cleanup().is_err());
    assert!(!f.root.join("removed").exists());
}
#[tokio::test]
async fn supervisor_cleans_owned_container_after_owner_cancels() {
    let f = Fixture::new();
    let owned = f.owned();
    let token = CancellationToken::new();
    let trigger = token.clone();
    let root = f.root.clone();
    let timer = tokio::spawn(async move {
        for _ in 0..200 {
            if root.join("client-started").exists() {
                trigger.cancel();
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("mock client did not start");
    });
    let request = ProbeRequest {
        stall_timeout_ms: None,
        container: Some(owned),
        provider: None,
        nonce: artifact::nonce().unwrap(),
        command: f.command(),
        output_dir: f.root.clone(),
        timeout_ms: 10000,
        log_limit: 1024,
        stdin_path: None,
    };
    let result = process::probe(
        std::path::Path::new(env!("CARGO_BIN_EXE_hyrax")),
        request,
        vec![],
        token,
    )
    .await
    .unwrap();
    timer.await.unwrap();
    assert!(
        result.cancelled && result.direct_child_reaped && !result.quarantined,
        "{result:?}"
    );
    assert_eq!(
        std::fs::read_to_string(f.root.join("removed")).unwrap(),
        "a".repeat(64)
    );
}
#[tokio::test]
async fn orphan_container_is_durably_quarantined_without_removal() {
    let f = Fixture::new();
    let home = f.root.join("home");
    artifact::private_dir(&home).unwrap();
    let state = home.join(".hyrax");
    artifact::private_dir(&state).unwrap();
    let paths = hyrax::engine::Paths {
        config_dir: home.join(".config/hyrax"),
        home,
        state: state.clone(),
        db: state.join("hyrax.db"),
    };
    let store = hyrax::store::Store::start(paths.db.clone(), false).unwrap();
    let mut config = hyrax::config::Config::default();
    config.container.runtime = f.runtime.clone();
    let out = hyrax::recovery::recover(&store, &paths, &config)
        .await
        .unwrap();
    assert_eq!(out.quarantined.len(), 1);
    assert!(!f.root.join("removed").exists());
    assert!(hyrax::recovery::ensure_no_quarantine(&store).await.is_err());
    let lines = hyrax::recovery::reconcile(&store, &config, None, &[])
        .await
        .unwrap();
    assert!(lines.iter().all(|line| line.contains("UNRESOLVED")));
    assert!(hyrax::recovery::ensure_no_quarantine(&store).await.is_err());
}
