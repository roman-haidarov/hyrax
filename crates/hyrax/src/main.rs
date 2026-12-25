#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use hyrax::{
    Error, Result, artifact,
    artifact::OwnerLock,
    config::{Config, ProjectConfig},
    doctor,
    domain::{Mode, Profile, ProviderName, RunStatus, parse_run_label, run_label},
    engine::{self, Engine, Paths, RunRequest},
    feedback, git, init, recovery,
    store::{self, Store},
};
use rusqlite::params;
use serde_json::json;
use std::{
    io::{BufRead, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

macro_rules! say {
    ($($t:tt)*) => {{
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}
macro_rules! say_raw {
    ($($t:tt)*) => {{
        let _ = write!(std::io::stdout(), $($t)*);
    }};
}

const MASCOT: &str = r"                    _..--------.._
           .-.  _.-'              `-._
          (   `'                      `.
         .'                             \
       .'  (@)                           \
  --  /                                   |
 -- (#,                                   |
     `-._ __,'                 .-.       ;
          `\   )              /   \     /
            |  |`-._______.-'(     |  .'
            (__)              `----'-'
  _/\__/\___/\____/\___/\___/\____/\___/\_";

#[derive(Parser)]
#[command(
    name = "hyrax",
    before_help = MASCOT,
    about = concat!("Hyrax: analysis-only multi-agent audit and review of a local Git repository (", env!("CARGO_PKG_VERSION"), ": audit, review)."),
    disable_version_flag = true
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Version,
    Init {
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    Trust {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        yes: bool,
    },
    Doctor {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        live: bool,
        #[arg(long, value_enum, default_value = "container-readonly")]
        profile: Profile,
        #[arg(long = "provider", value_enum)]
        providers: Vec<ProviderName>,
        #[arg(long)]
        json: bool,
    },
    Run(RunArgs),
    Status {
        run: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: i64,
        #[arg(long, default_value_t = 0)]
        offset: i64,
    },
    Logs {
        run: String,
        /// Task as shown by status and logs (`T-55`) or its number (`55`).
        #[arg(long, value_parser = parse_task_label)]
        task: Option<i64>,
        #[arg(long)]
        follow: bool,
    },
    Report {
        run: String,
    },
    Feedback {
        run: String,
        file: PathBuf,
    },
    Resume {
        run: String,
        #[arg(long)]
        extend_budget: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        detach: bool,
        #[arg(long, hide = true)]
        detached_child: bool,
    },
    Iterate {
        run: String,
        #[arg(long)]
        budget: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        detach: bool,
        #[arg(long, hide = true)]
        detached_child: bool,
    },
    Reconcile {
        run: String,
        #[arg(long)]
        confirm: Vec<String>,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    Cancel {
        run: String,
    },
    Accept {
        run: String,
    },
    Clean {
        run: String,
    },
    #[command(name = "__supervisor", hide = true)]
    Supervisor {
        request: PathBuf,
    },
    #[command(name = "__purge", hide = true)]
    Purge {
        #[arg(long)]
        binary: PathBuf,
    },
    #[command(name = "__egress-proxy", hide = true)]
    EgressProxy {
        #[arg(long)]
        listen: String,
        #[arg(long = "allow")]
        allow: Vec<String>,
    },
}

#[derive(clap::Args, Clone)]
struct RunArgs {
    #[arg(long, default_value = "audit")]
    mode: String,
    #[arg(long)]
    goal: Option<String>,
    #[arg(long)]
    spec: Option<PathBuf>,
    #[arg(long)]
    base: Option<String>,
    #[arg(long)]
    head: Option<String>,
    #[arg(long, default_value = ".")]
    path: PathBuf,
    #[arg(long)]
    workers: Option<u32>,
    #[arg(long)]
    budget: Option<String>,
    #[arg(long, value_enum)]
    profile: Option<Profile>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    detach: bool,
    #[arg(long, hide = true)]
    detached_child: bool,
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    if matches!(cli.command, Commands::Version) {
        say!(
            "hyrax {} ({})",
            env!("CARGO_PKG_VERSION"),
            env!("HYRAX_BUILD_SHA")
        );
        return std::process::ExitCode::SUCCESS;
    }
    let config_path = match &cli.command {
        Commands::Run(args) => Some(args.config.as_deref()),
        Commands::Doctor { config, .. }
        | Commands::Resume { config, .. }
        | Commands::Iterate { config, .. } => Some(config.as_deref()),
        _ => None,
    };
    let limits = match config_path
        .map(|path| Paths::from_env().and_then(|paths| Config::load_default(&paths.home, path)))
        .transpose()
    {
        Ok(config) => config.unwrap_or_default().limits,
        Err(e) => {
            eprintln!("hyrax: {e}");
            return exit_code(&e).into();
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(limits.tokio_workers as usize)
        .max_blocking_threads(limits.max_blocking_jobs as usize)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("hyrax: runtime: {e}");
            return 1.into();
        }
    };
    match runtime.block_on(dispatch(cli.command)) {
        Ok(code) => code.into(),
        Err(e) => {
            eprintln!("hyrax: {e}");
            exit_code(&e).into()
        }
    }
}

fn exit_code(e: &Error) -> u8 {
    match e {
        Error::Usage(_) | Error::Toml(_) => 2,
        Error::Preflight(_) | Error::Quarantined(_) => 3,
        Error::OwnerActive => 5,
        _ => 1,
    }
}

fn parse_task_label(text: &str) -> std::result::Result<i64, String> {
    let digits = text.strip_prefix("T-").unwrap_or(text);
    digits
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0 && !digits.starts_with('+'))
        .ok_or_else(|| format!("not a task ID: {text:?} (expected T-55 or 55)"))
}

fn run_id(text: &str) -> Result<i64> {
    parse_run_label(text)
        .ok_or_else(|| Error::Usage(format!("not a run ID: {text:?} (expected RUN-0001)")))
}

async fn lock(paths: &Paths) -> Result<OwnerLock> {
    let state = paths.state.clone();
    tokio::task::spawn_blocking(move || OwnerLock::acquire(&state)).await?
}

fn status_code(status: RunStatus) -> u8 {
    match status {
        RunStatus::Completed => 0,
        RunStatus::Cancelled => 4,
        _ => 1,
    }
}

fn reader(paths: &Paths) -> Result<Option<rusqlite::Connection>> {
    if !paths.db.exists() {
        return Ok(None);
    }
    store::open_reader(&paths.db).map(Some)
}

async fn dispatch(command: Commands) -> Result<u8> {
    match command {
        Commands::Version => Ok(0),
        Commands::EgressProxy { listen, allow } => {
            match tokio::task::spawn_blocking(move || hyrax::egress::serve(&listen, allow)).await {
                Ok(Ok(())) => Ok(0),
                Ok(Err(e)) => {
                    eprintln!("hyrax egress proxy: {e}");
                    Ok(2)
                }
                Err(e) => {
                    eprintln!("hyrax egress proxy: {e}");
                    Ok(2)
                }
            }
        }
        Commands::Purge { binary } => {
            let paths = Paths::from_env()?;
            let state = paths.state.clone();
            tokio::task::spawn_blocking(move || hyrax::purge::run(&paths, &binary)).await??;
            say!(
                "Hyrax data, configuration and binary removed; owner lock retained at {}",
                state.join("owner.lock").display()
            );
            Ok(0)
        }
        Commands::Supervisor { request } => match hyrax::process::supervisor_main(&request).await {
            Ok(()) => Ok(0),
            Err(e) => {
                eprintln!("hyrax supervisor: {e}");
                Ok(2)
            }
        },
        Commands::Init { path } => {
            for line in init::run(&path)? {
                say!("{line}");
            }
            Ok(0)
        }
        Commands::Trust { path, yes } => trust(&path, yes).await,
        Commands::Doctor {
            config,
            output,
            live,
            profile,
            providers,
            json,
        } => {
            let paths = Paths::from_env()?;
            let config = Config::load_default(&paths.home, config.as_deref())?;
            let cancel = ctrl_c();
            let report = doctor::run(
                doctor::Options {
                    state_dir: paths.state.clone(),
                    output,
                    config,
                    live,
                    profile,
                    supervisor: std::env::current_exe()?,
                    providers,
                },
                cancel.clone(),
            )
            .await?;
            if json {
                say!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                say!("Provider  Profile              Verified  Model");
                for row in &report.matrix {
                    say!(
                        "{:<9} {:<20} {:<9} {}",
                        row.provider.as_str(),
                        row.profile.as_str(),
                        row.verified(),
                        row.actual_model.as_deref().unwrap_or("-")
                    );
                }
                for b in &report.blockers {
                    say!("- {b}");
                }
                say!(
                    "Evidence: {}",
                    report.evidence_directory.join("report.md").display()
                );
            }
            Ok(if cancel.is_cancelled() {
                4
            } else if report.ready {
                0
            } else {
                3
            })
        }
        Commands::Run(args) => {
            if args.detach && !args.detached_child {
                return detach();
            }
            let mode = Mode::parse(&args.mode)
                .ok_or_else(|| Error::Usage(format!("unknown mode {:?}", args.mode)))?;
            let paths = Paths::from_env()?;
            let config = Config::load_default(&paths.home, args.config.as_deref())?;
            let project = std::fs::canonicalize(&args.path)?;
            let req = RunRequest {
                mode,
                project,
                goal: args.goal,
                spec: args.spec,
                base: args.base,
                head: args.head,
                workers: args.workers,
                budget: args.budget,
                profile: args.profile,
                config,
                parent: None,
            };
            start(paths, req, args.detached_child).await
        }
        Commands::Iterate {
            run,
            budget,
            config,
            detach: d,
            ..
        } => {
            if d && !is_detached_child() {
                return detach();
            }
            let parent = run_id(&run)?;
            let paths = Paths::from_env()?;
            let config = Config::load_default(&paths.home, config.as_deref())?;
            let c = reader(&paths)?.ok_or_else(|| Error::Usage("no runs yet".into()))?;
            let p = store::get_run(&c, parent)?;
            if !p.status.is_final() {
                return Err(Error::Usage(format!(
                    "{run} is {}; iterate needs a finished run",
                    p.status
                )));
            }
            let req = RunRequest {
                mode: p.mode,
                project: p.project_path.clone(),
                goal: p.goal.clone(),
                spec: None,
                base: p.base_sha.clone(),
                head: p.head_sha.clone(),
                workers: Some(p.workers as u32),
                budget,
                profile: Some(p.profile),
                config,
                parent: Some(parent),
            };
            start(paths, req, is_detached_child()).await
        }
        Commands::Resume {
            run,
            extend_budget,
            config,
            detach: d,
            ..
        } => {
            if d && !is_detached_child() {
                return detach();
            }
            let id = run_id(&run)?;
            let paths = Paths::from_env()?;
            let config = Config::load_default(&paths.home, config.as_deref())?;
            let _lock = lock(&paths).await?;
            let store = open_store(&paths, &config)?;
            recover_except(&store, &paths, &config, Some(id)).await?;
            recovery::ensure_no_quarantine(&store).await?;
            let row = store.call(move |c| store::get_run(c, id)).await?;
            if !row.status.resumable() {
                return Err(Error::Usage(format!(
                    "{run} is {}; only interrupted or paused runs resume (use `hyrax iterate {run}` for a new run)",
                    row.status
                )));
            }
            hyrax::engine::validate_resume(&store, &paths, id).await?;
            let frozen = hyrax::engine::load_frozen(&paths.run_dir(id))?;
            let reserve = hyrax::config::parse_duration(&frozen.config.limits.deadline_reserve)?;
            if extend_budget.is_none()
                && store::seconds_until(&row.deadline_at) <= reserve.as_secs() as i64
            {
                return Err(Error::Usage(format!(
                    "{run}: budget expired or deadline reserve reached; resume with --extend-budget 5m"
                )));
            }
            if let Some(extra) = extend_budget {
                let extra = hyrax::config::parse_duration(&extra)
                    .map_err(|e| Error::Usage(e.to_string()))?;
                if extra <= reserve {
                    return Err(Error::Usage(
                        "budget extension must exceed deadline_reserve".into(),
                    ));
                }
                let base = if store::seconds_until(&row.deadline_at) > 0 {
                    row.deadline_at.clone()
                } else {
                    store::now()
                };
                let deadline = store::parse_time(&base)
                    .map(|t| t + extra)
                    .and_then(|t| {
                        t.format(&time::format_description::well_known::Rfc3339)
                            .ok()
                    })
                    .ok_or_else(|| Error::Policy("stored deadline unreadable".into()))?;
                store
                    .tx(move |tx| {
                        tx.execute(
                            "UPDATE runs SET deadline_at = ?2, budget_seconds = budget_seconds + ?3 WHERE id = ?1",
                            params![id, deadline, extra.as_secs() as i64],
                        )?;
                        store::event(tx, Some(id), None, None, "budget_extended", json!({"deadline_at": deadline}))?;
                        Ok(())
                    })
                    .await?;
            }
            if is_detached_child() {
                announce(id)?;
            }
            drive(store, paths, id).await
        }
        Commands::Status { run, limit, offset } => {
            let paths = Paths::from_env()?;
            let Some(c) = reader(&paths)? else {
                say!("No runs yet.");
                return Ok(0);
            };
            match run {
                None => {
                    let runs = store::list_runs(&c, limit.clamp(1, 500), offset.max(0))?;
                    say!(
                        "{:<9} {:<7} {:<12} {:<20} Project",
                        "Run",
                        "Mode",
                        "Status",
                        "Created"
                    );
                    for r in runs {
                        say!(
                            "{:<9} {:<7} {:<12} {:<20} {}",
                            run_label(r.id),
                            r.mode.as_str(),
                            r.status.as_str(),
                            &r.created_at[..r.created_at.len().min(19)],
                            r.project_path.display()
                        );
                    }
                }
                Some(run) => print_status(&c, run_id(&run)?)?,
            }
            Ok(0)
        }
        Commands::Logs { run, task, follow } => {
            let id = run_id(&run)?;
            let paths = Paths::from_env()?;
            let c = reader(&paths)?.ok_or_else(|| Error::Usage("no runs yet".into()))?;
            store::get_run(&c, id)?;
            let mut after = 0;
            loop {
                let events = store::events_after(&c, id, after, 500)?;
                let mut out = std::io::stdout().lock();
                for e in &events {
                    after = after.max(e.id);
                    if task.is_some() && e.task_id != task {
                        continue;
                    }
                    let _ = writeln!(
                        out,
                        "{} {}{} {}",
                        e.created_at,
                        e.task_id.map(|t| format!("T-{t} ")).unwrap_or_default(),
                        e.kind,
                        e.payload
                    );
                }
                drop(out);
                if events.len() == 500 {
                    continue;
                }
                if !follow || store::get_run(&c, id)?.status.is_final() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok(0)
        }
        Commands::Report { run } => {
            let id = run_id(&run)?;
            let paths = Paths::from_env()?;
            let path = paths.run_dir(id).join("report.md");
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => {
                    let c = reader(&paths)?.ok_or_else(|| Error::Usage("no runs yet".into()))?;
                    hyrax::report::render(&c, id, &paths.run_dir(id))?
                }
            };
            say_raw!("{text}");
            Ok(0)
        }
        Commands::Feedback { run, file } => {
            let id = run_id(&run)?;
            let paths = Paths::from_env()?;
            let content = String::from_utf8(engine::read_bounded(&file, 256 * 1024)?)
                .map_err(|_| Error::Usage("feedback must be UTF-8 Markdown".into()))?;
            let config = Config::load_default(&paths.home, None)?;
            let _lock = lock(&paths).await?;
            let store = open_store(&paths, &config)?;
            for line in feedback::attach(&store, id, &file, content).await? {
                say!("{line}");
            }
            say!("Start the next run with `hyrax iterate {run}`.");
            Ok(0)
        }
        Commands::Reconcile {
            run,
            confirm,
            config,
        } => {
            let id = if run == "orphans" {
                None
            } else {
                Some(run_id(&run)?)
            };
            let confirm = confirm
                .iter()
                .map(|q| {
                    q.trim_start_matches("Q-")
                        .parse::<i64>()
                        .map_err(|_| Error::Usage(format!("not a quarantine ID: {q}")))
                })
                .collect::<Result<Vec<_>>>()?;
            let paths = Paths::from_env()?;
            let config = Config::load_default(&paths.home, config.as_deref())?;
            let _lock = lock(&paths).await?;
            let store = open_store(&paths, &config)?;
            let lines = recovery::reconcile(&store, &config, id, &confirm).await?;
            if lines.is_empty() {
                say!("No open quarantine entries for {run}.");
            }
            let unresolved = lines.iter().any(|l| l.contains("UNRESOLVED"));
            for line in lines {
                say!("{line}");
            }
            Ok(if unresolved { 3 } else { 0 })
        }
        Commands::Cancel { run } => cancel(&run).await,
        Commands::Accept { run } => Err(Error::Usage(format!(
            "accept is not available: {run} cannot contain merge-queue changes because develop/fix (milestone M3) are not implemented in this version"
        ))),
        Commands::Clean { run } => {
            let id = run_id(&run)?;
            let paths = Paths::from_env()?;
            let config = Config::load_default(&paths.home, None)?;
            let _lock = lock(&paths).await?;
            let store = open_store(&paths, &config)?;
            let row = store.call(move |c| store::get_run(c, id)).await?;
            if !row.status.is_final() {
                return Err(Error::Usage(format!(
                    "{run} is {}; clean only finished runs",
                    row.status
                )));
            }
            recover_except(&store, &paths, &config, None).await?;
            let removed = hyrax::retention::clean(&store, &paths, id).await?;
            say!("{run}: removed {removed} work directories; records, inputs and report retained");
            Ok(0)
        }
    }
}

fn open_store(paths: &Paths, config: &Config) -> Result<Store> {
    artifact::private_dir(&paths.state)?;
    Store::start(paths.db.clone(), config.policy.durability == "strict")
}

async fn recover(store: &Store, paths: &Paths, config: &Config) -> Result<()> {
    recover_except(store, paths, config, None).await
}

async fn recover_except(
    store: &Store,
    paths: &Paths,
    config: &Config,
    target: Option<i64>,
) -> Result<()> {
    let r = recovery::recover(store, paths, config).await?;
    for id in r.interrupted.iter().filter(|i| Some(**i) != target) {
        eprintln!(
            "hyrax: {} was interrupted; resume it with `hyrax resume {}`",
            run_label(*id),
            run_label(*id)
        );
    }
    for q in &r.quarantined {
        eprintln!("hyrax: quarantined: {q}");
    }
    Ok(())
}

fn ctrl_c() -> CancellationToken {
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("hyrax: cancelling; waiting for workers to stop…");
            c.cancel();
        }
    });
    cancel
}

async fn start(paths: Paths, req: RunRequest, detached: bool) -> Result<u8> {
    let _lock = lock(&paths).await?;
    let config = req.config.clone();
    let store = open_store(&paths, &config)?;
    recover(&store, &paths, &config).await?;
    recovery::ensure_no_quarantine(&store).await?;
    let id = engine::create_run(&store, &paths, req).await?;
    if detached {
        announce(id)?;
    } else {
        say!("{}", run_label(id));
    }
    if let Err(e) = engine::prepare_run(&store, &paths, id).await {
        let reason = e.to_string();
        store
            .tx(move |tx| {
                tx.execute(
                    "UPDATE runs SET status = 'failed', stop_reason = ?2, finished_at = ?3 WHERE id = ?1 AND status IN ('created','running')",
                    params![id, reason, store::now()],
                )?;
                store::event(tx, Some(id), None, None, "run_failed", json!({"reason": reason}))?;
                Ok(())
            })
            .await?;
        let _ = engine::write_report(&paths, id).await;
        return Err(e);
    }
    drive(store, paths, id).await
}

async fn drive(store: Store, paths: Paths, id: i64) -> Result<u8> {
    engine::prepare_run(&store, &paths, id).await?;
    let _caffeinate = caffeinate();
    let cancel = ctrl_c();
    let mut engine = Engine::open(store, paths, id, std::env::current_exe()?, cancel).await?;
    let finish = engine.drive().await?;
    say!(
        "{}: {}. Report: {}",
        run_label(id),
        finish.status,
        finish.report.display()
    );
    Ok(status_code(finish.status))
}

fn caffeinate() -> Option<std::process::Child> {
    let path = Path::new("/usr/bin/caffeinate");
    if !cfg!(target_os = "macos") || !path.exists() {
        return None;
    }
    std::process::Command::new(path)
        .args(["-i", "-w", &std::process::id().to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()
}

fn is_detached_child() -> bool {
    std::env::args().any(|a| a == "--detached-child")
}

fn detach() -> Result<u8> {
    let paths = Paths::from_env()?;
    artifact::private_dir(&paths.state)?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths.state.join("hyrax.log"))?;
    let mut args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--detach")
        .collect();
    args.push("--detached-child".into());
    use std::os::unix::process::CommandExt;
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(log)
        .process_group(0)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Policy("no child stdout".into()))?;
    let mut line = String::new();
    std::io::BufReader::new(stdout).take_line(&mut line)?;
    if line.trim().is_empty() {
        let status = child.wait()?;
        return Err(Error::Preflight(format!(
            "the background run did not start ({status}); see {}",
            paths.state.join("hyrax.log").display()
        )));
    }
    say!(
        "{} started in the background. Follow it with `hyrax status {0}` or `hyrax logs {0} --follow`.",
        line.trim()
    );
    Ok(0)
}

trait TakeLine {
    fn take_line(self, line: &mut String) -> std::io::Result<()>;
}
impl<R: std::io::Read> TakeLine for std::io::BufReader<R> {
    fn take_line(self, line: &mut String) -> std::io::Result<()> {
        let mut limited = std::io::Read::take(self, 256);
        let mut reader = std::io::BufReader::new(&mut limited);
        reader.read_line(line).map(|_| ())
    }
}

fn announce(id: i64) -> Result<()> {
    {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{}", run_label(id))?;
        out.flush()?;
    }
    let null = std::fs::OpenOptions::new().write(true).open("/dev/null")?;
    rustix::stdio::dup2_stdout(&null).map_err(std::io::Error::from)?;
    if let Ok(mut hup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        tokio::spawn(async move { while hup.recv().await.is_some() {} });
    }
    Ok(())
}

async fn trust(path: &Path, yes: bool) -> Result<u8> {
    let project = git::toplevel(&std::fs::canonicalize(path)?)?;
    let pc = ProjectConfig::load(&project)?;
    let hash = pc.policy_hash()?;
    let text = std::fs::read_to_string(project.join("hyrax.toml"))
        .unwrap_or_else(|_| "(no hyrax.toml: closed defaults)\n".into());
    say!(
        "Project: {}\nPolicy hash: {}\n\n{}",
        project.display(),
        &hash[..16],
        text.trim_end()
    );
    if pc.checks.is_empty() {
        say!("\nNote: no checks are configured; analysis-only modes do not run checks.");
    }
    if !yes {
        say_raw!("\nApprove this policy for unattended runs? [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            say!("Not approved.");
            return Ok(2);
        }
    }
    let paths = Paths::from_env()?;
    let config = Config::load_default(&paths.home, None)?;
    let _lock = lock(&paths).await?;
    let store = open_store(&paths, &config)?;
    let p = project.to_string_lossy().into_owned();
    let h = hash.clone();
    store
        .tx(move |tx| {
            tx.execute(
                "INSERT OR IGNORE INTO trusted_policies(project_path, policy_hash, approved_at) VALUES (?1, ?2, ?3)",
                params![p, h, store::now()],
            )?;
            store::event(tx, None, None, None, "policy_trusted", json!({"project": p, "policy_hash": h}))?;
            Ok(())
        })
        .await?;
    say!("Approved policy {} for {}.", &hash[..16], project.display());
    Ok(0)
}

fn print_status(c: &rusqlite::Connection, id: i64) -> Result<()> {
    let r = store::get_run(c, id)?;
    say!(
        "{}  {}  {}",
        run_label(id),
        r.mode.as_str(),
        r.status.as_str()
    );
    say!("Project: {}", r.project_path.display());
    if let Some(g) = &r.goal {
        say!("Goal: {g}");
    }
    if let Some(b) = &r.base_sha {
        say!("Base: {}", &b[..b.len().min(12)]);
    }
    if let Some(h) = &r.head_sha {
        say!("Head: {}", &h[..h.len().min(12)]);
    }
    say!(
        "Profile: {}  Workers: {}  Deadline: {}",
        r.profile.as_str(),
        r.workers,
        r.deadline_at
    );
    if let Some(reason) = &r.stop_reason {
        say!("Stop reason: {reason}");
    }
    let tasks = store::tasks(c, id)?;
    let mut counts: std::collections::BTreeMap<&str, usize> = Default::default();
    for t in &tasks {
        *counts.entry(t.status.as_str()).or_default() += 1;
    }
    let summary: Vec<String> = counts.iter().map(|(k, v)| format!("{k} {v}")).collect();
    say!("Tasks: {} ({})", tasks.len(), summary.join(", "));
    for t in tasks.iter().filter(|t| !t.status.is_terminal()) {
        say!(
            "  T-{} [{}] {} — {}",
            t.id,
            t.stage,
            t.status.as_str(),
            t.title
        );
    }
    let findings = store::findings(c, id)?;
    let merged: Vec<_> = findings.iter().filter(|f| f.is_merged).collect();
    if !merged.is_empty() {
        let mut by: std::collections::BTreeMap<String, usize> = Default::default();
        for f in &merged {
            *by.entry(f.class.clone().unwrap_or_else(|| "pending".into()))
                .or_default() += 1;
        }
        let s: Vec<String> = by.iter().map(|(k, v)| format!("{k} {v}")).collect();
        say!("Findings: {}", s.join(", "));
    } else if !findings.is_empty() {
        say!("Findings so far: {} (not yet aggregated)", findings.len());
    }
    let report = store::get_run(c, id)?;
    if report.status.is_final() {
        say!("Report: hyrax report {}", run_label(id));
    }
    Ok(())
}

async fn cancel(run: &str) -> Result<u8> {
    let id = run_id(run)?;
    let paths = Paths::from_env()?;
    let c = store::open_control(&paths.db)?;
    let row = store::get_run(&c, id)?;
    if row.status.is_final() {
        say!("{run} is already {}.", row.status);
        return Ok(0);
    }
    c.execute(
        "INSERT OR IGNORE INTO control_requests(run_id, kind, created_at) VALUES (?1, 'cancel', ?2)",
        params![id, store::now()],
    )?;
    drop(c);
    let state = paths.state.clone();
    let owner = tokio::task::spawn_blocking(move || OwnerLock::acquire(&state)).await?;
    match owner {
        Err(Error::OwnerActive) => {
            say!("Cancellation requested; the active owner stops {run} within seconds.");
            Ok(0)
        }
        Err(e) => Err(e),
        Ok(_lock) => {
            let config = Config::load_default(&paths.home, None)?;
            let store = open_store(&paths, &config)?;
            recover(&store, &paths, &config).await?;
            store
                .tx(move |tx| {
                    tx.execute(
                        "UPDATE tasks SET status = 'cancelled', park_reason = 'run cancelled' WHERE run_id = ?1 AND status NOT IN ('done','parked','blocked','cancelled')",
                        [id],
                    )?;
                    let n = tx.execute(
                        "UPDATE runs SET status = 'cancelled', stop_reason = 'cancelled by user', finished_at = ?2 WHERE id = ?1 AND status IN ('created','running','paused','interrupted')",
                        params![id, store::now()],
                    )?;
                    tx.execute("UPDATE control_requests SET handled_at = ?2 WHERE run_id = ?1 AND kind = 'cancel'", params![id, store::now()])?;
                    if n == 1 {
                        store::event(tx, Some(id), None, None, "run_cancelled", json!({"by": "hyrax cancel"}))?;
                    }
                    Ok(())
                })
                .await?;
            let path = engine::write_report(&paths, id).await?;
            say!("{run} cancelled. Report: {}", path.display());
            Ok(4)
        }
    }
}
