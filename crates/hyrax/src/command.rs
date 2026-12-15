#![forbid(unsafe_code)]
use crate::{Error, Result};
use rustix::event::{PollFd, PollFlags, poll};
use std::{
    io::{Read, Write},
    os::unix::process::CommandExt,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

struct Guard {
    child: Child,
    identity: Option<crate::process::ProcessIdentity>,
    reaped: bool,
    cleanup_attempted: bool,
}
impl Guard {
    fn stop(&mut self) -> Result<()> {
        if self.reaped {
            return Ok(());
        }
        self.cleanup_attempted = true;
        let verified = self.identity.as_ref().is_some_and(|expected| {
            crate::process::identity(expected.pid)
                .is_ok_and(|now| now == *expected && now.pgid == now.pid as i32)
                && rustix::process::Pid::from_raw(expected.pgid).is_some_and(|group| {
                    rustix::process::kill_process_group(group, rustix::process::Signal::KILL)
                        .is_ok()
                })
        });
        let _ = self.child.kill();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if self.child.try_wait()?.is_some() {
                self.reaped = true;
                return if verified {
                    Ok(())
                } else {
                    Err(Error::Quarantined(
                        "utility direct child reaped, but process-group cleanup was not verified"
                            .into(),
                    ))
                };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(Error::Quarantined(
            "utility direct-child reap deadline exceeded".into(),
        ))
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        if !self.reaped && !self.cleanup_attempted {
            let _ = self.stop();
        }
    }
}
fn group_alive(group: u32) -> bool {
    rustix::process::Pid::from_raw(group as i32).is_some_and(|pid| {
        !matches!(
            rustix::process::test_kill_process_group(pid),
            Err(rustix::io::Errno::SRCH)
        )
    })
}
fn nonblocking(fd: &impl std::os::fd::AsFd) -> Result<()> {
    let flags = rustix::fs::fcntl_getfl(fd).map_err(std::io::Error::from)?;
    rustix::fs::fcntl_setfl(fd, flags | rustix::fs::OFlags::NONBLOCK)
        .map_err(std::io::Error::from)?;
    Ok(())
}
pub fn stream(
    mut command: Command,
    input: &[u8],
    max: usize,
    timeout: Duration,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<(ExitStatus, Vec<u8>)> {
    let command_name = std::path::Path::new(command.get_program())
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let child = command
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = Guard {
        identity: crate::process::identity(child.id()).ok(),
        child,
        reaped: false,
        cleanup_attempted: false,
    };
    let mut stdin = guard.child.stdin.take();
    let mut stdout = guard
        .child
        .stdout
        .take()
        .ok_or_else(|| Error::Policy("utility stdout unavailable".into()))?;
    let mut stderr = guard
        .child
        .stderr
        .take()
        .ok_or_else(|| Error::Policy("utility stderr unavailable".into()))?;
    let (mut sent, mut seen, mut out_eof, mut err_eof) = (0, 0, false, false);
    let mut err = Vec::new();
    let mut status = None;
    let mut exited_at: Option<Instant> = None;
    let mut post_exit_work = Duration::ZERO;
    let group = guard.child.id();
    let start = Instant::now();
    let mut buffer = [0u8; 64 * 1024];
    let mut pipes_ready = false;
    let mut reap_backoff = Duration::from_millis(1);
    let outcome = (|| {
        if let Some(pipe) = &stdin {
            nonblocking(pipe)?;
        }
        nonblocking(&stdout)?;
        nonblocking(&stderr)?;
        pipes_ready = true;
        loop {
            if exited_at.is_some_and(|at| {
                at.elapsed().saturating_sub(post_exit_work) >= Duration::from_secs(2)
            }) {
                return Err(Error::Quarantined(format!(
                    "trusted utility {command_name} exceeded its 2 s post-exit pipe deadline (pipes open={}, process group alive={}); descendant cleanup is uncertain",
                    !(out_eof && err_eof),
                    group_alive(group)
                )));
            }
            if start.elapsed() >= timeout {
                return Err(Error::Preflight(format!(
                    "trusted utility {command_name} exceeded its {} s execution deadline",
                    timeout.as_secs()
                )));
            }
            if sent == input.len() {
                stdin.take();
            }
            if let Some(pipe) = &mut stdin {
                match pipe.write(&input[sent..input.len().min(sent + 64 * 1024)]) {
                    Ok(0) => return Err(Error::Policy("utility stdin closed".into())),
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if !out_eof {
                match stdout.read(&mut buffer) {
                    Ok(0) => out_eof = true,
                    Ok(n) => {
                        seen += n;
                        if seen > max {
                            return Err(Error::Policy("utility stdout exceeds byte limit".into()));
                        }
                        let began = Instant::now();
                        consume(&buffer[..n])?;
                        if exited_at.is_some() {
                            post_exit_work += began.elapsed();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if !err_eof {
                match stderr.read(&mut buffer) {
                    Ok(0) => err_eof = true,
                    Ok(n) => {
                        let room = (64 * 1024usize).saturating_sub(err.len());
                        err.extend_from_slice(&buffer[..n.min(room)]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if status.is_none()
                && let Some(s) = guard.child.try_wait()?
            {
                status = Some(s);
                guard.reaped = true;
                exited_at = Some(Instant::now());
            }
            if out_eof
                && err_eof
                && let Some(status) = status
                && !group_alive(group)
            {
                return Ok((status, std::mem::take(&mut err)));
            }
            let mut fds = Vec::with_capacity(3);
            if let Some(pipe) = &stdin {
                fds.push(PollFd::new(pipe, PollFlags::OUT));
            }
            if !out_eof {
                fds.push(PollFd::new(&stdout, PollFlags::IN));
            }
            if !err_eof {
                fds.push(PollFd::new(&stderr, PollFlags::IN));
            }
            let mut wait = timeout
                .saturating_sub(start.elapsed())
                .min(Duration::from_secs(1));
            if let Some(at) = exited_at {
                wait = wait.min(
                    Duration::from_secs(2)
                        .saturating_sub(at.elapsed().saturating_sub(post_exit_work)),
                );
            }
            if fds.is_empty() {
                std::thread::sleep(wait.min(reap_backoff));
                reap_backoff = (reap_backoff * 2).min(Duration::from_millis(100));
                continue;
            }
            let wait = rustix::event::Timespec::try_from(wait)
                .map_err(|_| Error::Policy("utility poll deadline overflow".into()))?;
            match poll(&mut fds, Some(&wait)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(std::io::Error::from(e).into()),
            }
        }
    })();
    match outcome {
        Ok(output) => Ok(output),
        Err(error) => {
            stdin.take();
            let cleanup = guard.stop();
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut members = group_alive(group);
            while Instant::now() < deadline && ((pipes_ready && !(out_eof && err_eof)) || members) {
                if pipes_ready {
                    for (pipe, eof) in [
                        (&mut stdout as &mut dyn Read, &mut out_eof),
                        (&mut stderr as &mut dyn Read, &mut err_eof),
                    ] {
                        if !*eof {
                            match pipe.read(&mut buffer) {
                                Ok(0) => *eof = true,
                                Ok(_) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                Err(_) => break,
                            }
                        }
                    }
                }
                members = group_alive(group);
                if (pipes_ready && !(out_eof && err_eof)) || members {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            if cleanup.is_ok() && out_eof && err_eof && !members {
                Err(error)
            } else {
                Err(Error::Quarantined(format!(
                    "trusted utility {command_name} cleanup uncertain after {error}; direct_child_reaped={}, stdout_eof={out_eof}, stderr_eof={err_eof}, process_group_alive={members}; {}",
                    guard.reaped,
                    cleanup.err().map(|e| e.to_string()).unwrap_or_else(|| {
                        "possible escaped descendant; preserve evidence and reconcile".into()
                    })
                )))
            }
        }
    }
}
pub fn run(
    command: Command,
    input: &[u8],
    max: usize,
    timeout: Duration,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut stdout = Vec::new();
    let (status, stderr) = stream(command, input, max, timeout, |chunk| {
        stdout.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok((status, stdout, stderr))
}
