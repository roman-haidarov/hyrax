#![forbid(unsafe_code)]
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

fn value(args: &[String], key: &str, default: &str) -> String {
    args.windows(2)
        .find(|a| a[0] == key)
        .map(|a| a[1].clone())
        .unwrap_or_else(|| default.into())
}
fn number(args: &[String], key: &str, default: usize) -> usize {
    value(args, key, &default.to_string())
        .parse()
        .unwrap_or(default)
}
mod dialect;

fn main() -> ExitCode {
    let argv0 = std::env::args().next().unwrap_or_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(d) = dialect::detect(&argv0, &args) {
        return dialect::main(d, args);
    }
    if args.iter().any(|a| a == "--version") {
        println!("hyrax-fakecli 0.0.0-fake");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--help") {
        println!(
            "SYNTHETIC ONLY. --provider claude|codex|grok --scenario ok|hang|rate-limit|auth|malformed|no-output|secret|large --delay-ms N --chunk-size N --bytes N --line-bytes N --exit-code N. Candidate vendor flags are accepted as inert data."
        );
        return ExitCode::SUCCESS;
    }
    if let Some(marker) = args.windows(2).find(|a| a[0] == "--marker")
        && std::fs::write(&marker[1], std::process::id().to_string()).is_err()
    {
        return 2.into();
    }
    std::thread::sleep(Duration::from_millis(
        number(&args, "--delay-ms", 0).min(60_000) as u64,
    ));
    let result = match value(&args, "--scenario", "ok").as_str() {
        "hang" => loop {
            std::thread::park_timeout(Duration::from_secs(60));
        },
        "rate-limit" => {
            eprintln!("synthetic rate limit: retry-after 300");
            return 75.into();
        }
        "auth" => {
            eprintln!("synthetic authentication failed");
            return 77.into();
        }
        "malformed" => io::stdout().write_all(b"{broken JSON\n"),
        "no-output" => Ok(()),
        "secret" => {
            let mut stdout = io::stdout().lock();
            b"prefix HYRAX_SECRET_CANARY suffix"
                .chunks(number(&args, "--chunk-size", 1).clamp(1, 64 * 1024))
                .try_for_each(|chunk| stdout.write_all(chunk).and_then(|_| stdout.flush()))
        }
        "large" => {
            let bytes = number(&args, "--bytes", 100 * 1024 * 1024).min(512 * 1024 * 1024);
            let line = number(&args, "--line-bytes", 1024 * 1024).clamp(1, 8 * 1024 * 1024);
            let chunk = number(&args, "--chunk-size", 64 * 1024).clamp(1, 64 * 1024);
            let mut data = vec![b'x'; chunk];
            let mut out = io::stdout().lock();
            let mut err = io::stderr().lock();
            let mut written = 0;
            let mut result = Ok(());
            while written < bytes {
                let n = chunk.min(bytes - written);
                data[..n].fill(b'x');
                if (written + n) / line != written / line {
                    data[n - 1] = b'\n';
                }
                let target: &mut dyn Write = if (written / chunk).is_multiple_of(2) {
                    &mut out
                } else {
                    &mut err
                };
                result = target.write_all(&data[..n]);
                if result.is_err() {
                    break;
                }
                written += n;
            }
            result
        }
        _ => {
            let provider = value(&args, "--provider", "codex");
            let fixture = match provider.as_str() {
                "claude" => {
                    include_bytes!("../../../tests/fixtures/claude.synthetic.jsonl").as_slice()
                }
                "grok" => include_bytes!("../../../tests/fixtures/grok.synthetic.jsonl").as_slice(),
                _ => include_bytes!("../../../tests/fixtures/codex.synthetic.jsonl").as_slice(),
            };
            let mut stdout = io::stdout().lock();
            fixture
                .chunks(number(&args, "--chunk-size", fixture.len()).clamp(1, 64 * 1024))
                .try_for_each(|chunk| stdout.write_all(chunk).and_then(|_| stdout.flush()))
        }
    };
    if result.is_err() {
        return 1.into();
    }
    (number(&args, "--exit-code", 0).min(255) as u8).into()
}
