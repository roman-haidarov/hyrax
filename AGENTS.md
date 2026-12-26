# Hyrax implementation constraints

The authoritative input is `docs/technical-specification.md` (revision 5, SHA-256 `54cc8432b2426be72051cfcdf6b31a1f5335e1c54c202388fb95f059be7a5af2`). Do not alter it to make implementation appear complete. The product name in that file is Hyrax; that substitution does not change the revision's requirements.

Current scope: 0.1.0 — M1 core runtime and the analysis-only part of M2 (`audit`, `review`, feedback, iteration). Do not implement M3/M4 speculatively, expose successful runtime stubs, weaken profiles, fabricate transcripts, invent model IDs or claim resource gates passed without measurements.

One distributed binary, `hyrax`, Rust edition 2024, pinned toolchain and Cargo.lock. `hyrax-fakecli` and `xtask` are development artifacts. Every crate forbids unsafe code. Invoke trusted subprocesses through argv, never a shell. Never signal a persisted PID/PGID without verified ownership. Never launch a worker before supervisor registration ACK. No remote writes or user-branch modifications.

Keep pure adapter parsing/command construction separate from spawning. Bound every stream, frame, buffer, output artifact and deadline. Redact before durable log publication. Version/help/synthetic parser results never prove isolation. Preserve evidence and fail closed on uncertain cleanup; do not delete quarantine markers as an automatic retry strategy.

## Checks

Act on what a tool reports, not on an opinion about the code. Install the pinned tools with `scripts/devtools.py install`; `cargo xtask` refuses other versions. Standard output is one JSON document; its `status` and the exit code say what happened:

| Exit code | `status` | Meaning |
| --- | --- | --- |
| 0 | `passed` | The check ran and found nothing |
| 0 | `not_applicable` | It ran, and nothing in the change is its business; `result` says why |
| 1 | `failed` | It found a problem in the change |
| 2 | `broken` | The check itself broke; its result means nothing |
| 3 | `unverified` | It could not run here, or could not decide. An unfinished check, never a passed one: say so |

| When | Run |
| --- | --- |
| After every edit | `cargo xtask quick` (lint and unit tests, seconds) |
| Before a commit | `cargo xtask test`, `cargo xtask schemas`, `cargo xtask mutants`, then refresh `SOURCE-MANIFEST.sha256` (`scripts/package.py --output` writes it) |
| Processes, cancellation, recovery, cleanup | `cargo xtask fault-test`, `cargo xtask coverage` |
| Dependencies, any `Cargo.lock` | `cargo xtask deny` |
| Parsers, globs, redaction, `hyrax.toml` | `cargo xtask fuzz <target>`; put the input of a failure into `fuzz/seeds/<target>` |
| A change made for speed | the measurement below, before and after |
| Tools, rules or their configuration | `scripts/devtools.py selftest` |

`--base` names the revision that the work started from, `origin/main` by default. Old findings are listed one by one in `dev/quality-baseline.json`; `lint` fails on every other finding, on a switched-off lint, and on an entry that the base does not have. Clippy looks at the release build and at the build for tests. Never raise that file, delete a test, accept a changed snapshot or loosen a limit to make a check pass. When `lint` says that old findings are gone, run `cargo xtask baseline`. Do not refactor only to shorten the list. Every finding, with its rule and lines, is in `target/lint/report.json`; those of kind `advice` never fail.

A surviving mutant means that no test notices the change. Add the test, or rewrite the code so that the mutant makes a difference. `--all-tests` gives survivors of the unit tests to the integration tests too. A test that hangs is a failed test after two minutes (`.config/nextest.toml`).

CI compares with the last revision of main that passed it, so a red commit stays red until it is fixed, whatever is pushed on top. It skips a job when nothing that the job reads has changed since then. What cannot be fixed, such as a mutant that changes nothing or a slowdown that is worth it, only the owner accepts: start the CI workflow by hand with that revision as `base`. Report it and stop there; do not start it yourself. A release waits for CI of exactly its commit.

## Speed

Profile first and change the largest measured cost. `cargo xtask profile --kind cpu` and `--kind system` run a complete audit with the fake CLIs. Keep a change only if the metric of its kind improved and all tests pass:

- computation: `cargo xtask instructions` (instructions, allocated bytes and allocations against the base, Linux). The benchmarks of the base judge both revisions; add a missing one to `dev/benchmarks` first, in a commit of its own
- files and processes: system call counts from `profile --kind system`, then wall time
- user-visible time: hyperfine on the Mac, same machine, before and after

Valgrind, perf and strace need Linux: `scripts/devtools.py docker cargo xtask instructions`. Do not compare timings from Docker or CI with the Mac, and keep Linux measurements separate from Darwin acceptance. `scripts/devtools.py doctor` says what works here.
