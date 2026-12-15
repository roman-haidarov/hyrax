# Hyrax implementation constraints

The authoritative input is `docs/technical-specification.md` (revision 5, SHA-256 `54cc8432b2426be72051cfcdf6b31a1f5335e1c54c202388fb95f059be7a5af2`). Do not alter it to make implementation appear complete. The product name in that file is Hyrax; that substitution does not change the revision's requirements.

Current scope: 0.1.0 — M1 core runtime and the analysis-only part of M2 (`audit`, `review`, feedback, iteration). Do not implement M3/M4 speculatively, expose successful runtime stubs, weaken profiles, fabricate transcripts, invent model IDs or claim resource gates passed without measurements.

One distributed binary, `hyrax`, Rust edition 2024, pinned toolchain and Cargo.lock. `hyrax-fakecli` and `xtask` are development artifacts. Every crate forbids unsafe code. Invoke trusted subprocesses through argv, never a shell. Never signal a persisted PID/PGID without verified ownership. Never launch a worker before supervisor registration ACK. No remote writes or user-branch modifications.

Keep pure adapter parsing/command construction separate from spawning. Bound every stream, frame, buffer, output artifact and deadline. Redact before durable log publication. Version/help/synthetic parser results never prove isolation. Preserve evidence and fail closed on uncertain cleanup; do not delete quarantine markers as an automatic retry strategy.

Run `cargo xtask test`, `cargo xtask lint`, `cargo xtask schemas`, relevant fault tests and dependency checks for changes. Use exact dev-tool pins. Record failures and unavailable checks honestly. Keep Linux development measurements separate from Darwin acceptance.
