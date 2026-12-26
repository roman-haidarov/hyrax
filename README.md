<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hyrax-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hyrax-logo.svg">
    <img src="docs/assets/hyrax-logo.svg" width="560" alt="Hyrax — read-only audit &amp; review. too cool to write.">
  </picture>
</p>

# Hyrax

Rust CLI for read-only `audit` and `review` with Claude Code, Codex, and Grok. Version 0.1.4.

## Install

macOS and Linux, arm64 and x86_64:

```bash
curl -fsSL https://github.com/roman-haidarov/hyrax/releases/download/v0.1.4/install.sh | sh
```

This verifies the SHA-256 checksum and installs `~/.local/bin/hyrax`.

## Build

The toolchain pin is in `rust-toolchain.toml`.

```bash
cargo build --locked --release --bin hyrax
./target/release/hyrax version
```

## Use

Copy [examples/config.toml](examples/config.toml) and set the installed CLIs. Live container runs need [examples/container.toml](examples/container.toml) and [docs/container-setup.md](docs/container-setup.md).

```bash
hyrax doctor
hyrax doctor --live --profile container-readonly
hyrax run --mode audit --goal "find errors"
hyrax run --mode review --base main --head HEAD
hyrax status RUN-0001
hyrax logs RUN-0001 --follow
hyrax cancel RUN-0001
hyrax resume RUN-0001 --extend-budget 5m
hyrax feedback RUN-0001 feedback.md
hyrax iterate RUN-0001
hyrax clean RUN-0001
```

`hyrax doctor` does not call a model. `hyrax doctor --live` does, and spends quota. A profile must pass it before `run`. `develop`, `fix`, and `accept` are not implemented and return code 2.

Feedback suppresses one finding only as `F-12: false positive`, `F-12: fp`, or `F-12: ложное срабатывание`. Revoke with `S-3: revoke`.

Exit codes: 0 finished, 1 partial or error, 2 usage or configuration, 3 preflight or quarantine, 4 cancelled, 5 owner lock held.

## Checks

```bash
scripts/devtools.py install     # pinned tools, into ~/.cache/hyrax-devtools
cargo xtask quick               # after every edit: lint and unit tests
cargo xtask test
cargo xtask schemas
cargo xtask mutants             # do the tests notice changes to the changed lines?
cargo xtask fault-test
cargo xtask deny
cargo xtask fuzz
```

On a Mac, `scripts/devtools.py docker cargo xtask instructions` runs the Linux-only tools in a container. [AGENTS.md](AGENTS.md) says which check belongs to which change and what the exit codes mean. Pinned versions are in [dev-tools.toml](dev-tools.toml). Fixture runs are synthetic and do not use subscriptions.

Source archive:

```bash
python3 -B scripts/package.py --output ../hyrax-source.zip
python3 -B scripts/package.py --verify ../hyrax-source.zip
```

Specification: [docs/technical-specification.md](docs/technical-specification.md).
