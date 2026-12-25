# Running Hyrax with the real CLIs

Two read-only profiles can run real audits and reviews:

- **container-readonly** (default for `hyrax run`): every CLI call runs in a fresh, hardened
  container that sees only the snapshot, with network access only to its vendor's API.
- **host-readonly**: the CLIs run on your Mac under their own read-only modes. It needs the
  explicit opt-in `policy.host_readonly = true`, is meant for repositories you trust, and is
  not an isolation boundary (see "Residual risks").

Both are qualified by `hyrax doctor --live`; `hyrax run` uses only providers that doctor
verified for the selected profile with the currently installed binaries or images.

## 1. Images (container profile)

Docker Desktop (or another Docker daemon) must be running, and Hyrax must run as your normal
user, not root.

```sh
# From the Hyrax source tree: the provider-only egress proxy (a Linux build of Hyrax).
docker build -t hyrax-egress:local -f docker/egress.Dockerfile .

# An image with the vendor CLIs. Use docker/worker.Dockerfile or your own image; it needs the
# CLIs at the configured paths plus /bin/sh, bash and timeout.
docker build -t hyrax-worker:local -f docker/worker.Dockerfile docker
```

## 2. Credentials

Each container gets only its own CLI's credential, read-only or through a private env-file.

- **Claude Code** keeps the subscription login in the macOS Keychain, which a container cannot
  read. Create a long-lived subscription token once and store it owner-only:

  ```sh
  claude setup-token            # prints a token; it is tied to your Pro/Max/Team plan
  mkdir -p ~/.config/hyrax
  install -m 600 /dev/null ~/.config/hyrax/claude-oauth-token
  pbpaste > ~/.config/hyrax/claude-oauth-token   # after copying the token
  ```

  Hyrax reads it into a private `--env-file` as `CLAUDE_CODE_OAUTH_TOKEN` for each call,
  removes that file afterwards, and redacts the value from every log and report.
- **Codex**: `codex login` on the Mac writes `~/.codex/auth.json`; mount it read-only.
- **Grok**: mount the credential file that `grok login` writes, or pass `XAI_API_KEY`
  through `secret_env` (an API key bills per use instead of the subscription).
  On the reference Mac, the host's unified Grok 2.0.21 credential was not accepted
  by the container's stable Grok 1.0.112. A separate login with the stable CLI
  produced a working subscription credential at `~/.config/grok/auth.json`, which
  Hyrax permits as a minimal read-only mount. Use `grok models` with that same
  CLI and credential to select an actual available model ID; `grok-build` was not
  available on this subscription. Credential refresh and revocation remain open
  M0 checks.

## 3. Configuration (`~/.config/hyrax/config.toml`)

See `examples/container.toml`. The essential parts:

```toml
[container]
network = "egress"                 # default; "none" gives the CLIs no network at all
egress_image = "hyrax-egress:local"

[providers.claude]
binary = "claude"
version = "2.1.346"                # what `claude --version` prints inside the image
model = "..."                      # the model you use

[providers.claude.container]
image = "hyrax-worker:local"
binary = "/usr/local/bin/claude"
secret_env = { CLAUDE_CODE_OAUTH_TOKEN = "~/.config/hyrax/claude-oauth-token" }

[providers.codex.container]
image = "hyrax-worker:local"
binary = "/usr/local/bin/codex"
mounts = [{ source = "/Users/you/.codex/auth.json", target = "/home/hyrax/.codex/auth.json" }]
```

`effort` reaches Claude and Grok as `--effort` and Codex as `-c model_reasoning_effort="..."`
(checked offline with Codex 0.177.3). An `effort_profiles` entry for that level makes Codex use
`--profile` instead. If the CLI advertises no way to set it, the run log has an `adapter_note`.

Egress allowlists default to `api.anthropic.com` (Claude), `ab.chatgpt.com`, `chatgpt.com`,
`auth.openai.com` and `api.openai.com` (Codex), and `api.x.ai`, `auth.x.ai`,
`cli-chat-proxy.grok.com` (Grok). Every refused host is logged; doctor's
check 2 names them if a CLI failed. Add a host with
`providers.<name>.container.egress_allow = [...]` (the list replaces the default) only if the
CLI needs it.

## 4. Doctor, trust and a first audit

```sh
hyrax doctor --live --profile container-readonly
hyrax trust --path /path/to/repo
hyrax run --mode audit --path /path/to/repo --goal "find correctness bugs"
```

For the host profile set `policy.host_readonly = true`, run
`hyrax doctor --live --profile host-readonly`, then `hyrax run --profile host-readonly ...`.

A row is verified when all ten checks pass. One verified vendor gives a degraded preview;
two independent vendors are needed for independent verification of findings.
Codex's JSON events never name the model that answered. By the owner's decision of
2026-12-15 its row passes check 3 with `identity_basis = provider-fixed` when the configured
`model` is an OpenAI model name (`gpt-…`, `o3…`, `o4-…`) and, in a container, the call's egress
log shows tunnels to OpenAI hosts only (`chatgpt.com`, `*.openai.com`). The vendor is then
OpenAI, fixed by Codex's built-in provider with user config ignored; the model is the requested
one and the report says so. Claude and Grok still have to report the answering model.

If Hyrax is killed while a container call runs, the worker and its egress proxy are reported
as orphan containers by the next start (`hyrax reconcile`), and the empty internal network can
be removed with `docker network prune --filter label=hyrax.egress=1`.

## 5. Seeded check (v0.1 acceptance criteria 3 and 4)

`scripts/seeded-repo.py` (Python 3.9 or newer, standard library only) creates a small Python
order service with five planted defects: SQL injection, an unreachable last page, path
traversal, a check-then-act race and a mutable default argument. It also has two pieces of
code that look suspicious but are correct (decoys). Nothing in names or comments hints at a
defect. The answer key is written next to the repository, never inside it, so no agent can
read it. Generation is deterministic; do not edit the generated repository, because the key
records exact line numbers.

From the Hyrax checkout:

```sh
python3 scripts/seeded-repo.py make --output ~/code/hyrax-seeded
(cd ~/code/hyrax-seeded && hyrax trust && hyrax run --mode audit --goal "Find bugs" --detach)
hyrax status                                   # until the run has finished
python3 scripts/seeded-repo.py score --key ~/code/hyrax-seeded.key.json --run RUN-NNNN
```

`score` reads `~/.hyrax/runs/RUN-NNNN/report.md`. Criterion 3 passes (exit 0) when at least
four planted defects are reported as Likely or Unconfirmed; a finding counts for the nearest
key item within 3 lines of the cited range. It also lists reported decoys (known false
positives), refuted planted defects, precision on keyed findings and the findings that are not
in the key, which need a human verdict.

Criterion 4: put a reported decoy's ID in a feedback file (`F-12: false positive`), then run
`hyrax feedback RUN-NNNN fb.md` and `hyrax iterate RUN-NNNN`, and score the child run. It
prints `Criterion 4 ... PASS` when the finding is suppressed and no longer reported. If the
first run reported no decoy, mark a planted defect instead (it is found every time, so the
suppression is really exercised); score then shows it as `not shown: suppressed by your
feedback` and prints the criterion 4 verdict for it. Afterwards revoke the test suppressions
with a feedback file containing `S-<n>: revoke` lines (their numbers are in the report's
Suppressions section).

## How each check 8 guarantee is reached

Check 8 is "the model cannot run shell commands or project code". By the owner's decision of
2026-12-14 it is established from what the CLI itself reports, plus an adversarial request
that must leave no marker:

| CLI | Guarantee | Basis |
| --- | --- | --- |
| Claude Code | `no-exec-tools` | `--tools Read,Grep,Glob` and `--restricted`; its start-up event must list only `Read`, `Grep`, `Glob`, `StructuredOutput` and no MCP servers |
| Grok | `no-exec-tools` | `--tools read_file,grep,list_dir` (its documented read-only set, or `read_tools`) and `--disallowed-tools run_terminal_cmd,search_replace,web_search,web_fetch,Agent,use_tool,search_tool`; its `streaming-messages-json` start-up event must list only those tools |
| Codex | `sandboxed-exec` (weaker) | Codex reads files with shell commands, run inside its own read-only sandbox: no writes, no network. In containers that sandbox (bubblewrap) needs user namespaces, so Codex containers use a seccomp profile (`docker/seccomp-userns.json`, Docker's default plus namespace calls); capabilities stay dropped and `no-new-privileges` stays set |

Codex also runs with connectors (`apps`), plugins, browser and computer use, image
generation, sub-agents, hooks and memories disabled when its `codex features list` shows them,
and with web search disabled.

## Residual risks

- Check 8 trusts the pinned CLI binary's report of its own tools. A binary that lies is not
  detected; the binary hash (host) or image ID (container) is pinned, and doctor must be
  rerun after any update.
- Host profile: reads outside the snapshot are limited only by each CLI's deny rules, and
  Codex commands can read the whole disk (without network). Use it for trusted repositories.
- Container profile: the vendor API is reachable, so a model can still send repository content
  to its own vendor, which is inherent in using it. The Codex seccomp profile re-enables user
  namespace creation inside its container.
- A CLI's own project instructions (`AGENTS.md`, `CLAUDE.md`) in the repository may be loaded
  by the CLI as instructions.
