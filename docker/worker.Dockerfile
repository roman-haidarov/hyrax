# Worker image with the vendor CLIs for the container-readonly profile.
#
#   docker build -t hyrax-worker:local -f docker/worker.Dockerfile docker
#
# Any image works if it has the CLIs at the paths named by
# `[providers.<name>.container] binary`, plus /bin/sh, bash and timeout (used by doctor's
# boundary probe). Pin the same versions in `[providers.<name>] version`; doctor's check 1
# compares them with what runs inside the image.
#
# Claude Code and Codex come from npm at exact versions; both packages ship native Linux
# binaries, so Node.js is needed only to install them. Grok comes from xAI's installer,
# which installs the current release (set INSTALL_GROK=0 to leave it out).

FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl bash coreutils nodejs npm \
 && rm -rf /var/lib/apt/lists/*

ARG CLAUDE_VERSION=2.1.346
ARG CODEX_VERSION=0.177.3
RUN npm install -g --no-audit --no-fund \
      "@anthropic-ai/claude-code@${CLAUDE_VERSION}" "@openai/codex@${CODEX_VERSION}" \
 && claude_bin="$(readlink -f "$(npm root -g)/@anthropic-ai/claude-code/bin/claude.exe")" \
 && test -x "$claude_bin" \
 && ln -sf "$claude_bin" /usr/local/bin/claude \
 && codex_bin="$(find "$(npm root -g)/@openai" -path '*codex-linux-*/vendor/*/bin/codex' -type f | head -n 1)" \
 && test -x "$codex_bin" \
 && ln -sf "$codex_bin" /usr/local/bin/codex \
 && /usr/local/bin/claude --version && /usr/local/bin/codex --version

# xAI's installer installs its current release. The reference Mac was verified with Grok
# stable 1.0.112 and a login made with that same CLI (~/.config/grok/auth.json); a unified 2.x
# credential was not accepted by it. Pin the command that installs the Grok you log in with,
# and set [providers.grok] version to what `grok --version` prints in this image.
ARG INSTALL_GROK=1
ARG GROK_INSTALL="curl -fsSL https://x.ai/cli/install.sh | bash"
RUN if [ "$INSTALL_GROK" = 1 ]; then \
      sh -c "$GROK_INSTALL" \
      && grok_bin="$(PATH="/root/.local/bin:/root/.grok/bin:$PATH" command -v grok)" \
      && install -m 0755 "$(readlink -f "$grok_bin")" /usr/local/bin/grok \
      && /usr/local/bin/grok --version; \
    fi

# Hyrax runs each worker with its own uid, a read-only root and a private tmpfs home.
WORKDIR /work
