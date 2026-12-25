#!/bin/sh
set -eu

REPO="${HYRAX_REPO:-__HYRAX_REPO__}"
RELEASE_VERSION="__HYRAX_RELEASE_VERSION__"
case "$RELEASE_VERSION" in
    __*) RELEASE_VERSION="" ;;
esac
VERSION="${HYRAX_VERSION:-$RELEASE_VERSION}"
INSTALL_DIR="${HYRAX_INSTALL_DIR:-$HOME/.local/bin}"
BIN="$INSTALL_DIR/hyrax"

say() { printf 'hyrax-install: %s\n' "$*"; }
die() { printf 'hyrax-install: error: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<EOF
Install, update or remove the hyrax CLI.

  curl -fsSL https://github.com/$REPO/releases/download/v0.1.1/install.sh | sh
  curl -fsSL https://github.com/$REPO/releases/download/v0.1.1/install.sh | sh -s -- --uninstall
  curl -fsSL https://github.com/$REPO/releases/download/v0.1.1/install.sh | sh -s -- --purge

Options:
  --uninstall   remove the binary, retain Hyrax data and configuration
  --purge       remove binary, records and configuration through Hyrax's owner lock;
                retain ~/.hyrax/owner.lock as the permanent serialization anchor
  -h, --help    show this help

Environment:
  HYRAX_VERSION      version, e.g. v0.1.1 (default: the version baked into this installer)
  HYRAX_INSTALL_DIR  install directory (default: ~/.local/bin)
  HYRAX_NO_PROGRESS  hide the curl progress bar
EOF
}

uninstall() {
    if [ -e "$BIN" ] || [ -L "$BIN" ]; then
        [ ! -d "$BIN" ] || die "binary path is a directory: $BIN"
        rm -f "$BIN"
        say "removed $BIN"
    else
        say "no hyrax binary at $BIN"
    fi
}

purge() {
    [ -f "$BIN" ] && [ -x "$BIN" ] && [ ! -L "$BIN" ] ||
        die "purge requires the installed regular hyrax binary; reinstall it first to verify ownership and unfinished resources"
    "$BIN" __purge --binary "$BIN"
}

target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$os" in
        Darwin) os=apple-darwin ;;
        Linux) os=unknown-linux-gnu ;;
        *) die "unsupported OS: $os" ;;
    esac
    case "$arch" in
        arm64 | aarch64) arch=aarch64 ;;
        x86_64 | amd64) arch=x86_64 ;;
        *) die "unsupported architecture: $arch" ;;
    esac
    if [ "$os" = apple-darwin ] && [ "$arch" = x86_64 ] &&
        [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
        arch=aarch64
    fi
    printf '%s-%s' "$arch" "$os"
}

select_hasher() {
    if command -v shasum >/dev/null 2>&1; then
        hash_backend=shasum
    elif command -v sha256sum >/dev/null 2>&1; then
        hash_backend=sha256sum
    else
        die "neither shasum nor sha256sum is available to verify the download"
    fi
}

sha256() {
    case "$hash_backend" in
        shasum) shasum -a 256 "$1" ;;
        sha256sum) sha256sum "$1" ;;
    esac
}

CHECK_LEADER='installer=$1 candidate=$2 out=$3 status=$4 go=$5
pause() { sleep 0.1 2>/dev/null || sleep 1; }
while [ ! -e "$go" ]; do kill -0 "$installer" 2>/dev/null || exit 0; pause; done
( (ulimit -f 9 || exit 125; exec "$candidate" version) >"$out" 2>/dev/null </dev/null
  echo "$?" >"$status.part" && mv -f "$status.part" "$status" ) &
while [ ! -e "$status" ]; do kill -0 "$installer" 2>/dev/null || kill -s KILL 0; pause; done
while kill -0 "$installer" 2>/dev/null; do sleep 1; done
kill -s KILL 0'

pgid_of() {
    if [ -r "/proc/$1/stat" ]; then
        stat_line=$(cat "/proc/$1/stat" 2>/dev/null) || return 1
        stat_line=${stat_line##*) }
        set -- $stat_line
        [ -n "${3:-}" ] || return 1
        printf '%s' "$3"
    elif command -v ps >/dev/null 2>&1; then
        group_id=$(ps -o pgid= -p "$1" 2>/dev/null) || return 1
        set -- $group_id
        [ -n "${1:-}" ] || return 1
        printf '%s' "$1"
    else
        return 1
    fi
}

leads_own_group() {
    tries=0
    while [ "$tries" -lt 20 ]; do
        leader_group=$(pgid_of "$1") || return 1
        [ "$leader_group" != "$1" ] || return 0
        sleep 0.1 2>/dev/null || sleep 1
        tries=$((tries + 1))
    done
    return 1
}

start_check() {
    for method in setsid perl jobs; do
        case "$method" in
            setsid)
                command -v setsid >/dev/null 2>&1 || continue
                setsid /bin/sh -c "$CHECK_LEADER" hyrax-check "$$" "$staged" "$tmp/version" \
                    "$tmp/status" "$tmp/go" </dev/null >/dev/null 2>&1 &
                ;;
            perl)
                command -v perl >/dev/null 2>&1 || continue
                perl -e 'setpgrp(0, 0) or die "setpgrp: $!\n"; exec @ARGV or die "exec: $!\n"' \
                    /bin/sh -c "$CHECK_LEADER" hyrax-check "$$" "$staged" "$tmp/version" \
                    "$tmp/status" "$tmp/go" </dev/null >/dev/null 2>&1 &
                ;;
            jobs)
                (set -m) 2>/dev/null || continue
                set -m 2>/dev/null
                /bin/sh -c "$CHECK_LEADER" hyrax-check "$$" "$staged" "$tmp/version" \
                    "$tmp/status" "$tmp/go" </dev/null >/dev/null 2>&1 &
                ;;
        esac
        check_pid=$!
        [ "$method" != jobs ] || set +m
        if leads_own_group "$check_pid"; then
            check_group=$check_pid
            return 0
        fi
        kill -s KILL "$check_pid" 2>/dev/null || :
        wait "$check_pid" 2>/dev/null || :
        check_pid=""
    done
    die "cannot run the candidate in its own process group (needs setsid, perl or a shell with job control, and /proc or ps); existing installation retained"
}

stop_check() {
    if [ -n "$check_group" ]; then
        kill -s KILL -- "-$check_group" 2>/dev/null || :
    elif [ -n "$check_pid" ]; then
        kill -s KILL "$check_pid" 2>/dev/null || :
    fi
    [ -z "$check_pid" ] || wait "$check_pid" 2>/dev/null || :
    check_pid=""
    check_group=""
}

install_hyrax() {
    [ -n "$VERSION" ] ||
        die "no version: download install.sh from a release (releases/download/v0.1.1/install.sh) or set HYRAX_VERSION=v0.1.1"
    case "$VERSION" in
        latest | v[0-9]*) ;;
        *) die "HYRAX_VERSION must be a version such as v0.1.1" ;;
    esac
    case "$REPO" in */*) ;; *) die "release repository is not set; use HYRAX_REPO=owner/repo" ;; esac
    command -v curl >/dev/null 2>&1 || die "curl is required"
    command -v tar >/dev/null 2>&1 || die "tar is required"
    command -v sleep >/dev/null 2>&1 || die "sleep is required"
    command -v wc >/dev/null 2>&1 || die "wc is required"
    command -v mv >/dev/null 2>&1 || die "mv is required"
    select_hasher
    triple=$(target)
    if [ "$(uname -s)" = Darwin ] || command -v xz >/dev/null 2>&1; then
        asset="hyrax-$triple.tar.xz"; unpack=J
    else
        asset="hyrax-$triple.tar.gz"; unpack=z
    fi
    if [ "$VERSION" = latest ]; then
        base="https://github.com/$REPO/releases/latest/download"
    else
        base="https://github.com/$REPO/releases/download/$VERSION"
    fi
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/hyrax-install.XXXXXX")
    staged=""
    check_pid=""
    check_group=""
    cleanup() {
        stop_check
        [ -z "$staged" ] || rm -f "$staged"
        rm -rf "$tmp"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    say "downloading $asset ($VERSION)"
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 \
        --max-filesize 4096 -o "$tmp/sum" "$base/$asset.sha256" || die "checksum download failed"
    if [ -t 2 ] && [ -z "${HYRAX_NO_PROGRESS:-}" ]; then
        curl -fL --progress-bar --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 \
            --max-filesize 67108864 -o "$tmp/asset" "$base/$asset" || die "download failed"
    else
        curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 \
            --max-filesize 67108864 -o "$tmp/asset" "$base/$asset" || die "download failed"
    fi
    expected=$(cat "$tmp/sum"); expected=${expected%% *}
    actual=$(sha256 "$tmp/asset") || die "SHA-256 command failed"
    actual=${actual%% *}
    [ "${#expected}" = 64 ] || die "invalid checksum metadata"
    case "$expected" in *[!0-9a-fA-F]*) die "invalid checksum metadata" ;; esac
    [ "$expected" = "$actual" ] || die "checksum mismatch for $asset"
    mkdir "$tmp/unpack"
    tar -x${unpack}f "$tmp/asset" -C "$tmp/unpack" hyrax || die "cannot unpack $asset"
    [ -f "$tmp/unpack/hyrax" ] && [ ! -L "$tmp/unpack/hyrax" ] || die "archive does not contain a regular hyrax binary"
    mkdir -p "$INSTALL_DIR"
    [ ! -L "$BIN" ] || die "refusing to replace a symlink at $BIN"
    if [ -e "$BIN" ] && [ ! -f "$BIN" ]; then die "unsafe binary target: $BIN"; fi
    staged=$(mktemp "$INSTALL_DIR/.hyrax.new.XXXXXX")
    install -m 0755 "$tmp/unpack/hyrax" "$staged" || die "cannot write to $INSTALL_DIR"
    : >"$tmp/version"
    start_check
    : >"$tmp/go"
    waited=0
    while [ ! -e "$tmp/status" ]; do
        if [ "$waited" -ge 100 ]; then
            stop_check
            die "candidate binary did not answer 'version' within 10 s; existing installation retained"
        fi
        sleep 0.1 2>/dev/null || sleep 1
        waited=$((waited + 1))
    done
    stop_check
    set -- $(wc -c <"$tmp/version")
    [ "${1:-0}" -le 4096 ] || die "candidate version output is oversized; existing installation retained"
    check_status=$(cat "$tmp/status")
    [ "$check_status" != 125 ] || die "cannot bound the candidate's output (ulimit -f), or the candidate exited 125; existing installation retained"
    [ "$check_status" = 0 ] || die "candidate binary does not run; existing installation retained"
    version_output=$(cat "$tmp/version")
    case "$version_output" in 'hyrax '*) ;; *) die "candidate is not a hyrax binary; existing installation retained" ;; esac
    installed_version=${version_output#hyrax }; installed_version=${installed_version%% *}
    if [ "$VERSION" != latest ] && [ "$installed_version" != "${VERSION#v}" ]; then
        die "candidate version differs from $VERSION; existing installation retained"
    fi
    mv -f "$staged" "$BIN" || die "cannot activate candidate; existing installation retained"
    staged=""
    say "installed $BIN"
    printf '%s\n' "$version_output"
    case ":$PATH:" in
        *":$INSTALL_DIR:"*) ;;
        *) say "$INSTALL_DIR is not on PATH; add this line to your shell profile:"
           printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR" ;;
    esac
}

[ "$#" -le 1 ] || { usage >&2; exit 2; }
case "${1:-}" in
    "") install_hyrax ;;
    --uninstall) uninstall ;;
    --purge) purge ;;
    -h | --help) usage ;;
    *) usage >&2; exit 2 ;;
esac
