#!/usr/bin/env python3
"""Install, check and self-test the pinned development tools (standard library only).

  devtools.py install [TOOL ...]   install the pins into ~/.cache/hyrax-devtools/bin
  devtools.py doctor [WHAT ...]    show which checks can run here, by trying what they need
  devtools.py selftest             plant defects in a copy of the tree; each must be found
  devtools.py locks [--base REV]   new entries of every Cargo.lock are old enough and consistent
  devtools.py docker [CMD ...]     run a command in the devtools image (default: a shell)

The tools stay outside the project and outside ~/.cargo. HYRAX_DEVTOOLS overrides the
directory. `cargo xtask` looks there first and refuses a version that is not the pin.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get('HYRAX_DEVTOOLS') or Path.home() / '.cache/hyrax-devtools')
BIN = HOME / 'bin'
IMAGE = 'hyrax-devtools:local'
MAX_DOWNLOAD = 64 * 1024 * 1024
LINUX_ONLY = {'gungraun-runner'}
LOCKS = ['Cargo.lock', 'dev/benchmarks/Cargo.lock', 'fuzz/Cargo.lock']
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
COOLDOWN = timedelta(days=7)
# Compiled when named or in the image; `cargo xtask lint`, `test` and `mutants` do not need them.
OPTIONAL = {'cargo-bloat', 'cargo-fuzz', 'cargo-llvm-cov', 'hyperfine', 'samply', 'gungraun-runner'}
SUBCOMMANDS = {'cargo-nextest', 'cargo-llvm-cov', 'cargo-shear', 'cargo-mutants', 'cargo-bloat'}


class ToolError(Exception):
    pass


def pins():
    """The [tools] table of dev-tools.toml. macOS ships Python 3.9, which has no tomllib."""
    text = (ROOT / 'dev-tools.toml').read_text(encoding='utf-8')
    table = text.split('[tools]', 1)[1].split('\n[', 1)[0]
    return dict(re.findall(r'^([a-z-]+) = "([0-9.]+)"$', table, re.M))


def host():
    machine = {'x86_64': 'x86_64', 'amd64': 'x86_64', 'arm64': 'aarch64', 'aarch64': 'aarch64'}
    system = {'Linux': 'linux', 'Darwin': 'macos'}
    return f"{system.get(platform.system(), 'other')}-{machine.get(platform.machine().lower(), 'other')}"


def environment():
    return {**os.environ, 'PATH': f"{BIN}{os.pathsep}{os.environ.get('PATH', '')}"}


def installed_version(tool):
    path = BIN / tool
    if not path.is_file():
        return None
    command = [str(path)] + ([tool[len('cargo-'):]] if tool in SUBCOMMANDS else []) + ['--version']
    try:
        out = subprocess.run(command, capture_output=True, text=True, timeout=30, env=environment())
    except (OSError, subprocess.TimeoutExpired):
        return 'does not run'
    found = re.search(r'\d+\.\d+\.\d+', out.stdout)
    return found.group(0) if out.returncode == 0 and found else 'does not run'


def download(url, expected):
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ToolError(f'{url} exceeds {MAX_DOWNLOAD} bytes')
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise ToolError(f'checksum mismatch for {url}: expected {expected}, got {actual}')
    return data


def member(data, name):
    """The one regular file called `name`; nothing else is unpacked."""
    if data[:2] == b'PK':
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = [n for n in archive.namelist() if n.split('/')[-1] == name]
            if len(names) == 1:
                return archive.read(names[0])
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            files = [m for m in archive.getmembers() if m.isfile() and m.name.split('/')[-1] == name]
            if len(files) == 1:
                return archive.extractfile(files[0]).read()
    raise ToolError(f'the archive does not hold exactly one {name}')


def place(tool, data):
    BIN.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=BIN, prefix=f'.{tool}-', delete=False) as stream:
        stream.write(data)
    os.chmod(stream.name, 0o755)
    os.replace(stream.name, BIN / tool)


def channel():
    return re.search(r'channel = "([^"]+)"', (ROOT / 'rust-toolchain.toml').read_text()).group(1)


def compile_tool(tool, version):
    print(f'{tool} {version}: no prebuilt binary for {host()}, compiling', flush=True)
    with tempfile.TemporaryDirectory(prefix='hyrax-devtools-') as directory:
        # A Cargo home of its own: neither ~/.cargo nor the project is read or written. The
        # publish-age policy does not reach `cargo install`, hence the exact version and --locked.
        env = {**os.environ, 'CARGO_HOME': str(HOME / 'cargo'), 'CARGO_TARGET_DIR': f'{directory}/target'}
        env['RUSTUP_TOOLCHAIN'] = channel()
        done = subprocess.run(['cargo', 'install', tool, '--version', f'={version}', '--locked',
                               '--root', directory], cwd=directory, env=env)
        if done.returncode != 0:
            raise ToolError(f'cargo install {tool} failed')
        place(tool, (Path(directory) / 'bin' / tool).read_bytes())


def install(names):
    wanted = pins()
    unknown = sorted(set(names) - set(wanted))
    if unknown:
        raise ToolError(f'not pinned in dev-tools.toml: {", ".join(unknown)}')
    lock = json.loads((ROOT / 'dev/tools.lock.json').read_text(encoding='utf-8'))
    selected = names or [t for t in wanted if t not in OPTIONAL]
    for tool in selected:
        version = wanted[tool]
        if tool in LINUX_ONLY and not host().startswith('linux'):
            print(f'{tool}: Linux only; use `devtools.py docker`')
            continue
        if installed_version(tool) == version:
            print(f'{tool} {version}: already installed')
            continue
        entry = lock.get(tool, {}).get(host())
        if entry and version in entry['url']:
            place(tool, member(download(entry['url'], entry['sha256']), entry['member']))
        elif entry:
            raise ToolError(f'dev/tools.lock.json does not match the {tool} pin {version}')
        else:
            compile_tool(tool, version)
        actual = installed_version(tool)
        if actual != version:
            raise ToolError(f'{tool}: expected {version}, got {actual}')
        print(f'{tool} {version}: installed')


def works(*command):
    """Whether the command runs here. Being installed proves little: a container can forbid
    perf, and Homebrew's Valgrind does not start on Apple silicon."""
    try:
        return subprocess.run(command, capture_output=True, timeout=60, env=environment(), cwd=ROOT).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def llvm_tools():
    """llvm-cov of the LLVM that rustc has; another major version cannot read the profiles."""
    about = subprocess.run(['rustc', '-vV'], capture_output=True, text=True, cwd=ROOT).stdout
    major = re.search(r'LLVM version: (\d+)', about)
    sysroot = subprocess.run(['rustc', '--print', 'sysroot'], capture_output=True, text=True, cwd=ROOT).stdout.strip()
    triple = re.search(r'host: (\S+)', about)
    if not major or not triple:
        return False
    tool = os.environ.get('LLVM_COV') or f'{sysroot}/lib/rustlib/{triple.group(1)}/bin/llvm-cov'
    try:
        version = subprocess.run([tool, '--version'], capture_output=True, text=True).stdout
    except OSError:
        return False
    return f'LLVM version {major.group(1)}.' in version


def capabilities():
    """What each check needs: (pinned tools, [(name, whether it works)])."""
    linux = platform.system() == 'Linux'
    active = subprocess.run(['rustc', '--version'], capture_output=True, text=True, cwd=ROOT).stdout
    rustc = (f'rustc {channel()}', lambda: f'rustc {channel()} ' in active)
    only_linux = ('Linux (use `devtools.py docker`)', lambda: linux)
    trace = [only_linux, ('strace', lambda: works('strace', '-o', os.devnull, 'true'))]
    sample = [('perf', lambda: works('perf', 'record', '-e', 'cpu-clock:u', '-o', os.devnull, 'true'))]
    return {
        'lint': (['cargo-shear', 'ast-grep', 'jscpd'], [
            rustc, ('clippy', lambda: works('cargo', 'clippy', '--version')),
            ('rustfmt', lambda: works('cargo', 'fmt', '--version')), ('git', lambda: works('git', '--version'))]),
        'test': (['cargo-nextest'], [rustc]),
        'deny': (['cargo-deny'], []),
        'mutants': (['cargo-mutants', 'cargo-nextest'], [rustc]),
        'coverage': (['cargo-llvm-cov', 'cargo-nextest'], [('llvm-tools of the toolchain', llvm_tools)]),
        'fuzz': (['cargo-fuzz'], [rustc, ('a C++ compiler', lambda: works('c++', '--version'))]),
        'instructions': (['gungraun-runner'], [only_linux, ('valgrind', lambda: works('valgrind', '-q', 'true'))]),
        'profile-cpu': ([], sample) if linux else (['samply'], []),
        'profile-system': ([], trace),
        'docker': ([], [('docker', lambda: works('docker', 'version'))]),
    }


def doctor(names):
    """Fails when a named check, or without names one that every change needs, cannot run."""
    wanted, all_capabilities = pins(), capabilities()
    unknown = sorted(set(names) - set(all_capabilities))
    if unknown:
        raise ToolError(f'unknown: {", ".join(unknown)}; there are {", ".join(all_capabilities)}')
    required = names or ['lint', 'test', 'deny', 'mutants']
    failed = False
    print(f'platform {host()}, tools in {BIN}')
    for name, (tools, probes) in all_capabilities.items():
        missing = [label for label, probe in probes if not probe()]
        for tool in tools:
            actual = installed_version(tool)
            if actual != wanted[tool]:
                missing.append(f'{tool} {wanted[tool]} (is {actual or "not installed"})')
        failed |= bool(missing) and name in required
        state = 'needs ' + ', '.join(missing) if missing else 'ok'
        print(f'  {"FAIL" if missing and name in required else "    "} {name:15} {state}')
    return not failed


def packages(text):
    """The entries of a Cargo.lock."""
    def field(block, key):
        found = re.search(rf'^{key} = "([^"]+)"$', block, re.M)
        return found.group(1) if found else None
    entries = []
    for block in text.split('[[package]]')[1:]:
        needs = re.search(r'^dependencies = \[(.*?)\]', block, re.M | re.S)
        entry = {key: field(block, key) for key in ('name', 'version', 'source', 'checksum')}
        entries.append({**entry, 'needs': re.findall(r'"([^"]+)"', needs.group(1)) if needs else []})
    return entries


def closure(entries, name):
    """(name, version) of the package and of everything that it needs."""
    found, todo = set(), [name]
    while todo:
        wanted = todo.pop().split(' ')
        for entry in entries:
            key = (entry['name'], entry['version'])
            if entry['name'] == wanted[0] and wanted[1:2] in ([], [entry['version']]) and key not in found:
                found.add(key)
                todo += entry['needs']
    return found


def registry_problem(entry, now):
    """Why this new entry is not acceptable, or None."""
    name, version = entry['name'], entry['version']
    if entry['source'] != REGISTRY:
        return f'{name} {version} comes from {entry["source"]}'
    lower = name.lower()
    prefix = {1: '1', 2: '2', 3: f'3/{lower[0]}'}.get(len(lower), f'{lower[:2]}/{lower[2:4]}')
    with urllib.request.urlopen(f'https://index.crates.io/{prefix}/{lower}', timeout=60) as response:
        lines = response.read(MAX_DOWNLOAD).decode().splitlines()
    known = next((e for e in map(json.loads, lines) if e['vers'] == version), None)
    if known is None or known['cksum'] != entry['checksum']:
        return f'{name} {version} is not what crates.io has'
    if known['yanked']:
        return f'{name} {version} was yanked'
    if not known.get('pubtime'):
        return f'{name} {version} has no publication time'
    age = now - datetime.strptime(known['pubtime'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    if age < COOLDOWN:
        return f'{name} {version} is {age.days} days old, not {COOLDOWN.days}'
    return None


def locks(base):
    """The policy in .cargo/config.toml works when Cargo resolves versions. A lockfile that was
    written elsewhere passes every `--locked` build, so look at the entries themselves."""
    def git(*arguments):
        done = subprocess.run(['git', *arguments], cwd=ROOT, capture_output=True, text=True)
        if done.returncode != 0:
            raise ToolError(f'git {" ".join(arguments)}: {done.stderr.strip()}')
        return done.stdout
    commit = git('merge-base', base, 'HEAD').strip()
    trusted = set()
    for path in git('ls-tree', '-r', '--name-only', commit).splitlines():
        if path.split('/')[-1] == 'Cargo.lock':
            trusted |= {(e['name'], e['version'], e['checksum']) for e in packages(git('show', f'{commit}:{path}'))}
    current = {path: packages((ROOT / path).read_text(encoding='utf-8')) for path in LOCKS}
    new = {(e['name'], e['version'], e['checksum']): e for entries in current.values() for e in entries if e['source']}
    new = [entry for key, entry in sorted(new.items(), key=str) if key not in trusted]
    now = datetime.now(timezone.utc)
    with ThreadPoolExecutor(8) as pool:
        problems = [p for p in pool.map(lambda entry: registry_problem(entry, now), new) if p]
    shipped = {}
    for entry in current[LOCKS[0]]:
        shipped.setdefault(entry['name'], set()).add(entry['version'])
    for path in LOCKS[1:]:
        for name, version in sorted(closure(current[path], 'hyrax')):
            # A name that Cargo.lock lacks is an optional dependency that the other workspace turned on.
            if version not in shipped.get(name, {version}):
                problems.append(f'{path} builds Hyrax with {name} {version}, Cargo.lock with {shipped[name]}')
    for problem in problems:
        print(f'FAIL {problem}')
    print(f'{len(new)} new lockfile entries since {commit[:12]}, {len(problems)} problems')
    return not problems


def replace(path, old, new):
    text = path.read_text(encoding='utf-8')
    if text.count(old) != 1:
        raise ToolError(f'selftest is stale: {old!r} occurs {text.count(old)} times in {path}')
    path.write_text(text.replace(old, new), encoding='utf-8')


def append(path, text):
    path.write_text(path.read_text(encoding='utf-8') + text, encoding='utf-8')


SRC = 'crates/hyrax/src'
COPIED = """
pub fn planted(values: &[u64]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for pair in values.windows(2) {
        let (low, high) = (pair[0].min(pair[1]), pair[0].max(pair[1]));
        let middle = low + (high - low) / 2;
        if middle % 3 == 0 && high - low > 10 {
            out.push((low, middle));
            out.push((middle, high));
        } else if high > 1_000 {
            out.push((low, high));
        }
    }
    out.sort_unstable();
    out
}
"""
PLANTED = [
    ('broken formatting', 'fn  planted( ) {}', 'rustfmt', None),
    ('a compiler warning', 'fn planted() {}', 'dead_code', 'planted'),
    ('an unbounded queue under another name',
     'pub fn planted() -> bool {\n    use tokio::sync::mpsc::unbounded_channel as queue;\n'
     '    let (tx, _rx) = queue();\n    tx.send(1).is_ok()\n}', 'clippy::disallowed_methods', 'queue()'),
    ('a process under another name',
     'pub fn planted() -> bool {\n    use std::process::Command as Run;\n    Run::new("/bin/sh").spawn().is_ok()\n}',
     'clippy::disallowed_methods', 'Run::new'),
    ('a production-only process',
     '#[cfg(not(feature = "test-support"))]\npub fn planted() -> bool {\n'
     '    use std::process::Command as Run;\n    Run::new("/bin/sh").spawn().is_ok()\n}',
     'clippy::disallowed_methods', 'Run::new'),
    ('a release-only process',
     '#[cfg(not(debug_assertions))]\npub fn planted() -> bool {\n'
     '    use std::process::Command as Run;\n    Run::new("/bin/sh").spawn().is_ok()\n}',
     'clippy::disallowed_methods', 'Run::new'),
    ('a signal under another name',
     'pub fn planted(pid: rustix::process::Pid) -> bool {\n    use rustix::process::kill_process as end;\n'
     '    end(pid, rustix::process::Signal::KILL).is_ok()\n}', 'clippy::disallowed_methods', 'end(pid'),
    ('a new unwrap in production code',
     'pub fn planted(value: Option<u8>) -> u8 {\n    value.unwrap()\n}', 'clippy::unwrap_used', 'value.unwrap()'),
    ('an unwrap that is allowed on the spot',
     '#[allow(clippy::unwrap_used)]\npub fn planted(value: Option<u8>) -> u8 {\n    value.unwrap()\n}',
     'suppressed-lint', '#[allow'),
    ('an imported blocking call in async code',
     'pub async fn planted() -> bool {\n    use std::fs;\n    fs::read("x").is_ok()\n}', 'blocking-in-async', 'fs::read'),
    ('a blocking call in an ordinary closure',
     'pub async fn planted(paths: &[&str]) -> usize {\n    paths.iter().filter(|path| std::fs::read(path).is_ok()).count()\n}',
     'blocking-in-async', 'std::fs::read'),
    ('SQL from a variable',
     'pub fn planted(db: &rusqlite::Connection, sql: &str) -> bool {\n    db.execute(sql, []).is_ok()\n}',
     'sql-is-static', 'db.execute(sql'),
]
SILENT = '#!/bin/sh\ncase " $* " in *--version*|*--list*) exec "{real}" "$@" ;; esac\nexit 0\n'


class Trial:
    """A copy of the tree with its own Git history, in which `cargo xtask` runs."""

    def __init__(self, base):
        self.tree = base / 'tree'
        self.bin = base / 'tools/bin'
        shutil.copytree(BIN, self.bin)
        # Kept between runs, and never the project's own: planted defects must not reach its builds.
        build = Path(os.environ.get('CARGO_TARGET_DIR') or HOME) / 'selftest-target'
        self.build = build
        self.env = {**os.environ, 'HYRAX_DEVTOOLS': str(base / 'tools'), 'CARGO_TARGET_DIR': str(build),
                    'CARGO_PROFILE_DEV_DEBUG': '0'}
        self.failures = 0
        names = subprocess.run(['git', 'ls-files', '-co', '--exclude-standard', '-z'], cwd=ROOT,
                               capture_output=True, check=True).stdout.decode().split('\0')
        for name in filter(None, names):
            if (ROOT / name).is_file():
                (self.tree / name).parent.mkdir(parents=True, exist_ok=True)
                # Not copy2: with the old modification times Cargo would reuse the previous run's build.
                shutil.copy(ROOT / name, self.tree / name)
        self.git('init', '-q')
        self.commit('tree')

    def git(self, *arguments):
        identity = ['-c', 'user.name=selftest', '-c', 'user.email=selftest@example.invalid', '-c', 'commit.gpgsign=false']
        return subprocess.run(['git', *identity, *arguments], cwd=self.tree, check=True, capture_output=True, text=True).stdout

    def commit(self, message):
        self.git('add', '-A')
        self.git('commit', '-qm', message)

    def reset(self):
        self.git('reset', '-q', '--hard')
        self.git('clean', '-fdq', '-e', 'perf')

    def xtask(self, *arguments):
        """(the JSON result, everything that was printed)"""
        done = subprocess.run(['cargo', 'xtask', *arguments, '--base', 'HEAD'], cwd=self.tree, env=self.env,
                              capture_output=True, text=True)
        try:
            result = json.loads(done.stdout)
        except ValueError:
            result = {'status': 'no JSON'}
        code = {'passed': 0, 'failed': 1, 'broken': 2, 'unverified': 3, 'not_applicable': 0}.get(result['status'])
        if done.returncode != code:
            result = {'status': f'{result["status"]}, but exit code {done.returncode}'}
        return result, done.stdout + done.stderr

    def lint(self):
        result, text = self.xtask('lint')
        try:
            report = json.loads((self.build / 'lint/report.json').read_text(encoding='utf-8'))
        except (OSError, ValueError):
            report = {'findings': [], 'new_debt': [], 'raised_baseline': []}
        return result, report, text

    def expect(self, name, passed, text):
        print(f"{'ok  ' if passed else 'FAIL'} {name}", flush=True)
        if not passed:
            self.failures += 1
            print(text[-4000:])

    def found(self, report, rule, file, marker):
        """The planted defect itself: a finding with this rule that fails lint, whose lines hold this text."""
        lines = (self.tree / file).read_text(encoding='utf-8').splitlines()
        def fails(finding):
            fingerprint = ' | '.join(finding[key] for key in ('rule', 'file', 'item', 'code'))
            return finding['kind'] == 'error' or fingerprint in report['new_debt']
        return any(finding['rule'] == rule and finding['file'] == file and fails(finding)
                   and (marker is None or marker in '\n'.join(lines[finding['line'] - 1:finding['last_line']]))
                   for finding in report['findings'])


def lint_trials(trial):
    """Everything at once: a run takes seconds, and each defect has to be found by itself."""
    module = f'{SRC}/retention.rs'
    planted = [(name, code.replace('planted', f'planted_{number}'), rule, marker)
               for number, (name, code, rule, marker) in enumerate(PLANTED)]
    append(trial.tree / module, ''.join(f'\n{code}\n' for _, code, _, _ in planted) + COPIED)
    append(trial.tree / f'{SRC}/roles.rs', COPIED)
    replace(trial.tree / 'crates/hyrax/Cargo.toml', '[dependencies]\n', '[dependencies]\nmemchr = "2"\n')
    subprocess.run(['cargo', 'metadata', '--format-version=1'], cwd=trial.tree, env=trial.env, capture_output=True)
    (trial.tree / SRC / 'orphan.rs').write_text('fn orphan() {}\n')
    result, report, text = trial.lint()
    trial.expect('a tree with defects fails', result['status'] == 'failed', text)
    for number, (name, _, rule, marker) in enumerate(planted):
        marker = marker and marker.replace('planted', f'planted_{number}')
        trial.expect(f'{name} -> {rule}', trial.found(report, rule, module, marker), text)
    trial.expect('copied code -> jscpd', trial.found(report, 'jscpd', module, 'planted('), text)
    messages = ' '.join(finding['message'] for finding in report['findings'] if finding['kind'] == 'error')
    trial.expect('an unused dependency -> cargo-shear', '`memchr`' in messages, text)
    trial.expect('a file that no module includes -> cargo-shear', 'src/orphan.rs' in messages, text)
    trial.reset()


def baseline_trials(trial):
    old = '.expect("static credential prefixes build")'
    replace(trial.tree / SRC / 'snapshot.rs', old, '.unwrap_or_else(|_| std::process::abort())')
    replace(trial.tree / SRC / 'snapshot.rs', '#[cfg(test)]\nmod tests {',
            f'pub fn planted(value: Option<u8>) -> u8 {{\n    value{old}\n}}\n\n#[cfg(test)]\nmod tests {{')
    result, report, text = trial.lint()
    trial.expect('a new finding in exchange for an old one', result['status'] == 'failed'
                 and trial.found(report, 'clippy::expect_used', f'{SRC}/snapshot.rs', 'value.expect'), text)
    raised, text = trial.xtask('baseline', '--accept-increase')
    baseline = trial.tree / 'dev/quality-baseline.json'
    values = json.loads(baseline.read_text(encoding='utf-8'))
    key = next(key for key, value in values.items() if value['size'] >= 10)
    values[key]['size'] += 1
    baseline.write_text(json.dumps(values), encoding='utf-8')
    result, report, text = trial.lint()
    trial.expect('a raised baseline', raised['status'] == 'passed' and result['status'] == 'failed'
                 and any('planted' in entry for entry in report['raised_baseline']), text)
    trial.expect('even an allowance that is one point higher', key in report['raised_baseline'], text)
    baseline.unlink()
    result, text = trial.xtask('lint')
    trial.expect('a missing baseline', result['status'] == 'broken', text)
    trial.reset()


def mutant_trials(trial):
    lib = trial.tree / SRC / 'lib.rs'
    (trial.tree / SRC / 'planted.rs').write_text('pub fn planted(n: u8) -> bool {\n    n > 3\n}\n')
    result, text = trial.xtask('mutants')
    trial.expect('a new file that no module includes -> mutants',
                 result['status'] == 'failed' and 'planted.rs' in result['error'], text)
    append(lib, 'pub mod planted;\n')
    (trial.tree / '.cargo/mutants.toml').write_text('exclude_re = ["planted"]\n')
    status = trial.git('status', '--porcelain')
    result, text = trial.xtask('mutants')
    trial.expect('an untracked module without a test, even if excluded -> mutants', result['status'] == 'failed'
                 and 'planted.rs:2' in result['error'] and 'survived' in result['error'], text)
    trial.expect('the index of the user is left alone', trial.git('status', '--porcelain') == status, status)
    # Otherwise the next `cargo test` would run the last mutant.
    trial.expect('mutants are built apart', (trial.build / 'mutants-build/debug').is_dir(), text)

    real = trial.bin / 'cargo-mutants'
    kept = real.with_name('real-cargo-mutants')
    real.rename(kept)
    real.write_text(SILENT.format(real=kept))
    real.chmod(0o755)
    result, text = trial.xtask('mutants')
    trial.expect('cargo-mutants that reports nothing', result['status'] == 'broken', text)
    kept.replace(real)
    trial.reset()

    append(lib, '// A comment.\n')
    result, text = trial.xtask('mutants')
    trial.expect('a change without mutants is not a pass', result['status'] == 'not_applicable', text)
    trial.reset()


def lock_trial(trial):
    lock = trial.tree / LOCKS[1]
    replace(lock, 'name = "gungraun"\nversion = "0.20.1"', 'name = "gungraun"\nversion = "0.20.0"')
    done = subprocess.run([sys.executable, '-B', 'scripts/devtools.py', 'locks', '--base', 'HEAD'], cwd=trial.tree,
                          capture_output=True, text=True)
    trial.expect('a lockfile entry that crates.io does not have', done.returncode == 1
                 and 'gungraun 0.20.0 is not what crates.io has' in done.stdout, done.stdout + done.stderr)
    trial.reset()


def selftest():
    """An analyzer that stopped finding things looks exactly like clean code, so prove that every
    one still reports its own defect, that a check that breaks says so, and that the unchanged
    tree passes."""
    base = Path(tempfile.mkdtemp(prefix='hyrax-selftest-'))
    try:
        trial = Trial(base)
        done = subprocess.run([sys.executable, '-B', 'tests/ci_runs_checks.py'], cwd=trial.tree,
                              capture_output=True, text=True)
        trial.expect('the choice of the base and the release gate', done.returncode == 0, done.stderr)
        result, _, text = trial.lint()
        trial.expect('the unchanged tree passes', result['status'] == 'passed', text)
        if trial.failures == 0:
            lint_trials(trial)
            baseline_trials(trial)
            mutant_trials(trial)
            lock_trial(trial)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    return trial.failures == 0


def docker(command):
    """Build the image (Docker's cache decides what is left to do) and run `command` in it."""
    subprocess.run(['docker', 'build', '-t', IMAGE, '-f', 'docker/devtools.Dockerfile', '.'], cwd=ROOT, check=True)
    # One cache per checkout: two trees mounted at /src would take each other's builds for fresh.
    cache = f'hyrax-devtools-{hashlib.sha256(str(ROOT).encode()).hexdigest()[:12]}'
    # The .git of a linked worktree only names a directory in the main repository.
    common = subprocess.run(['git', 'rev-parse', '--path-format=absolute', '--git-common-dir'], cwd=ROOT,
                            capture_output=True, text=True).stdout.strip()
    linked = [] if not common or Path(common).is_relative_to(ROOT) else ['-v', f'{common}:{common}:ro']
    terminal = ['-it'] if sys.stdin.isatty() and sys.stdout.isatty() else []
    # PERFMON lets perf open its counters; nothing else is added to Docker's defaults.
    return subprocess.run([
        'docker', 'run', '--rm', *terminal, '--cap-add', 'PERFMON', '--user', f'{os.getuid()}:{os.getgid()}',
        '-v', f'{ROOT}:/src', *linked, '-v', f'{cache}:/cache', IMAGE, *(command or ['bash'])]).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('install').add_argument('tools', nargs='*')
    commands.add_parser('doctor').add_argument('capabilities', nargs='*')
    commands.add_parser('selftest')
    commands.add_parser('locks').add_argument('--base', default='origin/main')
    commands.add_parser('docker').add_argument('argv', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        if args.command == 'install':
            install(args.tools)
        elif args.command == 'docker':
            sys.exit(docker(args.argv))
        else:
            passed = {'doctor': lambda: doctor(args.capabilities), 'locks': lambda: locks(args.base),
                      'selftest': selftest}[args.command]()
            sys.exit(0 if passed else 1)
    except (ToolError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'hyrax-devtools: {error}\n')


if __name__ == '__main__':
    main()
