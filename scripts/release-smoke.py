#!/usr/bin/env python3
"""Check an ordinary release build against synthetic CLIs; no real model calls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--hyrax', type=Path, required=True)
parser.add_argument('--fake', type=Path, required=True)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--image', help='fixture image with the fake CLI at /usr/local/bin/{claude,codex,grok}; also checks fail-closed container-readonly admission through real Docker (run as a non-root user in the docker group)')
args = parser.parse_args()
binary = args.hyrax.resolve(strict=True)
fake = args.fake.resolve(strict=True)
fake_version = subprocess.check_output([str(fake), '--version'], text=True, timeout=10)
assert 'hyrax-fakecli' in fake_version, 'this diagnostic accepts only hyrax-fakecli, never a real subscription CLI'
with tempfile.TemporaryDirectory(prefix='hyrax-release-smoke-') as temporary:
    root = Path(temporary)
    root.chmod(0o700)
    home = root / 'home'
    (home / '.config/hyrax').mkdir(parents=True)
    repo = root / 'repo'
    repo.mkdir()
    (root / 'bin').mkdir()
    config = '[limits]\nmin_free_space="1MiB"\n[policy]\nhost_readonly=true\n'
    for name, model in [('claude', 'claude-smoke'), ('codex', 'gpt-smoke'), ('grok', 'grok-smoke')]:
        program = root / 'bin' / name
        shutil.copy2(fake, program)
        config += f'[providers.{name}]\nbinary={json.dumps(str(program))}\nversion="9.9.9-fake"\nmodel="{model}"\n'
        if name == 'grok':
            config += 'read_tools=["read_file","grep"]\n'
    (home / '.config/hyrax/config.toml').write_text(config)
    env = dict(os.environ, HOME=str(home), HYRAX_TEST_FIXTURE='1')
    subprocess.run(['git', 'init', '-q', str(repo)], env=env, check=True, timeout=10)
    def run(*argv):
        return subprocess.run([str(binary), *argv], env=env, text=True, capture_output=True, timeout=60)
    version = run('version')
    assert version.returncode == 0
    doctor = run('doctor', '--json', '--live', '--profile', 'host-readonly')
    assert doctor.returncode == 3, (doctor.returncode, doctor.stderr)
    report = json.loads(doctor.stdout)
    assert report['ready'] is False and report['synthetic_fixture'] is False
    selected = [row for row in report['matrix'] if row['profile'] == 'host-readonly']
    assert len(selected) == 3
    assert all(any(check['status'] == 'not_verified' for check in row['checks']) for row in selected)
    assert run('trust', '--yes', '--path', str(repo)).returncode == 0
    refusal = run('run', '--mode', 'audit', '--profile', 'host-readonly', '--path', str(repo), '--goal', 'synthetic release admission check')
    assert refusal.returncode == 3, refusal.stderr
    container = None
    if args.image:
        for name in ['claude', 'codex', 'grok']:
            config += f'[providers.{name}.container]\nimage={json.dumps(args.image)}\nbinary="/usr/local/bin/{name}"\n'
        (home / '.config/hyrax/config.toml').write_text(config)
        cdoctor = subprocess.run([str(binary), 'doctor', '--json', '--live'], env=env, text=True, capture_output=True, timeout=900)
        assert cdoctor.returncode == 3, (cdoctor.returncode, cdoctor.stderr, cdoctor.stdout[-2000:])
        creport = json.loads(cdoctor.stdout)
        rows = [row for row in creport['matrix'] if row['profile'] == 'container-readonly']
        assert len(rows) == 3 and creport['ready'] is False and creport['synthetic_fixture'] is False
        assert all(any(c['id'] == 8 and c['status'] == 'not_verified' for c in row['checks']) for row in rows), rows
        (repo / 'main.rs').write_text('fn main() {\n    let n = items.len() + 1; // HYRAX-SEEDED-BUG(correctness,high): off by one\n}\n')
        subprocess.run(['git', '-C', str(repo), '-c', 'user.name=s', '-c', 'user.email=s@example.invalid', 'add', '-A'], env=env, check=True)
        subprocess.run(['git', '-C', str(repo), '-c', 'user.name=s', '-c', 'user.email=s@example.invalid', 'commit', '-qm', 'smoke'], env=env, check=True)
        assert run('trust', '--yes', '--path', str(repo)).returncode == 0
        audit = subprocess.run([str(binary), 'run', '--mode', 'audit', '--path', str(repo), '--goal', 'synthetic container smoke'], env=env, text=True, capture_output=True, timeout=900)
        assert audit.returncode == 3, audit.stderr
        left = subprocess.run(['docker', 'ps', '--all', '--quiet', '--filter', 'label=hyrax.db'], text=True, capture_output=True, timeout=60)
        assert left.stdout.strip() == '', left.stdout
        container = {'doctor_exit': cdoctor.returncode, 'verified_rows': 0, 'audit_exit': audit.returncode,
                     'refusal': 'synthetic hyrax-fakecli is never qualified by an ordinary build', 'containers_left': 0, 'image': args.image}
    result = {
        'passed': True,
        'container_readonly': container,
        'version': version.stdout.strip(),
        'os': os.uname().sysname,
        'binary_bytes': binary.stat().st_size,
        'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'HYRAX_TEST_FIXTURE_set': True,
        'synthetic_fixture_accepted': False,
        'doctor_exit': doctor.returncode,
        'ready': False,
        'run_exit': refusal.returncode,
        'real_models_used': False,
    }
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
