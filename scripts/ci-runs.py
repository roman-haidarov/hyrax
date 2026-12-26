#!/usr/bin/env python3
"""Ask GitHub which revisions passed CI. Runs inside the workflows, with their GH_TOKEN.

  ci-runs.py base [--given REV]   print sha=<the revision that this one is compared with>, and
                                  which kinds of files have changed since then
  ci-runs.py passed --sha SHA     wait until CI has passed for this commit, or fail
"""
import argparse
import json
import os
import subprocess
import sys
import time


def runs(**filters):
    """Runs of ci.yml that were started for main itself, the newest first."""
    query = '&'.join(f'{key}={value}' for key, value in {**filters, 'per_page': 100}.items())
    path = f'repos/{os.environ["GITHUB_REPOSITORY"]}/actions/workflows/ci.yml/runs?{query}'
    done = subprocess.run(['gh', 'api', path], stdout=subprocess.PIPE, text=True, check=True)
    return [run for run in json.loads(done.stdout)['workflow_runs']
            if run['event'] in ('push', 'workflow_dispatch')]


def git(*arguments):
    return subprocess.run(['git', *arguments], capture_output=True, text=True)


def base(given):
    if given:
        found = git('rev-parse', '--verify', '--end-of-options', f'{given}^{{commit}}')
        return found.stdout.strip() if found.returncode == 0 else None
    for run in runs(branch='main', status='success'):
        sha = run['head_sha']
        if sha != os.environ['GITHUB_SHA'] and git('merge-base', '--is-ancestor', sha, 'HEAD').returncode == 0:
            return sha
    return None


TOOLS = ('xtask/', 'dev/', 'scripts/', '.cargo/', '.config/', '.github/workflows/ci.yml', '.github/actions/',
         'clippy.toml', 'dev-tools.toml', 'rust-toolchain.toml', 'tests/ci_runs_checks.py')


def changed(sha):
    """What a job reads has to be the same as in a revision that passed, or the job has to run. The
    owner can also name a revision that never passed, so a start by hand skips nothing."""
    if os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch':
        return {'code': True, 'source': True, 'tools': True}
    done = git('diff', '--name-only', '--no-renames', '-z', sha, 'HEAD')
    if done.returncode != 0:
        sys.exit(f'::error::{done.stderr.strip()}')
    names = [name for name in done.stdout.split('\0') if name]
    return {
        'code': any(not name.endswith('.md') and not name.startswith('docs/') for name in names),
        # What `cargo xtask mutants` mutates.
        'source': any(name.startswith('crates/') and '/src/' in name for name in names),
        'tools': any(name.startswith(TOOLS) for name in names),
    }


def passed(sha, pause=60):
    """A tag is often pushed together with its commit, so CI may still be running, or not even
    listed yet. The newest run decides; the job has a time limit."""
    missing = 0
    while True:
        latest = next(iter(runs(head_sha=sha)), None)
        if latest is None:
            missing += 1
            if missing > 10:
                print(f'::error::CI was never started for {sha}')
                return False
        elif latest['status'] == 'completed':
            print(f'{latest["html_url"]}: {latest["conclusion"]}')
            return latest['conclusion'] == 'success'
        print(f'waiting for CI: {latest["html_url"] if latest else "not started"}', flush=True)
        time.sleep(pause)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('base').add_argument('--given', default='')
    commands.add_parser('passed').add_argument('--sha', required=True)
    args = parser.parse_args()
    if args.command == 'passed':
        sys.exit(0 if passed(args.sha) else 1)
    sha = base(args.given)
    if not sha:
        sys.exit('::error::No earlier revision passed CI. The owner can start this workflow by hand and name one.')
    print(f'sha={sha}')
    for kind, is_changed in changed(sha).items():
        print(f'{kind}={str(is_changed).lower()}')


if __name__ == '__main__':
    main()
