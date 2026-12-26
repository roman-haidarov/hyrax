#!/usr/bin/env python3
"""scripts/ci-runs.py against a real Git history and a fake `gh`."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('hyrax_ci_runs', ROOT / 'scripts/ci-runs.py')
ci_runs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_runs)


def run(sha, conclusion='success', event='push', status='completed'):
    return {'head_sha': sha, 'conclusion': conclusion, 'event': event, 'status': status, 'html_url': f'run/{sha}'}


class CiRuns(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hyrax-ci-runs-')
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        fake = root / 'bin/gh'
        fake.parent.mkdir()
        # Each call takes the next answer; the last one stays.
        fake.write_text('#!/bin/sh\ncd "$ANSWERS" || exit 1\nfor f in *.json; do last=$f; break; done\n'
                        'cat "$last"\nset -- *.json\n[ $# -gt 1 ] && rm "$last"\nexit 0\n')
        fake.chmod(0o755)
        self.answers = root / 'answers'
        self.answers.mkdir()
        work = root / 'work'
        work.mkdir()
        identity = {f'GIT_{who}_{what}': 'x' for who in ('AUTHOR', 'COMMITTER') for what in ('NAME', 'EMAIL')}
        patch = mock.patch.dict(os.environ, {**identity, 'PATH': f'{fake.parent}:{os.environ["PATH"]}',
                                             'ANSWERS': str(self.answers), 'GITHUB_REPOSITORY': 'o/r'})
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(work)
        subprocess.run(['git', 'init', '-q'], check=True)
        self.shas = []
        for name in 'abc':
            subprocess.run(['git', 'commit', '-q', '--allow-empty', '-m', name], check=True)
            self.shas.append(ci_runs.git('rev-parse', 'HEAD').stdout.strip())
        os.environ['GITHUB_SHA'] = self.shas[-1]

    def answer(self, *answers):
        for old in self.answers.iterdir():
            old.unlink()
        for number, runs in enumerate(answers):
            (self.answers / f'{number}.json').write_text(json.dumps({'workflow_runs': runs}))

    def test_the_base_is_the_last_revision_that_passed(self):
        a, _, c = self.shas
        # b failed, so GitHub does not list it; c is the commit under test; the others do not count.
        self.answer([run(c), run('f' * 40), run(c, event='pull_request'), run(a)])
        self.assertEqual(ci_runs.base(''), a)
        self.answer([run('f' * 40)])
        self.assertIsNone(ci_runs.base(''))

    def test_a_job_is_skipped_only_if_nothing_it_reads_has_changed(self):
        def after(*names):
            for name in names:
                path = Path(name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(path.read_text() + 'x' if path.exists() else 'x')
            subprocess.run(['git', 'add', '-A'], check=True)
            subprocess.run(['git', 'commit', '-qm', 'x'], check=True)
            return [kind for kind, is_changed in ci_runs.changed('HEAD~1').items() if is_changed]
        with mock.patch.dict(os.environ, {'GITHUB_EVENT_NAME': 'push'}):
            self.assertEqual(ci_runs.changed('HEAD'), {'code': False, 'source': False, 'tools': False})
            self.assertEqual(after('README.md', 'docs/a.txt'), [])
            self.assertEqual(after('README.md', 'Cargo.lock'), ['code'])
            self.assertEqual(after('crates/hyrax/tests/e2e.rs'), ['code'])
            self.assertEqual(after('crates/hyrax/src/a b.rs'), ['code', 'source'])
            self.assertEqual(after('xtask/src/lint.rs'), ['code', 'tools'])
            self.assertEqual(after('.github/workflows/ci.yml'), ['code', 'tools'])
            with self.assertRaises(SystemExit):
                ci_runs.changed('0' * 40)
        with mock.patch.dict(os.environ, {'GITHUB_EVENT_NAME': 'workflow_dispatch'}):
            self.assertTrue(all(ci_runs.changed('HEAD').values()))

    def test_a_given_base_has_to_exist(self):
        self.assertEqual(ci_runs.base('HEAD~1'), self.shas[1])
        self.assertIsNone(ci_runs.base('0' * 40))
        self.assertIsNone(ci_runs.base('--all'))

    def test_a_release_waits_for_ci_and_takes_the_newest_run(self):
        sha = self.shas[-1]
        self.answer([], [run(sha, None, status='in_progress')], [run(sha)])
        self.assertTrue(ci_runs.passed(sha, pause=0))
        for conclusion in ('failure', 'cancelled', None):
            self.answer([run(sha, conclusion), run(sha)])
            self.assertFalse(ci_runs.passed(sha, pause=0))
        self.answer([run(sha, event='pull_request')])
        self.assertFalse(ci_runs.passed(sha, pause=0), 'a pull request runs on another commit')

    def test_an_error_of_github_is_not_an_answer(self):
        (self.answers / '0.json').write_text('')
        with self.assertRaises(ValueError):
            ci_runs.base('')


if __name__ == '__main__':
    unittest.main()
