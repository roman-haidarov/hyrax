#!/usr/bin/env python3
"""Checks the archive itself, including deliberate missing/unlisted/tampered members."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('hyrax_package', ROOT / 'scripts/package.py')
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class Packaging(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='hyrax-package-test-')
        self.base = Path(self.temp.name)
        self.root = self.base / 'source'
        (self.root / 'docs').mkdir(parents=True)
        (self.root / 'docs/technical-specification.md').write_bytes((ROOT / 'docs/technical-specification.md').read_bytes())
        (self.root / 'Cargo.toml').write_text('fixture\n')
        (self.root / 'main.rs').write_text('fn main() {}\n')

    def tearDown(self):
        self.temp.cleanup()

    def test_verified_roundtrip_and_transient_exclusion(self):
        for name in ['target/tmp', '.git/config', 'perf/results/local/tmp', '__MACOSX/x', '.DS_Store']:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('excluded')
        output = self.base / 'source.zip'
        self.assertEqual(package.create_archive(self.root, output), 3)
        self.assertEqual(package.verify_archive(output), 3)
        self.assertEqual(package.check_manifest(self.root), 3)

    def modified_archive(self, extra=False):
        original = self.base / 'original.zip'
        package.create_archive(self.root, original)
        modified = self.base / 'modified.zip'
        with zipfile.ZipFile(original) as source, zipfile.ZipFile(modified, 'w') as target:
            for item in source.infolist():
                if extra or item.filename != 'hyrax/main.rs':
                    target.writestr(item, source.read(item.filename))
            if extra:
                target.writestr('hyrax/unlisted.txt', 'extra')
        return modified

    def test_missing_member_is_rejected_after_unpacking(self):
        with self.assertRaises(package.PackageError):
            package.verify_archive(self.modified_archive())

    def test_unlisted_member_is_rejected_after_unpacking(self):
        with self.assertRaises(package.PackageError):
            package.verify_archive(self.modified_archive(extra=True))

    def test_changed_file_and_changed_spec_are_rejected(self):
        package.write_manifest(self.root)
        (self.root / 'main.rs').write_text('changed')
        with self.assertRaises(package.PackageError):
            package.check_manifest(self.root)
        (self.root / 'docs/technical-specification.md').write_text('changed specification')
        with self.assertRaises(package.PackageError):
            package.create_archive(self.root, self.base / 'bad.zip')

    def finder_copy(self, extra):
        original = self.base / 'finder-original.zip'
        package.create_archive(self.root, original)
        finder = self.base / 'finder.zip'
        with zipfile.ZipFile(original) as source, zipfile.ZipFile(finder, 'w') as target:
            for item in source.infolist():
                target.writestr(item, source.read(item.filename))
            for name, data in extra:
                target.writestr(name, data)
        return finder

    def test_finder_metadata_is_ignored(self):
        appledouble = b'\x00\x05\x16\x07' + b'\x00' * 78
        finder = self.finder_copy([
            ('__MACOSX/', b''), ('__MACOSX/._hyrax', appledouble),
            ('__MACOSX/hyrax/._main.rs', appledouble), ('hyrax/.DS_Store', b'Bud1'),
        ])
        self.assertEqual(package.verify_archive(finder), 3)

    def test_only_appledouble_files_pass_as_finder_metadata(self):
        for name in ['__MACOSX/hyrax/payload.sh', 'other/main.rs', 'hyrax/docs/.DS_Store/x']:
            with self.subTest(name=name), self.assertRaises(package.PackageError):
                package.verify_archive(self.finder_copy([(name, b'data')]))

    def test_aliases_and_traversal_are_rejected(self):
        (self.root / 'alias.rs').symlink_to(self.root / 'main.rs')
        with self.assertRaises(package.PackageError):
            package.create_archive(self.root, self.base / 'alias.zip')
        archive = self.base / 'traversal.zip'
        with zipfile.ZipFile(archive, 'w') as target:
            target.writestr('hyrax/../outside', 'bad')
        with self.assertRaises(package.PackageError):
            package.verify_archive(archive)


if __name__ == '__main__':
    unittest.main()
