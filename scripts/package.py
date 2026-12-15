#!/usr/bin/env python3
"""Create and verify the source ZIP from the final file set (standard library only)."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
import unicodedata
import zipfile

SPEC_SHA256 = '54cc8432b2426be72051cfcdf6b31a1f5335e1c54c202388fb95f059be7a5af2'
MANIFEST = 'SOURCE-MANIFEST.sha256'
MAX_FILES = 100_000
MAX_BYTES = 256 * 1024 * 1024


class PackageError(ValueError):
    pass


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(64 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def safe_name(name):
    parsed = PurePosixPath(name)
    if (not name or parsed.is_absolute() or parsed.as_posix() != name
            or any(p in ('.', '..') for p in parsed.parts)
            or any(c in name for c in ('\0', '\r', '\n', '\\'))):
        raise PackageError(f'unsafe archive/manifest name: {name!r}')
    return parsed


def register_name(name, aliases):
    parts = safe_name(name).parts
    for length in range(1, len(parts) + 1):
        prefix = '/'.join(parts[:length])
        alias = unicodedata.normalize('NFC', prefix).casefold()
        if aliases.setdefault(alias, prefix) != prefix:
            raise PackageError(f'case/Unicode alias: {prefix}')


def excluded(parts):
    return (parts[0] in ('.git', 'target', '__MACOSX')
            or parts[:3] == ('perf', 'results', 'local')
            or any(p in ('__pycache__', '.DS_Store') or p.startswith('._') for p in parts)
            or parts[-1].endswith(('.pyc', '.profraw', '.profdata')))


def source_files(root):
    files = []
    aliases = {}
    total = 0
    for directory, dirs, names in os.walk(root, followlinks=False):
        parent = Path(directory)
        dirs[:] = [name for name in dirs if not excluded((parent / name).relative_to(root).parts)]
        for name in dirs:
            path = parent / name
            if path.is_symlink():
                raise PackageError(f'source directory is an alias: {path}')
            register_name(path.relative_to(root).as_posix(), aliases)
        for name in names:
            path = parent / name
            relative = path.relative_to(root)
            if excluded(relative.parts) or relative.as_posix() == MANIFEST:
                continue
            if path.is_symlink() or not path.is_file():
                raise PackageError(f'source entry is not a regular file: {path}')
            register_name(relative.as_posix(), aliases)
            total += path.stat().st_size
            files.append(path)
            if len(files) > MAX_FILES or total > MAX_BYTES:
                raise PackageError('source archive exceeds its file/byte bound')
    return sorted(files)


def check_spec(root):
    path = root / 'docs/technical-specification.md'
    if not path.is_file() or path.is_symlink() or digest(path) != SPEC_SHA256:
        raise PackageError('authoritative specification hash differs; source ZIP refused')


def write_manifest(root):
    check_spec(root)
    files = source_files(root)
    text = ''.join(f'{digest(path)}  {path.relative_to(root).as_posix()}\n' for path in files)
    (root / MANIFEST).write_text(text, encoding='utf-8')
    return files


def check_manifest(root):
    check_spec(root)
    manifest = root / MANIFEST
    if not manifest.is_file() or manifest.is_symlink() or manifest.stat().st_size > 16 * 1024 * 1024:
        raise PackageError('missing or oversized source manifest')
    listed = {}
    for line in manifest.read_text(encoding='utf-8').splitlines():
        try:
            expected, name = line.split('  ', 1)
        except ValueError as error:
            raise PackageError('malformed source manifest') from error
        safe_name(name)
        if len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected) or name in listed:
            raise PackageError('invalid digest or repeated manifest entry')
        listed[name] = expected
    actual = {path.relative_to(root).as_posix(): path for path in source_files(root)}
    if listed.keys() != actual.keys():
        raise PackageError(f'manifest file set differs: missing={sorted(listed.keys()-actual.keys())}, unlisted={sorted(actual.keys()-listed.keys())}')
    for name, path in actual.items():
        if digest(path) != listed[name]:
            raise PackageError(f'manifest digest differs: {name}')
    return len(listed)


def finder_metadata(parts, is_dir):
    """macOS Finder metadata added by 'Compress': AppleDouble files under a top-level
    __MACOSX/ directory and .DS_Store files. It is never extracted or treated as source."""
    if parts[0] == '__MACOSX':
        return is_dir or parts[-1].startswith('._')
    return parts[0] == 'hyrax' and parts[-1] == '.DS_Store' and not is_dir


def verify_archive(path):
    with zipfile.ZipFile(path) as archive:
        names = set()
        aliases = {}
        total = 0
        sources = []
        for item in archive.infolist():
            name = item.filename[:-1] if item.is_dir() else item.filename
            parsed = safe_name(name)
            if name in names:
                raise PackageError('ZIP has an unexpected root or duplicate member')
            if finder_metadata(parsed.parts, item.is_dir()):
                names.add(name)
                kind = stat.S_IFMT(item.external_attr >> 16)
                if kind not in (0, stat.S_IFREG, stat.S_IFDIR) or item.file_size > 1024 * 1024:
                    raise PackageError('ZIP contains unexpected Finder metadata')
                total += item.file_size
                if len(names) > 2 * MAX_FILES + 1 or total > MAX_BYTES:
                    raise PackageError('ZIP exceeds its file/byte bound')
                continue
            if parsed.parts[0] != 'hyrax':
                raise PackageError('ZIP has an unexpected root or duplicate member')
            sources.append(item)
            names.add(name)
            register_name(name, aliases)
            kind = stat.S_IFMT(item.external_attr >> 16)
            if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise PackageError('ZIP contains an alias or special file')
            total += item.file_size
            if len(sources) > MAX_FILES + 1 or total > MAX_BYTES:
                raise PackageError('ZIP exceeds its file/byte bound')
        with tempfile.TemporaryDirectory(prefix='hyrax-source-check-') as directory:
            for item in sources:
                archive.extract(item, directory)
            extracted = Path(directory) / 'hyrax'
            count = check_manifest(extracted)
            expected = {'hyrax/' + line.split('  ', 1)[1] for line in (extracted / MANIFEST).read_text().splitlines()}
            expected.add('hyrax/' + MANIFEST)
            actual = {item.filename for item in sources if not item.is_dir()}
            if actual != expected:
                raise PackageError('ZIP contains files outside the source manifest')
            return count


def create_archive(root, output):
    root, output = root.resolve(), output.resolve()
    if output.is_relative_to(root) or output.exists():
        raise PackageError('choose a new output ZIP outside the source directory')
    output.parent.mkdir(parents=True, exist_ok=True)
    files = write_manifest(root)
    files.append(root / MANIFEST)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix='.hyrax-source-', suffix='.zip', dir=output.parent, delete=False) as stream:
            temporary = Path(stream.name)
        with zipfile.ZipFile(temporary, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for path in sorted(files):
                archive.write(path, 'hyrax/' + path.relative_to(root).as_posix())
        count = verify_archive(temporary)
        temporary.rename(output)
        return count
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--verify', type=Path)
    group.add_argument('--check', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    try:
        if args.output:
            count = create_archive(root, args.output)
        elif args.verify:
            count = verify_archive(args.verify)
        else:
            count = check_manifest(root)
    except (PackageError, OSError, zipfile.BadZipFile) as error:
        parser.exit(1, f'hyrax-package: {error}\n')
    print(f'Verified {count} source files; specification and manifest match.')


if __name__ == '__main__':
    main()
