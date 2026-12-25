#!/usr/bin/env python3
"""Build the files install.sh downloads from a GitHub release (standard library only)."""
import argparse
import hashlib
import io
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parent.parent
FORMATS = {
    'aarch64-apple-darwin': ('xz',),
    'x86_64-apple-darwin': ('xz',),
    'aarch64-unknown-linux-gnu': ('xz', 'gz'),
    'x86_64-unknown-linux-gnu': ('xz', 'gz'),
}


class ReleaseError(ValueError):
    pass


def check_tag(tag):
    text = (ROOT / 'Cargo.toml').read_text(encoding='utf-8')
    section = text.split('[workspace.package]', 1)[1].split('\n[', 1)[0]
    version = re.search(r'^version = "([^"]+)"$', section, re.M).group(1)
    if tag != f'v{version}':
        raise ReleaseError(f'tag {tag!r} does not match workspace version; expected v{version}')


def checksum(path):
    return f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n'


def asset_names():
    names = [f'hyrax-{triple}.tar.{kind}' for triple, kinds in FORMATS.items() for kind in kinds]
    return sorted(names + [name + '.sha256' for name in names] + ['install.sh'])


def archive(binary, triple, output):
    payload = binary.read_bytes()
    output.mkdir(parents=True, exist_ok=True)
    for kind in FORMATS[triple]:
        path = output / f'hyrax-{triple}.tar.{kind}'
        with tarfile.open(path, f'w:{kind}') as tar:
            member = tarfile.TarInfo('hyrax')
            member.mode = 0o755
            member.size = len(payload)
            tar.addfile(member, io.BytesIO(payload))
        (output / (path.name + '.sha256')).write_text(checksum(path), encoding='utf-8')


def installer(repo, tag, output):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repo):
        raise ReleaseError(f'invalid repository: {repo!r}')
    text = (ROOT / 'scripts/install.sh').read_text(encoding='utf-8')
    for placeholder, value in (('__HYRAX_REPO__', repo), ('__HYRAX_RELEASE_VERSION__', tag)):
        if text.count(placeholder) != 1:
            raise ReleaseError(f'install.sh must contain {placeholder} exactly once')
        text = text.replace(placeholder, value)
    output.mkdir(parents=True, exist_ok=True)
    path = output / 'install.sh'
    path.write_text(text, encoding='utf-8')
    path.chmod(0o755)


def verify(directory):
    actual = sorted(path.name for path in directory.iterdir())
    if actual != asset_names():
        raise ReleaseError(f'release files differ: {sorted(set(actual) ^ set(asset_names()))}')
    for name in actual:
        if name.endswith('.sha256'):
            if (directory / name).read_text(encoding='utf-8') != checksum(directory / name[:-7]):
                raise ReleaseError(f'checksum differs: {name}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('archive', help='pack one built binary and its checksum')
    command.add_argument('--binary', type=Path, required=True)
    command.add_argument('--target', choices=sorted(FORMATS), required=True)
    command.add_argument('--output', type=Path, required=True)
    command = commands.add_parser('installer', help='write install.sh pinned to a repository and tag')
    command.add_argument('--repo', required=True)
    command.add_argument('--tag', required=True)
    command.add_argument('--output', type=Path, required=True)
    command = commands.add_parser('verify', help='check a complete set of release files')
    command.add_argument('directory', type=Path)
    args = parser.parse_args()
    try:
        if args.command == 'archive':
            archive(args.binary, args.target, args.output)
        elif args.command == 'installer':
            check_tag(args.tag)
            installer(args.repo, args.tag, args.output)
        else:
            verify(args.directory)
    except (ReleaseError, OSError) as error:
        parser.exit(1, f'hyrax-release: {error}\n')


if __name__ == '__main__':
    main()
