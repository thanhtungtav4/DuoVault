#!/usr/bin/env python3
"""Read an OCI archive without extracting files; verify manifest and blob digests."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile


def inspect(path, architecture="arm64", *, strict=False):
    if architecture not in {"arm64", "amd64"}:
        raise ValueError("unsupported architecture")
    options = {'fileobj': path} if hasattr(path, 'read') else {'name': path}
    with tarfile.open(mode='r:*', **options) as archive:
        members = archive.getmembers()
        by_name = {m.name.removeprefix('./'): m for m in members}
        if len(by_name) != len(members):
            raise ValueError('duplicate tar members')
        if strict:
            for name, member in by_name.items():
                clean = name.rstrip('/')
                if member.isdir() and clean in ('', '.', 'blobs', 'blobs/sha256'):
                    continue
                if not member.isfile() or not (clean in ('index.json', 'oci-layout') or re.fullmatch(r'blobs/sha256/[a-f0-9]{64}', clean)):
                    raise ValueError('unsupported OCI archive member')

        def read(name):
            member = by_name[name]
            if not member.isfile():
                raise ValueError('not a regular member')
            return archive.extractfile(member).read()

        def blob(desc, read_json=False):
            digest = desc['digest']
            if not re.fullmatch(r'sha256:[a-f0-9]{64}', digest):
                raise ValueError('unsupported digest')
            member = by_name['blobs/sha256/' + digest[7:]]
            if not member.isfile() or member.size != desc['size']:
                raise ValueError('wrong blob type or length')
            with archive.extractfile(member) as stream:
                hashed = hashlib.sha256()
                if read_json:
                    data = stream.read()
                    hashed.update(data)
                else:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                        hashed.update(chunk)
                if hashed.hexdigest() != digest[7:]:
                    raise ValueError('blob digest mismatch')
                return json.loads(data) if read_json else None

        index = json.loads(read('index.json'))
        manifest, = index['manifests']
        platform = manifest.get('platform')
        if platform is not None and (platform.get('architecture') != architecture or platform.get('os') != 'linux'):
            raise ValueError('manifest platform mismatch')
        payload = blob(manifest, True)
        config = blob(payload['config'], True)
        if config['architecture'] != architecture or config['os'] != 'linux':
            raise ValueError('image architecture mismatch')
        if not payload['layers']:
            raise ValueError('empty image')
        for layer in payload['layers']:
            blob(layer)
        return {'manifest_digest': manifest['digest'], 'config_digest': payload['config']['digest']}


def verify(path, architecture="arm64"):
    return inspect(path, architecture)['manifest_digest']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--architecture', choices=('arm64', 'amd64'), default='arm64')
    parser.add_argument('archive', type=Path)
    parser.add_argument('metadata', nargs='?', type=Path)
    args = parser.parse_args()
    try:
        digest = verify(args.archive, args.architecture)
        if args.metadata is not None:
            metadata = json.loads(args.metadata.read_text())
            if metadata.get('containerimage.digest') != digest:
                raise ValueError('buildx metadata and verified manifest differ')
        print(digest)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, tarfile.TarError):
        sys.exit('OCI verification refused')
