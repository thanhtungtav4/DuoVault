#!/usr/bin/env python3
"""Read an OCI archive without extracting files; verify manifest and blob digests."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile


def verify(path):
    with tarfile.open(path, 'r:*') as archive:
        members = archive.getmembers()
        by_name = {m.name.removeprefix('./'): m for m in members}
        if len(by_name) != len(members):
            raise ValueError('duplicate tar members')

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
        payload = blob(manifest, True)
        config = blob(payload['config'], True)
        if config['architecture'] != 'arm64' or config['os'] != 'linux':
            raise ValueError('not linux/arm64')
        if not payload['layers']:
            raise ValueError('empty image')
        for layer in payload['layers']:
            blob(layer)
        return manifest['digest']


if __name__ == '__main__':
    if len(sys.argv) not in (2, 3):
        sys.exit('usage: verify_oci.py archive.oci.tar [buildx.metadata.json]')
    try:
        digest = verify(Path(sys.argv[1]))
        if len(sys.argv) == 3:
            metadata = json.loads(Path(sys.argv[2]).read_text())
            if metadata.get('containerimage.digest') != digest:
                raise ValueError('buildx metadata and verified manifest differ')
        print(digest)
    except (ValueError, KeyError, OSError, tarfile.TarError):
        sys.exit('OCI verification refused')
