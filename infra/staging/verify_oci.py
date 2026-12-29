#!/usr/bin/env python3
"""Read an OCI archive without extracting files; verify manifest and blob digests."""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path
import re
import sys
import tarfile


# OCI backend archives contain a small runtime image, not the Rust build
# cache. Conservative staging envelopes (not measured image sizes): 1 GiB
# per tar, 256 physical members, 1 MiB per JSON and 64 KiB per PAX header.
MAX_ARCHIVE_BYTES = 1024**3
MAX_MEMBERS = 256
MAX_JSON_BYTES = 1024**2
MAX_PAX_BYTES = 64 * 1024
BLOCK = 512


def archive_size(handle):
    info = os.fstat(handle.fileno())
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARCHIVE_BYTES:
        raise ValueError("OCI archive size or type refused")
    return info.st_size


def check_pax(data):
    # Go tar exporters can produce PAX timestamps/paths. Reject sparse and
    # size-changing or unknown extension keys before tarfile interprets them.
    offset = 0
    while offset < len(data):
        sep = data.find(b" ", offset, min(offset + 12, len(data)))
        if sep < 0 or not data[offset:sep].isdigit():
            raise ValueError("invalid OCI PAX record")
        length = int(data[offset:sep]); end = offset + length
        if end <= sep + 1 or end > len(data) or data[end - 1:end] != b"\n":
            raise ValueError("invalid OCI PAX record length")
        key, equals, value = data[sep + 1:end - 1].partition(b"=")
        if not equals or key not in {b"path", b"mtime", b"atime", b"ctime", b"uid", b"gid", b"uname", b"gname"} or len(value) > 1024:
            raise ValueError("unsupported OCI PAX metadata")
        offset = end


def check_tar_headers(handle, size):
    # Bound physical headers, including PAX (tarfile hides extensions), before
    # parsing any archive. OCI output is an uncompressed outer tar; compressed
    # layers are streamed as blobs, never expanded here.
    if size % BLOCK:
        raise ValueError("invalid OCI tar length")
    handle.seek(0)
    count = 0
    while handle.tell() < size:
        header = handle.read(BLOCK)
        if len(header) != BLOCK:
            raise ValueError("short OCI tar header")
        if header == bytes(BLOCK):
            if handle.read(BLOCK) != bytes(BLOCK):
                raise ValueError("invalid OCI tar terminator")
            remaining = size - handle.tell()
            while remaining:
                chunk = handle.read(min(remaining, 1024 * 1024))
                if not chunk or any(chunk):
                    raise ValueError("unexpected OCI tar trailer")
                remaining -= len(chunk)
            handle.seek(0)
            return
        count += 1
        if count > MAX_MEMBERS:
            raise ValueError("OCI member count exceeded")
        member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        if member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.XHDTYPE, tarfile.XGLTYPE}:
            raise ValueError("unsupported OCI tar header")
        rounded = ((member.size + BLOCK - 1) // BLOCK) * BLOCK
        if member.size < 0 or rounded > size - handle.tell():
            raise ValueError("invalid OCI tar member size")
        if member.type in {tarfile.XHDTYPE, tarfile.XGLTYPE}:
            if member.size > MAX_PAX_BYTES:
                raise ValueError("OCI PAX metadata too large")
            data = handle.read(member.size)
            if len(data) != member.size:
                raise ValueError("short OCI PAX metadata")
            check_pax(data)
            handle.seek(rounded - member.size, os.SEEK_CUR)
        else:
            handle.seek(rounded, os.SEEK_CUR)
    raise ValueError("missing OCI tar terminator")


def bounded_json(stream, size):
    if not 0 < size <= MAX_JSON_BYTES:
        raise ValueError("OCI JSON size exceeded")
    data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError("OCI JSON length mismatch")
    return data


def inspect(path, architecture="arm64", *, strict=False):
    if architecture not in {"arm64", "amd64"}:
        raise ValueError("unsupported architecture")
    if not hasattr(path, "read"):
        with Path(path).open("rb") as handle:
            return inspect(handle, architecture, strict=strict)
    size = archive_size(path)
    check_tar_headers(path, size)
    with tarfile.open(fileobj=path, mode='r:') as archive:
        members = []
        for member in archive:
            if len(members) >= MAX_MEMBERS:
                raise ValueError("OCI member count exceeded")
            members.append(member)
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
            with archive.extractfile(member) as stream:
                return bounded_json(stream, member.size)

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
                    data = bounded_json(stream, member.size)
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
            with args.metadata.open('rb') as metadata_file:
                metadata_size = os.fstat(metadata_file.fileno()).st_size
                if not 0 < metadata_size <= 65536:
                    raise ValueError('build metadata too large')
                metadata = json.loads(bounded_json(metadata_file, metadata_size))
            if metadata.get('containerimage.digest') != digest:
                raise ValueError('buildx metadata and verified manifest differ')
        print(digest)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, tarfile.TarError):
        sys.exit('OCI verification refused')
