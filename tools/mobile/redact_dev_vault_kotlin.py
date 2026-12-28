#!/usr/bin/env python3
"""UniFFI record equality/copy stay intact; sensitive generated toString is redacted."""
import argparse
import re
from pathlib import Path


SENSITIVE_RECORDS = ('NewPhoto', 'AddedPhoto', 'Photo')


def redact(source):
    for record in SENSITIVE_RECORDS:
        # Match the complete pinned UniFFI 0.29.5 data-class shape. If the
        # generator changes, do not silently ship its unredacted diagnostics.
        prefix = rf'(^data class {record} \(\n(?:(?!^data class ).)*?^\) \{{\n)'
        pattern = re.compile(prefix + r'([ \t]*\n)(    companion object\n^\})', re.MULTILINE | re.DOTALL)
        def replacement(match):
            return match.group(1) + f'    override fun toString(): String = "{record}(<redacted>)"\n\n' + match.group(3)
        if len(re.findall(rf'^data class {record} \(', source, re.MULTILINE)) != 1:
            raise ValueError(f'Unexpected UniFFI record count: {record}')
        source, count = pattern.subn(replacement, source)
        if count != 1:
            raise ValueError(f'Unexpected UniFFI record layout: {record}')
    return source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binding', type=Path)
    args = parser.parse_args()
    args.binding.write_text(redact(args.binding.read_text()))


if __name__ == '__main__':
    main()
