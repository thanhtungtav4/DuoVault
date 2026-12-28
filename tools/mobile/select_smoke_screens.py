#!/usr/bin/env python3
"""Copy only the screenshots a UI test attached by name out of an xcresult export."""
import argparse
import json
from pathlib import Path
import shutil

PREFIX = "duetvault-ios-"


def select(source: Path, target: Path) -> list[str]:
    target.mkdir()
    names = []
    for test in json.loads((source / "manifest.json").read_text()):
        for item in test["attachments"]:
            name = item["suggestedHumanReadableName"]
            # Both names come from the export; neither may leave its folder.
            if not name.startswith(PREFIX) or Path(name).name != name:
                continue
            exported = item["exportedFileName"]
            if Path(exported).name != exported:
                raise SystemExit(f"Unexpected exported name {exported!r}")
            shutil.copyfile(source / exported, target / name)
            names.append(name)
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    print("\n".join(select(args.source, args.target)))


if __name__ == "__main__":
    main()
