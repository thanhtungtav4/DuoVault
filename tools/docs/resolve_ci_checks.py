#!/usr/bin/env python3
"""Fail closed when deciding whether CI may skip Rust/Android checks."""
import os
import re
import sys


def resolve(event: str, changed_files: str, rust: str, android: str) -> tuple[str, str]:
    if event in ("push", "workflow_dispatch"):
        return "true", "true"
    if event != "pull_request":
        raise ValueError("unexpected CI event")
    if not re.fullmatch(r"[0-9]+", changed_files):
        raise ValueError("invalid PR changed_files")
    if rust not in ("true", "false") or android not in ("true", "false"):
        raise ValueError("invalid paths-filter output")
    if int(changed_files) >= 3000:
        return "true", "true"
    return rust, android


def main() -> int:
    try:
        rust, android = resolve(
            os.environ.get("CI_EVENT_NAME", ""), os.environ.get("PR_CHANGED_FILES", ""),
            os.environ.get("RUST_OUTPUT", ""), os.environ.get("ANDROID_OUTPUT", ""),
        )
    except ValueError as error:
        print(f"::error::CI check selection: {error}; refusing to skip", file=sys.stderr)
        return 1
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"rust={rust}\nandroid={android}\n")
    print(f"Effective checks: rust={rust}, android={android}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
