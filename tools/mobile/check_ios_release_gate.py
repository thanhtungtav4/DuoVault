#!/usr/bin/env python3
"""Static gate: Release iOS build must not ship the demo shell.

Runs anywhere (no Xcode): pins the three facts that keep demo code out of
Release, so a rename or a new demo file fails here instead of silently
shipping. The macOS ios workflow still proves it on a real build.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
# Files that exist only for the fake-data demo shell. Every one must stay in
# EXCLUDED_SOURCE_FILE_NAMES for Release in ios/project.yml.
DEMO_FILES = {
    "DemoData.swift", "DemoStateChips.swift", "ShellView.swift",
    "ShellViewModel.swift", "LockGateView.swift", "VaultView.swift",
    "SpacesView.swift", "SpaceDetailView.swift", "SpaceMemberLabel.swift",
    "SettingsView.swift", "QuotaView.swift", "PrivacyCoverView.swift",
    "Localizable.xcstrings",
}


def check(root: pathlib.Path) -> list[str]:
    errors = []
    project = (root / "ios/project.yml").read_text()
    match = re.search(r'EXCLUDED_SOURCE_FILE_NAMES:\s*"([^"]*)"', project)
    if not match:
        return ["ios/project.yml: EXCLUDED_SOURCE_FILE_NAMES missing"]
    excluded = set(match.group(1).split())
    missing = DEMO_FILES - excluded
    if missing:
        errors.append(f"Release does not exclude demo files: {sorted(missing)}")
    for name in sorted(DEMO_FILES):
        if not list((root / "ios").rglob(name)):
            errors.append(f"demo file listed but not found (renamed?): {name}")
    app = (root / "ios/DuoVault/App/DuoVaultApp.swift").read_text()
    if "#if DEBUG" not in app or "ReleaseLockedView" not in app:
        errors.append("DuoVaultApp.swift: DEBUG gate / ReleaseLockedView missing")
    if app.index("ShellView(") > app.index("#else"):
        errors.append("DuoVaultApp.swift: ShellView outside DEBUG branch")
    workflow = (root / ".github/workflows/ios.yml").read_text()
    if "test.xcresult" not in workflow:
        errors.append("ios.yml: XCTest result bundle evidence not required")
    return errors


if __name__ == "__main__":
    problems = check(ROOT)
    for problem in problems:
        print(problem, file=sys.stderr)
    sys.exit(1 if problems else 0)
