#!/usr/bin/env python3
"""Check actual unsigned release artifacts, not a runtime-only demo toggle."""
import argparse
from pathlib import Path
from zipfile import ZipFile

DEMO_MARKERS = (
    "Journey.tsv", "JourneySmoke.txt", "JourneyScreen", "JourneyView", "Dữ liệu mẫu · Bắt đầu",
    "unlockDemo", "DemoData", "ShellViewModel", "lock_unlock",
    "space_demo_family", "Open vault (demo)", "Mở két (demo)",
    "Sample item", "Mục mẫu", "Gia đình mẫu", "Demo build: fake data",
    "DevOtpClient", "DevOtpLoopbackTransport", "http://127.0.0.1:18080",
    "DevOtpEmulatorTransport", "http://10.0.2.2:18080", "dev_otp_network_security_config",
    "DevOtpViewModel", "DevOtpView", "devotp.open",
    "DevOtpScreen", "dev_otp_open", "dev_otp_title",
    # Peer fixtures must not ship even if code shrinking renames classes.
    "DevPeer", "devpeer.", "/v1/dev/", "devpeer", "duovault-peer-fixture",
    "DUETVAULT-SYNTHETIC-IMAGE", "peer-depart",
    # Prototype crypto must not ship before G2.
    "DevVault", "devvault.", "devvault_", "dev-vault", "dev_vault_open",
    "libduovault_vault_dev.so", "com/sun/jna", "jnidispatch", "vault_dev", "vault_crypto.", "vault_store.",
)
RELEASE_MARKERS = ("release_locked_title", "release.locked.title", "Vault locked", "Két đang khóa")


def has_marker(data: bytes, marker: str) -> bool:
    return any(marker.encode(encoding) in data for encoding in ("utf-8", "utf-16-le", "utf-16-be"))


def inspect_names(names):
    # Stripping or empty placeholder files may remove the payload marker, but
    # cannot make a forbidden resource/library path part of Release.
    for name in names:
        for marker in DEMO_MARKERS:
            if marker in name:
                raise SystemExit(f"Release artifact unexpectedly contains demo marker {marker!r} in entry path {name}")


def inspect_payloads(payloads):
    release_marker_seen = False
    for name, data in payloads:
        for marker in DEMO_MARKERS:
            if has_marker(data, marker):
                raise SystemExit(f"Release artifact unexpectedly contains demo marker {marker!r} in {name}")
        release_marker_seen |= any(has_marker(data, marker) for marker in RELEASE_MARKERS)
    if not release_marker_seen:
        raise SystemExit("Release locked-screen marker not found; refusing an empty or wrong artifact")


def check_android(path: Path):
    with ZipFile(path) as apk:
        names = apk.namelist()
        dex = [name for name in names if name.startswith("classes") and name.endswith(".dex")]
        if not dex or "resources.arsc" not in names or "AndroidManifest.xml" not in names:
            raise SystemExit("Not an Android APK with code, manifest and resources")
        inspect_names(names)
        # Every entry, native libraries and assets included: code shrinking alone
        # does not ensure the dev network configuration or test vault is absent.
        if any("dev_otp_network_security_config" in name for name in names):
            raise SystemExit("Release artifact unexpectedly contains demo marker in resource path")
        inspect_payloads((name, apk.read(name)) for name in names if not name.endswith("/"))


def check_ios(path: Path):
    binary = path / "DuoVault"
    if not binary.is_file() or not (path / "Info.plist").is_file():
        raise SystemExit("Not a DuoVault iOS app bundle")
    # The demo catalog is entirely excluded by the Release build setting.
    if any(path.rglob("Localizable.strings")) or any(path.rglob("Localizable.stringsdict")):
        raise SystemExit("Demo localizations are present in release app bundle")
    localized = list(path.rglob("Release.strings"))
    if not localized:
        raise SystemExit("Release localizations missing")
    # Every file: a nested framework or dylib could carry what the binary lacks.
    entries = sorted(path.rglob("*"))
    inspect_names(str(entry.relative_to(path)) for entry in entries)
    inspect_payloads(
        (str(file.relative_to(path)), file.read_bytes())
        for file in entries if file.is_file()
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("android", "ios"))
    parser.add_argument("artifact", type=Path)
    args = parser.parse_args()
    (check_android if args.platform == "android" else check_ios)(args.artifact)
    print(f"{args.platform} release artifact: demo markers absent and locked-screen marker present")


if __name__ == "__main__":
    main()
