#!/usr/bin/env python3
"""Fail closed on missing/skipped mobile runtime evidence, not just build success."""
import argparse
import json
from pathlib import Path
import xml.etree.ElementTree as ET

ANDROID_REQUIRED = {
    ("com.duovault.app.DemoUiSmokeTest", "lockSpaceDetailsBackQuotaAndLockAgain"),
    ("com.duovault.app.DemoUiSmokeTest", "packagedMemberResourcesForEnglishAndVietnamese"),
    ("com.duovault.app.DemoUiSmokeTest", "redactionOracleRejectsNonBlackContentAndInvalidBounds"),
    ("com.duovault.app.feature.devlogin.AndroidOtpJsonCodecTest", "exactWireObjects"),
    ("com.duovault.app.feature.devlogin.AndroidOtpJsonCodecTest", "rejectCoercionExtrasDuplicateMissingAndTrailing"),
    ("com.duovault.app.feature.devlogin.AndroidOtpJsonCodecTest", "cleartextRestrictedToEmulatorBridge"),
    ("com.duovault.app.feature.devlogin.AndroidOtpJsonCodecTest", "outboundJsonEscaping"),
    ("com.duovault.app.feature.devlogin.DevOtpUiSmokeTest", "devOtpScreenKeepsVaultLockedAndDisappearsOnPause"),
}

# Real Rust core and Keystore; only in builds with -PduetvaultDevVault=true.
ANDROID_DEV_VAULT = {
    ("com.duovault.app.feature.devvault.DevVaultUiSmokeTest", "createAddLockAndReadBackInANewActivity"),
    ("com.duovault.app.feature.devvault.DevVaultDeviceTest", "secretsSurviveAndStayEncrypted"),
    ("com.duovault.app.feature.devvault.DevVaultDeviceTest", "damagedSwappedOrOrphanedItemsAreUnavailable"),
    ("com.duovault.app.feature.devvault.DevVaultDeviceTest", "photosAreScaledInMemoryAndJunkIsRefused"),
}
ANDROID_NATIVE_OTP = ("com.duovault.app.feature.devlogin.NativeOtpHttpRoundTripTest", "realNativeOtpRoundTrip")


def check_android(path: Path, require_native_otp: bool = False, require_dev_vault: bool = False) -> int:
    files = sorted(path.rglob("*.xml")) if path.is_dir() else []
    if not files:
        raise ValueError("No connected Android instrumentation XML results")
    cases = set()
    for file in files:
        root = ET.parse(file).getroot()
        for suite in root.iter():
            if suite.tag not in ("testsuites", "testsuite"):
                continue
            for field in ("failures", "errors", "skipped"):
                count = suite.get(field)
                if count is not None and count != "0":
                    raise ValueError(f"Android suite has unsuccessful or invalid {field} count")
        for case in root.iter("testcase"):
            key = (case.get("classname"), case.get("name"))
            if not all(key) or key in cases:
                raise ValueError("Missing or duplicate Android testcase identity")
            if any(case.find(kind) is not None for kind in ("failure", "error", "skipped")):
                raise ValueError(f"Android testcase did not pass: {key}")
            cases.add(key)
    if not require_native_otp and ANDROID_NATIVE_OTP in cases:
        raise ValueError("Unexpected native OTP fixture in baseline runtime")
    required = ANDROID_REQUIRED | ({ANDROID_NATIVE_OTP} if require_native_otp else set())
    if require_dev_vault:
        required = required | ANDROID_DEV_VAULT
    elif ANDROID_DEV_VAULT & cases:
        raise ValueError("Unexpected test vault cases in baseline runtime")
    missing = required - cases
    if missing:
        raise ValueError(f"Required Android runtime cases missing: {sorted(missing)}")
    return len(cases)


def check_ios(path: Path, minimum: int) -> int:
    summary = json.loads(path.read_text())
    if not isinstance(summary, dict) or minimum < 1:
        raise ValueError("Invalid XCTest summary or required count")
    counts = [summary.get(name) for name in ("totalTestCount", "passedTests", "failedTests", "skippedTests", "expectedFailures")]
    if any(type(value) is not int or value < 0 for value in counts):
        raise ValueError("Missing or invalid XCTest summary counts")
    total, passed, failed, skipped, expected = counts
    if summary.get("result") != "Passed" or total < minimum or passed != total or failed or skipped or expected:
        raise ValueError("XCTest did not execute all required cases successfully")
    return total


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="platform", required=True)
    android = subs.add_parser("android")
    android.add_argument("path", type=Path)
    android.add_argument("--native-otp", action="store_true", help="Require the extra real OTP fixture, in addition to the baseline eight")
    android.add_argument("--dev-vault", action="store_true", help="Require the encrypted test vault cases, in addition to the baseline")
    ios = subs.add_parser("ios")
    ios.add_argument("path", type=Path)
    ios.add_argument("--minimum", type=int, required=True)
    args = parser.parse_args()
    try:
        if args.platform == "android":
            count = check_android(args.path, args.native_otp, args.dev_vault)
        else:
            if args.minimum < 1:
                raise ValueError("XCTest minimum must be positive")
            count = check_ios(args.path, args.minimum)
    except (OSError, ValueError, ET.ParseError) as error:
        raise SystemExit(f"Runtime evidence refused: {error}") from None
    print(f"{args.platform} runtime evidence: {count} executed and passed, 0 skipped")


if __name__ == "__main__":
    main()
