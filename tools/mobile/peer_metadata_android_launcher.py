#!/usr/bin/env python3
"""One read-only Android peer metadata fixture client call on an owned emulator.

Fixture capabilities arrive only through this test process's environment and
stdin to the target app's private cache. They never enter ADB argv or logs.
"""
import json
import os
import re
import subprocess
import sys
from uuid import uuid4


def require(condition):
    if not condition:
        raise RuntimeError("Android peer fixture refused")


def call(adb, serial, *args, timeout=5, input_text=None):
    cmd = [adb, "-s", serial, *args] if serial else [adb, *args]
    result = subprocess.run(cmd, text=True, input=input_text, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=timeout, check=False)
    require(result.returncode == 0)
    return result.stdout.strip()


def verify_emulator(adb, serial, avd):
    require(re.fullmatch(r"emulator-[0-9]+", serial) is not None and avd.startswith("duetvault_"))
    listing = call(adb, None, "devices").splitlines()
    require([line.split() for line in listing[1:] if line.strip()] == [[serial, "device"]])
    require(call(adb, serial, "emu", "avd", "name").splitlines()[0] == avd)
    for key, allowed in (("ro.build.version.sdk", {"29"}), ("ro.product.cpu.abi", {"x86_64"}),
                         ("ro.hardware", {"ranchu", "goldfish"})):
        require(call(adb, serial, "shell", "getprop", key) in allowed)


def metadata_config(env):
    port = int(env["DUETVAULT_PEER_HOST_PORT"])
    require(1025 <= port <= 65535)
    require(env["DUETVAULT_PEER_EXPECT_JOINED"] in ("0", "1"))
    config = {"port": port, "joined": env["DUETVAULT_PEER_EXPECT_JOINED"] == "1"}
    for key, source in (("ownerProof", "DUETVAULT_PEER_OWNER_PROOF"), ("memberProof", "DUETVAULT_PEER_MEMBER_PROOF")):
        value = env[source]
        require(re.fullmatch(r"[0-9a-f]{64}", value) is not None)
        config[key] = value
    from uuid import UUID
    for key, source in (("owner", "DUETVAULT_PEER_OWNER_DEVICE"), ("member", "DUETVAULT_PEER_MEMBER_DEVICE"), ("space", "DUETVAULT_PEER_SPACE")):
        config[key] = str(UUID(env[source]))
    require(config["ownerProof"] != config["memberProof"] and config["owner"] != config["member"])
    return json.dumps(config, separators=(",", ":"))


def main():
    require(len(sys.argv) == 4)
    adb, serial, avd = sys.argv[1:]
    verify_emulator(adb, serial, avd)
    payload = metadata_config(os.environ)
    # The caller is the test-only Rust fixture; the emulator name and serial
    # are verified before every call. Refuse an existing file instead of
    # replacing it. The instrumented test reads and deletes the private file.
    # Stage under a unique private directory. A hardlink publishes the complete
    # file without overwriting an existing fixture. Retain the staged inode so
    # cleanup can distinguish our file from someone else's even when the ADB
    # response is lost. No capability or plaintext is present in argv.
    stage = f"cache/duovault-peer-stage-{uuid4().hex}"
    quarantine = stage + "-cleanup"
    config = "cache/duovault-peer-fixture.json"
    prefix = "run-as com.duovault.app sh -c '"
    try:
        call(adb, serial, "shell", "-T", prefix +
             f"umask 077; mkdir -p cache; test ! -e {config} || exit 1; mkdir {stage}'")
        call(adb, serial, "shell", "-T", prefix +
             f"umask 077; cat > {stage}/payload && ln {stage}/payload {config}'",
             input_text=payload)
        result = call(adb, serial, "shell", "am", "instrument", "-w", "-e", "class",
                      "com.duovault.app.feature.devpeer.PeerMetadataHttpRoundTripTest",
                      "com.duovault.app.test/androidx.test.runner.AndroidJUnitRunner", timeout=35)
        require(result.count("OK (1 test)") == 1 and "FAILURES" not in result and "INSTRUMENTATION_FAILED" not in result)
        print("Android instrumentation: one real peer metadata fixture test passed")
    finally:
        # Always attempt cleanup, including a timed-out/failed ADB write.
        # Rename first: a delayed writer cannot subsequently hardlink its
        # old path. If instrumentation already deleted config, just remove
        # staging. Never touch a preexisting or replaced config inode.
        verify_emulator(adb, serial, avd)
        call(adb, serial, "shell", "-T", prefix +
             f"if test -d {stage}; then mv {stage} {quarantine} || exit 1; "
             f"if test {quarantine}/payload -ef {config}; then rm -f {config} || exit 1; fi; "
             f"rm -f {quarantine}/payload && rmdir {quarantine}; fi'")



if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, KeyError, OSError, IndexError, subprocess.SubprocessError):
        # Do not echo the fixture configuration or adb stderr.
        raise SystemExit("Android peer fixture unavailable or failed") from None
