"""Small fake artifact controls for the release inspection."""
import base64
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from check_release_artifact import check_android, check_ios


# Actual tiny DEX from local Android SDK R8 8.2.2-dev, min-api 26.
# Synthetic Java: package fixture; public class DevPeer { public static
# String marker() { return "/v1/dev/devices/list"; } }
# Rule: -keep,allowobfuscation class fixture.DevPeer { public static
# java.lang.String marker(); }
# javac --release 8 -g:none; R8 --release --min-api 26.
# Mapping: fixture.DevPeer -> a.a, marker() -> a. Kept inline so the scan
# regression needs no SDK, JVM, or checked-in build artifacts.
RENAMED_PEER_DEX = base64.b64decode(
    "ZGV4CjAzOADxc8lnmJLxUcw+RgvOt4eQ95sdcT+I+LmMAgAAcAAAAHhWNBIAAAAAAAAAABACAAAIAAAAcAAAAAMAAACQAAAA"
    "AQAAAJwAAAAAAAAAAAAAAAEAAACoAAAAAQAAALAAAAC8AQAA0AAAAOgAAAD+AAAAAQEAAAgBAAAcAQAAMAEAADwBAAA/AQAA"
    "AgAAAAMAAAAEAAAAAQAAAAIAAAAAAAAAAAAAAAYAAAAAAAAAAQAAAAEAAAAAAAAABQAAAAAAAAAHAgAAAAAAAAEAAAAAAAAA"
    "AAAAAAMAAAAaAAAAEQAAABQvdjEvZGV2L2RldmljZXMvbGlzdAABTAAFTGEvYTsAEkxqYXZhL2xhbmcvT2JqZWN0OwASTGph"
    "dmEvbGFuZy9TdHJpbmc7AApTb3VyY2VGaWxlAAFhAMUBfn5SOHsiYmFja2VuZCI6ImRleCIsImNvbXBpbGF0aW9uLW1v"
    "ZGUiOiJyZWxlYXNlIiwiaGFzLWNoZWNrc3VtcyI6ZmFsc2UsIm1pbi1hcGkiOjI2LCJwZy1tYXAtaWQiOiJkYzE1NmFi"
    "IiwicjgtbW9kZSI6ImZ1bGwiLCJzaGEtMSI6ImZhY2VkZjQxYmJkMjhiNTYzZDFlOWUwOWM1ZjcyZDdjNWNhNTk4ZDUi"
    "LCJ2ZXJzaW9uIjoiOC4yLjItZGV2In0AAAABAAAJ0AEACgAAAAAAAAABAAAAAAAAAAEAAAAIAAAAcAAAAAIAAAADAAAAkAAA"
    "AAMAAAABAAAAnAAAAAUAAAABAAAAqAAAAAYAAAABAAAAsAAAAAEgAAABAAAA0AAAAAIgAAAIAAAA6AAAAAAgAAABAAAABwIA"
    "AAAQAAABAAAAEAIAAA=="
)
PEER_RELEASE_MARKERS = (
    "/v1/dev/", "devpeer", "duovault-peer-fixture", "DUETVAULT-SYNTHETIC-IMAGE", "peer-depart",
)


class ReleaseArtifactTest(unittest.TestCase):
    def test_android_accepts_locked_and_rejects_demo_or_wrong_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake.apk"
            for marker, accepted in (("release_locked_title", True), ("unlockDemo", False), ("unrelated", False)):
                with ZipFile(path, "w") as apk:
                    apk.writestr("classes.dex", b"fake-dex")
                    apk.writestr("AndroidManifest.xml", b"fake-manifest")
                    apk.writestr("resources.arsc", marker.encode("utf-16-le"))
                with self.subTest(marker=marker):
                    if accepted:
                        check_android(path)
                    else:
                        with self.assertRaises(SystemExit):
                            check_android(path)

    def test_android_rejects_dev_otp_code_and_network_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake.apk"
            for name, marker in (("classes.dex", "DevOtpEmulatorTransport"),
                                 ("classes.dex", "http://10.0.2.2:18080"),
                                 ("classes.dex", "DevOtpViewModel"),
                                 ("assets/Journey.tsv", "fake"),
                                 ("classes.dex", "DevOtpScreen"),
                                 ("classes.dex", "DevPeerReadClient"),
                                 ("assets/devpeer.bin", "devpeer.fixture"),
                                 ("resources.arsc", "dev_otp_open"),
                                 ("resources.arsc", "dev_otp_title"),
                                 ("resources.arsc", "dev_otp_network_security_config"),
                                 ("AndroidManifest.xml", "dev_otp_network_security_config"),
                                 ("lib/arm64-v8a/libfake.so", "vault_dev.locked"),
                                 ("assets/fake.bin", "vault_crypto.malformed"),
                                 ("res/xml/dev_otp_network_security_config.xml", "fake")):
                with self.subTest(name=name, marker=marker):
                    entries = {"classes.dex": b"fake-dex", "resources.arsc": b"release_locked_title",
                               "AndroidManifest.xml": b"fake-manifest"}
                    entries[name] = entries.get(name, b"") + marker.encode()
                    with ZipFile(path, "w") as apk:
                        for entry, content in entries.items():
                            apk.writestr(entry, content)
                    with self.assertRaisesRegex(SystemExit, "unexpectedly contains demo marker"):
                        check_android(path)

    def test_android_rejects_actual_r8_renamed_peer_dex(self):
        self.assertTrue(RENAMED_PEER_DEX.startswith(b"dex\n038\0"))
        self.assertIn(b"La/a;", RENAMED_PEER_DEX)
        self.assertNotIn(b"DevPeer", RENAMED_PEER_DEX)
        self.assertNotIn(b"devpeer.", RENAMED_PEER_DEX)
        self.assertIn(b"/v1/dev/devices/list", RENAMED_PEER_DEX)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake.apk"
            with ZipFile(path, "w") as apk:
                apk.writestr("classes.dex", RENAMED_PEER_DEX)
                apk.writestr("AndroidManifest.xml", b"fake-manifest")
                apk.writestr("resources.arsc", b"release_locked_title")
            with self.assertRaisesRegex(SystemExit, "demo marker '/v1/dev/'"):
                check_android(path)

    def test_peer_markers_are_rejected_independently_on_both_platforms(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake.apk"
            app = Path(directory) / "DuoVault.app"
            app.mkdir()
            (app / "Info.plist").write_bytes(b"fake-plist")
            (app / "Release.strings").write_bytes(b"release.locked.title")
            # A normal device route is not the dev path prefix. A valid
            # locked-screen marker remains required on both platforms.
            release = b"/v1/devices/list"
            with ZipFile(path, "w") as apk:
                apk.writestr("classes.dex", release)
                apk.writestr("AndroidManifest.xml", b"fake-manifest")
                apk.writestr("resources.arsc", b"release_locked_title")
            (app / "DuoVault").write_bytes(release)
            check_android(path)
            check_ios(app)
            for marker in PEER_RELEASE_MARKERS:
                for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                    payload = marker.encode(encoding)
                    with self.subTest(platform="android", marker=marker, encoding=encoding):
                        with ZipFile(path, "w") as apk:
                            apk.writestr("classes.dex", release)
                            apk.writestr("classes2.dex", payload)
                            apk.writestr("AndroidManifest.xml", b"fake-manifest")
                            apk.writestr("resources.arsc", b"release_locked_title")
                        with self.assertRaisesRegex(SystemExit, "unexpectedly contains demo marker"):
                            check_android(path)
                    with self.subTest(platform="ios", marker=marker, encoding=encoding):
                        (app / "DuoVault").write_bytes(payload)
                        with self.assertRaisesRegex(SystemExit, "unexpectedly contains demo marker"):
                            check_ios(app)

    def test_entry_names_and_dev_vault_marker(self):
        # Preserve the earlier release-entry hardening even for empty or
        # stripped payloads; the peer markers also cover entry paths.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake.apk"
            for name, data in (("lib/arm64-v8a/libduovault_vault_dev.so", b"stripped"),
                               ("assets/dev-vault/", b""),
                               ("assets/config.bin", b"dev-vault"),
                               *(("assets/" + marker.strip("/") + "/marker", b"")
                                 for marker in PEER_RELEASE_MARKERS)):
                with self.subTest(name=name):
                    with ZipFile(path, "w") as apk:
                        apk.writestr("classes.dex", b"fake-dex")
                        apk.writestr("AndroidManifest.xml", b"fake-manifest")
                        apk.writestr("resources.arsc", b"release_locked_title")
                        apk.writestr(name, data)
                    with self.assertRaisesRegex(SystemExit, "demo marker"):
                        check_android(path)
            app = Path(directory) / "DuoVault.app"
            app.mkdir()
            (app / "DuoVault").write_bytes(b"fake-binary")
            (app / "Info.plist").write_bytes(b"fake-plist")
            (app / "Release.strings").write_bytes(b"release.locked.title")
            for marker in ("dev-vault", *PEER_RELEASE_MARKERS):
                nested = app / "Frameworks" / marker.strip("/") / "marker"
                nested.mkdir(parents=True)
                with self.subTest(marker=marker), self.assertRaisesRegex(SystemExit, "demo marker"):
                    check_ios(app)
                # Delete just the synthetic hierarchy before the next case.
                while nested != app / "Frameworks":
                    nested.rmdir()
                    nested = nested.parent

    def test_ios_rejects_prototype_crypto(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "DuoVault.app"
            path.mkdir()
            (path / "Info.plist").write_bytes(b"fake-plist")
            (path / "Release.strings").write_bytes(b"release.locked.title")
            for marker in ("DevVaultModel", "devvault.open", "vault_dev.locked",
                           "vault_crypto.malformed", "vault_store.io"):
                (path / "DuoVault").write_bytes(marker.encode())
                with self.subTest(marker=marker), self.assertRaisesRegex(SystemExit, "demo marker"):
                    check_ios(path)

    def test_ios_looks_inside_nested_frameworks_and_dylibs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "DuoVault.app"
            nested = path / "Frameworks" / "Fake.framework"
            nested.mkdir(parents=True)
            (path / "Info.plist").write_bytes(b"fake-plist")
            (path / "DuoVault").write_bytes(b"fake-binary")
            (path / "Release.strings").write_bytes(b"release.locked.title")
            check_ios(path)
            for file in (nested / "Fake", path / "Frameworks" / "libfake.dylib"):
                file.write_bytes(b"vault_dev.locked")
                with self.subTest(file=file.name), self.assertRaisesRegex(SystemExit, "demo marker"):
                    check_ios(path)
                file.unlink()

    def test_ios_rejects_debug_localizations_and_demo_symbols(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "DuoVault.app"
            (path / "en.lproj").mkdir(parents=True)
            (path / "Info.plist").write_bytes(b"fake-plist")
            (path / "DuoVault").write_bytes(b"fake-binary")
            (path / "en.lproj" / "Release.strings").write_bytes(b"release.locked.title")
            check_ios(path)
            demo = path / "en.lproj" / "Localizable.strings"
            demo.write_bytes(b"fake-debug-catalog")
            with self.assertRaises(SystemExit):
                check_ios(path)
            demo.unlink()
            (path / "DuoVault").write_bytes(b"unlockDemo")
            with self.assertRaises(SystemExit):
                check_ios(path)
            # Keep the valid release marker while planting test-only OTP
            # transport strings, so each failure proves the forbidden marker.
            for marker in ("Journey.tsv", "JourneyView", "DevOtpClient", "DevOtpLoopbackTransport", "http://127.0.0.1:18080",
                           "DevOtpViewModel", "DevOtpView", "devotp.open", "DevPeerReadClient", "devpeer.fixture"):
                with self.subTest(marker=marker):
                    (path / "DuoVault").write_bytes(b"release.locked.title " + marker.encode())
                    with self.assertRaisesRegex(SystemExit, "unexpectedly contains demo marker"):
                        check_ios(path)


if __name__ == "__main__":
    unittest.main()
