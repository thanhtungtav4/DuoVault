"""Synthetic shell regression: interrupted fixture build leaves no feature dylib."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PeerHostArtifactCleanup(unittest.TestCase):
    def test_feature_build_target_cleaned_on_failure(self):
        # Fake the compiler, never compile/link or access device credentials.
        # Fail after a partial feature dylib was written, exactly the point at
        # which the old shared target escaped the launcher's EXIT cleanup.
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            external = work / 'external-target'
            external.mkdir()
            (external / 'ordinary').write_text('preserve ordinary cache')
            recording = work / 'target-path'
            shim = work / 'cargo'
            shim.write_text('''#!/bin/sh
set -eu
printf '%s' "$CARGO_TARGET_DIR" > "$RECORDED_TARGET"
mkdir -p "$CARGO_TARGET_DIR/debug"
printf 'synthetic fixture' > "$CARGO_TARGET_DIR/debug/libduovault_vault_dev.dylib"
exit 42
''')
            shim.chmod(0o700)
            env = dict(os.environ, PATH=f'{work}:{os.environ["PATH"]}',
                       CARGO_TARGET_DIR=str(external), DUETVAULT_PEER_CORE_TARGET_DIR=str(external),
                       RECORDED_TARGET=str(recording))
            # Supply fake local tools and cached jar names for the JVM
            # script's preflight; no downloads or actual JDK required.
            (work / "uname").write_text("#!/bin/sh\necho Darwin\n")
            (work / 'uname').chmod(0o700)
            java = work / 'java-home/bin/java'
            java.parent.mkdir(parents=True)
            java.write_text('#!/bin/sh\necho \'openjdk version "17.0.1"\'\n')
            java.chmod(0o700)
            gradle = work / 'gradle'
            for group, artifact, version in [
                ('org.jetbrains.kotlin', 'kotlin-compiler-embeddable', '2.1.0'),
                ('org.jetbrains.kotlin', 'kotlin-stdlib', '2.1.0'),
                ('org.jetbrains.kotlin', 'kotlin-script-runtime', '2.1.0'),
                ('org.jetbrains.kotlin', 'kotlin-reflect', '1.6.10'),
                ('org.jetbrains.kotlin', 'kotlin-daemon-embeddable', '2.1.0'),
                ('org.jetbrains.intellij.deps', 'trove4j', '1.0.20200330'),
                ('org.jetbrains.kotlinx', 'kotlinx-coroutines-core-jvm', '1.6.4'),
                ('org.jetbrains', 'annotations', '13.0'),
                ('net.java.dev.jna', 'jna', '5.19.1'),
                ('com.google.code.gson', 'gson', '2.10.1'),
            ]:
                jar = gradle / 'caches/modules-2/files-2.1' / group / artifact / version / f'{artifact}-{version}.jar'
                jar.parent.mkdir(parents=True)
                jar.touch()
            env.update(JAVA_HOME=str(java.parent.parent), GRADLE_USER_HOME=str(gradle))
            for name in ['verify_peer_upload_host.sh', 'verify_peer_exchange_jvm.sh']:
                with self.subTest(script=name):
                    proc = subprocess.run(['bash', str(ROOT / 'tools/mobile' / name)],
                                          env=env, capture_output=True, check=False)
                    self.assertEqual(proc.returncode, 42, proc.stderr.decode())
                    target = Path(recording.read_text())
                    self.assertNotEqual(target.resolve(), external.resolve())
                    self.assertFalse(target.exists(), 'fixture target survived interrupted build')
                    self.assertEqual(list(external.iterdir()), [external / 'ordinary'])



if __name__ == '__main__':
    unittest.main()
