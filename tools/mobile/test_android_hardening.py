"""Local source/build controls for the emulator-only development boundary."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class AndroidHardeningTest(unittest.TestCase):
    def test_factory_checks_emulator_before_context_or_storage(self):
        source = (ROOT / 'android/app/src/devVault/java/com/duovault/app/feature/devvault/DevVaultPlatform.kt').read_text()
        factory = source.split('internal fun devVaultOnThisDevice(', 1)[1]
        guard = factory.find('devOtpEmulatorAvailable()')
        self.assertGreaterEqual(guard, 0)
        self.assertLess(guard, factory.index('noBackupFilesDir'))

    def test_normal_ci_detects_relevant_build_inputs(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text()
        android_filter = workflow.split('            android:\n', 1)[1].split('\n\n', 1)[0]
        for path in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo/**', 'core/**/Cargo.toml', 'core/**/build.rs', '.github/workflows/android-runtime.yml'):
            with self.subTest(path=path):
                self.assertIn(f"'{path}'", android_filter)

    def test_default_android_verify_scans_release_with_dev_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'tools/mobile').mkdir(parents=True)
            (root / 'android').mkdir()
            for filename in ('verify.sh', 'check_release_artifact.py'):
                shutil.copy(ROOT / 'tools/mobile' / filename, root / 'tools/mobile' / filename)
            # Some Python versions exit 5 for empty unittest discovery;
            # keep the fixture's test phase genuinely successful.
            (root / 'tools/mobile/test_fixture.py').write_text('import unittest\nclass Fixture(unittest.TestCase):\n    def test_ok(self): pass\n')
            fake_gradle = root / 'android/gradlew'
            fake_gradle.write_text('''#!/usr/bin/env python3
import os, sys
from pathlib import Path
from zipfile import ZipFile
path = Path('app/build/outputs/apk/release/app-release-unsigned.apk')
path.parent.mkdir(parents=True, exist_ok=True)
with ZipFile(path, 'w') as archive:
    archive.writestr('classes.dex', b'fake-dex')
    archive.writestr('AndroidManifest.xml', b'fake-manifest')
    archive.writestr('resources.arsc', b'release_locked_title')
    if '-PduetvaultDevVault=true' in sys.argv and os.environ.get('FIXTURE_BAD_RELEASE') == 'true':
        archive.writestr('assets/bad.bin', b'dev-vault')
''')
            fake_gradle.chmod(0o755)
            command = ['bash', str(root / 'tools/mobile/verify.sh'), 'android']
            good = subprocess.run(command, cwd=root, env={**os.environ, 'FIXTURE_BAD_RELEASE': 'false'}, capture_output=True, text=True)
            self.assertEqual(0, good.returncode)
            bad = subprocess.run(command, cwd=root, env={**os.environ, 'FIXTURE_BAD_RELEASE': 'true'}, capture_output=True, text=True)
            self.assertNotEqual(0, bad.returncode)
            self.assertIn('demo marker', bad.stderr + bad.stdout)


if __name__ == '__main__':
    unittest.main()
