import subprocess
import tempfile
import unittest
from pathlib import Path
from shlex import split
from unittest.mock import patch
from peer_metadata_android_launcher import main, metadata_config, verify_emulator


class PeerMetadataAndroidGuard(unittest.TestCase):
    def test_refuses_real_device_or_unowned_avd(self):
        for serial, avd in [('physical', 'duetvault_test'), ('emulator-5554', 'personal')]:
            with self.subTest(serial=serial), patch('peer_metadata_android_launcher.call') as call, self.assertRaises(RuntimeError):
                verify_emulator('adb', serial, avd)
            call.assert_not_called()

    def test_ownership_platform_and_single_device(self):
        good = ['List of devices attached\nemulator-5554\tdevice', 'duetvault_test\nOK', '29', 'x86_64', 'ranchu']
        with patch('peer_metadata_android_launcher.call', side_effect=good):
            verify_emulator('adb', 'emulator-5554', 'duetvault_test')
        for index, wrong in [(0, good[0] + '\nphysical\tdevice'), (1, 'other\nOK'), (2, '33'), (3, 'arm64-v8a'), (4, 'physical')]:
            values = good.copy(); values[index] = wrong
            with self.subTest(index=index), patch('peer_metadata_android_launcher.call', side_effect=values), self.assertRaises(RuntimeError):
                verify_emulator('adb', 'emulator-5554', 'duetvault_test')

    def test_fake_config_strict_boundary(self):
        env = {'DUETVAULT_PEER_HOST_PORT': '18080', 'DUETVAULT_PEER_EXPECT_JOINED': '1',
               'DUETVAULT_PEER_OWNER_PROOF': '1'*64, 'DUETVAULT_PEER_MEMBER_PROOF': '2'*64,
               'DUETVAULT_PEER_OWNER_DEVICE': '11111111-2222-4333-8444-555555555555',
               'DUETVAULT_PEER_MEMBER_DEVICE': '21111111-2222-4333-8444-555555555555',
               'DUETVAULT_PEER_SPACE': 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'}
        self.assertIn('"joined":true', metadata_config(env))
        for key, value in [('DUETVAULT_PEER_HOST_PORT','0'),('DUETVAULT_PEER_EXPECT_JOINED','maybe'),('DUETVAULT_PEER_MEMBER_PROOF','1'*64),('DUETVAULT_PEER_OWNER_DEVICE','bad')]:
            with self.subTest(key=key), self.assertRaises((RuntimeError, ValueError)):
                metadata_config({**env, key: value})

    def run_launcher(self, failure, preexisting=False):
        # Execute the actual remote shell commands on a synthetic, isolated
        # stand-in cache. No emulator, provider or real fixture capability.
        with tempfile.TemporaryDirectory() as work:
            cache = Path(work) / "cache"
            cache.mkdir()
            config = cache / "duovault-peer-fixture.json"
            if preexisting:
                config.write_text("existing fixture")
            commands = []

            def fake_call(adb, serial, *args, timeout=5, input_text=None):
                commands.append(args)
                if args[:2] == ("shell", "am"):
                    if failure == "instrumentation":
                        raise subprocess.TimeoutExpired("fake instrumentation", 1)
                    if failure == "replacement":
                        config.unlink()
                        config.write_text("replacement fixture")
                        raise subprocess.TimeoutExpired("fake instrumentation", 1)
                    config.unlink()
                    return "OK (1 test)"
                # Old and new variants send the shell command in either form.
                argv = split(args[-1]) if args[1] == "-T" else list(args[1:])
                assert argv[:2] == ["run-as", "com.duovault.app"]
                argv = argv[2:]
                if input_text is not None and failure == "partial":
                    # Synthetic interrupted cat before atomic publication.
                    argv[-1] = argv[-1].split(" && ln ", 1)[0]
                result = subprocess.run(argv, cwd=work, text=True, input=input_text,
                                        capture_output=True, check=False)
                if result.returncode:
                    raise RuntimeError("synthetic command failed")
                if input_text is not None and failure in ("write", "partial"):
                    # ADB's response is lost after the device persisted data.
                    raise subprocess.TimeoutExpired("fake write", 1)
                return result.stdout.strip()

            with patch('peer_metadata_android_launcher.sys.argv', ['launcher','adb','emulator-5554','duetvault_test']), \
                    patch('peer_metadata_android_launcher.metadata_config', return_value='{"synthetic":true}'), \
                    patch('peer_metadata_android_launcher.verify_emulator'), \
                    patch('peer_metadata_android_launcher.call', side_effect=fake_call), \
                    patch('builtins.print'):
                if failure or preexisting:
                    with self.assertRaises((RuntimeError, subprocess.TimeoutExpired)):
                        main()
                else:
                    main()
            if preexisting:
                self.assertEqual(config.read_text(), "existing fixture")
                self.assertEqual(list(cache.iterdir()), [config])
            elif failure == "replacement":
                self.assertEqual(config.read_text(), "replacement fixture")
                self.assertEqual(list(cache.iterdir()), [config])
            else:
                self.assertEqual(list(cache.iterdir()), [], "synthetic plaintext survived launcher")

    def test_write_response_timeout_removes_persisted_plaintext(self):
        self.run_launcher("write")

    def test_partial_write_timeout_and_replacement_are_safe(self):
        self.run_launcher("partial")
        self.run_launcher("replacement")

    def test_instrumentation_timeout_removes_plaintext(self):
        self.run_launcher("instrumentation")

    def test_success_and_preexisting_fixture(self):
        self.run_launcher(None)
        self.run_launcher(None, preexisting=True)


if __name__ == '__main__':
    unittest.main()
