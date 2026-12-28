import unittest
from unittest.mock import patch
from peer_metadata_android_launcher import metadata_config, verify_emulator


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


if __name__ == '__main__':
    unittest.main()
