import pathlib
import unittest

import check_ios_release_gate as gate


class IosReleaseGateTests(unittest.TestCase):
    def test_repo_passes_gate(self):
        self.assertEqual(gate.check(gate.ROOT), [])

    def test_demo_file_set_is_not_empty(self):
        self.assertGreaterEqual(len(gate.DEMO_FILES), 10)


if __name__ == "__main__":
    unittest.main()
