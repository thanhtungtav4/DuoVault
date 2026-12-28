"""Both apps use the same mutation-neutral rollback-marker notice."""
import json
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]


class VaultUnsettledCopyTests(unittest.TestCase):
    def test_notice_matches_android_in_both_languages(self):
        catalog = json.loads((ROOT / "ios/DuoVault/Resources/Localizable.xcstrings").read_text())
        notice = catalog["strings"]["devvault.error.unsettled"]["localizations"]
        for language, folder in (("vi", "values"), ("en", "values-en")):
            with self.subTest(language=language):
                path = ROOT / "android/app/src/devVault/res" / folder / "strings_devvault.xml"
                android = ET.parse(path).find("string[@name='devvault_error_unsettled']")
                self.assertIsNotNone(android)
                self.assertEqual(notice[language]["stringUnit"]["value"], android.text)


if __name__ == "__main__":
    unittest.main()
