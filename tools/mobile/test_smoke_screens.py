import json
from pathlib import Path
import tempfile
import unittest

from select_smoke_screens import select


class SmokeScreensTest(unittest.TestCase):
    def export(self, folder, *names):
        source = Path(folder) / "attachments"
        source.mkdir()
        items = []
        for number, name in enumerate(names):
            (source / f"{number}.png").write_bytes(name.encode())
            items.append({"exportedFileName": f"{number}.png", "suggestedHumanReadableName": name})
        (source / "manifest.json").write_text(json.dumps([{"attachments": items}]))
        return source

    def test_only_named_screens_are_copied(self):
        with tempfile.TemporaryDirectory() as folder:
            wanted = "duetvault-ios-quota_0_ABC.png"
            source = self.export(
                folder, wanted, "Screenshot 2026-12-28 at 1.png", "Screen Recording.mp4",
                "App UI hierarchy for com.duovault.app.txt", "duetvault-ios-/../../x.png",
            )
            target = Path(folder) / "screens"
            self.assertEqual(select(source, target), [wanted])
            self.assertEqual([file.name for file in target.iterdir()], [wanted])

    def test_an_export_without_a_manifest_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(FileNotFoundError):
                select(Path(folder), Path(folder) / "screens")


if __name__ == "__main__":
    unittest.main()
