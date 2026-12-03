import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class SyntheticFixture(unittest.TestCase):
    def test_seed_metadata(self):
        self.assertTrue(json.loads((ROOT / "fixture.json").read_text(encoding="utf-8"))["synthetic"])
        self.assertTrue((ROOT / "task" / "PROMPT.txt").read_text(encoding="utf-8").strip())


if __name__ == "__main__":
    unittest.main()
