import tempfile
import unittest
from pathlib import Path

from omni_vapt.wordlist import load_paths, validate_path


class WordlistTests(unittest.TestCase):
    def test_default_paths_are_bounded(self):
        self.assertLessEqual(len(load_paths(max_paths=4)), 4)

    def test_custom_paths_ignore_comments_and_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "paths.txt"
            path.write_text("# comment\nadmin\napi/v1\nadmin\n", encoding="utf-8")
            self.assertEqual(load_paths(path), ["admin", "api/v1"])

    def test_rejects_traversal(self):
        for value in ("../etc/passwd", "admin/../../secret", "/../etc"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_path(value)

    def test_rejects_query_and_fragment(self):
        with self.assertRaises(ValueError):
            validate_path("admin?debug=1")
        with self.assertRaises(ValueError):
            validate_path("admin#fragment")

    def test_rejects_invalid_max_paths(self):
        with self.assertRaises(ValueError):
            load_paths(max_paths=1001)


if __name__ == "__main__":
    unittest.main()
