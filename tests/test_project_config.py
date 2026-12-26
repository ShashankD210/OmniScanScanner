import pathlib
import tomllib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]


class ProjectConfigTests(unittest.TestCase):
    def test_documented_cli_command_is_registered(self):
        with (ROOT / "pyproject.toml").open("rb") as config_file:
            config = tomllib.load(config_file)

        self.assertEqual(config["project"]["scripts"]["omni-vapt"], "cli:main")
        self.assertNotIn("nomni-vapt", config["project"]["scripts"])


if __name__ == "__main__":
    unittest.main()
