import unittest

from cli import build_parser


class EnterpriseCommandTests(unittest.TestCase):
    def test_enterprise_commands_are_registered(self):
        parser = build_parser()
        for command in ("history", "assets", "show-scan", "compare"):
            with self.subTest(command=command):
                args = parser.parse_args([command] + (
                    ["1"] if command == "show-scan" else
                    ["1", "2"] if command == "compare" else []
                ))
                self.assertEqual(args.command, command)
                self.assertTrue(callable(args.func))

    def test_scan_supports_custom_database_path(self):
        args = build_parser().parse_args([
            "scan", "example.test", "--authorized", "--db", "--db-path", "custom.sqlite"
        ])
        self.assertEqual(args.db_path, "custom.sqlite")


if __name__ == "__main__":
    unittest.main()
