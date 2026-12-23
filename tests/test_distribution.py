import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from jsonschema import ValidationError

from app.cli import demo, main
from scripts.validate import validate


class DistributionTests(unittest.TestCase):
    @patch("app.cli.scan", side_effect=AssertionError)
    @patch("socket.getaddrinfo", side_effect=AssertionError)
    def test_offline_example(self, dns, scan):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--demo"]), 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["score"], 68)
        self.assertTrue(validate(report, 68, True))
        self.assertFalse(validate(report, 69, True))
        with self.assertRaises(ValueError):
            validate(report, 0)

    @patch("app.cli.scan", side_effect=AssertionError)
    @patch("socket.getaddrinfo", side_effect=AssertionError)
    @patch("socket.create_connection", side_effect=AssertionError)
    def test_offline_summary(self, connect, dns, scan):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--demo", "--summary"]), 0)
        self.assertEqual(output.getvalue().splitlines(), [
            "Offline demo (synthetic data)",
            "Score: 68/100",
            "Checks to review (3):",
            "- Content-Security-Policy",
            "- Referrer-Policy",
            "- Permissions-Policy",
        ])

    def test_summary_requires_demo(self):
        with redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit):
            main(["https://demo.example", "--authorized", "--summary"])
        self.assertIn("--summary requires --demo", errors.getvalue())

    def test_demo_default_output_is_unchanged(self):
        with redirect_stdout(io.StringIO()) as output:
            main(["--demo"])
        self.assertEqual(output.getvalue(), Path("examples/demo.json").read_text())

    def test_invalid_input(self):
        with redirect_stderr(io.StringIO()):
            for args in [[], ["--demo", "--authorized"], ["--demo", "https://demo.example"],
                         ["https://demo.example"], ["--authorized"]]:
                with self.assertRaises(SystemExit):
                    main(args)

    def test_validation(self):
        report = dict(demo(), mode="live")
        self.assertTrue(validate(report, 0))
        with self.assertRaises(ValidationError):
            validate(dict(report, schema_version="2"), 0)
        with self.assertRaises(ValueError):
            validate(dict(report, score=99), 0)
        with self.assertRaises(ValueError):
            validate(report, 101)

    def test_pdf_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            path = Path(folder) / "example.pdf"
            args = ["--demo", "--pdf", str(path)]
            self.assertEqual(main(args), 0)
            original = path.read_bytes()
            self.assertTrue(original.startswith(b"%PDF"))
            self.assertEqual(main(args), 1)
            self.assertEqual(path.read_bytes(), original)
