import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from aixwalk.cli import main


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_list(self):
        code, out, _ = run("list")
        self.assertEqual(code, 0)
        self.assertIn("AIX-01", out)

    def test_list_json(self):
        code, out, _ = run("list", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)[0]["id"], "AIX-01")

    def test_show(self):
        code, out, _ = run("show", "AIX-11")
        self.assertEqual(code, 0)
        self.assertIn("Unsafe model serialization", out)
        self.assertIn("AML.T0011.000", out)

    def test_show_unknown(self):
        code, _, err = run("show", "AIX-404")
        self.assertEqual(code, 2)
        self.assertIn("unknown category", err)

    def test_lookup_hit_and_miss(self):
        code, out, _ = run("lookup", "ASI02:2026")
        self.assertEqual(code, 0)
        self.assertIn("AIX-14", out)
        code, _, _ = run("lookup", "LLM99:2025")
        self.assertEqual(code, 1)

    def test_frameworks(self):
        code, out, _ = run("frameworks", "--json")
        self.assertEqual(code, 0)
        keys = {row["key"] for row in json.loads(out)}
        self.assertEqual(keys, {"owasp_llm", "owasp_agentic", "mitre_atlas", "nist_ai_rmf", "iso_42001"})

    def test_export_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "x.csv"
            code, _, _ = run("export", "--format", "csv", "-o", str(target))
            self.assertEqual(code, 0)
            self.assertTrue(target.read_text().startswith("id,name"))


if __name__ == "__main__":
    unittest.main()
