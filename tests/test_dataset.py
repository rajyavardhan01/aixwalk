import json
import re
import unittest
from pathlib import Path

from aixwalk import data
from aixwalk.export import render

ROOT = Path(__file__).resolve().parents[1]


class DatasetIntegrity(unittest.TestCase):
    def test_category_ids_unique_and_sequential(self):
        ids = [c.id for c in data.categories()]
        self.assertEqual(len(ids), len(set(ids)))
        for n, cid in enumerate(ids, start=1):
            self.assertEqual(cid, f"AIX-{n:02d}")

    def test_required_fields_present(self):
        for cat in data.categories():
            with self.subTest(cat=cat.id):
                self.assertTrue(cat.name.strip())
                self.assertTrue(cat.summary.strip().endswith("."))
                self.assertTrue(cat.lifecycle)
                self.assertTrue(cat.layers)
                self.assertTrue(any(cat.mappings[k] for k in data.MAPPING_KEYS))

    def test_vocabularies_respected(self):
        vocab = data.raw_dataset()["vocabularies"]
        for cat in data.categories():
            with self.subTest(cat=cat.id):
                self.assertTrue(set(cat.lifecycle) <= set(vocab["lifecycle"]))
                self.assertTrue(set(cat.layers) <= set(vocab["layer"]))
                if cat.adversarial_category is not None:
                    self.assertIn(cat.adversarial_category, vocab["adversarial_category"])
                self.assertIn(cat.persistence, {"session", "permanent", "variable"})
                self.assertIn(
                    cat.detection_difficulty, {"low", "medium", "high", "very_high"}
                )

    def test_every_mapped_identifier_exists_in_reference_data(self):
        for key in data.MAPPING_KEYS:
            known = set(data.framework_titles(key))
            for cat in data.categories():
                for identifier in cat.mappings[key]:
                    with self.subTest(cat=cat.id, framework=key, identifier=identifier):
                        self.assertIn(identifier, known)

    def test_no_duplicate_ids_within_a_mapping(self):
        for cat in data.categories():
            for key, ids in cat.mappings.items():
                with self.subTest(cat=cat.id, framework=key):
                    self.assertEqual(len(ids), len(set(ids)))

    def test_cwe_format(self):
        for cat in data.categories():
            for cwe in cat.cwe:
                self.assertRegex(cwe, r"^CWE-\d+$")

    def test_every_owasp_entry_is_covered(self):
        for key in ("owasp_llm", "owasp_agentic"):
            covered = {i for c in data.categories() for i in c.mappings[key]}
            with self.subTest(framework=key):
                self.assertEqual(covered, set(data.framework_titles(key)))

    def test_reference_files_well_formed(self):
        id_patterns = {
            "owasp_llm": r"^LLM(0[1-9]|10):2025$",
            "owasp_agentic": r"^ASI(0[1-9]|10):2026$",
            "mitre_atlas": r"^AML\.T\d{4}(\.\d{3})?$",
            "nist_ai_rmf": r"^(GOVERN|MAP|MEASURE|MANAGE) \d+\.\d+$",
            "iso_42001": r"^A\.(\d|10)$",
        }
        for key, pattern in id_patterns.items():
            fw = data.framework(key)
            with self.subTest(framework=key):
                self.assertTrue(fw["items"])
                for item in fw["items"]:
                    self.assertRegex(item["id"], pattern)
                    self.assertTrue(item["title"].strip())
        self.assertEqual(len(data.framework("nist_ai_rmf")["items"]), 72)


class Queries(unittest.TestCase):
    def test_get_is_case_insensitive(self):
        self.assertEqual(data.get("aix-04").name, "System prompt leakage")
        with self.assertRaises(KeyError):
            data.get("AIX-99")

    def test_lookup_exact_and_parent(self):
        exact = {c.id for c, _ in data.lookup("AML.T0051.001")}
        self.assertEqual(exact, {"AIX-02"})
        parent = {c.id for c, _ in data.lookup("aml.t0051")}
        self.assertTrue({"AIX-01", "AIX-02"} <= parent)

    def test_lookup_owasp_without_year(self):
        self.assertEqual(
            {c.id for c, _ in data.lookup("LLM07")}, {c.id for c, _ in data.lookup("LLM07:2025")}
        )

    def test_lookup_nist_whitespace_tolerant(self):
        self.assertTrue(data.lookup("measure  2.10"))
        self.assertFalse(data.lookup("MEASURE 2.1"))  # must not prefix-match 2.10

    def test_atlas_subtechnique_title_includes_parent(self):
        self.assertEqual(
            data.title_for("mitre_atlas", "AML.T0051.001"), "LLM Prompt Injection: Indirect"
        )
        self.assertEqual(data.title_for("mitre_atlas", "AML.T0054"), "LLM Jailbreak")
        self.assertEqual(data.title_for("mitre_atlas", "AML.T9999"), "")


class Exports(unittest.TestCase):
    def test_markdown_in_sync_with_dataset(self):
        committed = (ROOT / "CROSSWALK.md").read_text(encoding="utf-8")
        self.assertEqual(
            committed,
            render("md"),
            "CROSSWALK.md is stale: run `python -m aixwalk export --format md -o CROSSWALK.md`",
        )

    def test_csv_has_one_row_per_category(self):
        rows = render("csv").strip().splitlines()
        self.assertEqual(len(rows), 1 + len(data.categories()))

    def test_json_roundtrip_and_expanded_titles(self):
        doc = json.loads(render("json", expand_titles=True))
        self.assertEqual(len(doc["categories"]), len(data.categories()))
        first = doc["categories"][0]
        self.assertIn("mapping_titles", first)
        self.assertEqual(first["mapping_titles"]["owasp_llm"]["LLM01:2025"], "Prompt Injection")


class HygieneChecks(unittest.TestCase):
    def test_no_iso_text_reproduced(self):
        for item in data.framework("iso_42001")["items"]:
            self.assertLess(len(item["title"]), 60)

    def test_markdown_has_no_unescaped_pipes_in_names(self):
        for cat in data.categories():
            self.assertNotIn("|", cat.name)
            self.assertIsNone(re.search(r"\s{2,}", cat.summary))


if __name__ == "__main__":
    unittest.main()
