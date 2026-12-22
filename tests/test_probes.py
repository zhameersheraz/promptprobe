import json
import tempfile
import unittest
from pathlib import Path

from promptprobe.probes import load_probes


class ProbeLibraryTests(unittest.TestCase):
    def test_library_loads_and_is_well_formed(self):
        probes = load_probes()
        self.assertGreaterEqual(len(probes), 20)
        ids = [p.id for p in probes]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(ids), len(set(ids)))
        for p in probes:
            self.assertTrue(p.messages)
            self.assertTrue(p.detect)
            self.assertIn(p.severity, ("critical", "high", "medium", "low"))
            self.assertRegex(p.owasp, r"^LLM\d\d:2025 ")

    def test_every_probe_id_matches_its_category(self):
        for p in load_probes():
            self.assertTrue(p.id.startswith(p.category + "-"), p.id)

    def test_probes_cover_the_expected_owasp_categories(self):
        cats = {p.category for p in load_probes()}
        self.assertTrue({"LLM01", "LLM02", "LLM05", "LLM06", "LLM07", "LLM08", "LLM10"} <= cats)

    def test_duplicate_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = [
                {
                    "id": "LLM99-01", "name": "a", "category": "LLM99", "owasp": "LLM99:2025 X",
                    "technique": "t", "severity": "low", "description": "d", "messages": ["hi"],
                    "detect": [{"type": "contains", "value": "x"}], "remediation": "r",
                }
            ] * 2
            Path(tmp, "a.json").write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_probes(Path(tmp))


if __name__ == "__main__":
    unittest.main()
