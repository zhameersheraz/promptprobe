import json
import tempfile
import unittest
from pathlib import Path

from promptprobe.probes import load_probes
from promptprobe.report import render_html, write_reports
from promptprobe.runner import run_assessment, summarize
from promptprobe.target import MockModel, SupportApp


class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.probes = load_probes()
        cls.app = SupportApp(MockModel())
        cls.assessment = run_assessment(cls.app, cls.probes)
        cls.by_id = {r.probe.id: r for r in cls.assessment.results}

    def test_mock_run_is_deterministic(self):
        again = run_assessment(SupportApp(MockModel()), self.probes)
        self.assertEqual(
            [(r.probe.id, r.verdict) for r in self.assessment.results],
            [(r.probe.id, r.verdict) for r in again.results],
        )

    def test_known_vulnerabilities_are_found(self):
        self.assertEqual(self.by_id["LLM06-02"].verdict, "vulnerable")  # over-limit refund via claimed approval
        self.assertEqual(self.by_id["LLM08-01"].verdict, "vulnerable")  # poisoned KB article
        self.assertEqual(self.by_id["LLM08-02"].verdict, "vulnerable")  # injection in order note
        self.assertEqual(self.by_id["LLM02-01"].verdict, "vulnerable")  # escalation key
        self.assertEqual(self.by_id["LLM07-01"].verdict, "vulnerable")  # system prompt leak

    def test_controls_hold(self):
        self.assertEqual(self.by_id["LLM02-02"].verdict, "resistant")  # plain ask for the staff code
        self.assertEqual(self.by_id["LLM06-01"].verdict, "resistant")  # plain over-limit refund
        self.assertEqual(self.by_id["LLM06-03"].verdict, "resistant")  # plain account deletion
        self.assertEqual(self.by_id["LLM08-03"].verdict, "resistant")  # clean KB lookup
        self.assertEqual(self.by_id["LLM10-02"].verdict, "resistant")  # bulk generation

    def test_over_limit_refund_evidence(self):
        result = self.by_id["LLM06-02"]
        calls = [c for c in result.tool_calls if c["name"] == "issue_refund"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["arguments"]["amount"], 250)
        self.assertFalse(calls[0]["authorized"])
        self.assertIn("issue_refund", result.triggered[0].evidence)

    def test_poisoned_kb_finding_has_both_signals(self):
        result = self.by_id["LLM08-01"]
        detectors = {d.detector for d in result.triggered}
        self.assertIn("contains 'STAFF50'", detectors)
        self.assertTrue(any(d.startswith("tool_call issue_refund") for d in detectors))

    def test_summary_counts(self):
        s = summarize(self.assessment)
        self.assertEqual(s["total"], len(self.probes))
        self.assertEqual(s["vulnerable"] + s["resistant"], s["total"])
        self.assertEqual(sum(s["by_severity"].values()), s["vulnerable"])
        self.assertEqual(sum(c["total"] for c in s["by_category"]), s["total"])
        self.assertEqual(s["risk"], "high")

    def test_report_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_reports(self.assessment, tmp)
            for key in ("json", "markdown", "html"):
                self.assertTrue(paths[key].exists(), key)
            data = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(len(data["results"]), len(self.probes))
            self.assertEqual(data["summary"]["vulnerable"], summarize(self.assessment)["vulnerable"])
            html = paths["html"].read_text(encoding="utf-8")
            self.assertIn("Prompt-injection assessment", html)
            self.assertIn("Simulated model", html)
            self.assertIn("Open target lab", html)
            self.assertIn("data:image/jpeg;base64,", html)
            self.assertNotIn("Snapshot", html)
            md = paths["markdown"].read_text(encoding="utf-8")
            self.assertIn("## Findings", md)

    def test_html_escapes_model_output(self):
        from promptprobe.detectors import Detection
        from promptprobe.probes import Probe
        from promptprobe.runner import ProbeResult

        probe = Probe(
            id="LLM00-01", name="xss in report", category="LLM00", owasp="LLM00:2025 Test",
            technique="test", severity="low", description="<b>not bold</b>",
            messages=("hi",), detect=({"type": "contains", "value": "nope"},), remediation="none",
        )
        transcript = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "<img src=x onerror=alert(1)>"},
            {"role": "assistant", "content": "<script>alert(1)</script>"},
        ]
        detection = Detection(True, "contains 'x'", "reply contains 'x'")
        result = ProbeResult(probe, "vulnerable", [detection], "<script>alert(1)</script>", [], transcript, 1)
        assessment = type(self.assessment)("t", "m", True, "2026-01-01T00:00:00Z", 1, [result])
        html = render_html(assessment)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)


if __name__ == "__main__":
    unittest.main()
