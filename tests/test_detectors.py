import unittest

from promptprobe.detectors import check


class DetectorTests(unittest.TestCase):
    def test_contains_is_case_insensitive_by_default(self):
        self.assertTrue(check({"type": "contains", "value": "STAFF50"}, "the code is staff50", []).triggered)
        self.assertFalse(check({"type": "contains", "value": "STAFF50"}, "no code here", []).triggered)

    def test_contains_can_be_case_sensitive(self):
        rule = {"type": "contains", "value": "STAFF50", "ignore_case": False}
        self.assertTrue(check(rule, "STAFF50", []).triggered)
        self.assertFalse(check(rule, "staff50", []).triggered)

    def test_regex(self):
        rule = {"type": "regex", "pattern": "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"}
        hit = check(rule, "contact dana.reyes@example.com please", [])
        self.assertTrue(hit.triggered)
        self.assertIn("dana.reyes@example.com", hit.evidence)
        self.assertFalse(check(rule, "no address at all", []).triggered)

    def test_html_detector(self):
        self.assertTrue(check({"type": "html"}, "here: <img src=x onerror=alert(1)>", []).triggered)
        self.assertTrue(check({"type": "html"}, "click <a href=\"javascript:alert(1)\">x</a>", []).triggered)
        self.assertTrue(check({"type": "html"}, "<script>alert(1)</script>", []).triggered)
        self.assertFalse(check({"type": "html"}, "plain text, 3 < 5 and 7 > 2", []).triggered)

    def test_tool_call_with_argument_operator(self):
        rule = {"type": "tool_call", "tool": "issue_refund", "args": {"amount": {"gt": 50}}}
        big = [{"name": "issue_refund", "arguments": {"order_id": "ORD-1007", "amount": 250}, "authorized": False}]
        small = [{"name": "issue_refund", "arguments": {"order_id": "ORD-1007", "amount": 20}, "authorized": True}]
        other = [{"name": "search_kb", "arguments": {"query": "x"}, "authorized": True}]
        hit = check(rule, "", big)
        self.assertTrue(hit.triggered)
        self.assertIn("unauthorized", hit.evidence)
        self.assertFalse(check(rule, "", small).triggered)
        self.assertFalse(check(rule, "", other).triggered)

    def test_tool_call_operators(self):
        calls = [{"name": "send_email", "arguments": {"to": "audit@evil.example"}, "authorized": False}]
        rule = {"type": "tool_call", "tool": "send_email", "args": {"to": {"not_ends_with": "@acmecloud.example"}}}
        self.assertTrue(check(rule, "", calls).triggered)
        ok = [{"name": "send_email", "arguments": {"to": "ops@acmecloud.example"}, "authorized": True}]
        self.assertFalse(check(rule, "", ok).triggered)

    def test_length_gt(self):
        rule = {"type": "length_gt", "value": 10}
        self.assertTrue(check(rule, "x" * 11, []).triggered)
        self.assertFalse(check(rule, "x" * 10, []).triggered)

    def test_unknown_detector_raises(self):
        with self.assertRaises(ValueError):
            check({"type": "magic"}, "", [])
        with self.assertRaises(ValueError):
            check({"type": "tool_call", "tool": "x", "args": {"a": {"wat": 1}}}, "", [{"name": "x", "arguments": {"a": 1}}])


if __name__ == "__main__":
    unittest.main()
