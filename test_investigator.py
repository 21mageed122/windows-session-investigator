import unittest
from pathlib import Path
from investigator import read_events, correlate, render


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.events = read_events(Path(__file__).with_name("sample.xml"))

    def test_host_isolation_and_logoff(self):
        result = correlate(self.events)
        self.assertEqual([s["review"] for s in result["sessions"]], [True, False])
        self.assertEqual([e["record"] for e in result["unmatched"]], [6])

    def test_duplicate(self):
        self.assertEqual(correlate(self.events), correlate(self.events + self.events))

    def test_process_before_privileges(self):
        events = self.events[:]
        events[2], events[3] = events[3], events[2]
        self.assertFalse(correlate(events)["sessions"][0]["review"])

    def test_html_escapes_log_data(self):
        self.events[0]["user"] = "<script>"
        self.assertIn("&lt;script&gt;", render(correlate(self.events)))
