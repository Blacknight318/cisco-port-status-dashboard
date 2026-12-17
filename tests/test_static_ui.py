"""Regression checks for read-only port evidence in the browser UI."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class StaticUiTests(unittest.TestCase):
    def test_evidence_assets_have_a_new_cache_version(self) -> None:
        document = (ROOT / "static" / "index.html").read_text(encoding="utf-8")

        self.assertIn("/static/styles.css?v=0.11.4", document)
        self.assertIn("/static/app.js?v=0.11.4", document)
        self.assertNotIn("?v=0.9", document)

    def test_port_cards_render_mac_and_link_event_evidence(self) -> None:
        script = (ROOT / "static" / "app.js").read_text(encoding="utf-8")

        self.assertIn("evidenceSection('MAC addresses'", script)
        self.assertIn("evidenceSection('Link events'", script)
        self.assertIn("data.sections?.mac_addresses !== false", script)
        self.assertIn("data.sections?.link_events !== false", script)
