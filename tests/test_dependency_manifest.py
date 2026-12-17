"""Regression checks for the pinned dependency input/closure contract."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


def pinned_requirements(path: Path) -> set[str]:
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


class DependencyManifestTests(unittest.TestCase):
    def test_testclient_input_and_closure_are_pinned(self) -> None:
        inputs = pinned_requirements(ROOT / "requirements.in")
        closure = pinned_requirements(ROOT / "requirements.txt")

        self.assertIn("httpx==0.28.1", inputs)
        self.assertTrue(
            {
                "certifi==2026.10.19",
                "httpcore==1.0.9",
                "httpx==0.28.1",
                "sniffio==1.3.1",
            }.issubset(closure)
        )
