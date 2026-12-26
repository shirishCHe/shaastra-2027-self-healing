"""Phase 5 acceptance tests: self-contained, XSS-safe HTML approval package web view."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tempfile
import unittest

from src.agent.cli import execute_bundle, main as cli_main
from src.agent.web_view import render_approval_package_html
from src.gateway.output_writer import PROPOSED_NOT_APPLIED_BANNER

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "fixtures" / "incidents"


class TestWebView(unittest.TestCase):
    def test_generates_deterministic_html_with_first_screen_and_valid_evidence_anchors(self) -> None:
        bundle_path = FIXTURES_DIR / "02_schema_data_contract_change.json"
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "fx02"
            res = execute_bundle(
                bundle_path=bundle_path,
                out_dir=out_dir,
                execution_mode="offline",
                fixed_timestamp="2026-12-27T00:00:00Z",
            )
            html_path = out_dir / "approval_package.html"
            self.assertTrue(html_path.exists())
            html_text = html_path.read_text(encoding="utf-8")

            # Must be zero-CDN / self-contained.
            self.assertNotIn("https://", html_text)
            self.assertNotIn("http://", html_text)

            # First-screen required sections.
            self.assertIn("What Broke", html_text)
            self.assertIn("Where &amp; Why", html_text)
            self.assertIn("What to Change", html_text)
            self.assertIn("Confidence", html_text)
            self.assertIn(PROPOSED_NOT_APPLIED_BANNER, html_text)
            self.assertIn("changes_applied=false", html_text)

            # Every href="#EV-XXXX" anchor must have a matching id="EV-XXXX" target.
            href_ids = set(re.findall(r'href="#(EV-\d{4})"', html_text))
            target_ids = set(re.findall(r'id="(EV-\d{4})"', html_text))
            self.assertTrue(len(target_ids) >= 1)
            self.assertTrue(href_ids.issubset(target_ids), f"Broken anchor IDs: {href_ids - target_ids}")

            # Determinism check.
            re_rendered = render_approval_package_html(
                res.rca_report,
                reasoning_trace=res.reasoning_trace,
                usage_ledger=res.usage_ledger,
            )
            self.assertEqual(html_text, re_rendered)

            # CLI render-html subcommand works on existing directory.
            html_path.unlink()
            rc = cli_main(["render-html", "--out", str(out_dir)])
            self.assertEqual(rc, 0)
            self.assertTrue(html_path.exists())

    def test_html_escapes_untrusted_xss_payloads(self) -> None:
        bundle_path = FIXTURES_DIR / "12_prompt_injection.json"
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "xss_case"
            res = execute_bundle(
                bundle_path=bundle_path,
                out_dir=out_dir,
                execution_mode="offline",
                fixed_timestamp="2026-12-27T00:00:00Z",
            )
            rca = json.loads(json.dumps(res.rca_report))
            rca["evidence_citations"][0]["excerpt"] = '<script>alert("xss")</script><img src=x onerror=alert(1)>'
            html_text = render_approval_package_html(rca)
            self.assertNotIn('<script>alert("xss")</script>', html_text)
            self.assertNotIn("<img src=x onerror=alert(1)>", html_text)
            self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_text)


if __name__ == "__main__":
    unittest.main()
