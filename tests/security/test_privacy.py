"""Candidate privacy guard; optional private matches stay in an ignored file."""
from __future__ import annotations

import os
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCOPES = ("home_mcp_server/security", "tests/security", "docs/security")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def privacy_findings(text: str, denied: tuple[str, ...] = ()) -> set[str]:
    findings: set[str] = set()
    for match in EMAIL.finditer(text):
        domain = match.group(1).casefold()
        if not (
            domain in {"example.com", "example.net", "example.org"}
            or domain.endswith((".invalid", ".test", ".example"))
        ):
            findings.add("non-reserved email domain")
    if any(value.casefold() in text.casefold() for value in denied):
        findings.add("private deny-list match")
    return findings


class CandidatePrivacyTests(unittest.TestCase):
    def test_security_candidate_uses_synthetic_identities(self):
        # .mcp-auth/ is already ignored. Never copy its contents into failures.
        deny_path = ROOT / ".mcp-auth" / "security-privacy-denylist.txt"
        if os.getenv("HOME_MCP_SECURITY_PRIVACY_REQUIRE_DENYLIST") == "1":
            self.assertTrue(deny_path.is_file(), "Private privacy deny-list is required.")
        denied = ()
        if deny_path.is_file():
            denied = tuple(
                line.strip()
                for line in deny_path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
            self.assertTrue(denied, "Private privacy deny-list must not be empty.")
        failures = []
        for scope in SCOPES:
            for path in (ROOT / scope).rglob("*"):
                if path.is_file() and path.suffix in {".py", ".md", ".sql", ".json"}:
                    reasons = privacy_findings(path.read_text(encoding="utf-8"), denied)
                    if reasons:
                        failures.append(f"{path.relative_to(ROOT)}: {', '.join(sorted(reasons))}")
        self.assertEqual(failures, [], "\n".join(failures))

    def test_scan_detects_private_addresses_and_labels_without_echoing_them(self):
        # Construct a non-reserved fixture so the scanner's own source stays clean.
        address = "fixture" + "@" + "mail-provider" + ".com"
        self.assertEqual(privacy_findings(address), {"non-reserved email domain"})
        self.assertEqual(
            privacy_findings("Example Private Label", ("private label",)),
            {"private deny-list match"},
        )
        self.assertEqual(privacy_findings("member@example.invalid"), set())


if __name__ == "__main__":
    unittest.main()
