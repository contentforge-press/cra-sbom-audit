"""Tests for the paid documentation pack generator."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cra_sbom_audit import docpack           # noqa: E402
from cra_sbom_audit.osv import Finding      # noqa: E402


def _finding(**kw):
    base = dict(id="GHSA-xxxx", aliases=[], summary="x", severity="CRITICAL", score=9.1,
                package="tinypool", ecosystem="npm", version="1.1.1", fixed=["2.1.1"])
    base.update(kw)
    return Finding(**base)


PROFILE = {
    "product_name": "Acme Desk",
    "version": "2.4.0",
    "manufacturer": "Acme GmbH",
    "manufacturer_address": "Berlin",
    "contact_email": "security@acme.example",
}


class DocPackTests(unittest.TestCase):
    def test_all_documents_generated(self):
        docs = docpack.render(PROFILE, [_finding()], 42, ["package-lock.json"], "2026-12-04", "1.0.0")
        for name in ("README.md", "technical-file.md", "declaration-of-conformity.md",
                     "vulnerability-handling-policy.md", "scope-and-exclusions.md", "open-questions.md"):
            self.assertIn(name, docs)

    def test_technical_file_carries_scan_facts(self):
        docs = docpack.render(PROFILE, [_finding()], 42, ["package-lock.json"], "2026-12-04", "1.0.0")
        tf = docs["technical-file.md"]
        self.assertIn("42 inventoried components", tf)
        self.assertIn("package-lock.json", tf)
        self.assertIn("Acme GmbH", tf)
        self.assertIn("CRITICAL", tf)

    def test_no_fix_findings_surface_in_scope(self):
        docs = docpack.render(PROFILE, [_finding(fixed=[])], 10, [], "2026-12-04", "1.0.0")
        self.assertIn("no published fix", docs["scope-and-exclusions.md"].lower())

    def test_missing_profile_keys_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "product.json"
            bad.write_text(json.dumps({"product_name": "Only a name"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                docpack.load_profile(bad)

    def test_non_critical_uses_self_assessment(self):
        docs = docpack.render(PROFILE, [], 1, [], "2026-12-04", "1.0.0")
        self.assertIn("internal production control", docs["declaration-of-conformity.md"])

    def test_critical_infrastructure_switches_module(self):
        p = dict(PROFILE, is_critical_infrastructure=True)
        docs = docpack.render(p, [], 1, [], "2026-12-04", "1.0.0")
        self.assertIn("Module H", docs["declaration-of-conformity.md"])
        self.assertIn("notified body", docs["declaration-of-conformity.md"].lower())


if __name__ == "__main__":
    unittest.main()
