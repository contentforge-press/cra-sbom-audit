"""Unit tests: parsers must pin versions or say nothing."""
import json
import tempfile
import unittest
from pathlib import Path

from cra_sbom_audit.manifests import scan_repository
from cra_sbom_audit import sbom, report
from cra_sbom_audit.osv import Finding


def build_tree(files: dict[str, str]) -> Path:
    root = Path(tempfile.mkdtemp())
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


class TestParsers(unittest.TestCase):
    def test_package_lock_v3(self):
        root = build_tree({"package-lock.json": json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app", "version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.20", "license": "MIT"},
                "node_modules/a/node_modules/minimist": {"version": "1.2.5"},
            },
        })})
        comps, used = scan_repository(root)
        names = {c.name: c.version for c in comps}
        self.assertEqual(names["lodash"], "4.17.20")
        self.assertEqual(names["minimist"], "1.2.5")
        self.assertEqual(used, ["package-lock.json"])

    def test_requirements_pins_only(self):
        root = build_tree({"requirements.txt": "requests==2.19.1\nflask>=2.0\n# comment\nnumpy==1.21.0 ; python_version>'3'\n"})
        comps, _ = scan_repository(root)
        self.assertEqual({c.name for c in comps}, {"requests", "numpy"})
        self.assertTrue(all(c.version for c in comps))

    def test_composer_and_cargo(self):
        root = build_tree({
            "composer.lock": json.dumps({"packages": [{"name": "monolog/monolog", "version": "v2.0.0"}]}),
            "Cargo.lock": '[[package]]\nname = "tokio"\nversion = "1.0.0"\n',
        })
        comps, _ = scan_repository(root)
        self.assertEqual({(c.ecosystem, c.name) for c in comps},
                         {("Packagist", "monolog/monolog"), ("crates.io", "tokio")})

    def test_no_lockfile_returns_empty(self):
        root = build_tree({"main.py": "print(1)"})
        comps, used = scan_repository(root)
        self.assertEqual(comps, [])
        self.assertEqual(used, [])

    def test_dedup_across_roots(self):
        root = build_tree({
            "a/package-lock.json": json.dumps({"packages": {"node_modules/x": {"version": "1.0.0"}}}),
            "b/package-lock.json": json.dumps({"packages": {"node_modules/x": {"version": "1.0.0"}}}),
        })
        comps, _ = scan_repository(root)
        self.assertEqual(len(comps), 1)


class TestGoSum(unittest.TestCase):
    def test_go_sum_yields_each_module_once(self):
        root = build_tree({"go.sum": (
            "github.com/x/y v1.2.3 h1:aaa\n"
            "github.com/x/y v1.2.3/go.mod h1:bbb\n"
            "github.com/x/y v1.2.3/go.mod h1:ccc\n"
        )})
        comps, used = scan_repository(root)
        self.assertEqual(len(comps), 1, "duplicate go.sum lines must collapse")
        self.assertEqual(comps[0].name, "github.com/x/y")
        self.assertEqual(comps[0].version, "1.2.3")
        self.assertIn("go.sum", used)


class TestOutputs(unittest.TestCase):
    def test_sbom_is_cyclonedx_shaped(self):
        root = build_tree({"package-lock.json": json.dumps(
            {"packages": {"node_modules/x": {"version": "1.0.0", "license": "MIT"}}})})
        comps, _ = scan_repository(root)
        bom = sbom.build(comps, "demo", "1.0.0", 2)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.5")
        self.assertEqual(bom["components"][0]["purl"], "pkg:npm/x@1.0.0")
        self.assertEqual(bom["components"][0]["licenses"][0]["license"]["id"], "MIT")

    def test_report_declares_limitations(self):
        f = Finding("GHSA-x", [], "proto pollution", "HIGH", 7.5, "lodash", "npm", "4.17.20", ["4.17.21"],
                    "https://osv.dev/vulnerability/GHSA-x")
        md = report.render("demo", [], [f], [], [], "1.0.0", "2026-12-04")
        self.assertIn("Limitations", md)
        self.assertIn("conformity assessment", md)
        self.assertIn("4.17.21", md)


if __name__ == "__main__":
    unittest.main()
