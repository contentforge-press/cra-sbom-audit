"""CLI entry point."""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import subprocess
from pathlib import Path

from . import docpack, osv, report, sbom
from .manifests import scan_repository

__version__ = "1.1.0"


def _git_sha(root: Path) -> str | None:
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, timeout=10).stdout.strip() or None
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cra-sbom-audit",
                                 description="CRA readiness scan: CycloneDX SBOM + OSV vulnerability cross-check.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--out", default="cra-report")
    ap.add_argument("--name", default=None, help="repository label for the report header")
    ap.add_argument("--fail-on", choices=["none", "medium", "high", "critical"], default="none")
    ap.add_argument("--skip-vulns", action="store_true", help="SBOM only, no network calls")
    ap.add_argument("--product", default=None,
                    help="product profile JSON; enables the paid documentation pack")
    ap.add_argument("--pack-out", default=None, help="where to write the documentation pack")
    args = ap.parse_args(argv)

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"path not found: {root}")
        return 2

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    label = args.name or root.name

    components, manifests = scan_repository(root)
    print(f"components: {len(components)}  manifests: {len(manifests)}")

    findings, warnings = ([], ["vulnerability matching skipped"]) if args.skip_vulns else osv.query(components)
    print(f"findings: {len(findings)}")

    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")
    bom = sbom.build(components, label, __version__, len(findings))
    (out / "sbom.cyclonedx.json").write_text(json.dumps(bom, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps(
        [f.__dict__ for f in findings], indent=2, ensure_ascii=False), encoding="utf-8")
    md = report.render(label, components, findings, manifests, warnings, __version__, stamp, _git_sha(root))
    (out / "report.md").write_text(md, encoding="utf-8")
    print(f"written: {out}/sbom.cyclonedx.json  {out}/findings.json  {out}/report.md")

    if args.product:
        try:
            profile = docpack.load_profile(Path(args.product))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"product profile rejected: {exc}")
            return 2
        pack_dir = Path(args.pack_out or (out / "doc-pack"))
        docs = docpack.render(profile, findings, len(components), manifests, stamp, __version__)
        written = docpack.write(pack_dir, docs)
        print(f"doc-pack: {len(written)} documents in {pack_dir}/")

    threshold = {"none": 99, "critical": 4, "high": 3, "medium": 2}[args.fail_on]
    worst = max((f.rank for f in findings), default=0)
    if worst >= threshold:
        print(f"gate failed: worst severity rank {worst} >= {threshold}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
