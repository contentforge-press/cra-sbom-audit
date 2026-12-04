"""OSV.dev client.

Two-step by necessity: `querybatch` returns a trimmed record (id + modified only),
so severity, summary and fixed versions must be pulled per advisory. We cache
advisory lookups because one advisory usually hits several components.

OSV aggregates GHSA, PyPA, RustSec, Go vulndb and an NVD mirror, so a single
source covers every ecosystem we parse.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .manifests import Component

BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/"
BATCH_LIMIT = 1000
DETAIL_CAP = 300          # avoid unbounded advisory fetches on huge monorepos


@dataclass
class Finding:
    id: str
    aliases: list[str]
    summary: str
    severity: str          # CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN
    score: float | None
    package: str
    ecosystem: str
    version: str
    fixed: list[str] = field(default_factory=list)
    url: str = ""

    @property
    def rank(self) -> int:
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(self.severity, 0)


def _request(url: str, payload: dict | None = None, retries: int = 3) -> dict:
    body = json.dumps(payload).encode() if payload is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/json", "User-Agent": "cra-sbom-audit/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503) and attempt < retries - 1:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    return {}


def _severity(vuln: dict) -> tuple[str, float | None]:
    """Prefer the GHSA label, then a numeric CVSS base, then a vector heuristic."""
    db = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(db, str):
        label = db.strip().upper()
        label = {"MODERATE": "MEDIUM"}.get(label, label)
        if label in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            return label, None

    for sev in vuln.get("severity") or []:
        raw = str(sev.get("score") or "")
        try:
            base = float(raw)
        except ValueError:
            base = None
        if base is not None:
            return (("CRITICAL" if base >= 9 else "HIGH" if base >= 7
                     else "MEDIUM" if base >= 4 else "LOW"), base)
        if raw.startswith("CVSS:3") or raw.startswith("CVSS:4"):
            parts = dict(p.split(":", 1) for p in raw.split("/")[1:] if ":" in p)
            impact = sum(1 for k in ("VC", "VI", "VA") if parts.get(k, "N").endswith("H"))
            if parts.get("AV") == "N" and impact == 3:
                return "HIGH", None
            if impact >= 2:
                return "MEDIUM", None
    return "UNKNOWN", None


def _fixed_versions(vuln: dict, name: str, ecosystem: str) -> list[str]:
    out: list[str] = []
    for affected in vuln.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("name", "").lower() != name.lower():
            continue
        if pkg.get("ecosystem") and pkg["ecosystem"] != ecosystem:
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    out.append(str(event["fixed"]))
    return sorted(set(out))


def _detail(vuln_id: str, cache: dict[str, dict | None]) -> dict | None:
    if vuln_id in cache:
        return cache[vuln_id]
    try:
        cache[vuln_id] = _request(VULN_URL + vuln_id)
    except Exception:
        cache[vuln_id] = None
    return cache[vuln_id]


def query(components: list[Component]) -> tuple[list[Finding], list[str]]:
    """Return (findings, warnings)."""
    if not components:
        return [], ["no components to query"]

    queries = [{"package": {"ecosystem": c.ecosystem, "name": c.name}, "version": c.version}
               for c in components]
    warnings: list[str] = []
    hits: list[tuple[Component, str]] = []

    for start in range(0, len(queries), BATCH_LIMIT):
        chunk = queries[start:start + BATCH_LIMIT]
        try:
            payload = _request(BATCH_URL, {"queries": chunk})
        except Exception as exc:
            warnings.append(f"OSV batch failed ({exc}); results incomplete")
            continue
        for comp, res in zip(components[start:start + BATCH_LIMIT], payload.get("results") or []):
            for vuln in (res or {}).get("vulns") or []:
                if vuln.get("id"):
                    hits.append((comp, vuln["id"]))

    unique_ids = sorted({vid for _, vid in hits})
    if len(unique_ids) > DETAIL_CAP:
        warnings.append(f"{len(unique_ids)} advisories, detail fetch capped at {DETAIL_CAP}")
        unique_ids = unique_ids[:DETAIL_CAP]

    cache: dict[str, dict | None] = {}
    for vid in unique_ids:
        _detail(vid, cache)

    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for comp, vid in hits:
        vuln = cache.get(vid)
        if not vuln:
            continue
        key = (vid, comp.name.lower(), comp.version)
        if key in seen:
            continue
        seen.add(key)
        sev, score = _severity(vuln)
        findings.append(Finding(
            id=vid,
            aliases=[a for a in vuln.get("aliases") or [] if a != vid],
            summary=(vuln.get("summary") or vuln.get("details") or "").strip().replace("\n", " ")[:300],
            severity=sev, score=score,
            package=comp.name, ecosystem=comp.ecosystem, version=comp.version,
            fixed=_fixed_versions(vuln, comp.name, comp.ecosystem),
            url=f"https://osv.dev/vulnerability/{vid}",
        ))

    findings.sort(key=lambda f: (-f.rank, -(f.score or 0), f.package))
    return findings, warnings
