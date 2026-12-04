"""Markdown report generator, mapped to CRA article references."""
from __future__ import annotations

from collections import Counter

from .manifests import Component
from .osv import Finding

CRA_MAP = [
    ("Art. 13(3)", "Identify and document vulnerabilities and risks in the product", "component inventory + vulnerability cross-check"),
    ("Art. 13(12)", "Draw up a machine-readable software bill of materials (SBOM)", "CycloneDX 1.5 export"),
    ("Art. 14(1)", "Report actively exploited vulnerabilities within 24 h to ENISA/CSIRT", "conditional - see limitation 3"),
    ("Annex I II(1)", "Ship without known exploitable vulnerabilities", "findings with a fix available"),
    ("Annex I II(2)", "Apply secure-by-default configuration", "not covered by this scan"),
]

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def _row(*cells: str) -> str:
    return "| " + " | ".join(cells) + " |"


def render(repo: str, components: list[Component], findings: list[Finding],
           manifests: list[str], warnings: list[str], tool_version: str,
           generated: str, sha: str | None = None) -> str:
    counts = Counter(f.severity for f in findings)
    fixable = sum(1 for f in findings if f.fixed)
    top = findings[:25]

    lines: list[str] = []
    lines.append(f"# CRA Readiness Scan — {repo}")
    lines.append("")
    lines.append(f"Generated {generated} · tool `cra-sbom-audit v{tool_version}`"
                 + (f" · commit `{sha}`" if sha else ""))
    lines.append("")
    lines.append("## 1. Result at a glance")
    lines.append("")
    lines.append(_row("Metric", "Value"))
    lines.append(_row("---", "---"))
    lines.append(_row("Components inventoried", f"{len(components)}"))
    lines.append(_row("Manifests parsed", f"{len(manifests)}"))
    for sev in SEV_ORDER:
        if counts.get(sev):
            lines.append(_row(f"Vulnerabilities — {sev}", str(counts[sev])))
    lines.append(_row("Findings with a known fix", f"{fixable} / {len(findings)}"))
    lines.append("")
    if not findings:
        lines.append("**No known vulnerabilities matched for the inventoried components.** "
                     "That is a clean result for this scope — it is not a compliance certificate.")
    elif fixable:
        lines.append(f"**{fixable} of {len(findings)} findings already have a published fixed version.** "
                     "Those are upgrade tasks, not research tasks.")
    lines.append("")

    lines.append("## 2. What this covers under the Cyber Resilience Act")
    lines.append("")
    lines.append(_row("CRA reference", "Obligation", "Status in this scan"))
    lines.append(_row("---", "---", "---"))
    for ref, ob, status in CRA_MAP:
        lines.append(_row(ref, ob, status))
    lines.append("")

    lines.append("## 3. Inventory sources")
    lines.append("")
    if manifests:
        for m in manifests:
            lines.append(f"- `{m}`")
    else:
        lines.append("- none detected (no supported lockfile found)")
    lines.append("")

    if top:
        lines.append("## 4. Findings (highest severity first)")
        lines.append("")
        lines.append(_row("Severity", "Package", "Version", "Fixed in", "Advisory"))
        lines.append(_row("---", "---", "---", "---", "---"))
        for f in top:
            fixed = ", ".join(f.fixed[:3]) if f.fixed else "—"
            lines.append(_row(f.severity, f"`{f.package}`", f.version, fixed, f"[{f.id}]({f.url})"))
        if len(findings) > len(top):
            lines.append("")
            lines.append(f"_…and {len(findings) - len(top)} further findings in `findings.json`._")
        lines.append("")
        lines.append("### Why these matter")
        lines.append("")
        for f in top[:5]:
            if f.summary:
                lines.append(f"- **{f.id}** ({f.package} {f.version}): {f.summary}")
        lines.append("")

    lines.append("## 5. Limitations — read before forwarding")
    lines.append("")
    lines.append("1. Coverage is limited to lockfiles and manifests this tool can pin to an exact version. "
                 "Unpinned ranges, vendored code, container base images and transitive OS packages are not covered.")
    lines.append("2. Vulnerability matching relies on OSV.dev. It aggregates GHSA, PyPA, RustSec, Go and an NVD mirror, "
                 "but absence of a match is not proof of absence of a vulnerability.")
    lines.append("3. This scan does not determine whether a vulnerability is *actively exploited*. "
                 "CRA Art. 14 reporting duties are triggered by exploitation, which requires your own monitoring.")
    lines.append("4. This is a technical readiness scan. It is **not** a conformity assessment, "
                 "not a legal opinion, and cannot substitute for a notified body under CRA.")
    lines.append("")
    if warnings:
        lines.append("### Scan warnings")
        lines.append("")
        for w in warnings:
            lines.append(f"- {w}")
        lines.append("")
    return "\n".join(lines)
