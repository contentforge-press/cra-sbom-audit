"""Generate a CRA technical documentation pack from a scan result.

This is the paid half of the tool. It takes the machine output (SBOM + findings) plus a
small product profile and produces the documents a manufacturer actually has to hold:

    technical-file.md            Annex VII structure, pre-filled with real scan facts
    declaration-of-conformity.md Annex V draft, filled with the manufacturer's details
    vulnerability-handling-policy.md   the 24h / 72h reporting process
    scope-and-exclusions.md      honest statement of what this file does NOT cover
    open-questions.md            what a machine cannot answer and a human must

Nothing here is a legal opinion, and nothing here is signed. A human with the real
product in front of them still has to confirm each section. What this removes is the
blank-page problem: 90% of the file is facts the scan already knows.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

REQUIRED_KEYS = ("product_name", "manufacturer", "contact_email")

_DOC = "Regulation (EU) 2024/2847"


def load_profile(path: Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = [k for k in REQUIRED_KEYS if not data.get(k)]
    if missing:
        raise ValueError(f"product profile missing required keys: {', '.join(missing)}")
    data.setdefault("version", "unspecified")
    data.setdefault("market", "EU")
    data.setdefault("support_period_years", 5)
    data.setdefault("intended_purpose", "TO BE CONFIRMED — one paragraph on what the product does and for whom")
    data.setdefault("update_mechanism", "TO BE CONFIRMED — how updates are delivered and whether they are signed")
    data.setdefault("manufacturer_address", "TO BE CONFIRMED")
    data.setdefault("is_critical_infrastructure", False)
    return data


def _fixed_text(f) -> str:
    fixed = getattr(f, "fixed", None)
    if isinstance(fixed, (list, tuple)):
        return ", ".join(str(x) for x in fixed) if fixed else ""
    return (fixed or "")


def _defaults(p: dict) -> dict:
    """Apply the same defaults as load_profile, for callers that pass a raw dict."""
    out = dict(p)
    if not out.get("product_name") or not out.get("manufacturer") or not out.get("contact_email"):
        raise ValueError("product profile missing required keys: product_name, manufacturer, contact_email")
    out.setdefault("version", "unspecified")
    out.setdefault("market", "EU")
    out.setdefault("support_period_years", 5)
    out.setdefault("intended_purpose", "TO BE CONFIRMED — one paragraph on what the product does and for whom")
    out.setdefault("update_mechanism", "TO BE CONFIRMED — how updates are delivered and whether they are signed")
    out.setdefault("manufacturer_address", "TO BE CONFIRMED")
    out.setdefault("is_critical_infrastructure", False)
    return out


def _table(header: tuple[str, ...], rows: list[tuple[str, ...]]) -> str:
    out = ["| " + " | ".join(header) + " |",
           "| " + " | ".join("---" for _ in header) + " |"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out)


def _technical_file(p: dict, counts: Counter, components: int, manifests: list[str],
                    findings: list, stamp: str, tool_version: str) -> str:
    fixable = sum(1 for f in findings if getattr(f, "fixed", False))
    open_no_fix = [f for f in findings if not getattr(f, "fixed", False)]

    sections = [
        f"# Technical documentation — {p['product_name']} {p['version']}",
        "",
        f"Draft generated {stamp} by `cra-sbom-audit v{tool_version}` from an automated scan.",
        "This is a working draft, not a signed technical file. Every `TO BE CONFIRMED` marker",
        "must be replaced by the manufacturer before this document is relied upon.",
        "",
        "---",
        "",
        "## 1. Product identification",
        "",
        _table(("Field", "Value"), (
            ("Product", p["product_name"]),
            ("Version", str(p["version"])),
            ("Manufacturer", p["manufacturer"]),
            ("Address", p["manufacturer_address"]),
            ("Contact", p["contact_email"]),
            ("Market", str(p["market"])),
            ("Support period", f"{p['support_period_years']} years from placing on the market"),
            ("Critical infrastructure use", "yes" if p["is_critical_infrastructure"] else "no, as declared"),
        )),
        "",
        "## 2. Intended purpose and operating environment",
        "",
        p["intended_purpose"],
        "",
        "## 3. Architecture and composition",
        "",
        f"The product is composed of **{components} inventoried components** across "
        f"{len(manifests)} dependency manifests ({', '.join(f'`{m}`' for m in manifests) or 'none'}).",
        "",
        "The component inventory is attached as a CycloneDX 1.5 SBOM, which satisfies the",
        f"machine-readable SBOM obligation in {_DOC} Art. 13(12).",
        "",
        "## 4. Risk assessment — dependency surface",
        "",
        _table(("Severity", "Count"), tuple(
            (s, counts.get(s, 0)) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
        )),
        "",
        f"{fixable} of {len(findings)} matched advisories have a published fixed version. "
        "Those are upgrade tasks scheduled in section 6, not open research questions.",
        "",
        "Advisories with no published fix require a documented compensating control or an",
        "explicit acceptance decision. See `scope-and-exclusions.md`.",
        "",
        "## 5. Vulnerability handling",
        "",
        "The handling process, including the statutory reporting clock, is documented in",
        "`vulnerability-handling-policy.md`. It is referenced here rather than repeated.",
        "",
        "## 6. Update and remediation plan",
        "",
        _table(("Package", "Current", "Fixed in", "Action"), tuple(
            (getattr(f, "package", "?"), getattr(f, "version", "?"),
             (_fixed_text(f) or "no fix published"), "upgrade" if _fixed_text(f) else "document control")
            for f in findings[:15]
        ) or (("—", "—", "—", "no matched advisories"),)),
        "",
        "## 7. Standards and specifications applied",
        "",
        "- CycloneDX 1.5 (ECMA-424) for SBOM format",
        "- OSV.dev advisory database for vulnerability matching",
        "- TO BE CONFIRMED: any harmonised standards you additionally rely on",
        "",
        "## 8. Declaration",
        "",
        "The declaration of conformity draft is in `declaration-of-conformity.md`.",
        "",
        "## 9. Known gaps in this draft",
        "",
        _table(("Gap", "Why it exists"), (
            ("Container base images not inventoried", "scan scope is lockfiles only"),
            ("OS / system packages not inventoried", "scan scope is lockfiles only"),
            ("Vendored source not inventoried", "scan scope is lockfiles only"),
            ("Reachability not assessed", "requires code analysis, not a lockfile match"),
            ("Secure-by-default configuration not assessed", "manual review of Annex I II(2)"),
        )),
    ]
    if open_no_fix:
        sections += ["", f"**{len(open_no_fix)} advisories have no published fix and must be dispositioned individually.**"]
    return "\n".join(sections) + "\n"


def _doc(p: dict, stamp: str) -> str:
    conformity = ("Module A — internal production control" if not p["is_critical_infrastructure"]
                  else "Module H — full quality assurance (critical infrastructure, notified body required)")
    return "\n".join([
        f"# EU Declaration of Conformity (draft) — {p['product_name']} {p['version']}",
        "",
        "> Draft. Not signed. A declaration is a legal act by the manufacturer; this template only",
        "> fills the fields a scan can know. Confirm every line before signing.",
        "",
        "## 1. Product",
        "",
        f"{p['product_name']}, version {p['version']}.",
        "",
        "## 2. Manufacturer",
        "",
        f"{p['manufacturer']}, {p['manufacturer_address']}.",
        f"Contact: {p['contact_email']}.",
        "",
        "## 3. Object of the declaration",
        "",
        p["intended_purpose"],
        "",
        "## 4. Legislation",
        "",
        f"This declaration is issued under {_DOC} (Cyber Resilience Act).",
        "",
        "## 5. Conformity assessment procedure",
        "",
        conformity,
        "",
        "## 6. Notified body",
        "",
        "Not applicable." if not p["is_critical_infrastructure"] else "TO BE CONFIRMED — identify the notified body and its number.",
        "",
        "## 7. Standards and specifications",
        "",
        "CycloneDX 1.5 (ECMA-424); OSV.dev advisory matching. TO BE CONFIRMED: additional harmonised standards.",
        "",
        "## 8. Signature",
        "",
        f"Signed for and on behalf of {p['manufacturer']}:",
        "",
        "Name: TO BE CONFIRMED",
        "Place: TO BE CONFIRMED",
        f"Date: TO BE CONFIRMED",
        "",
        f"_Template generated {stamp}._",
        "",
    ])


def _policy(p: dict) -> str:
    return "\n".join([
        "# Vulnerability handling policy",
        "",
        f"Applies to {p['product_name']} {p['version']}, maintained for {p['support_period_years']} years.",
        "",
        "## 1. Statutory clocks",
        "",
        _table(("Obligation", "Deadline", "Recipient"), (
            ("Early warning of actively exploited vulnerability", "24 hours after awareness", "ENISA + national CSIRT"),
            ("Vulnerability notification", "72 hours after awareness", "ENISA + national CSIRT"),
            ("Final report", "14 days after a corrective measure is available", "ENISA + national CSIRT"),
        )),
        "",
        "## 2. Awareness path",
        "",
        "An advisory is considered *known* the moment it reaches any of: the security contact below,",
        "the public issue tracker, a customer report, or a dependency alert in CI.",
        "",
        "This matters operationally: an unattended CI alert still starts the 24-hour clock.",
        "",
        "## 3. Roles",
        "",
        _table(("Role", "Responsibility", "Owner"), (
            ("Receiving", "Monitor advisories and reports", "TO BE CONFIRMED"),
            ("Assessing", "Reachability and severity for this product", "TO BE CONFIRMED"),
            ("Reporting", "File with ENISA / CSIRT inside the clock", "TO BE CONFIRMED"),
            ("Disclosing", "Coordinated public disclosure after fix", "TO BE CONFIRMED"),
        )),
        "",
        "## 4. Update delivery",
        "",
        p["update_mechanism"],
        "",
        "## 5. Evidence retained",
        "",
        "- SBOM per released version",
        "- Advisory triage decisions, including acceptances",
        "- Notifications filed and their timestamps",
        "",
    ])


def _scope(p: dict, findings: list, counts: Counter) -> str:
    no_fix = [f for f in findings if not getattr(f, "fixed", False)]
    lines = [
        "# Scope and exclusions",
        "",
        "This statement exists so the technical file is not silently incomplete. An over-claiming",
        "file is a liability; an honest one is defensible.",
        "",
        "## Covered by the automated scan",
        "",
        "- Lockfile-pinned dependencies across npm, PyPI, Packagist, RubyGems, Go, crates.io, Maven",
        "- CycloneDX 1.5 SBOM export",
        f"- Advisory matching against OSV.dev as of the scan date ({len(findings)} matches)",
        "",
        "## Not covered",
        "",
        _table(("Excluded", "Consequence for this file"), (
            ("Container base images", "OS-level packages in the runtime image are absent from the SBOM"),
            ("System packages", "distribution packages are absent from the SBOM"),
            ("Vendored code", "copied source without a manifest is invisible"),
            ("Reachability", "a match is not proof the vulnerable path is called"),
            ("Annex I II(2) secure-by-default configuration", "requires manual review"),
            ("Cryptography and update signing", "requires manual review"),
        )),
        "",
        "## Advisories with no published fix",
        "",
    ]
    if no_fix:
        lines.append(_table(("Package", "Version", "Advisory"),
                            [(getattr(f, "package", "?"), getattr(f, "version", "?"),
                              getattr(f, "id", "?")) for f in no_fix[:20]]))
        lines.append("")
        lines.append("Each needs either a compensating control or a written acceptance. Neither is a")
        lines.append("technical decision alone; both are management decisions with a named owner.")
    else:
        lines.append("None. Every matched advisory had a published fixed version at scan time.")
    return "\n".join(lines) + "\n"


def _open_questions(p: dict, findings: list, components: int) -> str:
    unknown = sum(1 for f in findings if getattr(f, "severity", "") in ("UNKNOWN", ""))
    no_fix = sum(1 for f in findings if not getattr(f, "fixed", False))
    return "\n".join([
        "# Open questions — what the machine cannot answer",
        "",
        "Every item below changes the conclusion of this pack. They are listed rather than guessed,",
        "because a wrong guess in a compliance file is worse than a visible blank.",
        "",
        f"1. **Are any of the {len(findings)} matches in code you actually ship?** Test tooling and",
        "   build scripts do not reach the customer. This single distinction usually removes a third",
        "   to a half of all CRITICAL and HIGH findings.",
        f"2. **Of the {no_fix} unfixed advisories, which are reachable in your product?** No fix means",
        "   a compensating control or an acceptance, and both need an owner.",
        f"3. **What is in the runtime container image?** {components} components are inventoried here;",
        "   the image usually adds OS packages on top and none of them are in this SBOM.",
        "4. **Is your update mechanism signed?** Annex I requires integrity protection of updates.",
        f"5. **What is your support period, and does it match the {p['support_period_years']} years declared here?**",
        "6. **Who is on the 24-hour rota?** The reporting clock starts on awareness, not on a decision",
        "   to act.",
        "",
        f"_Unscored advisories: {unknown}. They carry no CVSS from the database and need manual triage._",
        "",
    ])


def _index(p: dict, stamp: str, tool_version: str, counts: Counter) -> str:
    return "\n".join([
        f"# Documentation pack — {p['product_name']} {p['version']}",
        "",
        f"Generated {stamp} · `cra-sbom-audit v{tool_version}`",
        "",
        "| File | Purpose | Ready to sign |",
        "|---|---|---|",
        "| `technical-file.md` | Annex VII structure, pre-filled from the scan | no — confirm marked fields |",
        "| `declaration-of-conformity.md` | Annex V draft | no — manufacturer signs |",
        "| `vulnerability-handling-policy.md` | 24h / 72h / 14d process | no — assign role owners |",
        "| `scope-and-exclusions.md` | what this file does not cover | yes, once reviewed |",
        "| `open-questions.md` | the decisions a machine cannot make | — |",
        "",
        "Findings at scan time: " + (", ".join(f"{k} {v}" for k, v in counts.most_common() if v) or "none"),
        "",
        "This pack is not a conformity assessment and carries no legal opinion.",
        "",
    ])


def render(p: dict, findings: list, components: int, manifests: list[str],
           stamp: str, tool_version: str) -> dict[str, str]:
    p = _defaults(p)
    counts = Counter(getattr(f, "severity", "UNKNOWN") for f in findings)
    return {
        "README.md": _index(p, stamp, tool_version, counts),
        "technical-file.md": _technical_file(p, counts, components, manifests, findings, stamp, tool_version),
        "declaration-of-conformity.md": _doc(p, stamp),
        "vulnerability-handling-policy.md": _policy(p),
        "scope-and-exclusions.md": _scope(p, findings, counts),
        "open-questions.md": _open_questions(p, findings, components),
    }


def write(out_dir: Path, documents: dict[str, str]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, content in documents.items():
        path = out_dir / name
        path.write_text(content, encoding="utf-8")
        written.append(path)
    return written
