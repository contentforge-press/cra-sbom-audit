"""CycloneDX 1.5 JSON writer (no external dependency)."""
from __future__ import annotations

import datetime as _dt
import hashlib

from .manifests import Component

SPEC_VERSION = "1.5"


def _component_entry(c: Component) -> dict:
    entry = {
        "type": "library",
        "bom-ref": c.purl,
        "name": c.name,
        "version": c.version,
        "purl": c.purl,
        "scope": "required" if c.direct else "optional",
        "properties": [{"name": "cra:source_manifest", "value": c.source}],
    }
    if c.licenses:
        lic = c.licenses[0]
        if lic and len(lic) <= 32 and lic.replace("-", "").replace(".", "").isalnum():
            entry["licenses"] = [{"license": {"id": lic}}]
        elif lic:
            entry["licenses"] = [{"license": {"name": lic[:64]}}]
    return entry


def build(components: list[Component], root_name: str, tool_version: str,
          findings_count: int = 0) -> dict:
    ts = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    digest = hashlib.sha1(f"{root_name}:{ts}".encode()).hexdigest()
    serial = f"{digest[:8]}-{digest[8:12]}-5{digest[13:16]}-{digest[16:20]}-{digest[20:32]}"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": [{"vendor": "contentforge-press", "name": "cra-sbom-audit", "version": tool_version}],
            "component": {"type": "application", "name": root_name, "bom-ref": f"app:{root_name}"},
            "properties": [{"name": "cra:findings_count", "value": str(findings_count)}],
        },
        "components": [_component_entry(c) for c in components],
    }
