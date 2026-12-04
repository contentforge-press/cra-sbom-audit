"""Manifest parsers: turn a repository into a component list.

Design rule: only emit components we can pin to a concrete version.
Unpinned ranges are skipped rather than guessed -- a wrong SBOM is worse than a partial one.
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

ECOSYSTEMS = {
    "npm": "npm",
    "PyPI": "PyPI",
    "Packagist": "Packagist",
    "RubyGems": "RubyGems",
    "Go": "Go",
    "Maven": "Maven",
    "crates.io": "crates.io",
}


@dataclass
class Component:
    ecosystem: str
    name: str
    version: str
    source: str
    licenses: list[str] = field(default_factory=list)
    direct: bool = True

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name.lower(), self.version)

    @property
    def purl(self) -> str:
        prefix = {
            "npm": "pkg:npm",
            "PyPI": "pkg:pypi",
            "Packagist": "pkg:composer",
            "RubyGems": "pkg:gem",
            "Go": "pkg:golang",
            "Maven": "pkg:maven",
            "crates.io": "pkg:cargo",
        }[self.ecosystem]
        return f"{prefix}/{self.name}@{self.version}"


def _clean(v: str) -> str:
    v = (v or "").strip().strip('"').strip("'")
    v = v.lstrip("^~>=< ")
    v = re.sub(r"^[v=]+", "", v)
    return v


# --------------------------------------------------------------------------- npm
def parse_package_lock(path: Path) -> Iterable[Component]:
    data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):  # lockfile v2/v3
        for rel, meta in pkgs.items():
            if not rel or not isinstance(meta, dict):
                continue
            name = meta.get("name") or rel.split("node_modules/")[-1]
            version = meta.get("version")
            if not name or not version:
                continue
            lic = meta.get("license")
            yield Component("npm", name, _clean(version), path.name,
                            [lic] if isinstance(lic, str) else [],
                            direct=rel.count("node_modules/") <= 1)
        return
    for name, meta in (data.get("dependencies") or {}).items():  # v1
        version = (meta or {}).get("version")
        if version:
            yield Component("npm", name, _clean(version), path.name)


def parse_yarn_lock(path: Path) -> Iterable[Component]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    for block in text.split("\n\n"):
        m = re.search(r'^"?([^\s",]+)@', block, re.M)
        v = re.search(r'^\s+version:?\s+"?([^"\n]+)"?', block, re.M)
        if m and v:
            yield Component("npm", m.group(1), _clean(v.group(1)), path.name)


# --------------------------------------------------------------------------- PyPI
_PIN = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([^\s;#]+)")


def parse_requirements(path: Path) -> Iterable[Component]:
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#")[0]
        m = _PIN.match(line)
        if not m:
            continue
        name = m.group(1).split("[")[0]
        yield Component("PyPI", name, _clean(m.group(2)), path.name)


def parse_poetry_lock(path: Path) -> Iterable[Component]:
    data = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
    for pkg in data.get("package", []):
        name, version = pkg.get("name"), pkg.get("version")
        if name and version:
            yield Component("PyPI", name, _clean(version), path.name)


# --------------------------------------------------------------------------- Composer
def parse_composer_lock(path: Path) -> Iterable[Component]:
    data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section, []):
            name, version = pkg.get("name"), pkg.get("version")
            if name and version:
                yield Component("Packagist", name, _clean(version), path.name,
                                list(pkg.get("license") or []))


# --------------------------------------------------------------------------- Ruby
def parse_gemfile_lock(path: Path) -> Iterable[Component]:
    in_specs = False
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs:
            m = re.match(r"^\s{4}([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)", line)
            if m:
                yield Component("RubyGems", m.group(1), _clean(m.group(2)), path.name)
            elif line.strip() and not line.startswith(" " * 4):
                in_specs = False


# --------------------------------------------------------------------------- Go
def parse_go_sum(path: Path) -> Iterable[Component]:
    seen: set[tuple[str, str]] = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[1].endswith("/go.mod"):
            continue
        mod, ver = parts[0], _clean(parts[1])
        if (mod, ver) not in seen:
            seen.add((mod, ver))
            yield Component("Go", mod, ver, path.name)


# --------------------------------------------------------------------------- Cargo
def parse_cargo_lock(path: Path) -> Iterable[Component]:
    data = tomllib.loads(path.read_text(encoding="utf-8", errors="ignore"))
    for pkg in data.get("package", []):
        name, version = pkg.get("name"), pkg.get("version")
        if name and version:
            yield Component("crates.io", name, _clean(version), path.name)


# --------------------------------------------------------------------------- Maven
def parse_pom(path: Path) -> Iterable[Component]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    for block in re.findall(r"<dependency>(.*?)</dependency>", text, re.S):
        g = re.search(r"<groupId>(.*?)</groupId>", block, re.S)
        a = re.search(r"<artifactId>(.*?)</artifactId>", block, re.S)
        v = re.search(r"<version>(.*?)</version>", block, re.S)
        if g and a and v and "${" not in v.group(1):
            yield Component("Maven", f"{g.group(1).strip()}:{a.group(1).strip()}",
                            _clean(v.group(1)), path.name)


PARSERS = {
    "package-lock.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "requirements.txt": parse_requirements,
    "poetry.lock": parse_poetry_lock,
    "composer.lock": parse_composer_lock,
    "Gemfile.lock": parse_gemfile_lock,
    "go.sum": parse_go_sum,
    "Cargo.lock": parse_cargo_lock,
    "pom.xml": parse_pom,
}
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}


def scan_repository(root: Path) -> tuple[list[Component], list[str]]:
    """Return (components, files_used). Deduplicated by (ecosystem,name,version)."""
    seen: dict[tuple[str, str, str], Component] = {}
    used: list[str] = []
    for name, parser in PARSERS.items():
        for path in root.rglob(name):
            if any(part in SKIP_DIRS for part in path.parts[:-1]):
                continue
            try:
                found = list(parser(path))
            except Exception:
                continue
            if found:
                used.append(str(path.relative_to(root)))
            for comp in found:
                cur = seen.get(comp.key)
                if cur is None:
                    seen[comp.key] = comp
                elif comp.licenses and not cur.licenses:
                    cur.licenses = comp.licenses
    return sorted(seen.values(), key=lambda c: (c.ecosystem, c.name)), sorted(set(used))
