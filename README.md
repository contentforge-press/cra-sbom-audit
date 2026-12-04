# cra-sbom-audit

A CRA readiness scan you can run in five minutes. It inventories your dependencies,
emits a CycloneDX SBOM, and cross-checks every pinned component against OSV advisories.

No account. No API key. No telemetry. Standard library only.

**What it is not:** a conformity assessment, a legal opinion, or a substitute for a
notified body. See [Limitations](#limitations).

---

## Why this exists

The EU Cyber Resilience Act's vulnerability **reporting duty took effect on 11 September 2026**.
Manufacturers must notify ENISA and their national CSIRT within **24 hours** of learning that a
vulnerability is actively exploited (Art. 14). You cannot meet a 24-hour clock if you do not know
which components you ship. Full application follows on **11 December 2027**.

Most small and mid-size software companies cannot exempt themselves from the reporting duty —
the exemption for microenterprises is narrow. Yet the tooling market is priced for enterprises.

This tool is the free half: inventory and match. The paid half is a human reviewing what the
machine cannot judge.

---

## Quick start

```bash
git clone https://github.com/contentforge-press/cra-sbom-audit
cd cra-sbom-audit
python3 -m cra_sbom_audit /path/to/your/repo --out cra-report
```

Output lands in `cra-report/`:

| File | What it is |
|---|---|
| `sbom.cyclonedx.json` | CycloneDX 1.5 SBOM, machine readable |
| `findings.json` | Every matched advisory with severity and fixed version |
| `report.md` | Human-readable report mapped to CRA articles |

Requires Python 3.10+. Nothing to install.

---

## In CI

```yaml
- uses: contentforge-press/cra-sbom-audit@v1
  with:
    path: "."
    out: "cra-report"
    fail-on: "high"
```

`fail-on` accepts `none` (default), `medium`, `high`, `critical`.

---

## What it reads

Versions must be pinned to be inventoried. Unpinned ranges are skipped rather than guessed —
a wrong SBOM is worse than a partial one.

| Ecosystem | Files |
|---|---|
| npm | `package-lock.json` (v1–v3), `yarn.lock` |
| PyPI | `requirements.txt`, `poetry.lock` |
| Packagist | `composer.lock` |
| RubyGems | `Gemfile.lock` |
| Go | `go.sum` |
| crates.io | `Cargo.lock` |
| Maven | `pom.xml` (literal versions only) |

Docker base images, vendored code and OS packages are out of scope in v1.

---

## CRA mapping

| CRA reference | Obligation | Covered here |
|---|---|---|
| Art. 13(3) | Identify and document vulnerabilities and risks | component inventory + advisory match |
| Art. 13(12) | Machine-readable SBOM | CycloneDX 1.5 export |
| Art. 14(1) | Report exploited vulnerabilities within 24 h | **no** — requires your own exploitation monitoring |
| Annex I II(1) | Ship without known exploitable vulnerabilities | findings with a published fix |

---

## Limitations

1. **Coverage is lockfile-shaped.** Anything not pinned to an exact version is invisible.
2. **Absence of a match is not absence of a vulnerability.** OSV aggregates GHSA, PyPA, RustSec,
   Go vulndb and an NVD mirror; it is not exhaustive and lags disclosure.
3. **This does not tell you what is actively exploited.** Art. 14 is triggered by exploitation.
4. **Not a conformity assessment.** No notified body involvement, no CE marking, no legal opinion.

The generated report repeats these four limitations at the bottom, so a forwarded report cannot
be mistaken for a certificate.

---

## License

MIT. Use it commercially, fork it, embed it.
