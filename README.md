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

**See a real report before running anything:** [`samples/sample-report.md`](samples/sample-report.md)
— a real scan of a real EU product, name removed, numbers unchanged. 1,100 components, 3 CRITICAL,
12 HIGH, and the sentence that matters: three of those four CRITICALs are in test tooling, not in
shipped code. A machine cannot make that call, and that is precisely where the paid review starts.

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

## What the paid review adds

The scan is free and always will be. It answers *what is in your product*. It cannot answer
*does this matter for your product*, and that is the question a technical file actually has to
answer.

| Free scan | Paid review |
|---|---|
| Every matched advisory | Separates shipped-code findings from dev/test-only findings |
| Severity from the advisory database | Reachability judgement — is the vulnerable path actually called |
| Suggests a fixed version | Ordered upgrade plan that does not break your build |
|"No fix published" | Whether a compensating control is defensible in your technical file |
| CycloneDX JSON | Technical documentation pack mapped to Annex VII |
| — | EU Declaration of Conformity template filled with your product facts |
| — | A written statement of what remains out of scope |

Written statement of scope is the one people skip, and it is the one that protects them. Under CRA
the manufacturer self-assesses. A file that overstates its completeness is a liability.

## Price

| Tier | Price | What you get |
|---|---|---|
| Scan | 0 | SBOM, findings, report |
| Self-check | €390 | scan + six-document pack + one round of written answers |
| Readiness | €1,200 | plus human review of the top 10, upgrade order, scope statement, filled DoC |
| White-label | €2,400/yr | rebrandable, ten client slots — for consultancies |

Full reasoning, and what is never included: [`docs/offer.md`](docs/offer.md).
Running a consultancy or acting as a CE agent? [`docs/white-label.md`](docs/white-label.md).

### The pack is generated, not hand-written

The paid deliverable is produced by this repository, so you can inspect it before buying:

```bash
python3 -m cra_sbom_audit /path/to/repo --out cra-report --product product.json --pack-out pack
```

`product.json` is six fields — product name, version, manufacturer, address, security contact,
update mechanism. The pack then contains:

| File | What it is | Signable as-is |
|---|---|---|
| `technical-file.md` | Annex VII structure, pre-filled with the real inventory and findings | no — confirm marked fields |
| `declaration-of-conformity.md` | Annex V draft with your product facts | no — manufacturer signs |
| `vulnerability-handling-policy.md` | the 24h / 72h / 14-day reporting process, with role slots | no — assign owners |
| `scope-and-exclusions.md` | what the file does **not** cover, stated in writing | yes, once reviewed |
| `open-questions.md` | the six decisions a lockfile scan cannot make | — |

A full worked example, anonymised, is in [`samples/doc-pack/`](samples/doc-pack/). Start with
`open-questions.md`: if none of the six questions apply to your product, you probably do not need
to pay for anything, and we will say so.

## Request a scan

Open an issue using the **Scan request** template. Two fields: where the code is, and whether you
ship it as a product or a service. You get the free report back in the thread; nothing else is
collected and no account is created.

If you would rather not post publicly, say so in the issue and leave out the repository name —
we will find another channel and reply there.

---

## License

MIT. Use it commercially, fork it, embed it.
