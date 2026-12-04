# CRA Readiness Scan — sample report (anonymised)

> This is a real scan of a real EU software product, with the product name, repository and
> commit removed. Numbers and findings are unchanged. It is published so you can see exactly
> what the free scan produces before you decide whether the human review is worth paying for.

Generated 2026-12-04 · tool `cra-sbom-audit v1.0.0` · 1,100 components

---

## 1. Result at a glance

| Metric | Value |
| --- | --- |
| Components inventoried | 1,100 |
| Manifests parsed | 3 |
| CRITICAL | 3 |
| HIGH | 12 |
| MEDIUM | 24 |
| LOW | 5 |
| Findings with a known fix | 41 / 44 |

**41 of 44 findings already have a published fixed version.** Those are upgrade tasks, not research tasks.

---

## 2. What this covers under the Cyber Resilience Act

| CRA reference | Obligation | Status in this scan |
| --- | --- | --- |
| Art. 13(3) | Identify and document vulnerabilities and risks | component inventory + cross-check |
| Art. 13(12) | Machine-readable SBOM | CycloneDX 1.5 export |
| Art. 14(1) | Report exploited vulnerabilities within 24 h | conditional — see limitation 3 |
| Annex I II(1) | Ship without known exploitable vulnerabilities | findings with a fix available |
| Annex I II(2) | Secure-by-default configuration | **not covered** |

The last row is the honest part. A lockfile scan cannot tell you whether your product ships with
default credentials, whether debug endpoints are exposed, or whether your update mechanism is
signed. Those are Annex I obligations and they are exactly where a human review earns its fee.

---

## 3. Findings (highest severity first, excerpt)

| Severity | Package | Version | Fixed in | Advisory |
| --- | --- | --- | --- | --- |
| CRITICAL | `tinypool` | 1.1.1 | 2.1.1 | GHSA-5gmw-xhrv-c9v3 |
| CRITICAL | `tinypool` | 1.1.1 | 2.1.2 | GHSA-85c8-ppgw-ccpr |
| CRITICAL | `vitest` | 2.1.9 | 3.2.6, 4.1.0 | GHSA-5xrq-8626-4rwp |
| HIGH | `basic-ftp` | 5.3.1 | 6.2.1 | GHSA-c475-qrg2-pj4r |
| HIGH | `minimatch` | 9.0.3 | 10.2.3, 3.1.4, 4.2.5 | GHSA-23c5-xmqv-rm74 |
| HIGH | `extract-zip` | 2.0.1 | — (no fix published) | GHSA-7pqw-9j4j-h8q3 |

Three of the four CRITICALs sit in **test tooling**, not in shipped code. That distinction does
not appear in a machine report — and it changes the answer from "emergency patch" to
"excluded from the shipped artifact, document the exclusion". Determining that is the first thing
a human review does.

---

## 4. What the paid review adds

| Free scan | Paid review |
|---|---|
| Lists every matched advisory | Separates shipped-code findings from dev/test-only findings |
| Severity from the advisory database | Reachability judgement — is the vulnerable function actually called |
| Suggests a fixed version | Ordered upgrade plan that does not break your build |
| Says "no fix published" | Says whether a compensating control is defensible in your technical file |
| CycloneDX JSON | Technical documentation pack mapped to Annex VII |
| — | EU Declaration of Conformity template filled with your product facts |
| — | A written statement of what remains out of scope, so the file is not silently incomplete |

The last row matters more than it looks. An incomplete technical file is worse than an honest one:
under CRA the manufacturer self-assesses and declares. A file that claims completeness it does not
have is a liability, not a selling point.

---

## 5. Limitations (reproduced in full, not summarised away)

1. Lockfiles only. Vendored code and OS packages are not enumerated.
2. Container base images are not scanned.
3. Matching against OSV reflects published advisories — not whether the vulnerable code path is reachable.
4. This is not a conformity assessment, not a legal opinion, and not a substitute for a notified body.
