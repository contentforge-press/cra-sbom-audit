# Technical documentation — Example Product 2.4

Draft generated 2026-12-04 by `cra-sbom-audit v1.1.0` from an automated scan.
This is a working draft, not a signed technical file. Every `TO BE CONFIRMED` marker
must be replaced by the manufacturer before this document is relied upon.

---

## 1. Product identification

| Field | Value |
| --- | --- |
| Product | Example Product |
| Version | 2.4 |
| Manufacturer | Example GmbH |
| Address | Example Street 1, Berlin |
| Contact | security@example.com |
| Market | EU |
| Support period | 5 years from placing on the market |
| Critical infrastructure use | no, as declared |

## 2. Intended purpose and operating environment

Self-hosted web analytics for privacy-sensitive deployments.

## 3. Architecture and composition

The product is composed of **1038 inventoried components** across 2 dependency manifests (`mix.lock`, `package-lock.json`).

The component inventory is attached as a CycloneDX 1.5 SBOM, which satisfies the
machine-readable SBOM obligation in Regulation (EU) 2024/2847 Art. 13(12).

## 4. Risk assessment — dependency surface

| Severity | Count |
| --- | --- |
| CRITICAL | 1 |
| HIGH | 4 |
| MEDIUM | 4 |
| LOW | 0 |
| UNKNOWN | 0 |

9 of 9 matched advisories have a published fixed version. Those are upgrade tasks scheduled in section 6, not open research questions.

Advisories with no published fix require a documented compensating control or an
explicit acceptance decision. See `scope-and-exclusions.md`.

## 5. Vulnerability handling

The handling process, including the statutory reporting clock, is documented in
`vulnerability-handling-policy.md`. It is referenced here rather than repeated.

## 6. Update and remediation plan

| Package | Current | Fixed in | Action |
| --- | --- | --- | --- |
| cross-spawn | 7.0.6 | 6.0.7, 7.1.0 | upgrade |
| cross-spawn | 7.0.6 | 6.0.7, 7.1.0 | upgrade |
| react-router | 7.18.3 | 7.18.5, 8.5.1 | upgrade |
| ws | 8.21.1 | 5.2.8, 6.2.7, 7.5.14, 8.23.0 | upgrade |
| colord | 2.9.3 | 2.9.4 | upgrade |
| minimatch | 10.2.6 | 11.0.8 | upgrade |

## 7. Standards and specifications applied

- CycloneDX 1.5 (ECMA-424) for SBOM format
- OSV.dev advisory database for vulnerability matching
- TO BE CONFIRMED: any harmonised standards you additionally rely on

## 8. Declaration

The declaration of conformity draft is in `declaration-of-conformity.md`.

## 9. Known gaps in this draft

| Gap | Why it exists |
| --- | --- |
| Container base images not inventoried | scan scope is lockfiles only |
| OS / system packages not inventoried | scan scope is lockfiles only |
| Vendored source not inventoried | scan scope is lockfiles only |
| Reachability not assessed | requires code analysis, not a lockfile match |
| Secure-by-default configuration not assessed | manual review of Annex I II(2) |
