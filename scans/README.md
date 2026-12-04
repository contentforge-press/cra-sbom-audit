# CRA readiness baseline — 10 EU software products

A first public baseline, run with `cra-sbom-audit` v1.0.0 on 2026-12-04 against public repositories
of European software companies. Individual products are not named here: each received its own
report, and naming a company next to its vulnerability count in public is not a fair trade.

## Aggregate

| Metric | Value |
|---|---|
| Products scanned | 10 |
| Components inventoried | 7,304 |
| Advisories matched | 113 |
| CRITICAL | 5 |
| HIGH | 46 |
| MEDIUM | 62 |
| Products with at least one CRITICAL or HIGH | 4 |
| Products with zero matches | 5 |

## What this says about the market

1. **Half the sample came back clean.** That matters: a scanner that finds something everywhere
   is noise. Five of ten products had no advisory match at all for their pinned components.
2. **The problems concentrate.** Four products carried 109 of the 113 advisories.
   CRA readiness is not a market of ten equal buyers — it is a market of the few who ship
   many dependencies and few who audit them.
3. **Most findings are upgrades, not research.** Nearly every matched advisory had a published
   fixed version. The work is knowing which of 1,000+ components to upgrade first, which is a
   reporting problem, not a discovery problem.
4. **Zero findings is not compliance.** It means nothing matched for the pinned subset. Unpinned
   dependencies, container base images and OS packages are outside this scan's scope.

## Method

Public repository, default branch, lockfiles only. Vulnerability matching via OSV.dev.
Full method and limitations: see the repository README.

## Reproduce

```bash
git clone https://github.com/contentforge-press/cra-sbom-audit
cd cra-sbom-audit
python3 -m cra_sbom_audit /path/to/repo --out cra-report
```
