# Scope and exclusions

This statement exists so the technical file is not silently incomplete. An over-claiming
file is a liability; an honest one is defensible.

## Covered by the automated scan

- Lockfile-pinned dependencies across npm, PyPI, Packagist, RubyGems, Go, crates.io, Maven
- CycloneDX 1.5 SBOM export
- Advisory matching against OSV.dev as of the scan date (9 matches)

## Not covered

| Excluded | Consequence for this file |
| --- | --- |
| Container base images | OS-level packages in the runtime image are absent from the SBOM |
| System packages | distribution packages are absent from the SBOM |
| Vendored code | copied source without a manifest is invisible |
| Reachability | a match is not proof the vulnerable path is called |
| Annex I II(2) secure-by-default configuration | requires manual review |
| Cryptography and update signing | requires manual review |

## Advisories with no published fix

None. Every matched advisory had a published fixed version at scan time.
