# EU Declaration of Conformity — working template

> This is a **structure**, not a completed document. Annex V of Regulation (EU) 2024/2847
> lists what the declaration must contain. Fill every field from your own technical file.
> A declaration you cannot support with evidence is worse than no declaration.

## Required content (Annex V)

1. **Product identification** — product, type, batch or serial number.
2. **Manufacturer** — name and address; authorised representative in the EU if applicable.
3. **Sole responsibility statement** — "This declaration of conformity is issued under the sole responsibility of the manufacturer."
4. **Object of the declaration** — the product, sufficient for traceability.
5. **Conformity statement** — that the product is in conformity with this Regulation.
6. **References to standards or specifications** used, or other technical means used to demonstrate conformity.
7. **Notified body** — name, number, and the certificate reference, where a third-party assessment was used.
8. **Signature** — place and date, name and function, signature.

## What you must be able to produce on request

| Item | Source | Status |
|---|---|---|
| SBOM, machine-readable (SPDX or CycloneDX) | `cra-report/sbom.cyclonedx.json` | generated |
| Risk assessment covering the product lifetime | you | **not generated** |
| Known vulnerabilities and how they are handled | `cra-report/findings.json` + your exploitability judgement | partial |
| Vulnerability handling policy, disclosure contact | you | **not generated** |
| Security update mechanism and supported period | you | **not generated** |

The first row and the third row are what this tool contributes. The rest are policy decisions that
belong to the manufacturer, and a scanner cannot make them for you.
