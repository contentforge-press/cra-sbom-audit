# Open questions — what the machine cannot answer

Every item below changes the conclusion of this pack. They are listed rather than guessed,
because a wrong guess in a compliance file is worse than a visible blank.

1. **Are any of the 9 matches in code you actually ship?** Test tooling and
   build scripts do not reach the customer. This single distinction usually removes a third
   to a half of all CRITICAL and HIGH findings.
2. **Of the 0 unfixed advisories, which are reachable in your product?** No fix means
   a compensating control or an acceptance, and both need an owner.
3. **What is in the runtime container image?** 1038 components are inventoried here;
   the image usually adds OS packages on top and none of them are in this SBOM.
4. **Is your update mechanism signed?** Annex I requires integrity protection of updates.
5. **What is your support period, and does it match the 5 years declared here?**
6. **Who is on the 24-hour rota?** The reporting clock starts on awareness, not on a decision
   to act.

_Unscored advisories: 0. They carry no CVSS from the database and need manual triage._
