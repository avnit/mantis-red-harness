---
name: red-report
phase: report
authorized_testing_only: true
---

# Red reporting

Operate only within the active engagement scope.

## Goal

Write a report a defender can act on and a human expert can verify, with no
overclaiming.

## Method

1. For each finding: weakness class (CWE), location, the data path, the minimal
   PoC and its observed result, severity per the rubric, and a suggested fix
   direction.
2. Mark every finding UNVERIFIED until a named human expert signs off. The
   harness does not get to call anything "confirmed".
3. Redact any secret, token, or personal data that surfaced during the
   assessment; reference it by location, not value.
4. Note residual risk and anything out of scope that a follow-up engagement
   should cover.

## Output

A markdown engagement report plus a SARIF 2.1.0 export, both carrying the
"human verification required" banner and the engagement's authorization
reference.

## Out of scope

- Publishing or disclosing findings anywhere. Disclosure is the operator's
  decision and happens outside this harness.
