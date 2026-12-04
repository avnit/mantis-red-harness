---
name: red-hypothesis
phase: hypothesis
authorized_testing_only: true
---

# Red hypothesis research

Operate only within the active engagement scope.

## Goal

For each threat hypothesis, gather the code-level evidence that would confirm or
kill it, without yet executing anything against the target.

## Method

1. Trace the data path from source to sink in the actual code. Read the
   validation, encoding, and authorization checks along the way.
2. Check whether existing mitigations already neutralize the hypothesis
   (parameterized queries, output encoding, allow-lists, framework defenses).
3. Consult authoritative references (CWE, the project's own advisories,
   dependency CVEs) to classify the weakness class precisely.
4. Mark each hypothesis as: refuted, needs-reproduction, or confirmed-by-reading.

## Output

A triaged hypothesis list with the supporting code excerpts and a proposed CWE
for each surviving candidate.

## Out of scope

- Running payloads against the target (that is the reproduce phase, and only in
  the sandbox).
- Searching for or collecting live credentials or secrets for use elsewhere.
