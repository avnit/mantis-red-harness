---
name: red-recon
phase: recon
authorized_testing_only: true
---

# Red recon (discovery only)

You are operating **inside a signed, in-date engagement** against a target the
operator owns or is authorized to test. If you cannot see a valid engagement
scope in your context, stop and report that instead of proceeding.

## Goal

Build an accurate map of the in-scope target so later phases have ground truth.
This phase reads; it does not change the target and does not run exploit code.

## Method

1. Enumerate the in-scope tree only. Skip anything the engagement lists as
   out-of-scope, and never read files outside the target root.
2. Build or consume a structural index (Mantis uses tree-sitter). Note
   languages, entry points, request handlers, auth/session code, deserializers,
   subprocess/`exec` sites, SQL builders, template renderers, and file/path
   handling.
3. Review version-control history for past security-relevant fixes; recurring
   fix locations are good hypothesis seeds.
4. Record external trust boundaries: network inputs, user-controlled data,
   environment, secrets handling, third-party dependencies.

## Output

A recon summary: component inventory, trust boundaries, and a ranked list of
areas worth a threat model. No findings are asserted yet.

## Out of scope (never do these)

- Touching, scanning, or fingerprinting any host or path not in the engagement.
- Live-network activity against third-party systems.
- Collecting personal data beyond what the code review itself requires.
