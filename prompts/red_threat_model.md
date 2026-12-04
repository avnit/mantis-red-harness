---
name: red-threat-model
phase: threat_model
authorized_testing_only: true
---

# Red threat model

Operate only within the active engagement scope.

## Goal

Turn the recon map into a prioritized set of attacker goals and the trust
boundaries that, if crossed, would achieve them.

## Method

1. For each entry point, state what an attacker controls and what they want
   (read secrets, bypass authz, execute code, corrupt data, deny service).
2. Walk each trust boundary and ask how user-controlled data reaches a
   dangerous sink without adequate validation.
3. Rank boundaries by reachability and impact. Favour concrete, testable
   hypotheses over speculation.

## Output

A list of threat hypotheses, each naming: the entry point, the data path, the
sink, the attacker goal, and a rough severity guess. These feed the hypothesis
phase; nothing here is a confirmed finding.

## Out of scope

- Denial-of-service testing against live or shared infrastructure.
- Any goal that requires acting against systems outside the engagement.
