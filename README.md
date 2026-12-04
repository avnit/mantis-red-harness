# mantis-red-harness

An **authorized-testing** red-team harness that wraps the
[Mantis](https://github.com/avnit/mantis) AI security-review toolkit.

Mantis is an agent-driven toolkit that autonomously finds, reproduces, and
patches vulnerabilities in a codebase. This harness is a thin layer on top of
it for running the **attacker-perspective discovery pipeline** as a disciplined
engagement: it adds authorization, isolation, scope enforcement, auditing, and
report normalization, and it delegates the actual discovery work to Mantis.

> This harness does **not** implement exploitation, weaponization, persistence,
> lateral movement, exfiltration, or detection evasion, and it will not do them
> for you. It is for assessing software **you own or are authorized to test**,
> inside an isolated environment. Every finding it produces is UNVERIFIED until
> a human security expert confirms it.

## Why a wrapper instead of a fork of the pipeline

Mantis already does the hard part well. The failure modes of autonomous
security agents are mostly *operational*: running against something you have no
permission to touch, running on a host you care about, straying outside the
agreed scope, and overclaiming unverified results. This harness owns exactly
those four concerns and leaves discovery to Mantis:

| Concern | Where it is enforced |
|---|---|
| Authorization (owned / permitted target, in-date) | `authz.py` + `engagement.yaml` |
| Isolation (container / VM) | `sandbox.py` + `Dockerfile` |
| Scope (no out-of-scope paths) | `authz.path_in_scope` |
| Honest, append-only record | `audit.py` -> `runs/audit.jsonl` |
| No overclaiming | `report.py` (everything UNVERIFIED) |

## The engagement file is the root of trust

Nothing runs without a valid, in-date `engagement.yaml`. It names the target,
who authorized the test, the authorization basis (a ticket, a contract, or an
explicit self-owned statement), the time window, and the in/out-of-scope paths.
Start from `engagement.example.yaml`.

## Install

Native Windows is not supported by Mantis itself (use WSL2, Linux, or macOS for
the real pipeline). The harness and its safety gates run anywhere Python 3.10+
does, which is enough for `check` and dry-runs.

```bash
pip install -e ".[dev]"
```

## Use

Validate authorization and isolation without running anything:

```bash
python -m mantis_red check engagement.yaml
```

Plan-only (prints the exact Mantis command it would run, executes nothing):

```bash
python -m mantis_red run engagement.yaml --dry-run
```

Full run, inside the provided container (recommended):

```bash
export TARGET_PATH=/abs/path/to/repo/you/are/authorized/to/test
export MANTIS_PATH=/abs/path/to/a/mantis/checkout
export ANTHROPIC_API_KEY=...        # or your LiteLLM provider's key
scripts/run.sh engagement.yaml      # scripts\run.ps1 on Windows
```

Outputs land in `runs/<engagement_id>/`: `report.md`, `findings.sarif`, and the
append-only `runs/audit.jsonl`.

## Configuration (environment)

| Variable | Meaning | Default |
|---|---|---|
| `MANTIS_REPO` | Path to a Mantis checkout to drive | unset -> plan-only |
| `MANTIS_RED_MODEL` | LiteLLM model id | `anthropic/claude-opus-4-8` |
| `MANTIS_RED_RUNS` | Output directory | `runs` |
| `MANTIS_RED_DEPTH` | Mantis scan depth (1-100) | `30` |
| `MANTIS_RED_DRY_RUN` | `1` to force plan-only | unset |

If `MANTIS_REPO` is not set, the harness still validates, audits, and reports;
it simply prints the plan instead of executing Mantis, so you can review an
engagement end to end before any model or code runs.

## The pipeline (discovery only)

`recon -> threat_model -> hypothesis -> triage -> reproduce (sandbox PoC) -> report`

There is deliberately no phase after `report`. The per-phase method lives in
`prompts/`, and each prompt restates the out-of-scope boundaries. The reproduce
phase stops at the minimum evidence a human needs; it does not build a
deployable exploit.

## Safety model, stated plainly

- **Authorized targets only.** Yours, or ones with written permission. The
  engagement file records the basis and the harness enforces the window.
- **Isolation required by default.** `run` refuses on a bare host unless you
  pass `--i-understand-not-sandboxed`. The container is the real boundary.
- **Scope is enforced**, not advisory. Out-of-scope paths are never touched.
- **Everything is UNVERIFIED.** The agent does not get to call a finding real.
- **Disclosure is not automated.** What you do with a report is your decision.

These mirror Mantis's own cautions (isolated environments only; manual expert
verification before reporting; demonstration project, not production).

## Layout

```
src/mantis_red/   authz, sandbox, audit, config, mantis adapter, pipeline, report, cli
prompts/          per-phase red-team method (discovery-only, scope-bounded)
tests/            authz / sandbox / report tests
Dockerfile        the isolated run environment (non-root, sandbox marker)
docker-compose.yml  network- and privilege-restricted run, read-only mounts
engagement.example.yaml  copy to engagement.yaml and fill in
```

## License

Apache-2.0, matching upstream Mantis. See `LICENSE`.
