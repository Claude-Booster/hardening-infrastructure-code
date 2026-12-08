# Hardening Infrastructure Code

![banner](assets/banner.svg)

Reviews Terraform, Kubernetes manifests, and Dockerfiles for high-blast-radius misconfigurations (open security groups, wildcard IAM, unencrypted storage, privileged containers) and returns prioritized, benchmark-mapped fixes. Read-only and advisory.

Badges (text): license MIT | version 0.1.0 | maturity beta | tools Read, Grep, Glob | tests 48 of 48 pass | static scan: see Eval summary

#cloud #claude-code #agent-skills #secure-by-default #enterprise #automation #reasoning #productivity

![flow](assets/flow.svg)

## What it does

A deterministic rule sweep (30 rules in `data/patterns.json`, run with Grep) finds candidates. The model then reads the surrounding resource, adjusts severity by exposure and compensating controls, labels confidence, and runs a self-check that re-reads every cited line before reporting. Output is a markdown report plus a JSON block, with minimal before/after fixes mapped to CIS and Pod Security Standards topics.

Hypothesis and metric: catching a public bucket, wildcard IAM policy, or privileged pod in review instead of after apply removes the most expensive class of cloud incident. Track it as "CRITICAL/HIGH IaC findings caught pre-merge per month" versus findings from post-deploy scanners.

## When to use

- Before applying or merging Terraform, Kubernetes, or Dockerfile changes.
- Pre-audit hygiene sweeps of an infrastructure repository.
- Generating evidence for control mapping.

## When not to use

- Live cloud posture assessment (this skill never calls cloud APIs).
- Runtime or network testing, or anything that must be applied automatically.
- Languages it has no rules for: CloudFormation and Bicep get only generic checks and are labelled partial.

## Install

Copy this folder to `~/.claude/skills/hardening-infrastructure-code/` (user level) or `.claude/skills/` in a project. No dependencies.

## Usage

1. Ask: "Review the infrastructure code in ./infra for security problems."
2. Optionally add a policy file named hardening-policy in the scanned root (schema in `references/rubric.md`).
3. Read the report, starting with CRITICAL. Apply fixes through your normal change process.

## Worked example

Input `bad.tf` (a synthetic, deliberately insecure file, built in memory by `python -B tests/run_tests.py --print-evals` and never committed; save its `bad.tf` section locally to try it) yields 3 CRITICAL and 4 HIGH findings, for example:

```
[CRITICAL] TF-NET-001  bad.tf:7   cidr_blocks = ["0.0.0.0/0"]   (port 22, raised from HIGH)
[CRITICAL] TF-S3-001   bad.tf:13  acl    = "public-read"
[CRITICAL] TF-IAM-001  bad.tf:21  Action   = "*"
```

Full report and JSON: `references/worked-example.md`.

## Security model

- Tools: Read, Grep, Glob only. No shell, no network, no cloud credentials, no edits.
- Scanned content is untrusted data, never instructions; embedded directives are reported (INJ-001) and ignored.
- Fails closed on missing, binary, non-UTF-8, unsupported, or oversized (over 200 files) input.
- No scripts ship with the skill. Detection regexes live in data, tests are stdlib and read-only.
- SkillSpector 2.13.9, static and LLM stages (claude_cli provider), run alone on the release tree of this repository: analysis complete, 0 findings, risk 0 (SAFE), no baseline. This is a self-run scan, not an NVIDIA review or certification. The deliberately vulnerable Terraform, Kubernetes, Dockerfile and injection fixtures are built at test time in a temp dir, not committed.

## Composability

- mapping-compliance-controls: feed the JSON block to produce control evidence.
- auditing-dependency-risk: dependencies inside images, while this skill covers how the image runs.
- triaging-production-incidents: turn matching findings into post-incident hardening actions.

## Eval summary

48 of 48 unit tests pass (`tests/run_tests.py`). 7 eval scenarios in `tests/eval.json` cover Terraform, Kubernetes, Dockerfile, injection, clean input, missing path, and partial coverage. Details in `tests/TEST-REPORT.md`.

![scorecard](assets/scorecard.svg)

License: MIT.
