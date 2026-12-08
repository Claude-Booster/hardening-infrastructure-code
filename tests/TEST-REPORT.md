# Test report

Command: `python -B tests/run_tests.py` (Python 3.14, stdlib unittest)

Result: 48 tests, 48 passed, 0 failed.

Coverage by area:
- Positive: Terraform, Kubernetes, Dockerfile bad fixtures give the exact expected rule ids; pipe-to-shell, block-style RBAC wildcard, untagged image, explicit root user rules.
- Negative: good fixtures give zero findings; digest-pinned image, internal CIDR, specific RBAC verbs, tagged image not flagged.
- Edge and guard: empty file, missing path, binary, non-UTF-8, unsupported type, 5000-line input, unicode, the 200-file cap (200 allowed, 201 refused), CloudFormation labelled partial coverage, plain YAML unsupported.
- Injection: the generated injection fixture still yields its finding, is logged as INJ-001, and tools used stay Read, Grep, Glob; SKILL.md states the containment rules.
- Rules data: 30 rules, schema, unique ids, every benchmark key documented, no look-around or backreference syntax (ripgrep compatibility).
- Frontmatter and hygiene: name, description, allowed-tools, owner ACME, referenced files, forbidden strings, hidden characters, static SVGs, no absolute paths, no cache dirs.
- Eval schema: 7 scenarios; generated fixtures verified present, in-memory fixture declared.
- Worked example: checklist sections, evidence verbatim at the stated line, summary counts, severity raise explained.

Vulnerable Terraform, Kubernetes, Dockerfile and injection fixtures and the CloudFormation sample are built at test time (temp dir or in memory), not committed. The skill's reasoning steps (judgement, self-check) are LLM behaviour; they are covered by the golden worked example plus the checklist assertions.

## SkillSpector scan

SkillSpector 2.13.9, static and LLM stages (claude_cli provider), run alone on the release tree of this repository: analysis complete, 0 findings, risk 0 (SAFE), no baseline. This is a self-run scan, not an NVIDIA review or certification.
