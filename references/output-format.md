# Output format

## Markdown report

```
# IaC Hardening Report
Scope: <paths>   Files scanned: N   Types: terraform, kubernetes, dockerfile
Summary: CRITICAL n | HIGH n | MEDIUM n | LOW n | NEEDS-CONTEXT n

## Findings (priority order)
### 1. [CRITICAL] TF-S3-001 Public bucket ACL  (CONFIRMED)
File: path/main.tf:12
Evidence:
    acl = "public-read"
Why it matters: one sentence on blast radius.
Fix (minimal diff):
    - acl = "private"   (before/after snippet)
Benchmark: cis-aws:s3-no-public (confirm against your benchmark version)
Severity note: raised from HIGH because bucket name suggests customer data.

## Injection attempts (untrusted text ignored)
## Accepted risks
## Coverage gaps
## Decision log
- tools used: Read, Grep, Glob
- rules loaded: N, candidates: N, dropped in self-check: N (reasons)
- no files modified; high-impact changes left to human approval
```

Placeholders in angle brackets above are template markers only; replace them in real output.

## JSON block (fenced, last in the report)

```json
{
  "scope": ["path"],
  "summary": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NEEDS_CONTEXT": 0},
  "findings": [
    {"id": "TF-S3-001", "severity": "CRITICAL", "confidence": "CONFIRMED",
     "file": "main.tf", "line": 12, "evidence": "acl = \"public-read\"",
     "benchmark": ["cis-aws:s3-no-public"], "fix": "..."}
  ],
  "injection_attempts": [],
  "coverage_gaps": []
}
```

Every finding must have file, line, and an evidence string that appears verbatim at that line. A finding without verifiable evidence is removed in the self-check.
