# BlastRadius

**Pre-deploy AWS IAM attack-path simulator and CloudTrail-driven least-privilege policy shrinker.**

BlastRadius reads a Terraform plan JSON (`terraform show -json tfplan.binary`) before infrastructure is deployed, builds a directed IAM permission and trust graph in **NetworkX**, detects **multi-hop privilege-escalation chains** (even when no single policy looks like `"Action": "*"`), and synthesizes a **least-privilege policy patch** from CloudTrail logs — then re-runs the graph to verify the escalation path is broken.

Runs **100% offline** with zero AWS credentials, zero paid API keys, and zero cloud bills.

---

## Why BlastRadius?

Most IaC scanners flag single-line mistakes (like `"Action": "*"`). BlastRadius models how AWS IAM permissions chain together:

- **Real IAM evaluation semantics (`iam_eval.py`)**: case-insensitive action wildcards, ARN matching, `NotAction`/`NotResource`, **explicit `Deny` overrides**, **permission boundaries**, and security-relevant `Condition` keys (`iam:PassedToService`, `sts:ExternalId`, `iam:PolicyARN`, `aws:MultiFactorAuthPresent`, `Null`).
- **Multi-hop graph reachability (`graph.py`, `escalations.py`)**: catches chains such as:
  - `sts:AssumeRole` → `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` → Admin
  - `iam:PassRole` + `ec2:RunInstances` / `cloudformation:CreateStack` / `glue:CreateDevEndpoint` / `sagemaker:CreateNotebookInstance`
  - `iam:AttachRolePolicy` / `iam:AttachUserPolicy` / `iam:AttachGroupPolicy` / `iam:Put*Policy`
  - `iam:CreatePolicyVersion` / `iam:SetDefaultPolicyVersion` (stale privileged policy rollback)
  - `iam:UpdateAssumeRolePolicy` (trust policy hijack)
  - `iam:AddUserToGroup` (admin group join) & `iam:CreateAccessKey` (key minting on admin user)
  - `iam:DeleteRolePermissionsBoundary` (unlocking latent admin permissions masked by a boundary)
  - Overbroad cross-account trust policies (`Principal: "*"` without `sts:ExternalId` / account guard)
- **CloudTrail-driven least-privilege shrinking (`shrinker.py`)**: ignores `AccessDenied` calls, preserves explicit `Deny` guardrails, scopes `Resource` ARNs where observed, and **verifies post-shrink that attack paths drop to 0**.
- **CI/CD PR Gate & SARIF (`reporter.py`, `.github/workflows/blastradius.yml`)**: outputs terminal text, JSON, **Markdown PR comments with embedded Mermaid attack-path diagrams**, and **SARIF v2.1.0** for GitHub Code Scanning.

---

## Quick Start

```powershell
# Clone and install
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"

# Scan a Terraform plan JSON (Markdown + Mermaid diagram)
blastradius scan examples/vulnerable_plan.json --format markdown --fail-on CRITICAL

# Output SARIF v2.1.0 for GitHub Code Scanning
blastradius scan examples/vulnerable_plan.json --format sarif -o results.sarif --fail-on none

# Shrink an over-permissive role using CloudTrail logs and verify the path breaks
blastradius shrink examples/vulnerable_plan.json `
  --cloudtrail examples/cloudtrail_dev_deployer.json `
  --principal role:ci-helper-role
```

To generate a plan JSON from a real Terraform project:

```bash
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json
blastradius scan tfplan.json --format markdown --fail-on HIGH
```

---

## Example Attack-Path Output

```mermaid
flowchart LR
    user_dev_alice["user:dev-alice"] -->|"ASSUME_ROLE"| role_ci_helper_role["role:ci-helper-role"]
    role_ci_helper_role["role:ci-helper-role"] -->|"PASSROLE_LAMBDA"| role_prod_admin_role["role:prod-admin-role"]
    role_prod_admin_role["role:prod-admin-role"] -->|"EFFECTIVE_ADMIN"| IAM__ADMIN["IAM::ADMIN"]
```

And running `blastradius shrink` on `role:ci-helper-role`:

```text
Principal: role:ci-helper-role | Policy: ci-deploy-policy
  Effective actions: 16 -> 4 (75.0% reduction)
  Attack paths:      1 -> 0 (escalation broken: YES)
  Kept (4): lambda:GetFunction, lambda:ListFunctions, logs:PutLogEvents, s3:GetObject
  Removed (12): iam:PassRole, lambda:AddPermission, lambda:CreateEventSourceMapping, ...
```

---

## Verified Offline Benchmark Results

Reproduce with:

```bash
python benchmark/run_benchmark.py
```

All 20 labeled Terraform plan scenarios (12 vulnerable across multi-hop/single-hop/external-trust/boundary-delete + 8 safe controls including explicit `Deny`, `iam:PassedToService` mismatch, `sts:ExternalId`, and permission boundaries) are written to `benchmark/scenarios/` for inspection.

| Metric | Measured Result |
|---|---|
| Detection Rate (Recall) | **100.0%** (12/12 TP, 0 FN) |
| False-Positive Rate | **0.0%** (0 FP, 8/8 TN) |
| Median Scan Runtime | **0.242 ms** |
| P95 Scan Runtime | **0.508 ms** |
| Avg Unused IAM Action Reduction | **85.54%** (4/4 shrink cases) |
| Escalation Paths Broken Post-Shrink | **4/4 (100%)** |

> *Note:* Action reduction counts are evaluated deterministically against the built-in 120-action AWS catalog in `src/blastradius/shrinker.py`. These numbers are reproducible on the synthetic benchmark suite in `benchmark/run_benchmark.py` and will naturally vary on real production AWS environments.

---

## Running Tests

```bash
pytest -v
```

---

## Project Structure

```text
BlastRadius/
├── .github/workflows/blastradius.yml   # GitHub Actions CI + PR gate + SARIF upload
├── benchmark/
│   ├── run_benchmark.py                # 20-scenario detection & shrink benchmark harness
│   └── scenarios/                      # Generated inspectable Terraform plan JSONs
├── examples/
│   ├── vulnerable_plan.json            # Multi-hop demo plan (AssumeRole -> PassRole -> Lambda)
│   └── cloudtrail_dev_deployer.json    # Sample CloudTrail log (incl. denied PassRole)
├── src/blastradius/
│   ├── models.py                       # Pydantic schemas
│   ├── iam_eval.py                     # AWS IAM evaluation engine
│   ├── parser.py                       # Terraform plan JSON parser
│   ├── graph.py                        # NetworkX IAM attack-path graph builder
│   ├── escalations.py                  # Reachability analyzer & remediation hints
│   ├── shrinker.py                     # CloudTrail least-privilege synthesizer + verifier
│   ├── reporter.py                     # Text, Markdown (Mermaid), JSON, SARIF formatters
│   └── cli.py                          # `blastradius` CLI entrypoint
└── tests/                              # Offline pytest suite (17 tests)
```
