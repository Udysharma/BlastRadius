# BlastRadius

Pre-deploy AWS IAM attack-path simulator, plan diff tool, CloudTrail-driven policy shrinker, and local web dashboard.

BlastRadius reads Terraform plan JSON (`terraform show -json tfplan.binary`) before you apply it, builds a directed IAM permission and trust graph with NetworkX, finds multi-hop privilege escalation paths to account admin, and generates least-privilege policy replacements from CloudTrail logs — then re-runs the graph to confirm the path is gone.

Everything runs offline with no AWS credentials and no external API calls.

## Features

- **IAM policy evaluation (`src/blastradius/iam_eval.py`)**
  - Case-insensitive action wildcards (`[` and `]` matched literally, matching IAM rules)
  - ARN wildcard matching, `NotAction`, and `NotResource`
  - Explicit `Deny` overrides (including inside `is_admin_effective`)
  - Permission boundaries
  - Condition evaluation: `iam:PassedToService`, `sts:ExternalId`, `iam:PolicyARN`, `aws:MultiFactorAuthPresent`, `Null`, `Bool`, `String*`, `Arn*`, `IfExists`, `ForAnyValue:`, and `ForAllValues:`
  - Trust policy evaluation with default `aws:PrincipalArn` / `aws:PrincipalAccount` context and service-trust condition checks
- **Attack-path detection (`src/blastradius/graph.py`, `src/blastradius/escalations.py`)**
  - `sts:AssumeRole` chains across users, groups, and roles
  - `iam:PassRole` with Lambda, EC2, CloudFormation, Glue, SageMaker, ECS, and CodeBuild
  - `lambda:UpdateFunctionCode` against existing `aws_lambda_function` resources running privileged roles
  - `iam:Attach*Policy`, `iam:Put*Policy`, and `iam:CreatePolicyVersion` (wildcard and targeted at other principals)
  - `iam:SetDefaultPolicyVersion` rollback to older privileged versions
  - `iam:UpdateAssumeRolePolicy` trust hijack
  - `iam:AddUserToGroup`, `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`
  - `iam:Delete*PermissionsBoundary` and `iam:Put*PermissionsBoundary` unlocking latent admin permissions
  - Open trust policies (`Principal: "*"`) and unconditioned cross-account root trusts missing `sts:ExternalId`
  - Shortest-first path search with `nx.shortest_simple_paths` and `max_hops` cutoff
- **Terraform plan parsing (`src/blastradius/parser.py`)**
  - Reads `planned_values.root_module`, child modules, `resource_changes[*].change.after`, and `prior_state`
  - Supports inline policies, managed policies, `aws_iam_policy_attachment` (legacy multi-target), `aws_iam_*_policy_attachment`, group memberships, access keys, permission boundaries, and `aws_lambda_function`
  - Includes common AWS managed policy definitions for offline evaluation
- **CloudTrail policy shrinker (`src/blastradius/shrinker.py`)**
  - Ignores events with `errorCode` (such as `AccessDenied`)
  - Preserves explicit `Deny` statements including `NotResource` and `Condition`
  - Scopes `Resource` ARNs when observed in CloudTrail
  - Re-scans the modified environment to check whether escalation paths dropped to `0` (`--fail-if-unbroken` exits `1` if not)
- **Plan diff (`blastradius diff`)**
  - Compares a base plan against a head plan and reports only new, resolved, and unchanged finding IDs
- **Outputs (`src/blastradius/reporter.py`)**
  - Terminal text, JSON, Markdown PR comments with Mermaid diagrams, and SARIF v2.1.0 (with POSIX path normalization)
- **Local web dashboard (`src/blastradius/server.py`, `src/blastradius/web/index.html`)**
  - Runs on `http://127.0.0.1:2007` using only Python stdlib HTTP server (no Node.js or build step)
  - Interactive layered SVG attack-path graph (pan, zoom, node inspector, highlight selected finding path, attack-paths-only vs all-nodes toggle)
  - Scenario picker covering `examples/` and all 28 `benchmark/scenarios/` plans, plus upload/paste custom Terraform plan JSON
  - Findings filter by severity and search text
  - In-browser Policy Shrinker, Plan Diff, and copy/download exports (Markdown, SARIF, JSON)
  - Dark and light theme toggle

## Install

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

On macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

### Web Dashboard (port 2007)

```bash
blastradius serve --port 2007
```

Add `--open` to open `http://127.0.0.1:2007` in your browser automatically.

### Scan a Terraform plan

```bash
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

# Terminal output (exits 1 if any finding is HIGH or CRITICAL)
blastradius scan tfplan.json --fail-on HIGH

# Markdown PR comment with Mermaid graph
blastradius scan examples/vulnerable_plan.json --format markdown --fail-on CRITICAL

# SARIF v2.1.0 for GitHub Code Scanning
blastradius scan examples/vulnerable_plan.json --format sarif -o results.sarif --fail-on none
```

### Diff two plans in CI

```bash
blastradius diff base_plan.json head_plan.json --format markdown --fail-on HIGH
```

### Shrink a policy from CloudTrail logs

```bash
blastradius shrink examples/vulnerable_plan.json \
  --cloudtrail examples/cloudtrail_dev_deployer.json \
  --principal role:ci-helper-role \
  --fail-if-unbroken
```

Check version:

```bash
blastradius --version
```

## Example Output

Attack-path diagram generated by `blastradius scan --format markdown`:

```mermaid
flowchart LR
    user_dev_alice["user:dev-alice"] -->|"ASSUME_ROLE"| role_ci_helper_role["role:ci-helper-role"]
    role_ci_helper_role["role:ci-helper-role"] -->|"PASSROLE_LAMBDA"| role_prod_admin_role["role:prod-admin-role"]
    role_prod_admin_role["role:prod-admin-role"] -->|"EFFECTIVE_ADMIN"| IAM__ADMIN["IAM::ADMIN"]
```

Policy shrink output on `role:ci-helper-role`:

```text
Principal: role:ci-helper-role | Policy: ci-deploy-policy
  Effective actions: 16 -> 4 (75.0% reduction)
  Attack paths:      1 -> 0 (escalation broken: YES)
  Kept (4): lambda:GetFunction, lambda:ListFunctions, logs:PutLogEvents, s3:GetObject
  Removed (12): iam:PassRole, lambda:AddPermission, lambda:CreateEventSourceMapping, ...
```

## HTTP API (used by the web dashboard)

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | `GET` | Serves the single-page dashboard HTML |
| `/api/health` | `GET` | Returns `{"status": "ok", "version": "..."}` |
| `/api/scenarios` | `GET` | Lists bundled plans (`examples/`, `benchmark/scenarios/`) and CloudTrail logs |
| `/api/scan` | `POST` | Scans a bundled scenario ID or uploaded plan JSON and returns findings, graph, and exports |
| `/api/shrink` | `POST` | Runs CloudTrail policy shrinking and returns diffs and verification status |
| `/api/diff` | `POST` | Compares two plans and returns new, resolved, and unchanged findings |

The server binds to `127.0.0.1` by default, rejects path traversal on scenario IDs, and caps request bodies at 10 MB.

## Benchmark Results

Reproduce locally:

```bash
python benchmark/run_benchmark.py
```

28 labeled Terraform plan scenarios (18 vulnerable, 10 safe controls) live in `benchmark/scenarios/`:

| Metric | Result |
|---|---|
| Detection Rate (Recall) | **100.0%** (18/18 TP, 0 FN) |
| False-Positive Rate | **0.0%** (0 FP, 10/10 TN) |
| Median Scan Runtime | **0.954 ms** |
| P95 Scan Runtime | **2.51 ms** |
| Avg Unused Action Reduction | **85.54%** (4/4 shrink cases) |
| Escalation Paths Broken Post-Shrink | **4/4 (100%)** |

Action reduction is computed deterministically against the action catalog in `src/blastradius/shrinker.py`. Results on real AWS accounts will vary based on policy size and CloudTrail coverage.

## Tests

```bash
pytest -v
```

35 offline tests covering IAM evaluation, graph escalation paths, Terraform plan parsing, policy shrinking, CLI/reporters, and the local web dashboard API.

## Layout

```text
BlastRadius/
├── .github/workflows/blastradius.yml   # GitHub Actions tests, benchmark, and SARIF upload
├── benchmark/
│   ├── run_benchmark.py                # 28-scenario benchmark script
│   └── scenarios/                      # Inspectable Terraform plan JSONs
├── examples/
│   ├── vulnerable_plan.json            # Multi-hop demo plan
│   └── cloudtrail_dev_deployer.json    # Sample CloudTrail log (with denied PassRole)
├── src/blastradius/
│   ├── models.py                       # Pydantic schemas
│   ├── iam_eval.py                     # IAM evaluation engine
│   ├── parser.py                       # Terraform plan JSON parser
│   ├── graph.py                        # NetworkX attack-path graph builder
│   ├── escalations.py                  # Path reachability and plan diff logic
│   ├── shrinker.py                     # CloudTrail least-privilege policy shrinker
│   ├── reporter.py                     # Text, Markdown/Mermaid, JSON, and SARIF formatters
│   ├── server.py                       # Local HTTP API and dashboard server (port 2007)
│   ├── web/index.html                  # Web dashboard UI
│   └── cli.py                          # CLI entrypoint (`scan`, `diff`, `shrink`, `serve`)
└── tests/                              # Offline pytest suite (35 tests)
```
