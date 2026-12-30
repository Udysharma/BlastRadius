"""CloudTrail-driven least-privilege IAM policy synthesizer and verifier."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .escalations import analyze_environment
from .iam_eval import match_action, parse_policy_document
from .models import Environment, IAMPolicy, Principal, ShrinkResult

# Deterministic action catalog for transparent wildcard-to-effective-action accounting.
AWS_ACTION_CATALOG: tuple[str, ...] = (
    # IAM
    "iam:AddUserToGroup",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreateAccessKey",
    "iam:CreateGroup",
    "iam:CreateLoginProfile",
    "iam:CreatePolicy",
    "iam:CreatePolicyVersion",
    "iam:CreateRole",
    "iam:CreateUser",
    "iam:DeleteAccessKey",
    "iam:DeleteGroupPolicy",
    "iam:DeleteRole",
    "iam:DeleteRolePermissionsBoundary",
    "iam:DeleteRolePolicy",
    "iam:DeleteUserPermissionsBoundary",
    "iam:DeleteUserPolicy",
    "iam:DetachRolePolicy",
    "iam:GetGroup",
    "iam:GetPolicy",
    "iam:GetPolicyVersion",
    "iam:GetRole",
    "iam:GetRolePolicy",
    "iam:GetUser",
    "iam:ListAttachedRolePolicies",
    "iam:ListGroups",
    "iam:ListPolicies",
    "iam:ListPolicyVersions",
    "iam:ListRoles",
    "iam:ListUsers",
    "iam:PassRole",
    "iam:PutGroupPolicy",
    "iam:PutRolePermissionsBoundary",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:SetDefaultPolicyVersion",
    "iam:UpdateAssumeRolePolicy",
    "iam:UpdateLoginProfile",
    # STS
    "sts:AssumeRole",
    "sts:AssumeRoleWithWebIdentity",
    "sts:GetCallerIdentity",
    "sts:GetSessionToken",
    # Lambda
    "lambda:AddPermission",
    "lambda:CreateEventSourceMapping",
    "lambda:CreateFunction",
    "lambda:DeleteFunction",
    "lambda:GetFunction",
    "lambda:GetFunctionConfiguration",
    "lambda:InvokeFunction",
    "lambda:ListFunctions",
    "lambda:ListTags",
    "lambda:TagResource",
    "lambda:UpdateFunctionCode",
    "lambda:UpdateFunctionConfiguration",
    # S3
    "s3:CreateBucket",
    "s3:DeleteBucket",
    "s3:DeleteObject",
    "s3:GetBucketPolicy",
    "s3:GetObject",
    "s3:ListAllMyBuckets",
    "s3:ListBucket",
    "s3:PutBucketPolicy",
    "s3:PutObject",
    # EC2
    "ec2:CreateSecurityGroup",
    "ec2:DescribeInstances",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeVpcs",
    "ec2:ModifyInstanceAttribute",
    "ec2:RunInstances",
    "ec2:StartInstances",
    "ec2:StopInstances",
    "ec2:TerminateInstances",
    # CloudFormation
    "cloudformation:CreateStack",
    "cloudformation:DeleteStack",
    "cloudformation:DescribeStacks",
    "cloudformation:ListStacks",
    "cloudformation:UpdateStack",
    # Glue
    "glue:CreateDevEndpoint",
    "glue:CreateJob",
    "glue:GetJob",
    "glue:GetJobs",
    "glue:StartJobRun",
    "glue:UpdateJob",
    # SageMaker
    "sagemaker:CreateNotebookInstance",
    "sagemaker:CreatePresignedNotebookInstanceUrl",
    "sagemaker:DescribeNotebookInstance",
    "sagemaker:ListNotebookInstances",
    # KMS / Secrets / SSM
    "kms:CreateKey",
    "kms:Decrypt",
    "kms:DescribeKey",
    "kms:Encrypt",
    "kms:GenerateDataKey",
    "kms:ListKeys",
    "kms:PutKeyPolicy",
    "secretsmanager:CreateSecret",
    "secretsmanager:DeleteSecret",
    "secretsmanager:DescribeSecret",
    "secretsmanager:GetSecretValue",
    "secretsmanager:ListSecrets",
    "secretsmanager:PutSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:PutParameter",
    "ssm:SendCommand",
    # ECS / CodeBuild
    "ecs:DescribeTasks",
    "ecs:ListClusters",
    "ecs:ListTaskDefinitions",
    "ecs:RegisterTaskDefinition",
    "ecs:RunTask",
    "ecs:StopTask",
    "codebuild:BatchGetProjects",
    "codebuild:CreateProject",
    "codebuild:DeleteProject",
    "codebuild:ListProjects",
    "codebuild:StartBuild",
    # Logs / DynamoDB / SQS / SNS
    "logs:CreateLogGroup",
    "logs:CreateLogStream",
    "logs:DescribeLogGroups",
    "logs:GetLogEvents",
    "logs:PutLogEvents",
    "dynamodb:DeleteItem",
    "dynamodb:GetItem",
    "dynamodb:ListTables",
    "dynamodb:PutItem",
    "dynamodb:Query",
    "dynamodb:Scan",
    "sqs:DeleteMessage",
    "sqs:ListQueues",
    "sqs:ReceiveMessage",
    "sqs:SendMessage",
    "sns:ListTopics",
    "sns:Publish",
)


def _service_prefix(event_source: str) -> str:
    return event_source.split(".")[0].lower()


def _extract_identity_candidates(event: dict[str, Any]) -> set[str]:
    candidates: set[str] = set()
    uid = event.get("userIdentity") or {}
    if isinstance(uid, dict):
        if uid.get("arn"):
            arn = str(uid["arn"])
            candidates.add(arn)
            # Extract trailing role/user name from ARN or assumed-role ARN
            if ":assumed-role/" in arn:
                parts = arn.split(":assumed-role/", 1)[1].split("/")
                if parts:
                    candidates.add(parts[0])
                    candidates.add(f"role:{parts[0]}")
            elif "/" in arn:
                tail = arn.split("/")[-1]
                candidates.add(tail)
                if ":role/" in arn:
                    candidates.add(f"role:{tail}")
                elif ":user/" in arn:
                    candidates.add(f"user:{tail}")
        if uid.get("userName"):
            candidates.add(str(uid["userName"]))
            candidates.add(f"user:{uid['userName']}")
        issuer = ((uid.get("sessionContext") or {}).get("sessionIssuer") or {})
        if isinstance(issuer, dict):
            if issuer.get("arn"):
                candidates.add(str(issuer["arn"]))
            if issuer.get("userName"):
                candidates.add(str(issuer["userName"]))
                candidates.add(f"role:{issuer['userName']}")
    return candidates


def load_cloudtrail_events(path: str | Path) -> list[dict[str, Any]]:
    """Load CloudTrail JSON records from either {'Records': [...]} or a raw list."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        return list(raw.get("Records") or [])
    if isinstance(raw, list):
        return list(raw)
    return []


def collect_observed_usage(
    events: list[dict[str, Any]],
    principal: Principal,
) -> tuple[set[str], dict[str, set[str]]]:
    """Return (observed_actions, action_to_resources) for the specified principal."""
    match_keys = {principal.id, principal.arn, principal.name}
    observed_actions: set[str] = set()
    action_resources: dict[str, set[str]] = {}

    for ev in events:
        if not isinstance(ev, dict):
            continue
        # Ignore failed / denied calls when synthesizing least-privilege allows
        if ev.get("errorCode"):
            continue
        identities = _extract_identity_candidates(ev)
        if not (identities & match_keys):
            continue
        event_source = str(ev.get("eventSource") or "").strip()
        event_name = str(ev.get("eventName") or "").strip()
        if not event_source or not event_name:
            continue
        action = f"{_service_prefix(event_source)}:{event_name}"
        observed_actions.add(action)
        res_set = action_resources.setdefault(action, set())
        for res in ev.get("resources") or []:
            if isinstance(res, dict) and res.get("ARN"):
                res_set.add(str(res["ARN"]))
            elif isinstance(res, str):
                res_set.add(res)

    return observed_actions, action_resources


def expand_policy_effective_actions(
    policy: IAMPolicy,
    extra_known_actions: set[str] | None = None,
) -> set[str]:
    """Expand wildcard Allow statements against the action catalog minus explicit Denys."""
    universe = set(AWS_ACTION_CATALOG)
    if extra_known_actions:
        universe.update(extra_known_actions)

    allowed: set[str] = set()
    denied: set[str] = set()
    for stmt in policy.statements:
        matched: set[str] = set()
        if stmt.actions:
            for act in universe:
                if any(match_action(p, act) for p in stmt.actions):
                    matched.add(act)
        elif stmt.not_actions:
            for act in universe:
                if not any(match_action(p, act) for p in stmt.not_actions):
                    matched.add(act)

        if stmt.effect == "Deny":
            # Only subtract unconditional wildcard Denys from the global action count;
            # resource-scoped or conditional Denys remain enforced in the shrunk policy.
            is_unconditional_global = (
                not stmt.conditions
                and not stmt.not_resources
                and (not stmt.resources or "*" in stmt.resources)
            )
            if is_unconditional_global:
                denied.update(matched)
        else:
            allowed.update(matched)

    return allowed - denied


def synthesize_shrunk_policy(
    policy: IAMPolicy,
    observed_actions: set[str],
    action_resources: dict[str, set[str]],
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Build a least-privilege IAM policy document preserving Deny guardrails.

    Returns (new_document, kept_actions, removed_actions).
    """
    original_effective = expand_policy_effective_actions(policy, extra_known_actions=observed_actions)

    # Keep only observed actions that were genuinely granted by the original policy
    kept_set = {a for a in observed_actions if any(a.lower() == o.lower() for o in original_effective)}
    # Normalize casing to observed action string
    kept_sorted = sorted(kept_set)
    removed_sorted = sorted(
        a for a in original_effective if not any(a.lower() == k.lower() for k in kept_set)
    )

    new_statements: list[dict[str, Any]] = []

    # Preserve explicit Deny statements intact
    for stmt in policy.statements:
        if stmt.effect == "Deny":
            deny_obj: dict[str, Any] = {"Effect": "Deny"}
            if stmt.sid:
                deny_obj["Sid"] = stmt.sid
            if stmt.actions:
                deny_obj["Action"] = stmt.actions if len(stmt.actions) > 1 else stmt.actions[0]
            if stmt.not_actions:
                deny_obj["NotAction"] = (
                    stmt.not_actions if len(stmt.not_actions) > 1 else stmt.not_actions[0]
                )
            if stmt.resources:
                deny_obj["Resource"] = stmt.resources if len(stmt.resources) > 1 else stmt.resources[0]
            if stmt.not_resources:
                deny_obj["NotResource"] = (
                    stmt.not_resources if len(stmt.not_resources) > 1 else stmt.not_resources[0]
                )
            if stmt.conditions:
                deny_obj["Condition"] = stmt.conditions
            new_statements.append(deny_obj)

    # Group kept Allow actions by observed resource set (falling back to '*')
    grouped: dict[tuple[str, ...], list[str]] = {}
    for act in kept_sorted:
        res_list = sorted(action_resources.get(act) or set())
        key = tuple(res_list) if res_list else ("*",)
        grouped.setdefault(key, []).append(act)

    for idx, (res_tuple, acts) in enumerate(sorted(grouped.items()), start=1):
        new_statements.append(
            {
                "Sid": f"BlastRadiusLeastPrivilege{idx}",
                "Effect": "Allow",
                "Action": sorted(acts),
                "Resource": list(res_tuple) if len(res_tuple) > 1 else res_tuple[0],
            }
        )

    new_doc = {
        "Version": "2012-10-17",
        "Statement": new_statements,
    }
    return new_doc, kept_sorted, removed_sorted


def shrink_principal_policies(
    env: Environment,
    principal_id: str,
    cloudtrail_events: list[dict[str, Any]],
) -> list[ShrinkResult]:
    """Shrink all identity policies on a principal and verify whether escalation paths break."""
    principal = env.principals.get(principal_id)
    if principal is None:
        # Allow bare name lookup (e.g., "dev-role" -> "role:dev-role")
        for cand in (f"role:{principal_id}", f"user:{principal_id}", f"group:{principal_id}"):
            if cand in env.principals:
                principal = env.principals[cand]
                principal_id = cand
                break
    if principal is None:
        raise KeyError(f"Principal not found in environment: {principal_id}")

    observed_actions, action_resources = collect_observed_usage(cloudtrail_events, principal)

    before_scan, _ = analyze_environment(env, input_path="before-shrink")
    paths_before = sum(
        1 for f in before_scan.findings if f.source_principal == principal_id
    )

    # Clone environment to simulate all shrunk policies applied together
    env_after = env.model_copy(deep=True)
    principal_after = env_after.principals[principal_id]

    results: list[ShrinkResult] = []
    shrunk_policies: list[IAMPolicy] = []

    for pol in principal.policies:
        new_doc, kept, removed = synthesize_shrunk_policy(pol, observed_actions, action_resources)
        orig_count = len(kept) + len(removed)
        shrunk_count = len(kept)
        reduction_pct = (
            round((1.0 - (shrunk_count / orig_count)) * 100.0, 2) if orig_count > 0 else 0.0
        )

        new_pol = parse_policy_document(
            new_doc,
            name=pol.name,
            arn=pol.arn,
            policy_type=pol.policy_type,
            source_address=pol.source_address,
            version_id=pol.version_id,
            is_default=pol.is_default,
        )
        shrunk_policies.append(new_pol)

        results.append(
            ShrinkResult(
                principal_id=principal_id,
                policy_name=pol.name,
                policy_source=pol.source_address,
                original_actions_count=orig_count,
                shrunk_actions_count=shrunk_count,
                reduction_pct=reduction_pct,
                original_document=pol.raw_document,
                shrunk_document=new_doc,
                removed_actions=removed,
                kept_actions=kept,
                paths_before=paths_before,
            )
        )

    principal_after.policies = shrunk_policies
    after_scan, _ = analyze_environment(env_after, input_path="after-shrink")
    paths_after = sum(
        1 for f in after_scan.findings if f.source_principal == principal_id
    )

    for r in results:
        r.paths_after = paths_after
        r.escalation_broken = paths_before > 0 and paths_after < paths_before

    return results
