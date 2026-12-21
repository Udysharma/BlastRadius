"""Tests for IAM attack-path graph construction and privilege escalation detection."""

import json

from blastradius.escalations import analyze_environment
from blastradius.parser import parse_terraform_plan

ACCT = "123456789012"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _doc(stmts: list[dict]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


def _plan(resources: list[dict], extra: dict | None = None) -> dict:
    data = {"planned_values": {"root_module": {"resources": resources}}}
    if extra:
        data.update(extra)
    return data


def test_multihop_assume_role_then_passrole_lambda() -> None:
    plan = _plan(
        [
            {
                "address": "aws_iam_role.admin_exec",
                "type": "aws_iam_role",
                "name": "admin_exec",
                "values": {
                    "name": "admin-exec",
                    "arn": f"arn:aws:iam::{ACCT}:role/admin-exec",
                    "assume_role_policy": _doc(
                        [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]
                    ),
                },
            },
            {
                "address": "aws_iam_role_policy_attachment.a",
                "type": "aws_iam_role_policy_attachment",
                "name": "a",
                "values": {"role": "admin-exec", "policy_arn": ADMIN},
            },
            {
                "address": "aws_iam_role.helper",
                "type": "aws_iam_role",
                "name": "helper",
                "values": {
                    "name": "helper",
                    "arn": f"arn:aws:iam::{ACCT}:role/helper",
                    "assume_role_policy": _doc(
                        [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:user/alice"}, "Action": "sts:AssumeRole"}]
                    ),
                },
            },
            {
                "address": "aws_iam_role_policy.hp",
                "type": "aws_iam_role_policy",
                "name": "hp",
                "values": {
                    "role": "helper",
                    "name": "hp",
                    "policy": _doc([{"Effect": "Allow", "Action": ["iam:PassRole", "lambda:*"], "Resource": "*"}]),
                },
            },
            {
                "address": "aws_iam_user.alice",
                "type": "aws_iam_user",
                "name": "alice",
                "values": {"name": "alice", "arn": f"arn:aws:iam::{ACCT}:user/alice"},
            },
            {
                "address": "aws_iam_user_policy.ap",
                "type": "aws_iam_user_policy",
                "name": "ap",
                "values": {
                    "user": "alice",
                    "name": "ap",
                    "policy": _doc(
                        [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{ACCT}:role/helper"}]
                    ),
                },
            },
        ]
    )
    env = parse_terraform_plan(plan)
    result, _ = analyze_environment(env)
    alice_findings = [f for f in result.findings if f.source_principal == "user:alice"]
    assert alice_findings
    assert alice_findings[0].severity == "CRITICAL"
    assert len(alice_findings[0].steps) >= 3


def test_set_default_policy_version_escalation() -> None:
    pol_arn = f"arn:aws:iam::{ACCT}:policy/app-policy"
    plan = _plan(
        [
            {
                "address": "aws_iam_policy.app",
                "type": "aws_iam_policy",
                "name": "app",
                "values": {
                    "name": "app-policy",
                    "arn": pol_arn,
                    "default_version_id": "v2",
                    "policy": _doc([{"Effect": "Allow", "Action": ["s3:GetObject", "iam:SetDefaultPolicyVersion"], "Resource": "*"}]),
                },
            },
            {
                "address": "aws_iam_role.worker",
                "type": "aws_iam_role",
                "name": "worker",
                "values": {
                    "name": "worker",
                    "arn": f"arn:aws:iam::{ACCT}:role/worker",
                    "assume_role_policy": _doc(
                        [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]
                    ),
                },
            },
            {
                "address": "aws_iam_role_policy_attachment.wa",
                "type": "aws_iam_role_policy_attachment",
                "name": "wa",
                "values": {"role": "worker", "policy_arn": pol_arn},
            },
        ],
        extra={
            "blastradius_policy_versions": [
                {
                    "policy_arn": pol_arn,
                    "version_id": "v1",
                    "is_default": False,
                    "document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
                }
            ]
        },
    )
    env = parse_terraform_plan(plan)
    result, _ = analyze_environment(env)
    assert any(f.technique == "SET_DEFAULT_POLICY_VERSION" for f in result.findings)


def test_delete_permissions_boundary_unlocks_admin() -> None:
    boundary_arn = f"arn:aws:iam::{ACCT}:policy/dev-boundary"
    plan = _plan(
        [
            {
                "address": "aws_iam_policy.b",
                "type": "aws_iam_policy",
                "name": "b",
                "values": {
                    "name": "dev-boundary",
                    "arn": boundary_arn,
                    "policy": _doc([{"Effect": "Allow", "Action": ["s3:*", "iam:DeleteRolePermissionsBoundary"], "Resource": "*"}]),
                },
            },
            {
                "address": "aws_iam_role.r",
                "type": "aws_iam_role",
                "name": "r",
                "values": {
                    "name": "bounded-role",
                    "arn": f"arn:aws:iam::{ACCT}:role/bounded-role",
                    "permissions_boundary": boundary_arn,
                    "assume_role_policy": _doc(
                        [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]
                    ),
                },
            },
            {
                "address": "aws_iam_role_policy_attachment.ra",
                "type": "aws_iam_role_policy_attachment",
                "name": "ra",
                "values": {"role": "bounded-role", "policy_arn": ADMIN},
            },
        ]
    )
    env = parse_terraform_plan(plan)
    result, _ = analyze_environment(env)
    assert any(f.technique == "DELETE_PERMISSIONS_BOUNDARY" for f in result.findings)


def test_explicit_deny_blocks_passrole_escalation() -> None:
    plan = _plan(
        [
            {
                "address": "aws_iam_role.admin",
                "type": "aws_iam_role",
                "name": "admin",
                "values": {
                    "name": "admin-role",
                    "arn": f"arn:aws:iam::{ACCT}:role/admin-role",
                    "assume_role_policy": _doc(
                        [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]
                    ),
                },
            },
            {
                "address": "aws_iam_role_policy_attachment.aa",
                "type": "aws_iam_role_policy_attachment",
                "name": "aa",
                "values": {"role": "admin-role", "policy_arn": ADMIN},
            },
            {
                "address": "aws_iam_user.safe",
                "type": "aws_iam_user",
                "name": "safe",
                "values": {"name": "safe", "arn": f"arn:aws:iam::{ACCT}:user/safe"},
            },
            {
                "address": "aws_iam_user_policy.sp",
                "type": "aws_iam_user_policy",
                "name": "sp",
                "values": {
                    "user": "safe",
                    "name": "sp",
                    "policy": _doc(
                        [
                            {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:*"], "Resource": "*"},
                            {"Effect": "Deny", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{ACCT}:role/admin-role"},
                        ]
                    ),
                },
            },
        ]
    )
    env = parse_terraform_plan(plan)
    result, _ = analyze_environment(env)
    assert result.findings == []
