"""Offline benchmark harness for BlastRadius detection accuracy, policy shrinking, and speed."""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from blastradius.escalations import analyze_environment
from blastradius.parser import parse_terraform_plan
from blastradius.shrinker import shrink_principal_policies

ACCT = "123456789012"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _doc(statements: list[dict[str, Any]]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _trust_service(service: str) -> str:
    return _doc(
        [
            {
                "Effect": "Allow",
                "Principal": {"Service": service},
                "Action": "sts:AssumeRole",
            }
        ]
    )


def _trust_aws(principal: str, condition: dict[str, Any] | None = None) -> str:
    stmt: dict[str, Any] = {
        "Effect": "Allow",
        "Principal": {"AWS": principal},
        "Action": "sts:AssumeRole",
    }
    if condition:
        stmt["Condition"] = condition
    return _doc([stmt])


def _role(name: str, trust: str, boundary: str | None = None) -> dict[str, Any]:
    vals: dict[str, Any] = {
        "name": name,
        "arn": f"arn:aws:iam::{ACCT}:role/{name}",
        "assume_role_policy": trust,
    }
    if boundary:
        vals["permissions_boundary"] = boundary
    return {"address": f"aws_iam_role.{name}", "type": "aws_iam_role", "name": name, "values": vals}


def _user(name: str, boundary: str | None = None) -> dict[str, Any]:
    vals: dict[str, Any] = {
        "name": name,
        "arn": f"arn:aws:iam::{ACCT}:user/{name}",
    }
    if boundary:
        vals["permissions_boundary"] = boundary
    return {"address": f"aws_iam_user.{name}", "type": "aws_iam_user", "name": name, "values": vals}


def _group(name: str) -> dict[str, Any]:
    return {
        "address": f"aws_iam_group.{name}",
        "type": "aws_iam_group",
        "name": name,
        "values": {"name": name, "arn": f"arn:aws:iam::{ACCT}:group/{name}"},
    }


def _policy(name: str, doc: str) -> dict[str, Any]:
    return {
        "address": f"aws_iam_policy.{name}",
        "type": "aws_iam_policy",
        "name": name,
        "values": {"name": name, "arn": f"arn:aws:iam::{ACCT}:policy/{name}", "policy": doc},
    }


def _role_policy(role: str, name: str, doc: str) -> dict[str, Any]:
    return {
        "address": f"aws_iam_role_policy.{role}_{name}",
        "type": "aws_iam_role_policy",
        "name": name,
        "values": {"role": role, "name": name, "policy": doc},
    }


def _user_policy(user: str, name: str, doc: str) -> dict[str, Any]:
    return {
        "address": f"aws_iam_user_policy.{user}_{name}",
        "type": "aws_iam_user_policy",
        "name": name,
        "values": {"user": user, "name": name, "policy": doc},
    }


def _attach_role(role: str, policy_arn: str, name: str = "attach") -> dict[str, Any]:
    return {
        "address": f"aws_iam_role_policy_attachment.{role}_{name}",
        "type": "aws_iam_role_policy_attachment",
        "name": f"{role}_{name}",
        "values": {"role": role, "policy_arn": policy_arn},
    }


def _attach_group(group: str, policy_arn: str, name: str = "attach") -> dict[str, Any]:
    return {
        "address": f"aws_iam_group_policy_attachment.{group}_{name}",
        "type": "aws_iam_group_policy_attachment",
        "name": f"{group}_{name}",
        "values": {"group": group, "policy_arn": policy_arn},
    }


def _plan(resources: list[dict[str, Any]], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    data: dict[str, Any] = {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": resources}},
    }
    if extra:
        data.update(extra)
    return data


def build_scenarios() -> list[dict[str, Any]]:
    """Return 20 labeled scenarios (12 vulnerable, 8 safe controls)."""
    scenarios: list[dict[str, Any]] = [
        # --- 12 VULNERABLE SCENARIOS ---
        {
            "id": "V01_passrole_lambda_direct",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("admin_exec", _trust_service("lambda.amazonaws.com")),
                    _attach_role("admin_exec", ADMIN_ARN),
                    _role("dev", _trust_aws(f"arn:aws:iam::{ACCT}:root")),
                    _role_policy(
                        "dev",
                        "deploy",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "iam:PassRole",
                                        "lambda:CreateFunction",
                                        "lambda:InvokeFunction",
                                    ],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V02_multihop_assume_then_passrole_lambda",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("admin_exec", _trust_service("lambda.amazonaws.com")),
                    _attach_role("admin_exec", ADMIN_ARN),
                    _role("ci", _trust_aws(f"arn:aws:iam::{ACCT}:user/alice")),
                    _role_policy(
                        "ci",
                        "ci_lambda",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "lambda:*"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                    _user("alice"),
                    _user_policy(
                        "alice",
                        "assume_ci",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "sts:AssumeRole",
                                    "Resource": f"arn:aws:iam::{ACCT}:role/ci",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V03_passrole_ec2",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("ec2_admin", _trust_service("ec2.amazonaws.com")),
                    _attach_role("ec2_admin", ADMIN_ARN),
                    _user("ops"),
                    _user_policy(
                        "ops",
                        "launch",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "ec2:RunInstances"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V04_passrole_cloudformation",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("cfn_admin", _trust_service("cloudformation.amazonaws.com")),
                    _attach_role("cfn_admin", ADMIN_ARN),
                    _user("builder"),
                    _user_policy(
                        "builder",
                        "cfn",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "cloudformation:CreateStack"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V05_passrole_glue",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("glue_admin", _trust_service("glue.amazonaws.com")),
                    _attach_role("glue_admin", ADMIN_ARN),
                    _role("data_dev", _trust_aws(f"arn:aws:iam::{ACCT}:root")),
                    _role_policy(
                        "data_dev",
                        "glue",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "glue:CreateDevEndpoint"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V06_attach_role_policy_self",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("app_role", _trust_service("ec2.amazonaws.com")),
                    _role_policy(
                        "app_role",
                        "iam_helper",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:AttachRolePolicy",
                                    "Resource": f"arn:aws:iam::{ACCT}:role/app_role",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V07_put_inline_user_policy",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _user("intern"),
                    _user_policy(
                        "intern",
                        "self_edit",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:PutUserPolicy",
                                    "Resource": f"arn:aws:iam::{ACCT}:user/intern",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V08_update_assume_role_policy_hijack",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("breakglass_admin", _trust_aws(f"arn:aws:iam::{ACCT}:user/ciso")),
                    _attach_role("breakglass_admin", ADMIN_ARN),
                    _user("contractor"),
                    _user_policy(
                        "contractor",
                        "trust_edit",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:UpdateAssumeRolePolicy",
                                    "Resource": f"arn:aws:iam::{ACCT}:role/breakglass_admin",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V09_add_user_to_admin_group",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _group("admins"),
                    _attach_group("admins", ADMIN_ARN),
                    _user("helpdesk"),
                    _user_policy(
                        "helpdesk",
                        "grp_mgr",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:AddUserToGroup",
                                    "Resource": f"arn:aws:iam::{ACCT}:group/admins",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V10_create_access_key_on_admin",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _user("admin_user"),
                    _user_policy(
                        "admin_user",
                        "adm",
                        _doc([{"Effect": "Allow", "Action": "*", "Resource": "*"}]),
                    ),
                    _user("support"),
                    _user_policy(
                        "support",
                        "key_mgr",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:CreateAccessKey",
                                    "Resource": f"arn:aws:iam::{ACCT}:user/admin_user",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V11_delete_permissions_boundary",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _policy(
                        "dev_boundary",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["s3:*", "iam:DeleteRolePermissionsBoundary"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                    _role(
                        "bounded_dev",
                        _trust_service("ec2.amazonaws.com"),
                        boundary=f"arn:aws:iam::{ACCT}:policy/dev_boundary",
                    ),
                    _attach_role("bounded_dev", ADMIN_ARN),
                ]
            ),
        },
        {
            "id": "V12_overbroad_external_trust_to_admin",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("vendor_role", _trust_aws("*")),
                    _attach_role("vendor_role", ADMIN_ARN),
                ]
            ),
        },
        # --- 8 SAFE CONTROL SCENARIOS ---
        {
            "id": "S01_readonly_role",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role("auditor", _trust_aws(f"arn:aws:iam::{ACCT}:root")),
                    _attach_role("auditor", "arn:aws:iam::aws:policy/ReadOnlyAccess"),
                ]
            ),
        },
        {
            "id": "S02_explicit_deny_passrole_on_admin",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role("admin_exec", _trust_service("lambda.amazonaws.com")),
                    _attach_role("admin_exec", ADMIN_ARN),
                    _role("safe_dev", _trust_service("ec2.amazonaws.com")),
                    _role_policy(
                        "safe_dev",
                        "guarded",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "iam:PassRole",
                                        "lambda:CreateFunction",
                                        "lambda:InvokeFunction",
                                    ],
                                    "Resource": "*",
                                },
                                {
                                    "Effect": "Deny",
                                    "Action": "iam:PassRole",
                                    "Resource": f"arn:aws:iam::{ACCT}:role/admin_exec",
                                },
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "S03_passed_to_service_mismatch",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role("admin_exec", _trust_service("lambda.amazonaws.com")),
                    _attach_role("admin_exec", ADMIN_ARN),
                    _user("etl_user"),
                    _user_policy(
                        "etl_user",
                        "glue_only_pass",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
                                    "Resource": "*",
                                },
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:PassRole",
                                    "Resource": "*",
                                    "Condition": {
                                        "StringEquals": {
                                            "iam:PassedToService": "glue.amazonaws.com"
                                        }
                                    },
                                },
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "S04_passrole_without_compute_exec",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role("admin_exec", _trust_service("lambda.amazonaws.com")),
                    _attach_role("admin_exec", ADMIN_ARN),
                    _user("viewer"),
                    _user_policy(
                        "viewer",
                        "pass_only",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "lambda:ListFunctions"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "S05_external_trust_with_external_id",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role(
                        "partner_ro",
                        _trust_aws(
                            "*",
                            condition={
                                "StringEquals": {"sts:ExternalId": "partner-secret-9981"}
                            },
                        ),
                    ),
                    _attach_role("partner_ro", "arn:aws:iam::aws:policy/ReadOnlyAccess"),
                ]
            ),
        },
        {
            "id": "S06_boundary_blocks_escalation",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _policy(
                        "s3_only_boundary",
                        _doc([{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"}]),
                    ),
                    _role(
                        "sandbox_role",
                        _trust_service("ec2.amazonaws.com"),
                        boundary=f"arn:aws:iam::{ACCT}:policy/s3_only_boundary",
                    ),
                    _role_policy(
                        "sandbox_role",
                        "broad_but_bounded",
                        _doc([{"Effect": "Allow", "Action": ["iam:AttachRolePolicy", "s3:*"], "Resource": "*"}]),
                    ),
                ]
            ),
        },
        {
            "id": "S07_scoped_attach_policy_with_condition",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role("self_service", _trust_service("ec2.amazonaws.com")),
                    _role_policy(
                        "self_service",
                        "conditional_attach",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:AttachRolePolicy",
                                    "Resource": f"arn:aws:iam::{ACCT}:role/self_service",
                                    "Condition": {
                                        "ArnEquals": {
                                            "iam:PolicyARN": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
                                        }
                                    },
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "S08_assume_role_blocked_by_trust_policy",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role("admin_target", _trust_aws(f"arn:aws:iam::{ACCT}:user/ciso_only")),
                    _attach_role("admin_target", ADMIN_ARN),
                    _user("bob"),
                    _user_policy(
                        "bob",
                        "try_assume",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "sts:AssumeRole",
                                    "Resource": f"arn:aws:iam::{ACCT}:role/admin_target",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        # --- ADDITIONAL VULNERABLE SCENARIOS (v2 expansion) ---
        {
            "id": "V13_passrole_ecs_tasks",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("ecs_admin", _trust_service("ecs-tasks.amazonaws.com")),
                    _attach_role("ecs_admin", ADMIN_ARN),
                    _user("ecs_deployer"),
                    _user_policy(
                        "ecs_deployer",
                        "ecs_launch",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:RunTask"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V14_passrole_codebuild",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("cb_admin", _trust_service("codebuild.amazonaws.com")),
                    _attach_role("cb_admin", ADMIN_ARN),
                    _user("ci_builder"),
                    _user_policy(
                        "ci_builder",
                        "cb_launch",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "codebuild:CreateProject", "codebuild:StartBuild"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V15_update_existing_lambda_code",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("fn_admin", _trust_service("lambda.amazonaws.com")),
                    _attach_role("fn_admin", ADMIN_ARN),
                    {
                        "address": "aws_lambda_function.billing",
                        "type": "aws_lambda_function",
                        "name": "billing",
                        "values": {
                            "function_name": "billing",
                            "arn": f"arn:aws:lambda:us-east-1:{ACCT}:function:billing",
                            "role": f"arn:aws:iam::{ACCT}:role/fn_admin",
                        },
                    },
                    _user("fn_dev"),
                    _user_policy(
                        "fn_dev",
                        "upd_fn",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "lambda:UpdateFunctionCode",
                                    "Resource": f"arn:aws:lambda:us-east-1:{ACCT}:function:billing",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V16_create_login_profile_on_admin",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _user("admin_user"),
                    _user_policy(
                        "admin_user",
                        "adm",
                        _doc([{"Effect": "Allow", "Action": "*", "Resource": "*"}]),
                    ),
                    _user("helpdesk"),
                    _user_policy(
                        "helpdesk",
                        "lp",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:CreateLoginProfile",
                                    "Resource": f"arn:aws:iam::{ACCT}:user/admin_user",
                                }
                            ]
                        ),
                    ),
                ]
            ),
        },
        {
            "id": "V17_cross_account_trust_no_external_id",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _role("vendor_ro", _trust_aws("arn:aws:iam::999999999999:root")),
                    _attach_role("vendor_ro", "arn:aws:iam::aws:policy/ReadOnlyAccess"),
                ]
            ),
        },
        {
            "id": "V18_put_permissions_boundary",
            "expected_vulnerable": True,
            "plan": _plan(
                [
                    _policy(
                        "dev_boundary",
                        _doc([{"Effect": "Allow", "Action": ["s3:*", "iam:PutRolePermissionsBoundary"], "Resource": "*"}]),
                    ),
                    _role(
                        "bounded_dev",
                        _trust_service("ec2.amazonaws.com"),
                        boundary=f"arn:aws:iam::{ACCT}:policy/dev_boundary",
                    ),
                    _attach_role("bounded_dev", ADMIN_ARN),
                ]
            ),
        },
        # --- ADDITIONAL SAFE CONTROLS ---
        {
            "id": "S09_cross_account_trust_with_external_id",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role(
                        "vendor_guarded",
                        _trust_aws(
                            "arn:aws:iam::999999999999:root",
                            condition={"StringEquals": {"sts:ExternalId": "acme-ext-42"}},
                        ),
                    ),
                    _attach_role("vendor_guarded", "arn:aws:iam::aws:policy/ReadOnlyAccess"),
                ]
            ),
        },
        {
            "id": "S10_admin_with_explicit_deny_iam",
            "expected_vulnerable": False,
            "plan": _plan(
                [
                    _role("guarded_role", _trust_service("ec2.amazonaws.com")),
                    _role_policy(
                        "guarded_role",
                        "no_iam",
                        _doc(
                            [
                                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
                                {"Effect": "Deny", "Action": "iam:*", "Resource": "*"},
                            ]
                        ),
                    ),
                ]
            ),
        },
    ]
    return scenarios


def run_shrink_benchmark() -> dict[str, Any]:
    """Measure unused IAM action reduction and escalation-path breakage on 4 sample roles."""
    cases = [
        (
            "ci_helper_lambda",
            "role:ci",
            _plan(
                [
                    _role("admin_exec", _trust_service("lambda.amazonaws.com")),
                    _attach_role("admin_exec", ADMIN_ARN),
                    _role("ci", _trust_aws(f"arn:aws:iam::{ACCT}:root")),
                    _role_policy(
                        "ci",
                        "ci_broad",
                        _doc(
                            [
                                {
                                    "Effect": "Allow",
                                    "Action": ["iam:PassRole", "lambda:*", "s3:GetObject", "s3:ListBucket", "logs:PutLogEvents"],
                                    "Resource": "*",
                                }
                            ]
                        ),
                    ),
                ]
            ),
            [
                {"eventSource": "lambda.amazonaws.com", "eventName": "GetFunction", "userIdentity": {"arn": f"arn:aws:sts::{ACCT}:assumed-role/ci/job"}},
                {"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"arn": f"arn:aws:sts::{ACCT}:assumed-role/ci/job"}},
                {"eventSource": "logs.amazonaws.com", "eventName": "PutLogEvents", "userIdentity": {"arn": f"arn:aws:sts::{ACCT}:assumed-role/ci/job"}},
            ],
        ),
        (
            "ops_ec2_launcher",
            "user:ops",
            _plan(
                [
                    _role("ec2_admin", _trust_service("ec2.amazonaws.com")),
                    _attach_role("ec2_admin", ADMIN_ARN),
                    _user("ops"),
                    _user_policy(
                        "ops",
                        "ops_broad",
                        _doc([{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:*"], "Resource": "*"}]),
                    ),
                ]
            ),
            [
                {"eventSource": "ec2.amazonaws.com", "eventName": "DescribeInstances", "userIdentity": {"arn": f"arn:aws:iam::{ACCT}:user/ops"}},
                {"eventSource": "ec2.amazonaws.com", "eventName": "DescribeVpcs", "userIdentity": {"arn": f"arn:aws:iam::{ACCT}:user/ops"}},
            ],
        ),
        (
            "app_role_iam_overgrant",
            "role:app_role",
            _plan(
                [
                    _role("app_role", _trust_service("ec2.amazonaws.com")),
                    _role_policy(
                        "app_role",
                        "app_broad",
                        _doc([{"Effect": "Allow", "Action": ["iam:*", "s3:*", "sqs:*"], "Resource": "*"}]),
                    ),
                ]
            ),
            [
                {"eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {"arn": f"arn:aws:sts::{ACCT}:assumed-role/app_role/i-123"}},
                {"eventSource": "sqs.amazonaws.com", "eventName": "ReceiveMessage", "userIdentity": {"arn": f"arn:aws:sts::{ACCT}:assumed-role/app_role/i-123"}},
                {"eventSource": "sqs.amazonaws.com", "eventName": "DeleteMessage", "userIdentity": {"arn": f"arn:aws:sts::{ACCT}:assumed-role/app_role/i-123"}},
            ],
        ),
        (
            "cfn_deployer",
            "user:builder",
            _plan(
                [
                    _role("cfn_admin", _trust_service("cloudformation.amazonaws.com")),
                    _attach_role("cfn_admin", ADMIN_ARN),
                    _user("builder"),
                    _user_policy(
                        "builder",
                        "cfn_broad",
                        _doc([{"Effect": "Allow", "Action": ["iam:PassRole", "cloudformation:*", "s3:*"], "Resource": "*"}]),
                    ),
                ]
            ),
            [
                {"eventSource": "cloudformation.amazonaws.com", "eventName": "DescribeStacks", "userIdentity": {"arn": f"arn:aws:iam::{ACCT}:user/builder"}},
                {"eventSource": "s3.amazonaws.com", "eventName": "ListBucket", "userIdentity": {"arn": f"arn:aws:iam::{ACCT}:user/builder"}},
            ],
        ),
    ]

    reductions: list[float] = []
    broken_count = 0
    details: list[dict[str, Any]] = []
    for name, pid, plan_data, events in cases:
        env = parse_terraform_plan(plan_data)
        res = shrink_principal_policies(env, pid, events)[0]
        reductions.append(res.reduction_pct)
        if res.escalation_broken:
            broken_count += 1
        details.append(
            {
                "case": name,
                "principal": pid,
                "original_actions": res.original_actions_count,
                "shrunk_actions": res.shrunk_actions_count,
                "reduction_pct": res.reduction_pct,
                "escalation_broken": res.escalation_broken,
            }
        )

    return {
        "cases": len(cases),
        "avg_action_reduction_pct": round(statistics.mean(reductions), 2),
        "escalations_broken": f"{broken_count}/{len(cases)}",
        "details": details,
    }


def main() -> None:
    scenarios = build_scenarios()
    scenarios_dir = ROOT / "benchmark" / "scenarios"
    scenarios_dir.mkdir(parents=True, exist_ok=True)

    tp = fp = tn = fn = 0
    runtimes_ms: list[float] = []
    mismatches: list[str] = []

    for s in scenarios:
        # Persist inspectable Terraform plan JSON files
        (scenarios_dir / f"{s['id']}.json").write_text(json.dumps(s["plan"], indent=2), encoding="utf-8")
        env = parse_terraform_plan(s["plan"])
        res, _ = analyze_environment(env, input_path=s["id"])
        runtimes_ms.append(res.runtime_ms)
        detected = len(res.findings) > 0
        expected = s["expected_vulnerable"]
        if expected and detected:
            tp += 1
        elif expected and not detected:
            fn += 1
            mismatches.append(f"FN: {s['id']}")
        elif not expected and detected:
            fp += 1
            mismatches.append(f"FP: {s['id']} ({[f.technique for f in res.findings]})")
        else:
            tn += 1

    shrink_metrics = run_shrink_benchmark()
    total_vuln = tp + fn
    total_safe = tn + fp
    detection_rate = round((tp / total_vuln) * 100, 2) if total_vuln else 0.0
    fpr = round((fp / total_safe) * 100, 2) if total_safe else 0.0
    sorted_rt = sorted(runtimes_ms)
    p95_idx = max(0, int(len(sorted_rt) * 0.95) - 1)

    summary = {
        "scenarios_total": len(scenarios),
        "vulnerable_scenarios": total_vuln,
        "safe_scenarios": total_safe,
        "tp": tp,
        "fn": fn,
        "tn": tn,
        "fp": fp,
        "detection_rate_pct": detection_rate,
        "false_positive_rate_pct": fpr,
        "median_runtime_ms": round(statistics.median(runtimes_ms), 3),
        "p95_runtime_ms": round(sorted_rt[p95_idx], 3),
        "mismatches": mismatches,
        "shrink_benchmark": shrink_metrics,
    }

    (ROOT / "benchmark" / "results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if mismatches:
        sys.exit(1)


if __name__ == "__main__":
    main()
