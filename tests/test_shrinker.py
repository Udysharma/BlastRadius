"""Tests for the CloudTrail-driven least-privilege policy shrinker."""

from pathlib import Path

from blastradius.parser import load_plan_file, parse_terraform_plan
from blastradius.shrinker import load_cloudtrail_events, shrink_principal_policies

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_shrink_breaks_lambda_passrole_path_and_ignores_denied_events() -> None:
    env = load_plan_file(EXAMPLES / "vulnerable_plan.json")
    events = load_cloudtrail_events(EXAMPLES / "cloudtrail_dev_deployer.json")
    results = shrink_principal_policies(env, "role:ci-helper-role", events)
    assert len(results) == 1
    r = results[0]
    assert r.escalation_broken is True
    assert r.paths_before >= 1
    assert r.paths_after == 0
    assert r.reduction_pct > 50.0
    # Denied iam:PassRole must NOT be kept
    assert "iam:PassRole" not in r.kept_actions
    assert "s3:GetObject" in r.kept_actions
    assert "lambda:GetFunction" in r.kept_actions


def test_shrink_preserves_explicit_deny_statements() -> None:
    plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_iam_user.u",
                        "type": "aws_iam_user",
                        "name": "u",
                        "values": {"name": "dev-u", "arn": "arn:aws:iam::123456789012:user/dev-u"},
                    },
                    {
                        "address": "aws_iam_user_policy.up",
                        "type": "aws_iam_user_policy",
                        "name": "up",
                        "values": {
                            "user": "dev-u",
                            "name": "up",
                            "policy": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                                    {"Sid": "DenyDelete", "Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"},
                                ],
                            },
                        },
                    },
                ]
            }
        }
    }
    env = parse_terraform_plan(plan)
    events = [
        {
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/dev-u"},
            "resources": [{"ARN": "arn:aws:s3:::my-bucket/file.txt"}],
        }
    ]
    res = shrink_principal_policies(env, "user:dev-u", events)[0]
    stmts = res.shrunk_document["Statement"]
    deny_stmts = [s for s in stmts if s["Effect"] == "Deny"]
    assert len(deny_stmts) == 1
    assert deny_stmts[0]["Sid"] == "DenyDelete"
    allow_stmts = [s for s in stmts if s["Effect"] == "Allow"]
    assert allow_stmts[0]["Resource"] == "arn:aws:s3:::my-bucket/file.txt"


def test_shrink_preserves_not_resource_on_deny_and_scoped_deny_counts() -> None:
    plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_iam_user.u",
                        "type": "aws_iam_user",
                        "name": "u",
                        "values": {"name": "dev-u", "arn": "arn:aws:iam::123456789012:user/dev-u"},
                    },
                    {
                        "address": "aws_iam_user_policy.up",
                        "type": "aws_iam_user_policy",
                        "name": "up",
                        "values": {
                            "user": "dev-u",
                            "name": "up",
                            "policy": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                                    {
                                        "Sid": "DenyOutsideProd",
                                        "Effect": "Deny",
                                        "Action": "s3:DeleteBucket",
                                        "NotResource": "arn:aws:s3:::sandbox-*",
                                    },
                                ],
                            },
                        },
                    },
                ]
            }
        }
    }
    env = parse_terraform_plan(plan)
    events = [
        {
            "eventSource": "s3.amazonaws.com",
            "eventName": "DeleteBucket",
            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/dev-u"},
            "resources": [{"ARN": "arn:aws:s3:::sandbox-temp"}],
        }
    ]
    res = shrink_principal_policies(env, "user:dev-u", events)[0]
    deny_stmts = [s for s in res.shrunk_document["Statement"] if s["Effect"] == "Deny"]
    assert len(deny_stmts) == 1
    assert deny_stmts[0]["NotResource"] == "arn:aws:s3:::sandbox-*"
    assert "s3:DeleteBucket" in res.kept_actions
