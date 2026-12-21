"""Unit tests for the AWS IAM evaluation engine."""

from blastradius.iam_eval import (
    evaluate_policies,
    is_action_allowed,
    match_action,
    match_resource,
    parse_policy_document,
    trust_policy_allows_principal,
    trust_policy_allows_service,
)
from blastradius.models import Principal


def test_action_wildcard_case_insensitive() -> None:
    assert match_action("iam:Pass*", "iam:passrole")
    assert match_action("s3:Get*", "s3:GetObject")
    assert not match_action("s3:Get*", "s3:PutObject")
    assert match_action("*", "kms:Decrypt")


def test_resource_wildcard_matching() -> None:
    assert match_resource("*", "arn:aws:iam::123456789012:role/admin")
    assert match_resource(
        "arn:aws:iam::123456789012:role/*",
        "arn:aws:iam::123456789012:role/dev-role",
    )
    assert not match_resource(
        "arn:aws:iam::123456789012:role/dev-*",
        "arn:aws:iam::123456789012:role/admin-role",
    )


def test_explicit_deny_overrides_allow() -> None:
    pol = parse_policy_document(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "iam:PassRole",
                    "Resource": "arn:aws:iam::123456789012:role/admin",
                },
            ],
        },
        name="p",
        arn="arn:aws:iam::123456789012:policy/p",
    )
    allowed_dev, _ = evaluate_policies(
        [pol], "iam:PassRole", resource="arn:aws:iam::123456789012:role/dev"
    )
    allowed_admin, _ = evaluate_policies(
        [pol], "iam:PassRole", resource="arn:aws:iam::123456789012:role/admin"
    )
    assert allowed_dev is True
    assert allowed_admin is False


def test_permission_boundary_caps_identity_policy() -> None:
    broad = parse_policy_document(
        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
        name="broad",
        arn="arn:aws:iam::123456789012:policy/broad",
    )
    boundary = parse_policy_document(
        {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]},
        name="boundary",
        arn="arn:aws:iam::123456789012:policy/boundary",
        policy_type="boundary",
    )
    role = Principal(
        id="role:bounded",
        name="bounded",
        kind="role",
        arn="arn:aws:iam::123456789012:role/bounded",
        policies=[broad],
        permission_boundary=boundary,
    )
    assert is_action_allowed(role, "s3:GetObject")[0] is True
    assert is_action_allowed(role, "iam:AttachRolePolicy")[0] is False


def test_passed_to_service_condition() -> None:
    pol = parse_policy_document(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": "*",
                    "Condition": {
                        "StringEquals": {"iam:PassedToService": "glue.amazonaws.com"}
                    },
                }
            ]
        },
        name="cond",
        arn="arn:aws:iam::123456789012:policy/cond",
    )
    assert (
        evaluate_policies([pol], "iam:PassRole", context={"iam:PassedToService": "glue.amazonaws.com"})[0]
        is True
    )
    assert (
        evaluate_policies([pol], "iam:PassRole", context={"iam:PassedToService": "lambda.amazonaws.com"})[0]
        is False
    )


def test_not_action_allow_excludes_iam() -> None:
    pol = parse_policy_document(
        {
            "Statement": [
                {"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"},
            ]
        },
        name="poweruser",
        arn="arn:aws:iam::123456789012:policy/poweruser",
    )
    assert evaluate_policies([pol], "s3:ListBucket")[0] is True
    assert evaluate_policies([pol], "iam:CreateUser")[0] is False


def test_trust_policy_checks() -> None:
    trust = parse_policy_document(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:user/alice"},
                    "Action": "sts:AssumeRole",
                },
            ]
        },
        name="trust",
        arn="arn:aws:iam::123456789012:role/r#trust",
        policy_type="trust",
    )
    role = Principal(
        id="role:r",
        name="r",
        kind="role",
        arn="arn:aws:iam::123456789012:role/r",
        trust_policy=trust,
    )
    assert trust_policy_allows_service(role, "lambda.amazonaws.com") is True
    assert trust_policy_allows_service(role, "ec2.amazonaws.com") is False
    assert trust_policy_allows_principal(role, "arn:aws:iam::123456789012:user/alice") is True
    assert trust_policy_allows_principal(role, "arn:aws:iam::123456789012:user/mallory") is False
