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


def test_is_admin_effective_respects_explicit_deny() -> None:
    from blastradius.iam_eval import is_admin_effective

    admin_with_deny = parse_policy_document(
        {
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:*", "Resource": "*"},
            ]
        },
        name="AdministratorAccess",
        arn="arn:aws:iam::aws:policy/AdministratorAccess",
    )
    role = Principal(
        id="role:restricted-admin",
        name="restricted-admin",
        kind="role",
        arn="arn:aws:iam::123456789012:role/restricted-admin",
        policies=[admin_with_deny],
    )
    assert is_admin_effective(role) is False


def test_condition_set_qualifiers_and_empty_bool() -> None:
    pol = parse_policy_document(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:PutObject",
                    "Resource": "*",
                    "Condition": {
                        "ForAllValues:StringEquals": {
                            "s3:x-amz-acl": ["private", "bucket-owner-full-control"]
                        }
                    },
                }
            ]
        },
        name="set-qual",
        arn="arn:aws:iam::123456789012:policy/set-qual",
    )
    assert (
        evaluate_policies([pol], "s3:PutObject", context={"s3:x-amz-acl": ["private"]})[0]
        is True
    )
    assert (
        evaluate_policies(
            [pol], "s3:PutObject", context={"s3:x-amz-acl": ["private", "public-read"]}
        )[0]
        is False
    )

    empty_bool = parse_policy_document(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:SecureTransport": []}},
                }
            ]
        },
        name="empty-bool",
        arn="arn:aws:iam::123456789012:policy/empty-bool",
    )
    assert (
        evaluate_policies([empty_bool], "s3:GetObject", context={"aws:SecureTransport": "true"})[0]
        is False
    )


def test_trust_policy_default_principal_account_and_service_condition() -> None:
    trust_acct = parse_policy_document(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:PrincipalAccount": "123456789012"}},
                }
            ]
        },
        name="trust-acct",
        arn="arn:aws:iam::123456789012:role/r#trust",
        policy_type="trust",
    )
    role_acct = Principal(
        id="role:r",
        name="r",
        kind="role",
        arn="arn:aws:iam::123456789012:role/r",
        trust_policy=trust_acct,
    )
    assert (
        trust_policy_allows_principal(
            role_acct,
            "arn:aws:iam::123456789012:user/alice",
            caller_account_id="123456789012",
        )
        is True
    )
    assert (
        trust_policy_allows_principal(
            role_acct,
            "arn:aws:iam::999999999999:user/eve",
            caller_account_id="999999999999",
        )
        is False
    )

    trust_svc = parse_policy_document(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}},
                }
            ]
        },
        name="trust-svc",
        arn="arn:aws:iam::123456789012:role/s#trust",
        policy_type="trust",
    )
    role_svc = Principal(
        id="role:s",
        name="s",
        kind="role",
        arn="arn:aws:iam::123456789012:role/s",
        trust_policy=trust_svc,
    )
    assert (
        trust_policy_allows_service(
            role_svc, "lambda.amazonaws.com", context={"aws:SourceAccount": "999999999999"}
        )
        is False
    )
    assert (
        trust_policy_allows_service(
            role_svc, "lambda.amazonaws.com", context={"aws:SourceAccount": "123456789012"}
        )
        is True
    )


def test_match_action_treats_brackets_literally() -> None:
    assert not match_action("s3:[G]etObject", "s3:GetObject")
    assert match_action("s3:[G]etObject", "s3:[G]etObject")
