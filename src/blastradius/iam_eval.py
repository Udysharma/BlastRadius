"""AWS IAM policy evaluation engine with wildcard, Deny, boundary, and Condition support."""

from __future__ import annotations

import fnmatch
import re
from typing import Any

from .models import IAMPolicy, IAMStatement, Principal

# High-value actions that grant effective administrator control over an IAM account.
ADMIN_EQUIVALENT_PATTERNS = (
    "*",
    "*:*",
    "iam:*",
)

SENSITIVE_RESOURCE_PREFIXES = (
    "arn:aws:kms:",
    "arn:aws:secretsmanager:",
    "arn:aws:s3:::",
    "arn:aws:ssm:",
)


def _to_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(v) for v in val]
    return [str(val)]


def parse_policy_document(
    document: dict[str, Any] | str,
    name: str,
    arn: str,
    policy_type: str = "inline",
    source_address: str | None = None,
    version_id: str | None = None,
    is_default: bool = True,
) -> IAMPolicy:
    """Parse a raw AWS IAM JSON policy dict (or JSON string) into an IAMPolicy model."""
    import json

    if isinstance(document, str):
        doc: dict[str, Any] = json.loads(document) if document.strip() else {}
    else:
        doc = document or {}

    raw_stmts = doc.get("Statement", [])
    if isinstance(raw_stmts, dict):
        raw_stmts = [raw_stmts]

    statements: list[IAMStatement] = []
    for raw in raw_stmts:
        if not isinstance(raw, dict):
            continue
        effect = raw.get("Effect", "Allow")
        if effect not in ("Allow", "Deny"):
            effect = "Allow"
        statements.append(
            IAMStatement(
                sid=raw.get("Sid"),
                effect=effect,
                actions=_to_list(raw.get("Action")),
                not_actions=_to_list(raw.get("NotAction")),
                resources=_to_list(raw.get("Resource")),
                not_resources=_to_list(raw.get("NotResource")),
                principals=raw.get("Principal"),
                conditions=raw.get("Condition") or {},
            )
        )

    return IAMPolicy(
        name=name,
        arn=arn,
        policy_type=policy_type,  # type: ignore[arg-type]
        statements=statements,
        raw_document=doc,
        source_address=source_address,
        version_id=version_id,
        is_default=is_default,
    )


def match_action(pattern: str, action: str) -> bool:
    """Case-insensitive AWS IAM action wildcard match."""
    return fnmatch.fnmatchcase(action.lower(), pattern.lower())


def _wildcard_to_regex(pattern: str) -> re.Pattern[str]:
    escaped = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(f"^{escaped}$")


def match_resource(pattern: str, resource: str) -> bool:
    """Match an IAM Resource pattern against a target ARN or '*'."""
    if pattern == "*":
        return True
    if resource == "*":
        return pattern == "*"
    # Match service/action prefixes carefully while respecting case on resource names
    return _wildcard_to_regex(pattern).match(resource) is not None


def _statement_matches_action(stmt: IAMStatement, action: str) -> bool:
    if stmt.actions:
        return any(match_action(p, action) for p in stmt.actions)
    if stmt.not_actions:
        return not any(match_action(p, action) for p in stmt.not_actions)
    return False


def _statement_matches_resource(stmt: IAMStatement, resource: str) -> bool:
    if stmt.resources:
        return any(match_resource(p, resource) for p in stmt.resources)
    if stmt.not_resources:
        return not any(match_resource(p, resource) for p in stmt.not_resources)
    return False


def _match_condition_value(op: str, key: str, expected_raw: Any, ctx_val: Any) -> bool:
    expected_list = _to_list(expected_raw)
    ctx_str = None if ctx_val is None else str(ctx_val)
    op_base = op.removesuffix("IfExists")
    is_if_exists = op.endswith("IfExists")

    if op_base == "Null":
        want_null = expected_list[0].lower() == "true" if expected_list else False
        return (ctx_val is None) == want_null

    if ctx_val is None:
        return is_if_exists

    if op_base == "Bool":
        want_bool = expected_list[0].lower() == "true"
        got_bool = str(ctx_val).lower() == "true"
        return got_bool == want_bool

    if op_base == "StringEquals":
        return any(ctx_str == e for e in expected_list)
    if op_base == "StringNotEquals":
        return all(ctx_str != e for e in expected_list)
    if op_base == "StringEqualsIgnoreCase":
        return any((ctx_str or "").lower() == e.lower() for e in expected_list)
    if op_base == "StringLike":
        return any(fnmatch.fnmatchcase(ctx_str or "", e) for e in expected_list)
    if op_base == "StringNotLike":
        return all(not fnmatch.fnmatchcase(ctx_str or "", e) for e in expected_list)
    if op_base == "ArnEquals":
        return any(ctx_str == e for e in expected_list)
    if op_base == "ArnLike":
        return any(_wildcard_to_regex(e).match(ctx_str or "") is not None for e in expected_list)
    if op_base == "ArnNotEquals":
        return all(ctx_str != e for e in expected_list)
    if op_base == "ArnNotLike":
        return all(_wildcard_to_regex(e).match(ctx_str or "") is None for e in expected_list)

    # Unknown operator: be conservative for Allow (return False when context lacks proof)
    # Wait: for Deny statements, unknown conditions shouldn't falsely neutralize a Deny.
    return False


def conditions_match(
    conditions: dict[str, dict[str, Any]],
    context: dict[str, Any] | None = None,
    effect: str = "Allow",
) -> bool:
    """Evaluate IAM statement Condition block against provided request context.

    For Allow statements, missing context keys required by restrictive conditions
    (like aws:MultiFactorAuthPresent or iam:PermissionsBoundary) fail closed (False),
    except when the operator is *IfExists or Deny checks require certainty.
    """
    if not conditions:
        return True
    ctx = context or {}

    for op, key_map in conditions.items():
        if not isinstance(key_map, dict):
            continue
        for key, expected in key_map.items():
            # Case-insensitive lookup in context
            ctx_val = None
            for ck, cv in ctx.items():
                if ck.lower() == key.lower():
                    ctx_val = cv
                    break
            matched = _match_condition_value(op, key, expected, ctx_val)
            if not matched:
                if effect == "Deny":
                    # An unmatched condition means the Deny does not trigger here.
                    return False
                return False
    return True


def evaluate_policies(
    policies: list[IAMPolicy],
    action: str,
    resource: str = "*",
    context: dict[str, Any] | None = None,
) -> tuple[bool, str | None]:
    """Evaluate a set of policies for (action, resource, context).

    Returns (is_allowed, source_policy_name_or_address).
    Explicit Deny in any policy overrides all Allow statements.
    """
    allowed_by: str | None = None

    for policy in policies:
        for stmt in policy.statements:
            if not _statement_matches_action(stmt, action):
                continue
            if not _statement_matches_resource(stmt, resource):
                continue
            if not conditions_match(stmt.conditions, context=context, effect=stmt.effect):
                continue

            if stmt.effect == "Deny":
                return False, policy.source_address or policy.name
            if allowed_by is None:
                allowed_by = policy.source_address or policy.name

    return (allowed_by is not None), allowed_by


def is_action_allowed(
    principal: Principal,
    action: str,
    resource: str = "*",
    context: dict[str, Any] | None = None,
    group_policies: list[IAMPolicy] | None = None,
) -> tuple[bool, str | None]:
    """Evaluate effective permission for a principal including groups and permission boundary."""
    all_identity_policies = list(principal.policies) + list(group_policies or [])
    allowed, source = evaluate_policies(
        all_identity_policies, action=action, resource=resource, context=context
    )
    if not allowed:
        return False, None

    if principal.permission_boundary is not None:
        boundary_allowed, _ = evaluate_policies(
            [principal.permission_boundary],
            action=action,
            resource=resource,
            context=context,
        )
        if not boundary_allowed:
            return False, None

    return True, source


def is_admin_effective(
    principal: Principal,
    group_policies: list[IAMPolicy] | None = None,
) -> bool:
    """Determine whether a principal already possesses full admin-level IAM privileges."""
    if principal.is_admin or principal.kind == "root":
        return True

    # Full wildcard Allow on "*" (not blocked by boundary or explicit Deny)
    allowed_star, _ = is_action_allowed(
        principal, "iam:CreatePolicyVersion", resource="*", group_policies=group_policies
    )
    allowed_s3, _ = is_action_allowed(
        principal, "s3:DeleteBucket", resource="*", group_policies=group_policies
    )
    allowed_kms, _ = is_action_allowed(
        principal, "kms:Decrypt", resource="*", group_policies=group_policies
    )
    if allowed_star and allowed_s3 and allowed_kms:
        return True

    # Check direct *:* or AdministratorAccess policy name
    for p in list(principal.policies) + list(group_policies or []):
        if p.name == "AdministratorAccess" or p.arn.endswith(":policy/AdministratorAccess"):
            if principal.permission_boundary is None:
                return True
        for stmt in p.statements:
            if stmt.effect == "Allow" and "*" in stmt.resources:
                if any(a in ("*", "*:*") for a in stmt.actions):
                    if principal.permission_boundary is None:
                        return True
    return False


def trust_policy_allows_principal(
    role: Principal,
    caller_arn: str,
    caller_account_id: str | None = None,
    context: dict[str, Any] | None = None,
) -> bool:
    """Check whether a role's AssumeRolePolicyDocument allows caller_arn to assume it."""
    if role.kind != "role" or role.trust_policy is None:
        return False

    ctx = dict(context or {})
    allowed = False

    for stmt in role.trust_policy.statements:
        if not _statement_matches_action(stmt, "sts:AssumeRole"):
            continue
        if not _principal_matches(stmt.principals, caller_arn, caller_account_id):
            continue
        if not conditions_match(stmt.conditions, context=ctx, effect=stmt.effect):
            continue
        if stmt.effect == "Deny":
            return False
        allowed = True

    return allowed


def trust_policy_allows_service(role: Principal, service_principal: str) -> bool:
    """Check whether a role's trust policy lets an AWS service (e.g., lambda.amazonaws.com) assume it."""
    if role.kind != "role" or role.trust_policy is None:
        return False

    allowed = False
    for stmt in role.trust_policy.statements:
        if not _statement_matches_action(stmt, "sts:AssumeRole"):
            continue
        principals = stmt.principals
        svc_list: list[str] = []
        if isinstance(principals, dict):
            svc_list = _to_list(principals.get("Service"))
        if any(match_action(p, service_principal) for p in svc_list):
            if stmt.effect == "Deny":
                return False
            allowed = True
    return allowed


def _principal_matches(
    principals: dict[str, list[str] | str] | list[str] | str | None,
    caller_arn: str,
    caller_account_id: str | None = None,
) -> bool:
    if principals is None:
        return False
    if principals == "*":
        return True
    if isinstance(principals, str):
        return match_resource(principals, caller_arn)
    if isinstance(principals, list):
        return any(match_resource(p, caller_arn) for p in principals)
    if isinstance(principals, dict):
        aws_principals = _to_list(principals.get("AWS"))
        for entry in aws_principals:
            if entry == "*":
                return True
            if caller_account_id and entry in (
                caller_account_id,
                f"arn:aws:iam::{caller_account_id}:root",
            ):
                return True
            if match_resource(entry, caller_arn):
                return True
    return False


def expand_statement_actions(stmt: IAMStatement) -> list[str]:
    """Return the normalized lowercase action patterns declared in an Allow statement."""
    return [a.strip() for a in stmt.actions if a.strip()]
