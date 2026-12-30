"""Terraform plan JSON parser that builds a normalized IAM Environment."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .iam_eval import parse_policy_document
from .models import Environment, IAMPolicy, Principal

DEFAULT_ACCOUNT_ID = "123456789012"

# Built-in AWS managed policy templates for offline Terraform plan evaluation.
BUILTIN_AWS_MANAGED_POLICIES: dict[str, dict[str, Any]] = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/IAMFullAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/PowerUserAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "NotAction": [
                    "iam:*",
                    "organizations:*",
                    "account:*",
                ],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "iam:CreateServiceLinkedRole",
                    "iam:DeleteServiceLinkedRole",
                    "iam:ListRoles",
                ],
                "Resource": "*",
            },
        ],
    },
    "arn:aws:iam::aws:policy/ReadOnlyAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:Get*",
                    "s3:List*",
                    "ec2:Describe*",
                    "iam:Get*",
                    "iam:List*",
                    "lambda:Get*",
                    "lambda:List*",
                ],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:Get*", "s3:List*"],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/AmazonS3FullAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/AWSLambda_FullAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["lambda:*", "iam:PassRole"],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                ],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/AmazonEC2FullAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ec2:*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/AWSCloudFormationFullAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudformation:*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/AmazonECS_FullAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["ecs:*", "iam:PassRole"],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/AWSCodeBuildAdminAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["codebuild:*", "iam:PassRole"],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/AmazonSSMFullAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ssm:*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/AmazonSageMakerFullAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["sagemaker:*", "iam:PassRole"],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/AWSGlueConsoleFullAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["glue:*", "iam:PassRole"],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/SecurityAudit": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:Get*", "iam:List*", "ec2:Describe*", "s3:Get*", "s3:List*"],
                "Resource": "*",
            }
        ],
    },
}

_ACCOUNT_RE = re.compile(r"arn:aws(?:-[a-z]+)?:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):")


def _extract_account_id(text: str | None) -> str | None:
    if not text:
        return None
    m = _ACCOUNT_RE.search(text)
    return m.group(1) if m else None


def _collect_resources_from_module(module: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not module or not isinstance(module, dict):
        return []
    collected = list(module.get("resources") or [])
    for child in module.get("child_modules") or []:
        collected.extend(_collect_resources_from_module(child))
    return collected


def _extract_plan_resources(plan_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract active resource dicts from Terraform plan JSON (or simplified snapshot)."""
    # Prefer planned_values.root_module (standard `terraform show -json tfplan`)
    planned_root = (plan_data.get("planned_values") or {}).get("root_module")
    if planned_root:
        resources = _collect_resources_from_module(planned_root)
        if resources:
            return resources

    # Fallback: resource_changes[*].change.after (when planned_values omitted)
    rc_list = plan_data.get("resource_changes") or []
    if rc_list:
        resources = []
        for rc in rc_list:
            change = rc.get("change") or {}
            actions = change.get("actions") or []
            if "delete" in actions and "create" not in actions:
                continue
            after = change.get("after")
            if isinstance(after, dict):
                resources.append(
                    {
                        "address": rc.get("address", ""),
                        "type": rc.get("type", ""),
                        "name": rc.get("name", ""),
                        "values": after,
                    }
                )
        if resources:
            return resources

    # Fallback: prior_state.values.root_module
    prior_root = ((plan_data.get("prior_state") or {}).get("values") or {}).get("root_module")
    if prior_root:
        return _collect_resources_from_module(prior_root)

    return []


def _role_id(name: str) -> str:
    return f"role:{name}"


def _user_id(name: str) -> str:
    return f"user:{name}"


def _group_id(name: str) -> str:
    return f"group:{name}"


def _normalize_principal_name(raw_name: str) -> str:
    """Extract a bare IAM principal name if a full ARN is supplied."""
    if raw_name.startswith("arn:") and "/" in raw_name:
        return raw_name.split("/")[-1]
    return raw_name


def _detect_account_id(resources: list[dict[str, Any]], plan_data: dict[str, Any]) -> str:
    if isinstance(plan_data.get("account_id"), str) and plan_data["account_id"].isdigit():
        return plan_data["account_id"]
    for res in resources:
        vals = res.get("values") or {}
        for field in ("arn", "role_arn", "policy_arn", "assume_role_policy"):
            val = vals.get(field)
            if isinstance(val, dict):
                val = json.dumps(val)
            if isinstance(val, str):
                acct = _extract_account_id(val)
                if acct:
                    return acct
    return DEFAULT_ACCOUNT_ID


def _resolve_managed_policy(
    policy_arn: str,
    env: Environment,
) -> IAMPolicy | None:
    if policy_arn in env.managed_policies:
        return env.managed_policies[policy_arn]

    # Try matching by trailing policy name
    policy_name = policy_arn.split("/")[-1]
    for arn, pol in env.managed_policies.items():
        if arn == policy_arn or pol.name == policy_name:
            return pol

    if policy_arn in BUILTIN_AWS_MANAGED_POLICIES:
        pol = parse_policy_document(
            BUILTIN_AWS_MANAGED_POLICIES[policy_arn],
            name=policy_name,
            arn=policy_arn,
            policy_type="managed",
            source_address=policy_arn,
        )
        env.managed_policies[policy_arn] = pol
        return pol

    return None


def parse_terraform_plan(plan_data: dict[str, Any]) -> Environment:
    """Parse a Terraform plan JSON dictionary into a normalized Environment."""
    resources = _extract_plan_resources(plan_data)
    account_id = _detect_account_id(resources, plan_data)
    env = Environment(account_id=account_id)

    # Pass 1: managed policies (aws_iam_policy)
    for res in resources:
        if res.get("type") != "aws_iam_policy":
            continue
        vals = res.get("values") or {}
        name = vals.get("name") or res.get("name") or "unnamed-policy"
        arn = vals.get("arn") or f"arn:aws:iam::{account_id}:policy/{name}"
        raw_doc = vals.get("policy") or {}
        pol = parse_policy_document(
            raw_doc,
            name=name,
            arn=arn,
            policy_type="managed",
            source_address=res.get("address") or f"aws_iam_policy.{res.get('name', name)}",
            version_id=vals.get("default_version_id") or "v1",
            is_default=True,
        )
        env.managed_policies[arn] = pol
        env.policy_versions.setdefault(arn, []).append(pol)

    # Optional non-default policy versions for SetDefaultPolicyVersion simulation
    for pv in plan_data.get("blastradius_policy_versions") or []:
        arn = pv.get("policy_arn", "")
        name = pv.get("name") or arn.split("/")[-1]
        version_id = pv.get("version_id") or "v0"
        pol = parse_policy_document(
            pv.get("document") or {},
            name=name,
            arn=arn,
            policy_type="managed",
            source_address=f"{arn}:{version_id}",
            version_id=version_id,
            is_default=bool(pv.get("is_default", False)),
        )
        env.policy_versions.setdefault(arn, []).append(pol)

    # Pass 2: principals (roles, users, groups) and non-IAM resources
    for res in resources:
        rtype = res.get("type")
        vals = res.get("values") or {}
        address = res.get("address") or f"{rtype}.{res.get('name', 'unnamed')}"

        if rtype == "aws_iam_role":
            name = vals.get("name") or res.get("name") or "unnamed-role"
            arn = vals.get("arn") or f"arn:aws:iam::{account_id}:role/{name}"
            trust_doc = vals.get("assume_role_policy")
            trust_policy = (
                parse_policy_document(
                    trust_doc,
                    name=f"{name}-trust",
                    arn=f"{arn}#trust",
                    policy_type="trust",
                    source_address=address,
                )
                if trust_doc
                else None
            )
            boundary_arn = vals.get("permissions_boundary")
            boundary_pol = _resolve_managed_policy(boundary_arn, env) if boundary_arn else None

            inline_list: list[IAMPolicy] = []
            for ip in vals.get("inline_policy") or []:
                if isinstance(ip, dict) and ip.get("policy"):
                    ip_name = ip.get("name") or f"{name}-inline"
                    inline_list.append(
                        parse_policy_document(
                            ip["policy"],
                            name=ip_name,
                            arn=f"{arn}/inline/{ip_name}",
                            policy_type="inline",
                            source_address=address,
                        )
                    )

            for m_arn in vals.get("managed_policy_arns") or []:
                resolved = _resolve_managed_policy(m_arn, env)
                if resolved:
                    inline_list.append(resolved)

            env.principals[_role_id(name)] = Principal(
                id=_role_id(name),
                name=name,
                kind="role",
                arn=arn,
                account_id=account_id,
                source_address=address,
                policies=inline_list,
                trust_policy=trust_policy,
                permission_boundary=boundary_pol,
            )

        elif rtype == "aws_iam_user":
            name = vals.get("name") or res.get("name") or "unnamed-user"
            arn = vals.get("arn") or f"arn:aws:iam::{account_id}:user/{name}"
            boundary_arn = vals.get("permissions_boundary")
            boundary_pol = _resolve_managed_policy(boundary_arn, env) if boundary_arn else None
            env.principals[_user_id(name)] = Principal(
                id=_user_id(name),
                name=name,
                kind="user",
                arn=arn,
                account_id=account_id,
                source_address=address,
                permission_boundary=boundary_pol,
            )

        elif rtype == "aws_iam_group":
            name = vals.get("name") or res.get("name") or "unnamed-group"
            arn = vals.get("arn") or f"arn:aws:iam::{account_id}:group/{name}"
            env.principals[_group_id(name)] = Principal(
                id=_group_id(name),
                name=name,
                kind="group",
                arn=arn,
                account_id=account_id,
                source_address=address,
            )

        elif rtype in (
            "aws_lambda_function",
            "aws_s3_bucket",
            "aws_kms_key",
            "aws_secretsmanager_secret",
            "aws_instance",
        ):
            name = vals.get("function_name") or vals.get("bucket") or vals.get("name") or res.get("name")
            env.resources[address] = {"type": rtype, "name": name, "values": vals}

    # Pass 3: inline policies, managed attachments, group memberships, access keys
    for res in resources:
        rtype = res.get("type")
        vals = res.get("values") or {}
        address = res.get("address") or f"{rtype}.{res.get('name', 'unnamed')}"

        if rtype == "aws_iam_role_policy":
            role_name = vals.get("role")
            if not role_name:
                continue
            role_name = _normalize_principal_name(str(role_name))
            pid = _role_id(role_name)
            principal = env.principals.get(pid)
            if principal is None:
                principal = Principal(
                    id=pid,
                    name=role_name,
                    kind="role",
                    arn=f"arn:aws:iam::{account_id}:role/{role_name}",
                    account_id=account_id,
                    source_address=address,
                )
                env.principals[pid] = principal
            pname = vals.get("name") or res.get("name") or f"{role_name}-policy"
            pol = parse_policy_document(
                vals.get("policy") or {},
                name=pname,
                arn=f"{principal.arn}/inline/{pname}",
                policy_type="inline",
                source_address=address,
            )
            principal.policies.append(pol)

        elif rtype == "aws_iam_user_policy":
            user_name = vals.get("user")
            if not user_name:
                continue
            user_name = _normalize_principal_name(str(user_name))
            pid = _user_id(user_name)
            principal = env.principals.get(pid)
            if principal is None:
                principal = Principal(
                    id=pid,
                    name=user_name,
                    kind="user",
                    arn=f"arn:aws:iam::{account_id}:user/{user_name}",
                    account_id=account_id,
                    source_address=address,
                )
                env.principals[pid] = principal
            pname = vals.get("name") or res.get("name") or f"{user_name}-policy"
            pol = parse_policy_document(
                vals.get("policy") or {},
                name=pname,
                arn=f"{principal.arn}/inline/{pname}",
                policy_type="inline",
                source_address=address,
            )
            principal.policies.append(pol)

        elif rtype == "aws_iam_group_policy":
            group_name = vals.get("group")
            if not group_name:
                continue
            group_name = _normalize_principal_name(str(group_name))
            pid = _group_id(group_name)
            principal = env.principals.get(pid)
            if principal is None:
                principal = Principal(
                    id=pid,
                    name=group_name,
                    kind="group",
                    arn=f"arn:aws:iam::{account_id}:group/{group_name}",
                    account_id=account_id,
                    source_address=address,
                )
                env.principals[pid] = principal
            pname = vals.get("name") or res.get("name") or f"{group_name}-policy"
            pol = parse_policy_document(
                vals.get("policy") or {},
                name=pname,
                arn=f"{principal.arn}/inline/{pname}",
                policy_type="inline",
                source_address=address,
            )
            principal.policies.append(pol)

        elif rtype in (
            "aws_iam_role_policy_attachment",
            "aws_iam_user_policy_attachment",
            "aws_iam_group_policy_attachment",
        ):
            policy_arn = vals.get("policy_arn") or ""
            resolved = _resolve_managed_policy(policy_arn, env)
            if not resolved:
                continue
            if rtype == "aws_iam_role_policy_attachment" and vals.get("role"):
                pid = _role_id(_normalize_principal_name(str(vals["role"])))
            elif rtype == "aws_iam_user_policy_attachment" and vals.get("user"):
                pid = _user_id(_normalize_principal_name(str(vals["user"])))
            elif rtype == "aws_iam_group_policy_attachment" and vals.get("group"):
                pid = _group_id(_normalize_principal_name(str(vals["group"])))
            else:
                continue
            principal = env.principals.get(pid)
            if principal is not None:
                if not any(p.arn == resolved.arn for p in principal.policies):
                    principal.policies.append(resolved)

        elif rtype == "aws_iam_policy_attachment":
            # Legacy multi-target Terraform attachment resource
            policy_arn = vals.get("policy_arn") or ""
            resolved = _resolve_managed_policy(policy_arn, env)
            if not resolved:
                continue
            target_pids: list[str] = []
            for rname in vals.get("roles") or []:
                target_pids.append(_role_id(_normalize_principal_name(str(rname))))
            for uname in vals.get("users") or []:
                target_pids.append(_user_id(_normalize_principal_name(str(uname))))
            for gname in vals.get("groups") or []:
                target_pids.append(_group_id(_normalize_principal_name(str(gname))))
            for pid in target_pids:
                principal = env.principals.get(pid)
                if principal is not None and not any(p.arn == resolved.arn for p in principal.policies):
                    principal.policies.append(resolved)

        elif rtype == "aws_iam_group_membership":
            group_name = vals.get("group")
            if not group_name:
                continue
            gid = _group_id(group_name)
            for uname in vals.get("users") or []:
                user = env.principals.get(_user_id(uname))
                if user and gid not in user.groups:
                    user.groups.append(gid)

        elif rtype == "aws_iam_user_group_membership":
            uname = vals.get("user")
            if not uname:
                continue
            user = env.principals.get(_user_id(uname))
            if not user:
                continue
            for gname in vals.get("groups") or []:
                gid = _group_id(gname)
                if gid not in user.groups:
                    user.groups.append(gid)

        elif rtype == "aws_iam_access_key":
            uname = vals.get("user")
            if uname:
                user = env.principals.get(_user_id(uname))
                if user:
                    user.has_access_key = True

    return env


def load_plan_file(path: str | Path) -> Environment:
    """Load and parse a Terraform plan JSON file from disk."""
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    return parse_terraform_plan(data)
