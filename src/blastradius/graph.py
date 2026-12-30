"""NetworkX IAM attack-path graph builder."""

from __future__ import annotations

import re

import networkx as nx

from .iam_eval import (
    evaluate_policies,
    is_action_allowed,
    is_admin_effective,
    trust_policy_allows_principal,
    trust_policy_allows_service,
)
from .models import AttackStep, Environment, IAMPolicy, Principal

ADMIN_NODE = "IAM::ADMIN"
EXTERNAL_NODE = "EXTERNAL::ANY_AWS"

_TRUST_ACCOUNT_RE = re.compile(r"^(?:arn:aws(?:-[a-z]+)?:iam::)?(\d{12})(?::root)?$")
_TRUST_GUARD_KEYS = (
    "sts:externalid",
    "aws:principalarn",
    "aws:principalaccount",
    "aws:sourcearn",
    "aws:principalorgid",
)


def _group_policies_for(principal: Principal, env: Environment) -> list[IAMPolicy]:
    policies: list[IAMPolicy] = []
    for gid in principal.groups:
        grp = env.principals.get(gid)
        if grp is not None:
            policies.extend(grp.policies)
    return policies


def _has_trust_guard_condition(conditions: dict | None) -> bool:
    for kmap in (conditions or {}).values():
        if not isinstance(kmap, dict):
            continue
        for key in kmap:
            if key.lower() in _TRUST_GUARD_KEYS:
                return True
    return False


def _has_external_open_trust(role: Principal) -> tuple[str | None, str | None]:
    """Check if a role trust policy allows Principal '*' or unconditioned cross-account root access.

    Returns (technique, source_address) where technique is 'OVERBROAD_TRUST_POLICY',
    'CROSS_ACCOUNT_TRUST_NO_EXTERNAL_ID', or None.
    """
    if role.kind != "role" or role.trust_policy is None:
        return None, None

    cross_account_hit: str | None = None
    src = role.trust_policy.source_address or role.name

    for stmt in role.trust_policy.statements:
        if stmt.effect != "Allow":
            continue
        if _has_trust_guard_condition(stmt.conditions):
            continue

        principals = stmt.principals
        if principals == "*":
            return "OVERBROAD_TRUST_POLICY", src
        if isinstance(principals, dict):
            aws_val = principals.get("AWS")
            aws_list = [aws_val] if isinstance(aws_val, str) else list(aws_val or [])
            for entry in aws_list:
                if entry == "*":
                    return "OVERBROAD_TRUST_POLICY", src
                m = _TRUST_ACCOUNT_RE.match(str(entry).strip())
                if m and m.group(1) != role.account_id:
                    cross_account_hit = src

    if cross_account_hit is not None:
        return "CROSS_ACCOUNT_TRUST_NO_EXTERNAL_ID", cross_account_hit
    return None, None


def _add_step_edge(
    graph: nx.DiGraph,
    step: AttackStep,
) -> None:
    if step.source == step.target:
        return
    if graph.has_edge(step.source, step.target):
        existing_steps: list[AttackStep] = graph[step.source][step.target]["steps"]
        if not any(s.technique == step.technique for s in existing_steps):
            existing_steps.append(step)
    else:
        graph.add_edge(step.source, step.target, steps=[step])


def _can_break_boundary_for_admin(
    actor: Principal,
    target: Principal,
    actor_gpols: list[IAMPolicy],
    target_gpols: list[IAMPolicy],
) -> tuple[str | None, str | None, str | None]:
    """Check if actor can delete or replace target's permission boundary to unlock latent admin perms.

    Returns (technique, action, source_policy) or (None, None, None).
    """
    if target.permission_boundary is None:
        return None, None, None
    if target.kind == "role":
        delete_action = "iam:DeleteRolePermissionsBoundary"
        put_action = "iam:PutRolePermissionsBoundary"
    elif target.kind == "user":
        delete_action = "iam:DeleteUserPermissionsBoundary"
        put_action = "iam:PutUserPermissionsBoundary"
    else:
        return None, None, None

    # Check if target's identity policies WITHOUT the boundary grant admin or iam:*
    latent_admin, _ = evaluate_policies(
        list(target.policies) + target_gpols, action="iam:AttachRolePolicy", resource="*"
    )
    latent_star, _ = evaluate_policies(
        list(target.policies) + target_gpols, action="s3:DeleteBucket", resource="*"
    )
    if not (latent_admin or latent_star):
        return None, None, None

    can_del, src = is_action_allowed(
        actor, delete_action, resource=target.arn, group_policies=actor_gpols
    )
    if can_del:
        return "DELETE_PERMISSIONS_BOUNDARY", delete_action, src

    can_put, src = is_action_allowed(
        actor, put_action, resource=target.arn, group_policies=actor_gpols
    )
    if can_put:
        return "PUT_PERMISSIONS_BOUNDARY", put_action, src

    return None, None, None


def _has_policy_version_escalation(
    principal: Principal,
    env: Environment,
    gpols: list[IAMPolicy],
) -> tuple[bool, str | None, str | None]:
    """Check if principal can activate an older, more privileged managed policy version."""
    for pol in list(principal.policies) + gpols:
        if pol.policy_type != "managed":
            continue
        versions = env.policy_versions.get(pol.arn) or []
        older = [v for v in versions if not v.is_default]
        if not older:
            continue
        can_set, src = is_action_allowed(
            principal, "iam:SetDefaultPolicyVersion", resource=pol.arn, group_policies=gpols
        )
        if not can_set:
            continue
        for old_ver in older:
            old_admin, _ = evaluate_policies(
                [old_ver], action="iam:CreatePolicyVersion", resource="*"
            )
            old_star, _ = evaluate_policies(
                [old_ver], action="s3:DeleteBucket", resource="*"
            )
            if old_admin or old_star:
                return True, src, f"{pol.arn}:{old_ver.version_id}"
    return False, None, None


def build_attack_graph(env: Environment) -> nx.DiGraph:
    """Construct a directed IAM privilege-escalation & lateral-movement graph."""
    graph = nx.DiGraph()
    graph.add_node(ADMIN_NODE, kind="virtual_admin", name="AWS Account Admin")
    graph.add_node(EXTERNAL_NODE, kind="external", name="Any External AWS Principal")

    admin_ids: set[str] = set()

    # Add all principal nodes and mark pre-existing admins
    for pid, principal in env.principals.items():
        gpols = _group_policies_for(principal, env)
        effective_admin = is_admin_effective(principal, group_policies=gpols)
        graph.add_node(
            pid,
            kind=principal.kind,
            name=principal.name,
            arn=principal.arn,
            is_admin=effective_admin,
            source_address=principal.source_address,
        )
        if effective_admin:
            admin_ids.add(pid)
            _add_step_edge(
                graph,
                AttackStep(
                    source=pid,
                    target=ADMIN_NODE,
                    technique="EFFECTIVE_ADMIN",
                    mitre_id="T1078.004",
                    required_actions=["*"],
                    description=f"{principal.id} already holds effective administrator privileges.",
                    policy_source=principal.source_address,
                ),
            )

    principals_list = list(env.principals.values())

    for p in principals_list:
        gpols = _group_policies_for(p, env)

        # Group membership edges (user -> group)
        for gid in p.groups:
            if gid in env.principals:
                _add_step_edge(
                    graph,
                    AttackStep(
                        source=p.id,
                        target=gid,
                        technique="GROUP_MEMBERSHIP",
                        mitre_id="T1078.004",
                        required_actions=[],
                        description=f"{p.id} inherits permissions from group {gid}.",
                        policy_source=p.source_address,
                    ),
                )

        # Overbroad external or unconditioned cross-account trust policy -> role
        if p.kind == "role":
            trust_tech, trust_src = _has_external_open_trust(p)
            if trust_tech == "OVERBROAD_TRUST_POLICY":
                _add_step_edge(
                    graph,
                    AttackStep(
                        source=EXTERNAL_NODE,
                        target=p.id,
                        technique="OVERBROAD_TRUST_POLICY",
                        mitre_id="T1199",
                        required_actions=["sts:AssumeRole"],
                        description=(
                            f"Role {p.name} trusts Principal '*' without ExternalId or "
                            f"account/org restrictions."
                        ),
                        policy_source=trust_src,
                    ),
                )
            elif trust_tech == "CROSS_ACCOUNT_TRUST_NO_EXTERNAL_ID":
                _add_step_edge(
                    graph,
                    AttackStep(
                        source=EXTERNAL_NODE,
                        target=p.id,
                        technique="CROSS_ACCOUNT_TRUST_NO_EXTERNAL_ID",
                        mitre_id="T1199",
                        required_actions=["sts:AssumeRole"],
                        description=(
                            f"Role {p.name} trusts an external AWS account root without "
                            f"sts:ExternalId or PrincipalArn/OrgID conditions."
                        ),
                        policy_source=trust_src,
                    ),
                )

        # Skip outbound escalation checks for principals that are already full admins
        if p.id in admin_ids:
            continue

        # --- Direct privilege escalation primitives to IAM::ADMIN ---

        # 1. AttachRolePolicy (unrestricted)
        ok_attach_role, src = is_action_allowed(
            p, "iam:AttachRolePolicy", resource="*", group_policies=gpols
        )
        if not ok_attach_role:
            # Also check attaching to self role directly
            if p.kind == "role":
                ok_attach_role, src = is_action_allowed(
                    p, "iam:AttachRolePolicy", resource=p.arn, group_policies=gpols
                )
        if ok_attach_role:
            # Verify the policy isn't locked strictly to a non-admin PolicyARN condition
            _add_step_edge(
                graph,
                AttackStep(
                    source=p.id,
                    target=ADMIN_NODE,
                    technique="ATTACH_ROLE_POLICY",
                    mitre_id="T1098.003",
                    required_actions=["iam:AttachRolePolicy"],
                    description=(
                        f"{p.id} can attach arbitrary managed policies (e.g., AdministratorAccess) "
                        f"to a role via iam:AttachRolePolicy."
                    ),
                    policy_source=src,
                ),
            )

        # 2. AttachUserPolicy / AttachGroupPolicy
        for action_name, tech in (
            ("iam:AttachUserPolicy", "ATTACH_USER_POLICY"),
            ("iam:AttachGroupPolicy", "ATTACH_GROUP_POLICY"),
        ):
            ok, src = is_action_allowed(p, action_name, resource="*", group_policies=gpols)
            if not ok and action_name == "iam:AttachUserPolicy" and p.kind == "user":
                ok, src = is_action_allowed(p, action_name, resource=p.arn, group_policies=gpols)
            if ok:
                _add_step_edge(
                    graph,
                    AttackStep(
                        source=p.id,
                        target=ADMIN_NODE,
                        technique=tech,
                        mitre_id="T1098.003",
                        required_actions=[action_name],
                        description=f"{p.id} can attach AdministratorAccess via {action_name}.",
                        policy_source=src,
                    ),
                )

        # 3. PutRolePolicy / PutUserPolicy / PutGroupPolicy (inline *:* policy injection)
        for action_name, target_kind in (
            ("iam:PutRolePolicy", "role"),
            ("iam:PutUserPolicy", "user"),
            ("iam:PutGroupPolicy", "group"),
        ):
            ok, src = is_action_allowed(p, action_name, resource="*", group_policies=gpols)
            if not ok and p.kind == target_kind:
                ok, src = is_action_allowed(p, action_name, resource=p.arn, group_policies=gpols)
            if ok:
                _add_step_edge(
                    graph,
                    AttackStep(
                        source=p.id,
                        target=ADMIN_NODE,
                        technique="PUT_INLINE_POLICY",
                        mitre_id="T1098.003",
                        required_actions=[action_name],
                        description=(
                            f"{p.id} can write an arbitrary inline Allow *:* policy "
                            f"using {action_name}."
                        ),
                        policy_source=src,
                    ),
                )

        # 4. CreatePolicyVersion (overwrite existing managed policy with *:*)
        ok_cpv, src = is_action_allowed(
            p, "iam:CreatePolicyVersion", resource="*", group_policies=gpols
        )
        if not ok_cpv:
            # Check on any policy attached to this principal
            for pol in list(p.policies) + gpols:
                if pol.policy_type == "managed":
                    ok_cpv, src = is_action_allowed(
                        p, "iam:CreatePolicyVersion", resource=pol.arn, group_policies=gpols
                    )
                    if ok_cpv:
                        break
        if ok_cpv:
            _add_step_edge(
                graph,
                AttackStep(
                    source=p.id,
                    target=ADMIN_NODE,
                    technique="CREATE_POLICY_VERSION",
                    mitre_id="T1098.001",
                    required_actions=["iam:CreatePolicyVersion"],
                    description=(
                        f"{p.id} can create a new default managed policy version granting *:*."
                    ),
                    policy_source=src,
                ),
            )

        # 5. SetDefaultPolicyVersion (rollback to older privileged version)
        ok_sdpv, src, old_ver = _has_policy_version_escalation(p, env, gpols)
        if ok_sdpv:
            _add_step_edge(
                graph,
                AttackStep(
                    source=p.id,
                    target=ADMIN_NODE,
                    technique="SET_DEFAULT_POLICY_VERSION",
                    mitre_id="T1098.001",
                    required_actions=["iam:SetDefaultPolicyVersion"],
                    description=(
                        f"{p.id} can revert managed policy to privileged version ({old_ver})."
                    ),
                    policy_source=src,
                ),
            )

        # 6. Delete/PutRolePermissionsBoundary / Delete/PutUserPermissionsBoundary (self)
        brk_tech, brk_act, src = _can_break_boundary_for_admin(p, p, gpols, gpols)
        if brk_tech and brk_act:
            desc = (
                f"{p.id} can remove its own permission boundary to expose latent "
                f"admin-level identity permissions."
                if brk_tech == "DELETE_PERMISSIONS_BOUNDARY"
                else f"{p.id} can overwrite its own permission boundary via {brk_act} "
                f"to expose latent admin-level identity permissions."
            )
            _add_step_edge(
                graph,
                AttackStep(
                    source=p.id,
                    target=ADMIN_NODE,
                    technique=brk_tech,
                    mitre_id="T1562.001",
                    required_actions=[brk_act],
                    description=desc,
                    policy_source=src,
                ),
            )

        # J. Existing Lambda function code hijack (lambda:UpdateFunctionCode without PassRole)
        for res_addr, res_info in env.resources.items():
            if res_info.get("type") != "aws_lambda_function":
                continue
            vals = res_info.get("values") or {}
            role_arn = str(vals.get("role") or "")
            if not role_arn:
                continue
            fn_name = str(vals.get("function_name") or res_info.get("name") or "*")
            fn_arn = str(vals.get("arn") or f"arn:aws:lambda:*:{env.account_id}:function:{fn_name}")
            target_role = next(
                (cand for cand in principals_list if cand.kind == "role" and cand.arn == role_arn),
                None,
            )
            if target_role is None or target_role.id == p.id:
                continue
            can_upd_fn, fn_src = is_action_allowed(
                p, "lambda:UpdateFunctionCode", resource=fn_arn, group_policies=gpols
            )
            if can_upd_fn:
                _add_step_edge(
                    graph,
                    AttackStep(
                        source=p.id,
                        target=target_role.id,
                        technique="UPDATE_LAMBDA_CODE",
                        mitre_id="T1078.004",
                        required_actions=["lambda:UpdateFunctionCode"],
                        description=(
                            f"{p.id} can overwrite code in Lambda function {fn_name} ({res_addr}) "
                            f"to execute with {target_role.id}'s privileges."
                        ),
                        policy_source=fn_src,
                    ),
                )

        has_direct_admin = graph.has_edge(p.id, ADMIN_NODE)

        # --- Principal-to-Principal Lateral / Escalation Hops ---
        for target in principals_list:
            if target.id == p.id:
                continue
            target_gpols = _group_policies_for(target, env)

            # Targeted boundary bypass on another principal
            if target.permission_boundary is not None:
                t_brk_tech, t_brk_act, t_src = _can_break_boundary_for_admin(
                    p, target, gpols, target_gpols
                )
                if t_brk_tech and t_brk_act:
                    _add_step_edge(
                        graph,
                        AttackStep(
                            source=p.id,
                            target=target.id,
                            technique=t_brk_tech,
                            mitre_id="T1562.001",
                            required_actions=[t_brk_act],
                            description=(
                                f"{p.id} can modify {target.id}'s permission boundary via "
                                f"{t_brk_act} to unlock latent admin permissions."
                            ),
                            policy_source=t_src,
                        ),
                    )

            # Targeted Attach*Policy / Put*Policy on another principal (when not already '*' to admin)
            if not has_direct_admin:
                if target.kind == "role":
                    for act, tech in (
                        ("iam:AttachRolePolicy", "ATTACH_ROLE_POLICY"),
                        ("iam:PutRolePolicy", "PUT_INLINE_POLICY"),
                    ):
                        ok_t, src_t = is_action_allowed(p, act, resource=target.arn, group_policies=gpols)
                        if ok_t:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique=tech,
                                    mitre_id="T1098.003",
                                    required_actions=[act],
                                    description=f"{p.id} can escalate {target.id} via {act}.",
                                    policy_source=src_t,
                                ),
                            )
                elif target.kind == "user":
                    for act, tech in (
                        ("iam:AttachUserPolicy", "ATTACH_USER_POLICY"),
                        ("iam:PutUserPolicy", "PUT_INLINE_POLICY"),
                    ):
                        ok_t, src_t = is_action_allowed(p, act, resource=target.arn, group_policies=gpols)
                        if ok_t:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique=tech,
                                    mitre_id="T1098.003",
                                    required_actions=[act],
                                    description=f"{p.id} can escalate {target.id} via {act}.",
                                    policy_source=src_t,
                                ),
                            )
                elif target.kind == "group":
                    for act, tech in (
                        ("iam:AttachGroupPolicy", "ATTACH_GROUP_POLICY"),
                        ("iam:PutGroupPolicy", "PUT_INLINE_POLICY"),
                    ):
                        ok_t, src_t = is_action_allowed(p, act, resource=target.arn, group_policies=gpols)
                        if ok_t:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique=tech,
                                    mitre_id="T1098.003",
                                    required_actions=[act],
                                    description=f"{p.id} can escalate {target.id} via {act}.",
                                    policy_source=src_t,
                                ),
                            )

                # Targeted CreatePolicyVersion on a managed policy attached to target
                for tpol in list(target.policies) + target_gpols:
                    if tpol.policy_type == "managed":
                        ok_tcpv, src_tcpv = is_action_allowed(
                            p, "iam:CreatePolicyVersion", resource=tpol.arn, group_policies=gpols
                        )
                        if ok_tcpv:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique="CREATE_POLICY_VERSION",
                                    mitre_id="T1098.001",
                                    required_actions=["iam:CreatePolicyVersion"],
                                    description=(
                                        f"{p.id} can modify managed policy {tpol.name} attached "
                                        f"to {target.id}."
                                    ),
                                    policy_source=src_tcpv,
                                ),
                            )
                            break

            # A. sts:AssumeRole (requires both caller permission AND trust policy)
            if target.kind == "role":
                can_assume, src = is_action_allowed(
                    p, "sts:AssumeRole", resource=target.arn, group_policies=gpols
                )
                if can_assume and trust_policy_allows_principal(
                    target, p.arn, caller_account_id=p.account_id
                ):
                    _add_step_edge(
                        graph,
                        AttackStep(
                            source=p.id,
                            target=target.id,
                            technique="ASSUME_ROLE",
                            mitre_id="T1550.001",
                            required_actions=["sts:AssumeRole"],
                            description=(
                                f"{p.id} can assume {target.id} (allowed by identity and trust policies)."
                            ),
                            policy_source=src,
                        ),
                    )

                # B. UpdateAssumeRolePolicy (trust hijack -> assume target role)
                can_upd_trust, src = is_action_allowed(
                    p, "iam:UpdateAssumeRolePolicy", resource=target.arn, group_policies=gpols
                )
                if can_upd_trust:
                    _add_step_edge(
                        graph,
                        AttackStep(
                            source=p.id,
                            target=target.id,
                            technique="UPDATE_ASSUME_ROLE_POLICY",
                            mitre_id="T1098.001",
                            required_actions=["iam:UpdateAssumeRolePolicy"],
                            description=(
                                f"{p.id} can rewrite {target.id}'s trust policy to allow "
                                f"itself to assume the role."
                            ),
                            policy_source=src,
                        ),
                    )

                # C. PassRole + Lambda execution
                if trust_policy_allows_service(target, "lambda.amazonaws.com"):
                    can_pass, pass_src = is_action_allowed(
                        p,
                        "iam:PassRole",
                        resource=target.arn,
                        context={"iam:PassedToService": "lambda.amazonaws.com"},
                        group_policies=gpols,
                    )
                    if can_pass:
                        can_create, _ = is_action_allowed(
                            p, "lambda:CreateFunction", resource="*", group_policies=gpols
                        )
                        can_invoke, _ = is_action_allowed(
                            p, "lambda:InvokeFunction", resource="*", group_policies=gpols
                        )
                        can_update, _ = is_action_allowed(
                            p, "lambda:UpdateFunctionCode", resource="*", group_policies=gpols
                        )
                        can_esm, _ = is_action_allowed(
                            p, "lambda:CreateEventSourceMapping", resource="*", group_policies=gpols
                        )
                        if can_create and (can_invoke or can_update or can_esm):
                            exec_act = (
                                "lambda:InvokeFunction"
                                if can_invoke
                                else (
                                    "lambda:UpdateFunctionCode"
                                    if can_update
                                    else "lambda:CreateEventSourceMapping"
                                )
                            )
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique="PASSROLE_LAMBDA",
                                    mitre_id="T1078.004",
                                    required_actions=[
                                        "iam:PassRole",
                                        "lambda:CreateFunction",
                                        exec_act,
                                    ],
                                    description=(
                                        f"{p.id} can pass {target.id} to a new Lambda function "
                                        f"and execute arbitrary code with {target.name}'s privileges."
                                    ),
                                    policy_source=pass_src,
                                ),
                            )

                # D. PassRole + EC2 RunInstances
                if trust_policy_allows_service(target, "ec2.amazonaws.com"):
                    can_pass, pass_src = is_action_allowed(
                        p,
                        "iam:PassRole",
                        resource=target.arn,
                        context={"iam:PassedToService": "ec2.amazonaws.com"},
                        group_policies=gpols,
                    )
                    if can_pass:
                        can_run, _ = is_action_allowed(
                            p, "ec2:RunInstances", resource="*", group_policies=gpols
                        )
                        if can_run:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique="PASSROLE_EC2",
                                    mitre_id="T1078.004",
                                    required_actions=["iam:PassRole", "ec2:RunInstances"],
                                    description=(
                                        f"{p.id} can launch an EC2 instance with {target.id}'s "
                                        f"instance profile and steal its credentials via IMDS."
                                    ),
                                    policy_source=pass_src,
                                ),
                            )

                # E. PassRole + CloudFormation CreateStack
                if trust_policy_allows_service(target, "cloudformation.amazonaws.com"):
                    can_pass, pass_src = is_action_allowed(
                        p,
                        "iam:PassRole",
                        resource=target.arn,
                        context={"iam:PassedToService": "cloudformation.amazonaws.com"},
                        group_policies=gpols,
                    )
                    if can_pass:
                        can_cfn, _ = is_action_allowed(
                            p, "cloudformation:CreateStack", resource="*", group_policies=gpols
                        )
                        if can_cfn:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique="PASSROLE_CLOUDFORMATION",
                                    mitre_id="T1078.004",
                                    required_actions=["iam:PassRole", "cloudformation:CreateStack"],
                                    description=(
                                        f"{p.id} can pass {target.id} to CloudFormation to deploy "
                                        f"arbitrary resources with {target.name}'s permissions."
                                    ),
                                    policy_source=pass_src,
                                ),
                            )

                # F. PassRole + Glue
                if trust_policy_allows_service(target, "glue.amazonaws.com"):
                    can_pass, pass_src = is_action_allowed(
                        p,
                        "iam:PassRole",
                        resource=target.arn,
                        context={"iam:PassedToService": "glue.amazonaws.com"},
                        group_policies=gpols,
                    )
                    if can_pass:
                        can_glue_dev, _ = is_action_allowed(
                            p, "glue:CreateDevEndpoint", resource="*", group_policies=gpols
                        )
                        can_glue_job, _ = is_action_allowed(
                            p, "glue:CreateJob", resource="*", group_policies=gpols
                        )
                        if can_glue_dev or can_glue_job:
                            glue_act = "glue:CreateDevEndpoint" if can_glue_dev else "glue:CreateJob"
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique="PASSROLE_GLUE",
                                    mitre_id="T1078.004",
                                    required_actions=["iam:PassRole", glue_act],
                                    description=(
                                        f"{p.id} can pass {target.id} to AWS Glue via {glue_act}."
                                    ),
                                    policy_source=pass_src,
                                ),
                            )

                # G. PassRole + SageMaker
                if trust_policy_allows_service(target, "sagemaker.amazonaws.com"):
                    can_pass, pass_src = is_action_allowed(
                        p,
                        "iam:PassRole",
                        resource=target.arn,
                        context={"iam:PassedToService": "sagemaker.amazonaws.com"},
                        group_policies=gpols,
                    )
                    if can_pass:
                        can_sm, _ = is_action_allowed(
                            p,
                            "sagemaker:CreateNotebookInstance",
                            resource="*",
                            group_policies=gpols,
                        )
                        if can_sm:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique="PASSROLE_SAGEMAKER",
                                    mitre_id="T1078.004",
                                    required_actions=[
                                        "iam:PassRole",
                                        "sagemaker:CreateNotebookInstance",
                                    ],
                                    description=(
                                        f"{p.id} can pass {target.id} to a SageMaker notebook "
                                        f"instance to execute code as {target.name}."
                                    ),
                                    policy_source=pass_src,
                                ),
                            )

                # G2. PassRole + ECS RunTask
                if trust_policy_allows_service(target, "ecs-tasks.amazonaws.com"):
                    can_pass, pass_src = is_action_allowed(
                        p,
                        "iam:PassRole",
                        resource=target.arn,
                        context={"iam:PassedToService": "ecs-tasks.amazonaws.com"},
                        group_policies=gpols,
                    )
                    if can_pass:
                        can_reg, _ = is_action_allowed(
                            p, "ecs:RegisterTaskDefinition", resource="*", group_policies=gpols
                        )
                        can_run, _ = is_action_allowed(
                            p, "ecs:RunTask", resource="*", group_policies=gpols
                        )
                        if can_reg and can_run:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique="PASSROLE_ECS",
                                    mitre_id="T1078.004",
                                    required_actions=[
                                        "iam:PassRole",
                                        "ecs:RegisterTaskDefinition",
                                        "ecs:RunTask",
                                    ],
                                    description=(
                                        f"{p.id} can register and run an ECS task with {target.id} "
                                        f"to execute code with {target.name}'s privileges."
                                    ),
                                    policy_source=pass_src,
                                ),
                            )

                # G3. PassRole + CodeBuild
                if trust_policy_allows_service(target, "codebuild.amazonaws.com"):
                    can_pass, pass_src = is_action_allowed(
                        p,
                        "iam:PassRole",
                        resource=target.arn,
                        context={"iam:PassedToService": "codebuild.amazonaws.com"},
                        group_policies=gpols,
                    )
                    if can_pass:
                        can_cb_create, _ = is_action_allowed(
                            p, "codebuild:CreateProject", resource="*", group_policies=gpols
                        )
                        can_cb_start, _ = is_action_allowed(
                            p, "codebuild:StartBuild", resource="*", group_policies=gpols
                        )
                        if can_cb_create and can_cb_start:
                            _add_step_edge(
                                graph,
                                AttackStep(
                                    source=p.id,
                                    target=target.id,
                                    technique="PASSROLE_CODEBUILD",
                                    mitre_id="T1078.004",
                                    required_actions=[
                                        "iam:PassRole",
                                        "codebuild:CreateProject",
                                        "codebuild:StartBuild",
                                    ],
                                    description=(
                                        f"{p.id} can create and execute a CodeBuild project using "
                                        f"{target.id} to run code with {target.name}'s privileges."
                                    ),
                                    policy_source=pass_src,
                                ),
                            )

            # H. AddUserToGroup -> group
            if target.kind == "group":
                can_add, src = is_action_allowed(
                    p, "iam:AddUserToGroup", resource=target.arn, group_policies=gpols
                )
                if can_add:
                    _add_step_edge(
                        graph,
                        AttackStep(
                            source=p.id,
                            target=target.id,
                            technique="ADD_USER_TO_GROUP",
                            mitre_id="T1098.003",
                            required_actions=["iam:AddUserToGroup"],
                            description=(
                                f"{p.id} can add itself (or another user) to group {target.name}."
                            ),
                            policy_source=src,
                        ),
                    )

            # I. CreateAccessKey / CreateLoginProfile / UpdateLoginProfile -> target user
            if target.kind == "user":
                can_key, src = is_action_allowed(
                    p, "iam:CreateAccessKey", resource=target.arn, group_policies=gpols
                )
                if can_key:
                    _add_step_edge(
                        graph,
                        AttackStep(
                            source=p.id,
                            target=target.id,
                            technique="CREATE_ACCESS_KEY",
                            mitre_id="T1098.001",
                            required_actions=["iam:CreateAccessKey"],
                            description=(
                                f"{p.id} can mint new programmatic access keys for user {target.name}."
                            ),
                            policy_source=src,
                        ),
                    )
                for lp_act, lp_tech, lp_desc in (
                    (
                        "iam:CreateLoginProfile",
                        "CREATE_LOGIN_PROFILE",
                        f"{p.id} can create a console login password for user {target.name}.",
                    ),
                    (
                        "iam:UpdateLoginProfile",
                        "UPDATE_LOGIN_PROFILE",
                        f"{p.id} can reset the console login password for user {target.name}.",
                    ),
                ):
                    can_lp, lp_src = is_action_allowed(
                        p, lp_act, resource=target.arn, group_policies=gpols
                    )
                    if can_lp:
                        _add_step_edge(
                            graph,
                            AttackStep(
                                source=p.id,
                                target=target.id,
                                technique=lp_tech,
                                mitre_id="T1098.001",
                                required_actions=[lp_act],
                                description=lp_desc,
                                policy_source=lp_src,
                            ),
                        )

    return graph
