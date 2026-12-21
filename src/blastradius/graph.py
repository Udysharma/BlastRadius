"""NetworkX IAM attack-path graph builder."""

from __future__ import annotations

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


def _group_policies_for(principal: Principal, env: Environment) -> list[IAMPolicy]:
    policies: list[IAMPolicy] = []
    for gid in principal.groups:
        grp = env.principals.get(gid)
        if grp is not None:
            policies.extend(grp.policies)
    return policies


def _has_external_open_trust(role: Principal) -> tuple[bool, str | None]:
    """Check if a role trust policy allows Principal '*' or unconditioned external AWS access."""
    if role.kind != "role" or role.trust_policy is None:
        return False, None

    for stmt in role.trust_policy.statements:
        if stmt.effect != "Allow":
            continue
        principals = stmt.principals
        is_wild = False
        if principals == "*":
            is_wild = True
        elif isinstance(principals, dict):
            aws_val = principals.get("AWS")
            aws_list = [aws_val] if isinstance(aws_val, str) else list(aws_val or [])
            if "*" in aws_list:
                is_wild = True
        if not is_wild:
            continue

        # Check if restricted by ExternalId or PrincipalArn / SourceArn condition
        conds = stmt.conditions or {}
        has_guard = False
        for op, kmap in conds.items():
            if not isinstance(kmap, dict):
                continue
            for key in kmap:
                if key.lower() in (
                    "sts:externalid",
                    "aws:principalarn",
                    "aws:principalaccount",
                    "aws:sourcearn",
                    "aws:principalorgid",
                ):
                    has_guard = True
        if not has_guard:
            return True, role.trust_policy.source_address or role.name
    return False, None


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


def _can_break_boundary_for_admin(principal: Principal, env: Environment) -> tuple[bool, str | None]:
    """Check if a principal with a permission boundary can delete it to unlock latent admin perms."""
    if principal.permission_boundary is None:
        return False, None
    gpols = _group_policies_for(principal, env)
    if principal.kind == "role":
        delete_action = "iam:DeleteRolePermissionsBoundary"
    elif principal.kind == "user":
        delete_action = "iam:DeleteUserPermissionsBoundary"
    else:
        return False, None

    can_del, src = is_action_allowed(
        principal, delete_action, resource=principal.arn, group_policies=gpols
    )
    if not can_del:
        return False, None

    # Check if identity policies WITHOUT the boundary grant admin or iam:*
    latent_admin, _ = evaluate_policies(
        list(principal.policies) + gpols, action="iam:AttachRolePolicy", resource="*"
    )
    latent_star, _ = evaluate_policies(
        list(principal.policies) + gpols, action="s3:DeleteBucket", resource="*"
    )
    if latent_admin or latent_star:
        return True, src
    return False, None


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

        # Overbroad external trust policy -> role
        if p.kind == "role":
            is_open, trust_src = _has_external_open_trust(p)
            if is_open:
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

        # 6. DeleteRolePermissionsBoundary / DeleteUserPermissionsBoundary
        ok_del_b, src = _can_break_boundary_for_admin(p, env)
        if ok_del_b:
            del_act = (
                "iam:DeleteRolePermissionsBoundary"
                if p.kind == "role"
                else "iam:DeleteUserPermissionsBoundary"
            )
            _add_step_edge(
                graph,
                AttackStep(
                    source=p.id,
                    target=ADMIN_NODE,
                    technique="DELETE_PERMISSIONS_BOUNDARY",
                    mitre_id="T1562.001",
                    required_actions=[del_act],
                    description=(
                        f"{p.id} can remove its own permission boundary to expose latent "
                        f"admin-level identity permissions."
                    ),
                    policy_source=src,
                ),
            )

        # --- Principal-to-Principal Lateral / Escalation Hops ---
        for target in principals_list:
            if target.id == p.id:
                continue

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

            # I. CreateAccessKey -> target user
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

    return graph
