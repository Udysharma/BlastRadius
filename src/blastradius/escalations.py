"""Attack-path reachability analyzer built on top of the IAM NetworkX graph."""

from __future__ import annotations

import hashlib
import time

import networkx as nx

from .graph import ADMIN_NODE, EXTERNAL_NODE, build_attack_graph
from .models import AttackStep, Environment, Finding, ScanDiff, ScanResult, Severity

REMEDIATION_HINTS: dict[str, str] = {
    "PASSROLE_LAMBDA": (
        "Scope iam:PassRole to specific non-admin role ARNs and add a Condition "
        "restricting iam:PassedToService to required services only."
    ),
    "PASSROLE_EC2": (
        "Restrict iam:PassRole to specific low-privilege instance profile ARNs and "
        "enforce IMDSv2 with hop limit 1."
    ),
    "PASSROLE_CLOUDFORMATION": (
        "Scope iam:PassRole to a dedicated deployment role with a permissions boundary; "
        "never pass admin-level roles to CloudFormation."
    ),
    "PASSROLE_GLUE": (
        "Scope iam:PassRole with Condition iam:PassedToService = glue.amazonaws.com "
        "and target only a least-privilege Glue execution role."
    ),
    "PASSROLE_SAGEMAKER": (
        "Restrict iam:PassRole to a scoped SageMaker execution role with a permissions boundary."
    ),
    "PASSROLE_ECS": (
        "Scope iam:PassRole with Condition iam:PassedToService = ecs-tasks.amazonaws.com "
        "and restrict task roles to least privilege with a permissions boundary."
    ),
    "PASSROLE_CODEBUILD": (
        "Scope iam:PassRole with Condition iam:PassedToService = codebuild.amazonaws.com "
        "and never attach admin privileges to CodeBuild service roles."
    ),
    "UPDATE_LAMBDA_CODE": (
        "Restrict lambda:UpdateFunctionCode to dedicated CI/CD roles and avoid attaching "
        "admin-level execution roles to Lambda functions."
    ),
    "CREATE_LOGIN_PROFILE": (
        "Remove iam:CreateLoginProfile on privileged users and enforce federated SSO with MFA."
    ),
    "UPDATE_LOGIN_PROFILE": (
        "Remove iam:UpdateLoginProfile on privileged users and enforce federated SSO with MFA."
    ),
    "PUT_PERMISSIONS_BOUNDARY": (
        "Explicitly Deny iam:PutRolePermissionsBoundary and iam:PutUserPermissionsBoundary "
        "unless constrained to the approved boundary policy ARN."
    ),
    "ATTACH_ROLE_POLICY": (
        "Remove wildcard iam:AttachRolePolicy or add an explicit Deny / iam:PolicyARN condition "
        "preventing attachment of privileged policies like AdministratorAccess."
    ),
    "ATTACH_USER_POLICY": (
        "Remove wildcard iam:AttachUserPolicy or constrain it with a permissions boundary."
    ),
    "ATTACH_GROUP_POLICY": (
        "Remove wildcard iam:AttachGroupPolicy or constrain it with a permissions boundary."
    ),
    "PUT_INLINE_POLICY": (
        "Replace iam:Put*Policy permissions with reviewed Terraform-managed policies or "
        "enforce a strict permissions boundary."
    ),
    "CREATE_POLICY_VERSION": (
        "Restrict iam:CreatePolicyVersion or require a CI/CD approval workflow for policy edits."
    ),
    "SET_DEFAULT_POLICY_VERSION": (
        "Delete stale over-permissive policy versions and remove iam:SetDefaultPolicyVersion."
    ),
    "UPDATE_ASSUME_ROLE_POLICY": (
        "Remove iam:UpdateAssumeRolePolicy from non-admin principals or deny modifications "
        "targeting privileged role ARNs."
    ),
    "ADD_USER_TO_GROUP": (
        "Restrict iam:AddUserToGroup to explicitly non-privileged group ARNs only."
    ),
    "CREATE_ACCESS_KEY": (
        "Remove iam:CreateAccessKey on privileged users and prefer short-lived IAM Roles/SSO."
    ),
    "DELETE_PERMISSIONS_BOUNDARY": (
        "Explicitly Deny iam:DeleteRolePermissionsBoundary and iam:DeleteUserPermissionsBoundary "
        "on all non-admin principals."
    ),
    "OVERBROAD_TRUST_POLICY": (
        "Replace Principal '*' with specific account/role ARNs and require sts:ExternalId "
        "for cross-account AssumeRole."
    ),
    "CROSS_ACCOUNT_TRUST_NO_EXTERNAL_ID": (
        "Add a Condition requiring sts:ExternalId (or aws:PrincipalArn / aws:PrincipalOrgID) "
        "to prevent confused-deputy cross-account AssumeRole."
    ),
}


def _finding_id(source: str, target: str, techniques: list[str]) -> str:
    raw = f"{source}->{target}:{'|'.join(techniques)}"
    return "BR-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:8].upper()


def _select_edge_step(steps: list[AttackStep]) -> AttackStep:
    """Choose the highest-signal step when parallel edges exist between two nodes."""
    priority = {
        "OVERBROAD_TRUST_POLICY": 0,
        "CROSS_ACCOUNT_TRUST_NO_EXTERNAL_ID": 1,
        "DELETE_PERMISSIONS_BOUNDARY": 2,
        "PUT_PERMISSIONS_BOUNDARY": 3,
        "SET_DEFAULT_POLICY_VERSION": 4,
        "CREATE_POLICY_VERSION": 5,
        "ATTACH_ROLE_POLICY": 6,
        "ATTACH_USER_POLICY": 7,
        "ATTACH_GROUP_POLICY": 8,
        "PUT_INLINE_POLICY": 9,
        "UPDATE_ASSUME_ROLE_POLICY": 10,
        "PASSROLE_LAMBDA": 11,
        "UPDATE_LAMBDA_CODE": 12,
        "PASSROLE_CLOUDFORMATION": 13,
        "PASSROLE_ECS": 14,
        "PASSROLE_CODEBUILD": 15,
        "PASSROLE_EC2": 16,
        "PASSROLE_GLUE": 17,
        "PASSROLE_SAGEMAKER": 18,
        "CREATE_ACCESS_KEY": 19,
        "CREATE_LOGIN_PROFILE": 20,
        "UPDATE_LOGIN_PROFILE": 21,
        "ADD_USER_TO_GROUP": 22,
        "ASSUME_ROLE": 23,
        "GROUP_MEMBERSHIP": 24,
        "EFFECTIVE_ADMIN": 25,
    }
    return min(steps, key=lambda s: priority.get(s.technique, 99))


def _path_severity(source: str, steps: list[AttackStep], reaches_admin: bool) -> Severity:
    if source == EXTERNAL_NODE and reaches_admin:
        return "CRITICAL"
    if reaches_admin:
        # Multi-hop or direct privilege escalation from non-admin to admin
        non_trivial = [s for s in steps if s.technique not in ("EFFECTIVE_ADMIN", "GROUP_MEMBERSHIP")]
        if non_trivial:
            return "CRITICAL"
    if source == EXTERNAL_NODE:
        return "HIGH"
    return "HIGH"


def analyze_environment(
    env: Environment,
    input_path: str = "<memory>",
    max_hops: int = 6,
) -> tuple[ScanResult, nx.DiGraph]:
    """Build the IAM graph and return structured findings for all privilege-escalation paths."""
    t0 = time.perf_counter()
    graph = build_attack_graph(env)

    findings: list[Finding] = []
    seen_signatures: set[tuple[str, str, tuple[str, ...]]] = set()

    # Check paths from every non-admin principal (and EXTERNAL_NODE) to IAM::ADMIN
    candidate_sources: list[str] = [EXTERNAL_NODE]
    for pid in env.principals:
        node_data = graph.nodes.get(pid, {})
        if not node_data.get("is_admin", False):
            candidate_sources.append(pid)

    for src in candidate_sources:
        if src not in graph or ADMIN_NODE not in graph:
            continue
        paths: list[list[str]] = []
        try:
            for node_path in nx.shortest_simple_paths(graph, source=src, target=ADMIN_NODE):
                if len(node_path) - 1 > max_hops:
                    break
                paths.append(node_path)
                if len(paths) >= 10:
                    break
        except nx.NetworkXNoPath:
            continue

        for node_path in paths:
            steps: list[AttackStep] = []
            for u, v in zip(node_path, node_path[1:]):
                edge_steps: list[AttackStep] = graph[u][v]["steps"]
                steps.append(_select_edge_step(edge_steps))

            # Filter out purely trivial "already in admin group" if no escalation step exists
            escalating_steps = [
                s for s in steps if s.technique not in ("EFFECTIVE_ADMIN", "GROUP_MEMBERSHIP")
            ]
            if not escalating_steps:
                continue

            # Deduplicate by (source, techniques sequence)
            tech_seq = tuple(s.technique for s in escalating_steps)
            sig = (src, ADMIN_NODE, tech_seq)
            if sig in seen_signatures:
                continue
            seen_signatures.add(sig)

            # Prefer the first true privilege-escalation step over lateral AssumeRole
            pivot_steps = [
                s for s in escalating_steps if s.technique not in ("ASSUME_ROLE",)
            ]
            primary = pivot_steps[0] if pivot_steps else escalating_steps[0]
            hop_summary = " -> ".join(node_path)
            is_multi_hop = len(escalating_steps) > 1
            title = (
                f"{'Multi-hop' if is_multi_hop else 'Direct'} privilege escalation "
                f"from {src} to AWS Admin via {primary.technique}"
            )
            if src == EXTERNAL_NODE:
                title = (
                    f"External trust takeover to AWS Admin via {node_path[1]}"
                    f" ({primary.technique})"
                )

            evidence = [f"Path: {hop_summary}"]
            for s in escalating_steps:
                acts = ", ".join(s.required_actions) if s.required_actions else "inherited"
                pol = f" [policy: {s.policy_source}]" if s.policy_source else ""
                evidence.append(f"{s.technique} ({s.mitre_id}): {acts}{pol}")

            findings.append(
                Finding(
                    id=_finding_id(src, ADMIN_NODE, list(tech_seq)),
                    severity=_path_severity(src, steps, reaches_admin=True),
                    title=title,
                    source_principal=src,
                    target_principal=ADMIN_NODE,
                    technique=primary.technique,
                    mitre_id=primary.mitre_id,
                    steps=steps,
                    evidence=evidence,
                    remediation_hint=REMEDIATION_HINTS.get(
                        primary.technique,
                        "Apply least-privilege IAM scoping and enforce a permissions boundary.",
                    ),
                )
            )

    # Also detect standalone OVERBROAD_TRUST_POLICY / CROSS_ACCOUNT_TRUST_NO_EXTERNAL_ID on non-admin roles
    if EXTERNAL_NODE in graph:
        for nbr in graph.successors(EXTERNAL_NODE):
            if any(f.source_principal == EXTERNAL_NODE and any(s.target == nbr for s in f.steps) for f in findings):
                continue
            step = _select_edge_step(graph[EXTERNAL_NODE][nbr]["steps"])
            is_cross_acct = step.technique == "CROSS_ACCOUNT_TRUST_NO_EXTERNAL_ID"
            severity: Severity = "MEDIUM" if is_cross_acct else "HIGH"
            title = (
                f"Cross-account trust policy missing ExternalId on {nbr}"
                if is_cross_acct
                else f"Overbroad cross-account trust policy on {nbr}"
            )
            detail = (
                "unconditioned external AWS account trust"
                if is_cross_acct
                else "unrestricted Principal '*' in trust policy"
            )
            findings.append(
                Finding(
                    id=_finding_id(EXTERNAL_NODE, nbr, [step.technique]),
                    severity=severity,
                    title=title,
                    source_principal=EXTERNAL_NODE,
                    target_principal=nbr,
                    technique=step.technique,
                    mitre_id=step.mitre_id,
                    steps=[step],
                    evidence=[
                        f"Path: {EXTERNAL_NODE} -> {nbr}",
                        f"{step.technique} ({step.mitre_id}): {detail}",
                    ],
                    remediation_hint=REMEDIATION_HINTS.get(
                        step.technique, REMEDIATION_HINTS["OVERBROAD_TRUST_POLICY"]
                    ),
                )
            )

    runtime_ms = round((time.perf_counter() - t0) * 1000, 3)
    total_policies = sum(len(p.policies) for p in env.principals.values())

    # Sort findings by severity then ID for deterministic output
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (sev_order.get(f.severity, 9), f.id))

    result = ScanResult(
        input_path=input_path,
        account_id=env.account_id,
        total_principals=len(env.principals),
        total_policies=total_policies,
        findings=findings,
        attack_paths_count=len(findings),
        graph_nodes=graph.number_of_nodes(),
        graph_edges=graph.number_of_edges(),
        runtime_ms=runtime_ms,
    )
    return result, graph


def diff_scan_results(base: ScanResult, head: ScanResult) -> ScanDiff:
    """Compare two ScanResults by finding ID to surface newly introduced and resolved paths."""
    base_by_id = {f.id: f for f in base.findings}
    head_by_id = {f.id: f for f in head.findings}

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    new_findings = sorted(
        (f for fid, f in head_by_id.items() if fid not in base_by_id),
        key=lambda f: (sev_order.get(f.severity, 9), f.id),
    )
    resolved_findings = sorted(
        (f for fid, f in base_by_id.items() if fid not in head_by_id),
        key=lambda f: (sev_order.get(f.severity, 9), f.id),
    )
    unchanged_count = len(set(base_by_id) & set(head_by_id))

    return ScanDiff(
        base_path=base.input_path,
        head_path=head.input_path,
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        unchanged_count=unchanged_count,
    )
