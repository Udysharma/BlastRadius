"""Pydantic data models for IAM environments, findings, and policy diffs."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
PrincipalKind = Literal["user", "role", "group", "service", "external", "root"]
PolicyType = Literal["identity", "managed", "inline", "trust", "boundary"]


class IAMStatement(BaseModel):
    """Normalized representation of a single AWS IAM policy statement."""

    sid: str | None = None
    effect: Literal["Allow", "Deny"] = "Allow"
    actions: list[str] = Field(default_factory=list)
    not_actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    not_resources: list[str] = Field(default_factory=list)
    principals: dict[str, list[str] | str] | list[str] | str | None = None
    conditions: dict[str, dict[str, Any]] = Field(default_factory=dict)


class IAMPolicy(BaseModel):
    """An IAM policy document attached to a principal or stored standalone."""

    name: str
    arn: str
    policy_type: PolicyType = "inline"
    statements: list[IAMStatement] = Field(default_factory=list)
    raw_document: dict[str, Any] = Field(default_factory=dict)
    source_address: str | None = None
    version_id: str | None = None
    is_default: bool = True


class Principal(BaseModel):
    """An AWS IAM identity (user, role, group, service, or external principal)."""

    id: str
    name: str
    kind: PrincipalKind
    arn: str
    account_id: str = "123456789012"
    source_address: str | None = None
    policies: list[IAMPolicy] = Field(default_factory=list)
    trust_policy: IAMPolicy | None = None
    permission_boundary: IAMPolicy | None = None
    groups: list[str] = Field(default_factory=list)
    is_admin: bool = False
    has_access_key: bool = False


class Environment(BaseModel):
    """Parsed AWS environment snapshot constructed from a Terraform plan JSON."""

    account_id: str = "123456789012"
    principals: dict[str, Principal] = Field(default_factory=dict)
    managed_policies: dict[str, IAMPolicy] = Field(default_factory=dict)
    policy_versions: dict[str, list[IAMPolicy]] = Field(default_factory=dict)
    resources: dict[str, dict[str, Any]] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AttackStep(BaseModel):
    """A single privilege-escalation or lateral-movement hop."""

    source: str
    target: str
    technique: str
    mitre_id: str
    required_actions: list[str] = Field(default_factory=list)
    description: str
    policy_source: str | None = None


class Finding(BaseModel):
    """A detected attack path reaching a privileged target or sensitive resource."""

    id: str
    severity: Severity
    title: str
    source_principal: str
    target_principal: str
    technique: str
    mitre_id: str
    steps: list[AttackStep] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    remediation_hint: str


class ScanResult(BaseModel):
    """Aggregate result returned by the BlastRadius scanner."""

    input_path: str
    account_id: str
    total_principals: int
    total_policies: int
    findings: list[Finding] = Field(default_factory=list)
    attack_paths_count: int = 0
    graph_nodes: int = 0
    graph_edges: int = 0
    runtime_ms: float = 0.0


class ScanDiff(BaseModel):
    """Comparison of IAM attack-path findings between a base and head Terraform plan."""

    base_path: str
    head_path: str
    new_findings: list[Finding] = Field(default_factory=list)
    resolved_findings: list[Finding] = Field(default_factory=list)
    unchanged_count: int = 0


class ShrinkResult(BaseModel):
    """Outcome of shrinking an IAM policy using CloudTrail usage logs."""

    principal_id: str
    policy_name: str
    policy_source: str | None = None
    original_actions_count: int
    shrunk_actions_count: int
    reduction_pct: float
    original_document: dict[str, Any]
    shrunk_document: dict[str, Any]
    removed_actions: list[str] = Field(default_factory=list)
    kept_actions: list[str] = Field(default_factory=list)
    paths_before: int = 0
    paths_after: int = 0
    escalation_broken: bool = False
