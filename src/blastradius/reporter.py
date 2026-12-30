"""Output formatters: Terminal text, Markdown (with Mermaid diagram), JSON, and SARIF."""

from __future__ import annotations

import json
import re
from typing import Any

from . import __version__
from .models import Finding, ScanDiff, ScanResult, ShrinkResult


def _mermaid_id(label: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9_]", "_", label)
    if clean and clean[0].isdigit():
        clean = "n_" + clean
    return clean or "node"


def _mermaid_label(label: str) -> str:
    return label.replace('"', "'").replace("[", "(").replace("]", ")").replace("\n", " ")


def _format_mermaid(findings: list[Finding]) -> str:
    lines = ["```mermaid", "flowchart LR"]
    seen_edges: set[tuple[str, str, str]] = set()
    for f in findings[:8]:
        for step in f.steps:
            src_id = _mermaid_id(step.source)
            dst_id = _mermaid_id(step.target)
            edge_key = (src_id, dst_id, step.technique)
            if edge_key in seen_edges:
                continue
            seen_edges.add(edge_key)
            src_lbl = _mermaid_label(step.source)
            dst_lbl = _mermaid_label(step.target)
            lines.append(
                f'    {src_id}["{src_lbl}"] -->|"{step.technique}"| {dst_id}["{dst_lbl}"]'
            )
    if len(lines) == 2:
        lines.append('    clean["No escalation paths detected"]')
    lines.append("```")
    if len(findings) > 8:
        lines.append(f"\n*Showing attack edges for top 8 of {len(findings)} paths.*")
    return "\n".join(lines)


def render_text(result: ScanResult) -> str:
    """Render a concise terminal-friendly report."""
    lines = [
        f"BlastRadius v{__version__} — IAM Attack-Path Scan",
        f"Input: {result.input_path} | Account: {result.account_id}",
        (
            f"Principals: {result.total_principals} | Policies: {result.total_policies} | "
            f"Graph: {result.graph_nodes} nodes, {result.graph_edges} edges | "
            f"Runtime: {result.runtime_ms:.2f} ms"
        ),
        "-" * 72,
    ]
    if not result.findings:
        lines.append("PASS: No IAM privilege-escalation paths or overbroad trusts detected.")
        return "\n".join(lines)

    lines.append(f"FINDINGS: {len(result.findings)} attack path(s) detected\n")
    for f in result.findings:
        lines.append(f"[{f.severity}] {f.id} — {f.title}")
        for ev in f.evidence:
            lines.append(f"    {ev}")
        lines.append(f"    Fix: {f.remediation_hint}\n")
    return "\n".join(lines).rstrip()


def render_markdown(result: ScanResult) -> str:
    """Render a GitHub PR comment in Markdown with an embedded Mermaid attack-path graph."""
    status = (
        f"**FAIL** — {len(result.findings)} attack path(s) detected"
        if result.findings
        else "**PASS** — No IAM privilege-escalation paths detected"
    )
    lines = [
        "## BlastRadius Pre-Deploy IAM Security Report",
        "",
        f"- **Status:** {status}",
        f"- **Account:** `{result.account_id}`",
        f"- **Scanned:** `{result.total_principals}` principals, `{result.total_policies}` policies",
        f"- **Graph:** `{result.graph_nodes}` nodes / `{result.graph_edges}` edges (`{result.runtime_ms:.2f} ms`)",
        "",
    ]

    if result.findings:
        lines.append("### Attack-Path Graph")
        lines.append(_format_mermaid(result.findings))
        lines.append("")
        lines.append("### Findings")
        lines.append("")
        lines.append("| Severity | ID | Source | Technique | MITRE | Remediation |")
        lines.append("|---|---|---|---|---|---|")
        for f in result.findings:
            rem = f.remediation_hint.replace("|", "\\|")
            lines.append(
                f"| **{f.severity}** | `{f.id}` | `{f.source_principal}` | "
                f"`{f.technique}` | `{f.mitre_id}` | {rem} |"
            )
    else:
        lines.append("All analyzed IAM principals and trust policies passed escalation checks.")

    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    """Render ScanResult as formatted JSON."""
    return result.model_dump_json(indent=2)


def render_sarif(result: ScanResult) -> str:
    """Render ScanResult as SARIF v2.1.0 for GitHub Code Scanning."""
    level_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
    }
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for f in result.findings:
        rule_id = f"blastradius/{f.technique.lower()}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f.technique,
                "shortDescription": {"text": f"IAM privilege escalation via {f.technique}"},
                "fullDescription": {"text": f.remediation_hint},
                "help": {"text": f.remediation_hint},
                "properties": {"tags": ["security", "iam", "aws", f.mitre_id]},
            }
        policy_loc = next(
            (s.policy_source for s in f.steps if s.policy_source),
            result.input_path,
        )
        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.title}. {' | '.join(f.evidence)}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(result.input_path).replace("\\", "/")},
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": str(policy_loc),
                                "kind": "resource",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.id},
            }
        )

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BlastRadius",
                        "version": __version__,
                        "informationUri": "https://github.com/Udysharma/BlastRadius",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def render_shrink_text(results: list[ShrinkResult]) -> str:
    """Render least-privilege shrink results for terminal output."""
    lines = [f"BlastRadius v{__version__} — Least-Privilege Policy Shrink Report", "-" * 72]
    if not results:
        lines.append("No attached identity policies found for the specified principal.")
        return "\n".join(lines)
    for r in results:
        status = "YES" if r.escalation_broken else ("N/A (no initial path)" if r.paths_before == 0 else "NO")
        lines.extend(
            [
                f"Principal: {r.principal_id} | Policy: {r.policy_name}",
                f"  Effective actions: {r.original_actions_count} -> {r.shrunk_actions_count} ({r.reduction_pct:.1f}% reduction)",
                f"  Attack paths:      {r.paths_before} -> {r.paths_after} (escalation broken: {status})",
                f"  Kept ({len(r.kept_actions)}): {', '.join(r.kept_actions) if r.kept_actions else 'none'}",
                f"  Removed ({len(r.removed_actions)}): {', '.join(r.removed_actions[:12])}"
                + (f" ... (+{len(r.removed_actions) - 12} more)" if len(r.removed_actions) > 12 else ""),
                "",
            ]
        )
    return "\n".join(lines).rstrip()


def render_diff_text(diff: ScanDiff) -> str:
    """Render a plan-to-plan attack-path diff for terminal output."""
    lines = [
        f"BlastRadius v{__version__} — Attack-Path Plan Diff",
        f"Base: {diff.base_path} | Head: {diff.head_path}",
        (
            f"New: {len(diff.new_findings)} | Resolved: {len(diff.resolved_findings)} | "
            f"Unchanged: {diff.unchanged_count}"
        ),
        "-" * 72,
    ]
    if not diff.new_findings and not diff.resolved_findings:
        lines.append("PASS: No new or resolved attack paths between base and head.")
        return "\n".join(lines)
    if diff.new_findings:
        lines.append(f"NEW ATTACK PATHS ({len(diff.new_findings)}):\n")
        for f in diff.new_findings:
            lines.append(f"  + [{f.severity}] {f.id} — {f.title}")
            for ev in f.evidence:
                lines.append(f"      {ev}")
            lines.append(f"      Fix: {f.remediation_hint}\n")
    if diff.resolved_findings:
        lines.append(f"RESOLVED ATTACK PATHS ({len(diff.resolved_findings)}):\n")
        for f in diff.resolved_findings:
            lines.append(f"  - [{f.severity}] {f.id} — {f.title}")
    return "\n".join(lines).rstrip()


def render_diff_markdown(diff: ScanDiff) -> str:
    """Render a plan-to-plan attack-path diff as Markdown for PR comments."""
    status = (
        f"**FAIL** — {len(diff.new_findings)} new attack path(s) introduced"
        if diff.new_findings
        else "**PASS** — No new IAM attack paths introduced"
    )
    lines = [
        "## BlastRadius Pre-Deploy IAM Diff",
        "",
        f"- **Status:** {status}",
        f"- **Base:** `{diff.base_path}` → **Head:** `{diff.head_path}`",
        f"- **Summary:** `+{len(diff.new_findings)}` new, `-{len(diff.resolved_findings)}` resolved, `{diff.unchanged_count}` unchanged",
        "",
    ]
    if diff.new_findings:
        lines.append("### New Attack Paths")
        lines.append(_format_mermaid(diff.new_findings))
        lines.append("")
        lines.append("| Severity | ID | Source | Technique | MITRE | Remediation |")
        lines.append("|---|---|---|---|---|---|")
        for f in diff.new_findings:
            rem = f.remediation_hint.replace("|", "\\|")
            lines.append(
                f"| **{f.severity}** | `{f.id}` | `{f.source_principal}` | "
                f"`{f.technique}` | `{f.mitre_id}` | {rem} |"
            )
        lines.append("")
    if diff.resolved_findings:
        lines.append("### Resolved Attack Paths")
        for f in diff.resolved_findings:
            lines.append(f"- `{f.id}` ({f.severity}) — {f.title}")
    return "\n".join(lines).rstrip()


def render_shrink_markdown(results: list[ShrinkResult]) -> str:
    """Render least-privilege shrink results as Markdown with JSON policy patch."""
    lines = ["## BlastRadius Least-Privilege Policy Diff", ""]
    for r in results:
        broken = "BROKEN" if r.escalation_broken else ("NONE" if r.paths_before == 0 else "STILL OPEN")
        lines.extend(
            [
                f"### `{r.principal_id}` — `{r.policy_name}`",
                f"- **Action Reduction:** `{r.original_actions_count}` → `{r.shrunk_actions_count}` (**{r.reduction_pct:.1f}%** removed)",
                f"- **Escalation Path:** `{r.paths_before}` → `{r.paths_after}` (**{broken}**)",
                "",
                "```json",
                json.dumps(r.shrunk_document, indent=2),
                "```",
                "",
            ]
        )
    return "\n".join(lines).rstrip()
