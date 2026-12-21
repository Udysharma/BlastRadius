"""Tests for CLI commands and Markdown/JSON/SARIF reporters."""

import json
from pathlib import Path

from blastradius.cli import main

ROOT = Path(__file__).resolve().parent.parent
PLAN = str(ROOT / "examples" / "vulnerable_plan.json")
CT = str(ROOT / "examples" / "cloudtrail_dev_deployer.json")


def test_cli_scan_exits_nonzero_on_critical(capsys) -> None:
    rc = main(["scan", PLAN, "--format", "text", "--fail-on", "CRITICAL"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "PASSROLE_LAMBDA" in out


def test_cli_scan_markdown_includes_mermaid(capsys) -> None:
    rc = main(["scan", PLAN, "--format", "markdown", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "```mermaid" in out
    assert "flowchart LR" in out


def test_cli_scan_sarif_structure(capsys) -> None:
    rc = main(["scan", PLAN, "--format", "sarif", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert rc == 0
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 1
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "BlastRadius"


def test_cli_shrink_json(capsys) -> None:
    rc = main(
        [
            "shrink",
            PLAN,
            "--cloudtrail",
            CT,
            "--principal",
            "role:ci-helper-role",
            "--format",
            "json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    data = json.loads(out)
    assert data[0]["escalation_broken"] is True
    assert data[0]["paths_after"] == 0
