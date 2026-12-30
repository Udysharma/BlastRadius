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


def test_cli_diff_detects_new_and_resolved_paths(tmp_path: Path, capsys) -> None:
    safe_plan = ROOT / "benchmark" / "scenarios" / "S01_readonly_role.json"
    # Base = safe, Head = vulnerable -> 1+ new findings, exit 1
    rc = main(["diff", str(safe_plan), PLAN, "--format", "markdown", "--fail-on", "CRITICAL"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "New Attack Paths" in out
    assert "```mermaid" in out

    # Base = vulnerable, Head = safe -> 0 new findings, exit 0
    rc_rev = main(["diff", PLAN, str(safe_plan), "--format", "json", "--fail-on", "CRITICAL"])
    out_rev = capsys.readouterr().out
    assert rc_rev == 0
    diff_data = json.loads(out_rev)
    assert diff_data["new_findings"] == []
    assert len(diff_data["resolved_findings"]) >= 1


def test_cli_missing_file_returns_exit_code_2(capsys) -> None:
    rc = main(["scan", "does_not_exist.json"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "file not found" in err.lower()


def test_cli_sarif_normalizes_windows_separators(capsys) -> None:
    rc = main(["scan", PLAN, "--format", "sarif", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert rc == 0
    sarif = json.loads(out)
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert "\\" not in uri


def test_cli_shrink_fail_if_unbroken(tmp_path: Path, capsys) -> None:
    empty_ct = tmp_path / "empty_ct.json"
    empty_ct.write_text(json.dumps({"Records": [
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "PassRole",
            "userIdentity": {"arn": "arn:aws:sts::123456789012:assumed-role/ci-helper-role/job"},
        },
        {
            "eventSource": "lambda.amazonaws.com",
            "eventName": "CreateFunction",
            "userIdentity": {"arn": "arn:aws:sts::123456789012:assumed-role/ci-helper-role/job"},
        },
        {
            "eventSource": "lambda.amazonaws.com",
            "eventName": "InvokeFunction",
            "userIdentity": {"arn": "arn:aws:sts::123456789012:assumed-role/ci-helper-role/job"},
        },
    ]}), encoding="utf-8")
    rc = main(
        [
            "shrink",
            PLAN,
            "--cloudtrail",
            str(empty_ct),
            "--principal",
            "role:ci-helper-role",
            "--fail-if-unbroken",
        ]
    )
    _ = capsys.readouterr()
    assert rc == 1
