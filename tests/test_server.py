"""Tests for the BlastRadius local web dashboard server and HTTP API."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from blastradius.cli import build_parser
from blastradius.server import DEFAULT_PORT, create_server

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def live_server():
    server = create_server(host="127.0.0.1", port=0, workspace_root=ROOT)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _req(url: str, payload: dict | None = None) -> tuple[int, str]:
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def test_default_serve_port_is_2007() -> None:
    assert DEFAULT_PORT == 2007
    args = build_parser().parse_args(["serve"])
    assert args.port == 2007


def test_dashboard_html_and_health(live_server: str) -> None:
    status, html = _req(f"{live_server}/")
    assert status == 200
    assert "BlastRadius" in html
    assert "IAM Attack-Path Graph" in html
    assert "downloadSvgBtn" in html
    assert "diffBaseCustomText" in html

    status, body = _req(f"{live_server}/api/health")
    assert status == 200
    assert json.loads(body)["status"] == "ok"


def test_scenarios_and_scan_api(live_server: str) -> None:
    status, body = _req(f"{live_server}/api/scenarios")
    assert status == 200
    scen = json.loads(body)
    plan_ids = {p["id"] for p in scen["plans"]}
    assert "examples/vulnerable_plan.json" in plan_ids
    assert any(pid.startswith("benchmark/scenarios/V") for pid in plan_ids)

    status, scan_body = _req(
        f"{live_server}/api/scan",
        {"scenario": "examples/vulnerable_plan.json"},
    )
    assert status == 200
    data = json.loads(scan_body)
    assert data["result"]["attack_paths_count"] >= 1
    assert len(data["graph"]["nodes"]) >= 3
    assert "```mermaid" in data["exports"]["markdown"]
    assert json.loads(data["exports"]["sarif"])["version"] == "2.1.0"


def test_shrink_and_diff_api(live_server: str) -> None:
    status, shrink_body = _req(
        f"{live_server}/api/shrink",
        {
            "scenario": "examples/vulnerable_plan.json",
            "principal": "role:ci-helper-role",
            "cloudtrail_id": "examples/cloudtrail_dev_deployer.json",
        },
    )
    assert status == 200
    shrink_data = json.loads(shrink_body)
    assert shrink_data["results"][0]["escalation_broken"] is True
    assert shrink_data["results"][0]["paths_after"] == 0

    status, diff_body = _req(
        f"{live_server}/api/diff",
        {
            "base_scenario": "benchmark/scenarios/S01_readonly_role.json",
            "head_scenario": "examples/vulnerable_plan.json",
        },
    )
    assert status == 200
    diff_data = json.loads(diff_body)
    assert len(diff_data["diff"]["new_findings"]) >= 1
    assert "BlastRadius Pre-Deploy IAM Diff" in diff_data["markdown"]


def test_path_traversal_and_bad_input_rejected(live_server: str) -> None:
    status, _ = _req(f"{live_server}/api/scan", {"scenario": "../pyproject.toml"})
    assert status == 404

    req = urllib.request.Request(
        f"{live_server}/api/scan",
        data=b"{not json",
        headers={"Content-Type": "application/json"},
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=5)
    assert exc.value.code == 400
