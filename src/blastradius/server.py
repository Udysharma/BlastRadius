"""Local HTTP API and web dashboard server for BlastRadius."""

from __future__ import annotations

import json
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .escalations import analyze_environment, diff_scan_results
from .models import Environment, ScanResult
from .parser import parse_terraform_plan
from .reporter import (
    render_diff_markdown,
    render_markdown,
    render_sarif,
    render_shrink_markdown,
)
from .shrinker import shrink_principal_policies

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 2007
MAX_BODY_BYTES = 10 * 1024 * 1024  # 10 MB

_WEB_DIR = Path(__file__).resolve().parent / "web"


def _default_workspace_root() -> Path:
    # Works from editable repo checkout (src/blastradius/server.py -> repo root)
    candidate = Path(__file__).resolve().parent.parent.parent
    if (candidate / "examples").is_dir() or (candidate / "benchmark").is_dir():
        return candidate
    return Path.cwd()


def _is_cloudtrail_file(path: Path) -> bool:
    return "cloudtrail" in path.name.lower()


def _discover_files(root: Path) -> tuple[dict[str, tuple[str, str, Path]], dict[str, tuple[str, Path]]]:
    """Return (plans_map, cloudtrail_map) keyed by stable ID."""
    plans: dict[str, tuple[str, str, Path]] = {}
    cloudtrail: dict[str, tuple[str, Path]] = {}

    examples_dir = root / "examples"
    if examples_dir.is_dir():
        for fp in sorted(examples_dir.glob("*.json")):
            if _is_cloudtrail_file(fp):
                cid = f"examples/{fp.name}"
                cloudtrail[cid] = (fp.stem, fp)
            else:
                pid = f"examples/{fp.name}"
                plans[pid] = ("example", fp.stem, fp)

    scenarios_dir = root / "benchmark" / "scenarios"
    if scenarios_dir.is_dir():
        for fp in sorted(scenarios_dir.glob("*.json")):
            pid = f"benchmark/scenarios/{fp.name}"
            group = "vulnerable" if fp.name.startswith("V") else ("safe" if fp.name.startswith("S") else "scenario")
            plans[pid] = (group, fp.stem, fp)

    return plans, cloudtrail


def _serialize_graph(
    env: Environment,
    result: ScanResult,
    graph: Any,
) -> dict[str, Any]:
    path_nodes: set[str] = set()
    path_edges: set[tuple[str, str, str]] = set()
    for f in result.findings:
        for step in f.steps:
            path_nodes.add(step.source)
            path_nodes.add(step.target)
            path_edges.add((step.source, step.target, step.technique))

    nodes: list[dict[str, Any]] = []
    for node_id, data in graph.nodes(data=True):
        principal = env.principals.get(node_id)
        nodes.append(
            {
                "id": node_id,
                "name": data.get("name", node_id),
                "kind": data.get("kind", "unknown"),
                "arn": data.get("arn", ""),
                "is_admin": bool(data.get("is_admin", False)),
                "has_boundary": principal.permission_boundary is not None if principal else False,
                "policies_count": len(principal.policies) if principal else 0,
                "policy_names": [p.name for p in principal.policies] if principal else [],
                "groups": list(principal.groups) if principal else [],
                "source_address": data.get("source_address"),
                "on_attack_path": node_id in path_nodes,
            }
        )

    edges: list[dict[str, Any]] = []
    for u, v, data in graph.edges(data=True):
        steps = data.get("steps") or []
        for s in steps:
            edges.append(
                {
                    "source": u,
                    "target": v,
                    "technique": s.technique,
                    "mitre_id": s.mitre_id,
                    "required_actions": list(s.required_actions),
                    "description": s.description,
                    "policy_source": s.policy_source,
                    "on_attack_path": (u, v, s.technique) in path_edges,
                }
            )

    return {"nodes": nodes, "edges": edges}


def _parse_json_obj(raw: Any, label: str) -> dict[str, Any]:
    if isinstance(raw, str):
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError(f"{label} must be a JSON object.")
        return parsed
    if isinstance(raw, dict):
        return raw
    raise ValueError(f"{label} must be a JSON object or JSON string.")


def _parse_cloudtrail_obj(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, str):
        raw = json.loads(raw)
    if isinstance(raw, dict):
        records = raw.get("Records")
        return list(records) if isinstance(records, list) else []
    if isinstance(raw, list):
        return list(raw)
    raise ValueError("CloudTrail payload must be a JSON object with Records or a JSON array.")


def _resolve_plan(
    payload: dict[str, Any],
    plans_map: dict[str, tuple[str, str, Path]],
    scenario_key: str = "scenario",
    plan_key: str = "plan",
) -> tuple[dict[str, Any], str]:
    scenario_id = payload.get(scenario_key)
    if scenario_id:
        entry = plans_map.get(str(scenario_id))
        if entry is None:
            raise FileNotFoundError(f"Unknown scenario: {scenario_id}")
        _, _, path = entry
        data = json.loads(path.read_text(encoding="utf-8"))
        return data, str(scenario_id)
    if plan_key in payload and payload[plan_key] is not None:
        return _parse_json_obj(payload[plan_key], plan_key), "uploaded-plan.json"
    raise ValueError(f"Provide either '{scenario_key}' or '{plan_key}'.")


def _build_handler(workspace_root: Path) -> type[BaseHTTPRequestHandler]:
    class BlastRadiusHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Keep server stdout concise
            return

        def _send_bytes(
            self,
            body: bytes,
            content_type: str,
            status: int = HTTPStatus.OK,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, data: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(data).encode("utf-8")
            self._send_bytes(body, "application/json; charset=utf-8", status=status)

        def _read_json_body(self) -> dict[str, Any]:
            length_hdr = self.headers.get("Content-Length") or "0"
            try:
                length = int(length_hdr)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length > MAX_BODY_BYTES:
                raise OverflowError("Request payload exceeds 10 MB limit.")
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Request body must be a JSON object.")
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path

            if route in ("/", "/index.html"):
                index_file = _WEB_DIR / "index.html"
                if not index_file.is_file():
                    self._send_json({"error": "Dashboard assets not found."}, status=500)
                    return
                self._send_bytes(index_file.read_bytes(), "text/html; charset=utf-8")
                return

            if route == "/api/health":
                self._send_json({"status": "ok", "version": __version__})
                return

            if route == "/api/scenarios":
                plans_map, ct_map = _discover_files(workspace_root)
                plans_list = [
                    {"id": pid, "group": group, "label": label}
                    for pid, (group, label, _) in plans_map.items()
                ]
                ct_list = [
                    {"id": cid, "label": label}
                    for cid, (label, _) in ct_map.items()
                ]
                self._send_json(
                    {
                        "plans": plans_list,
                        "cloudtrail": ct_list,
                        "workspace": str(workspace_root),
                    }
                )
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path
            plans_map, ct_map = _discover_files(workspace_root)

            try:
                payload = self._read_json_body()
            except OverflowError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json({"error": f"Invalid JSON: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                return

            try:
                if route == "/api/scan":
                    plan_data, label = _resolve_plan(payload, plans_map)
                    max_hops = int(payload.get("max_hops") or 6)
                    max_hops = max(1, min(max_hops, 12))
                    env = parse_terraform_plan(plan_data)
                    result, graph = analyze_environment(env, input_path=label, max_hops=max_hops)
                    principals = [
                        {
                            "id": p.id,
                            "name": p.name,
                            "kind": p.kind,
                            "policies_count": len(p.policies),
                            "is_admin": bool(graph.nodes.get(p.id, {}).get("is_admin", False)),
                        }
                        for p in sorted(env.principals.values(), key=lambda x: x.id)
                    ]
                    self._send_json(
                        {
                            "result": result.model_dump(),
                            "graph": _serialize_graph(env, result, graph),
                            "principals": principals,
                            "exports": {
                                "markdown": render_markdown(result),
                                "sarif": render_sarif(result),
                            },
                        }
                    )
                    return

                if route == "/api/shrink":
                    plan_data, label = _resolve_plan(payload, plans_map)
                    principal_id = str(payload.get("principal") or "").strip()
                    if not principal_id:
                        raise ValueError("Missing required field: 'principal'.")

                    if payload.get("cloudtrail_id"):
                        ct_entry = ct_map.get(str(payload["cloudtrail_id"]))
                        if ct_entry is None:
                            raise FileNotFoundError(
                                f"Unknown CloudTrail file: {payload['cloudtrail_id']}"
                            )
                        ct_events = _parse_cloudtrail_obj(
                            ct_entry[1].read_text(encoding="utf-8")
                        )
                    elif "cloudtrail" in payload and payload["cloudtrail"] is not None:
                        ct_events = _parse_cloudtrail_obj(payload["cloudtrail"])
                    else:
                        raise ValueError("Provide either 'cloudtrail_id' or 'cloudtrail'.")

                    env = parse_terraform_plan(plan_data)
                    results = shrink_principal_policies(env, principal_id, ct_events)
                    self._send_json(
                        {
                            "input": label,
                            "results": [r.model_dump() for r in results],
                            "markdown": render_shrink_markdown(results),
                        }
                    )
                    return

                if route == "/api/diff":
                    base_data, base_label = _resolve_plan(
                        payload, plans_map, scenario_key="base_scenario", plan_key="base_plan"
                    )
                    head_data, head_label = _resolve_plan(
                        payload, plans_map, scenario_key="head_scenario", plan_key="head_plan"
                    )
                    max_hops = int(payload.get("max_hops") or 6)
                    max_hops = max(1, min(max_hops, 12))
                    base_res, _ = analyze_environment(
                        parse_terraform_plan(base_data), input_path=base_label, max_hops=max_hops
                    )
                    head_res, _ = analyze_environment(
                        parse_terraform_plan(head_data), input_path=head_label, max_hops=max_hops
                    )
                    diff = diff_scan_results(base_res, head_res)
                    self._send_json(
                        {
                            "diff": diff.model_dump(),
                            "markdown": render_diff_markdown(diff),
                        }
                    )
                    return

                self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            except FileNotFoundError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
            except KeyError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)

    return BlastRadiusHandler


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    workspace_root: Path | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer serving the BlastRadius dashboard."""
    root = workspace_root.resolve() if workspace_root else _default_workspace_root()
    handler = _build_handler(root)
    return ThreadingHTTPServer((host, port), handler)


def run_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    open_browser: bool = False,
    workspace_root: Path | None = None,
) -> None:
    """Start the BlastRadius web dashboard and serve until interrupted."""
    server = create_server(host=host, port=port, workspace_root=workspace_root)
    actual_host, actual_port = server.server_address[0], server.server_address[1]
    url = f"http://{actual_host}:{actual_port}"
    print(f"BlastRadius v{__version__} dashboard running at {url}")
    print("Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down BlastRadius dashboard.")
    finally:
        server.server_close()
