"""Command-line interface for BlastRadius."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .escalations import analyze_environment, diff_scan_results
from .parser import load_plan_file
from .reporter import (
    render_diff_markdown,
    render_diff_text,
    render_json,
    render_markdown,
    render_sarif,
    render_shrink_markdown,
    render_shrink_text,
    render_text,
)
from .server import DEFAULT_HOST, DEFAULT_PORT, run_server
from .shrinker import load_cloudtrail_events, shrink_principal_policies

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _write_output(content: str, output_path: str | None) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8")
    else:
        print(content)


def _cmd_scan(args: argparse.Namespace) -> int:
    env = load_plan_file(args.plan)
    result, _ = analyze_environment(env, input_path=str(args.plan), max_hops=args.max_hops)

    if args.format == "json":
        content = render_json(result)
    elif args.format == "markdown":
        content = render_markdown(result)
    elif args.format == "sarif":
        content = render_sarif(result)
    else:
        content = render_text(result)

    _write_output(content, args.output)

    if args.fail_on.lower() == "none":
        return 0
    threshold = SEVERITY_RANK[args.fail_on.upper()]
    if any(SEVERITY_RANK.get(f.severity, 99) <= threshold for f in result.findings):
        return 1
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    base_env = load_plan_file(args.base_plan)
    head_env = load_plan_file(args.head_plan)
    base_res, _ = analyze_environment(base_env, input_path=str(args.base_plan), max_hops=args.max_hops)
    head_res, _ = analyze_environment(head_env, input_path=str(args.head_plan), max_hops=args.max_hops)
    diff = diff_scan_results(base_res, head_res)

    if args.format == "json":
        content = diff.model_dump_json(indent=2)
    elif args.format == "markdown":
        content = render_diff_markdown(diff)
    else:
        content = render_diff_text(diff)

    _write_output(content, args.output)

    if args.fail_on.lower() == "none":
        return 0
    threshold = SEVERITY_RANK[args.fail_on.upper()]
    if any(SEVERITY_RANK.get(f.severity, 99) <= threshold for f in diff.new_findings):
        return 1
    return 0


def _cmd_shrink(args: argparse.Namespace) -> int:
    env = load_plan_file(args.plan)
    events = load_cloudtrail_events(args.cloudtrail)
    results = shrink_principal_policies(env, args.principal, events)

    if args.format == "json":
        content = json.dumps([r.model_dump() for r in results], indent=2)
    elif args.format == "markdown":
        content = render_shrink_markdown(results)
    else:
        content = render_shrink_text(results)

    _write_output(content, args.output)
    if args.fail_if_unbroken and any(r.paths_after > 0 for r in results):
        return 1
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    run_server(
        host=args.host,
        port=args.port,
        open_browser=args.open,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blastradius",
        description="Pre-deploy AWS IAM attack-path simulator and policy shrinker.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Analyze a Terraform plan JSON for IAM attack paths.")
    scan.add_argument("plan", help="Path to Terraform plan JSON (`terraform show -json`).")
    scan.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output report format.",
    )
    scan.add_argument("--output", "-o", help="Write report to a file instead of stdout.")
    scan.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "none"),
        default="HIGH",
        help="Exit with code 1 if any finding meets or exceeds this severity.",
    )
    scan.add_argument("--max-hops", type=int, default=6, help="Maximum graph path depth.")
    scan.set_defaults(func=_cmd_scan)

    diff = sub.add_parser(
        "diff",
        help="Compare base and head Terraform plans to report newly introduced attack paths.",
    )
    diff.add_argument("base_plan", help="Path to baseline Terraform plan JSON.")
    diff.add_argument("head_plan", help="Path to candidate/PR Terraform plan JSON.")
    diff.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output report format.",
    )
    diff.add_argument("--output", "-o", help="Write diff report to a file instead of stdout.")
    diff.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "none"),
        default="HIGH",
        help="Exit with code 1 if any NEW finding meets or exceeds this severity.",
    )
    diff.add_argument("--max-hops", type=int, default=6, help="Maximum graph path depth.")
    diff.set_defaults(func=_cmd_diff)

    shrink = sub.add_parser(
        "shrink",
        help="Synthesize least-privilege IAM policies from CloudTrail usage logs.",
    )
    shrink.add_argument("plan", help="Path to Terraform plan JSON.")
    shrink.add_argument("--cloudtrail", required=True, help="Path to CloudTrail JSON events.")
    shrink.add_argument(
        "--principal",
        required=True,
        help="Target principal ID or name (e.g. role:dev-lambda-deployer).",
    )
    shrink.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format.",
    )
    shrink.add_argument("--output", "-o", help="Write shrink report to a file instead of stdout.")
    shrink.add_argument(
        "--fail-if-unbroken",
        action="store_true",
        help="Exit with code 1 if attack paths remain after shrinking.",
    )
    shrink.set_defaults(func=_cmd_shrink)

    serve = sub.add_parser(
        "serve",
        help="Start the local BlastRadius web dashboard.",
    )
    serve.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"Bind address (default: {DEFAULT_HOST}).",
    )
    serve.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"TCP port to listen on (default: {DEFAULT_PORT}).",
    )
    serve.add_argument(
        "--open",
        action="store_true",
        help="Open the dashboard URL in the default browser.",
    )
    serve.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"Error: file not found: {exc.filename or exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON input: {exc}", file=sys.stderr)
        return 2
    except KeyError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
