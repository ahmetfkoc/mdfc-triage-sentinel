#!/usr/bin/env python3
"""
MDFC Attack Path Analysis CLI.

Usage:
  # Analyze directly by ID, no listing first
  python analyze_attack_path.py --id <attack_path_id>

  # Browse all paths then pick by index
  python analyze_attack_path.py --index 4

  # List all available paths and exit
  python analyze_attack_path.py --list [--limit 20]

  # JSON output
  python analyze_attack_path.py --id <attack_path_id> --json

  # Verbose debug logging (every Azure/NVD request visible)
  python analyze_attack_path.py --id <attack_path_id> --debug
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from typing import Any, Dict, List

warnings.filterwarnings("ignore", category=SyntaxWarning, module=r"azure\..*")

from azure.core.exceptions import ClientAuthenticationError

from src.config.logging_config import setup_logging
from src.graph.checkpointer import DatabaseUnavailableError
from src.services.attack_path_pipeline import AttackPathPipeline


def _select_path(
    paths: List[Dict[str, Any]],
    index: int,
) -> Dict[str, Any]:
    if index < 0 or index >= len(paths):
        raise ValueError(f"Index {index} out of range (0-{len(paths) - 1})")
    return paths[index]


def _console_print(text: str = "", *, stream=None) -> None:
    """
    Write text safely for the active console encoding.

    Windows consoles often run with cp1252, which can raise UnicodeEncodeError
    for characters returned by live analysis or decorative output. Sanitize each
    line against the active stream encoding so the CLI never crashes while
    printing results.
    """
    target = stream or sys.stdout
    encoding = getattr(target, "encoding", None) or "utf-8"
    safe_text = str(text).encode(encoding, errors="replace").decode(encoding)
    target.write(safe_text + "\n")
    target.flush()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze MDFC attack paths for false positives",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--id",
        dest="attack_path_id",
        help="Analyze a specific attack path ID directly (skips listing)",
    )
    group.add_argument("--index", type=int, help="Pick a path by index from the list and analyze it")
    group.add_argument("--list", action="store_true", help="List available attack paths and exit")
    parser.add_argument("--limit", type=int, default=50, help="Max paths to fetch/list (default: 50)")
    parser.add_argument(
        "--limit-resources",
        type=int,
        default=10,
        help="Max resources to analyze per path (default: 10)",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--debug", action="store_true", help="Enable DEBUG logging to see every Azure/NVD request")
    args = parser.parse_args()

    setup_logging("DEBUG" if args.debug else None)

    pipeline = AttackPathPipeline()

    _console_print("=" * 70)
    _console_print("MDFC ATTACK PATH ANALYSIS")
    _console_print("=" * 70)

    if args.attack_path_id:
        _run_analysis(pipeline, args.attack_path_id, args.limit_resources, args.json)
        return

    if args.list:
        _console_print(f"\nFetching attack paths from MDFC (limit={args.limit})...")
        paths = pipeline.list_attack_paths(limit=args.limit)
        _console_print(f"Found {len(paths)} attack paths\n")
        for i, path in enumerate(paths):
            _console_print(
                f"  [{i:3d}]  {path.get('risk_level', '?'):8s}  {path.get('display_name', 'Unknown')}"
            )
            _console_print(f"         ID: {path.get('attack_path_id', '')}")
        return

    if args.index is not None:
        _console_print(f"\nFetching attack paths to resolve index {args.index}...")
        paths = pipeline.list_attack_paths(limit=args.limit)
        try:
            selected = _select_path(paths, args.index)
        except (ValueError, TypeError) as exc:
            _console_print(f"Error: {exc}", stream=sys.stderr)
            _console_print(f"Found {len(paths)} paths. Use --list to browse them.", stream=sys.stderr)
            sys.exit(1)
        path_id = selected.get("attack_path_id", "")
        _console_print(f"Selected [{args.index}]: {selected.get('display_name', path_id)}")
        _run_analysis(pipeline, path_id, args.limit_resources, args.json)
        return

    _console_print("\nNo action specified. Examples:")
    _console_print("  --id <attack_path_id>   Analyze a specific path directly")
    _console_print("  --index 4               Pick path by index (use --list to see indices)")
    _console_print("  --list                  Show all available attack paths")
    sys.exit(0)


def _run_analysis(
    pipeline: AttackPathPipeline,
    path_id: str,
    limit_resources: int,
    as_json: bool,
) -> None:
    try:
        result = pipeline.analyze_attack_path(path_id, limit_resources=limit_resources)
    except ValueError as exc:
        _console_print(f"Error: {exc}", stream=sys.stderr)
        sys.exit(1)
    except DatabaseUnavailableError as exc:
        _console_print(f"Database Error: {exc}", stream=sys.stderr)
        sys.exit(1)
    except ClientAuthenticationError as exc:
        summary = str(exc).splitlines()[0]
        _console_print(
            "Azure Auth Error: Unable to authenticate to Azure. "
            "Run 'az login' if needed and verify this machine can reach "
            "login.microsoftonline.com over HTTPS. "
            f"Details: {summary}",
            stream=sys.stderr,
        )
        sys.exit(1)

    if as_json:
        _console_print(json.dumps(result, indent=2, default=str))
        return

    _console_print(f"\nAnalyzing: {path_id}")
    _console_print("-" * 70)

    path_analysis = result["path_analysis"]
    resource_analyses = result["resource_analyses"]
    report = result.get("report") or {}

    _console_print(f"Name:                {path_analysis['path_name']}")
    _console_print(f"Risk Level:          {path_analysis['risk_level']}")
    _console_print(f"Internet Exposed:    {path_analysis['internet_exposed']}")
    _console_print(f"Has Vulnerabilities: {path_analysis['has_vulnerabilities']}")
    _console_print(f"Max CVSS:            {path_analysis['max_cvss_score']}")
    _console_print(f"Primary Vector:      {path_analysis['primary_attack_vector']}")
    _console_print(f"Resources Analyzed:  {len(resource_analyses)}")
    if report.get("attack_path_portal_url"):
        _console_print(f"Portal URL:          {report['attack_path_portal_url']}")

    for i, resource in enumerate(resource_analyses, 1):
        resource_type = resource.get("resource_type", "Other")
        _console_print()
        _console_print(
            f"  {i}. {resource.get('resource_name') or resource['resource_id']}  [{resource_type}]"
        )

        if resource.get("skipped"):
            _console_print("     (out of scope)")
            continue

        _console_print(f"     Environment:   {resource.get('environment')}")

        if resource_type == "VirtualMachine":
            _console_print(f"     VM State:      {resource.get('vm_state')}")

        exposure = (
            "Critical" if resource.get("has_critical_exposure")
            else "Standard" if resource.get("has_standard_exposure")
            else "None"
        )
        _console_print(f"     NSG Exposure:  {exposure}")
        if resource.get("exposed_ports"):
            _console_print(f"     Exposed Ports: {', '.join(resource['exposed_ports'])}")

        if resource_type != "NetworkInterface":
            _console_print(
                f"     CVSS:          {resource.get('cvss_score')}  vector={resource.get('attack_vector')}"
            )
            _console_print(f"     Vuln Priority: {resource.get('vulnerability_priority')}")
            _console_print(f"     Risk Score:    {resource.get('risk_score')}")
        else:
            _console_print("     Note:          Network interface - verdict based on NSG exposure")

        if resource.get("error"):
            _console_print(f"     ERROR: {resource['error']}")

    _console_print()
    _console_print("=" * 70)
    _console_print("VERDICT SUMMARY")
    _console_print("=" * 70)
    _console_print(
        f"Overall:  {path_analysis['overall_verdict']}  [{path_analysis['overall_confidence']}]"
    )
    if report:
        _console_print(f"Portal:   {report.get('attack_path_portal_url', '')}")
        _console_print(f"Summary:  {report.get('issue_summary', '')}")
        _console_print(f"Risk:     {report.get('security_risk', '')}")

    reasoning = path_analysis.get("llm_reasoning")
    if reasoning:
        _console_print()
        _console_print("Reasoning:")
        words = reasoning.split()
        line = ""
        for word in words:
            if len(line) + len(word) + 1 > 68:
                _console_print(f"  {line}")
                line = word
            else:
                line = f"{line} {word}".strip()
        if line:
            _console_print(f"  {line}")

    _console_print()
    _console_print("Per Resource:")
    for i, resource in enumerate(resource_analyses, 1):
        resource_type = resource.get("resource_type", "Other")
        name = resource.get("resource_name") or resource["resource_id"]
        verdict = resource.get("verdict", "N/A")
        confidence = resource.get("confidence", "")

        if resource.get("skipped"):
            _console_print(f"  {i}. {name:<35} [{resource_type}]  ->  (out of scope)")
            continue

        conf_str = f"  [{confidence}]" if confidence else ""
        _console_print(f"  {i}. {name:<35} [{resource_type}]")
        _console_print(f"       Verdict: {verdict}{conf_str}")

        for note in resource.get("risk_notes") or resource.get("fp_indicators") or []:
            _console_print(f"         * {note}")

    _console_print("=" * 70)


if __name__ == "__main__":
    main()
