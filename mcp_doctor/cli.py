"""mcp-doctor command line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .checks import RULES, run_checks
from .discovery import discover, load_config
from .models import Finding, ScanResult, SEVERITY_RANK
from .report import render_json, render_sarif, render_text

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-doctor",
        description="Audit MCP client configs for broken servers, unpinned packages and leaked keys.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Config files or directories. Default: every known client config plus the current directory.",
    )
    parser.add_argument(
        "--config",
        action="append",
        default=[],
        metavar="PATH",
        help="Extra config file to scan (repeatable).",
    )
    parser.add_argument("--json", action="store_true", help="JSON output.")
    parser.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 output for GitHub code scanning.")
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "never"),
        default="error",
        help="Lowest severity that makes the exit code 1 (default: error).",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    parser.add_argument("--quiet", action="store_true", help="Print only the summary line.")
    parser.add_argument("--list-rules", action="store_true", help="Print the rule table and exit.")
    parser.add_argument("--version", action="version", version=f"mcp-doctor {__version__}")
    return parser


def _rule_table() -> str:
    rows = ["RULE   SEVERITY  NAME                   TITLE"]
    for rule in sorted(RULES):
        meta = RULES[rule]
        rows.append(f"{rule}  {meta['severity']:<9} {meta['name']:<22} {meta['title']}")
    return "\n".join(rows)


def scan(paths: List[str], extra: List[str]) -> ScanResult:
    result = ScanResult()
    targets = []
    for path in list(paths) + list(extra):
        absolute = os.path.abspath(os.path.expanduser(path))
        if not os.path.exists(absolute):
            result.findings.append(
                Finding(
                    rule="MCP001",
                    severity="error",
                    message="config file does not exist",
                    path=absolute,
                )
            )
            continue
        targets.append(absolute)
    if not paths:
        found = discover(os.getcwd(), extra=extra)
    else:
        found = discover(os.getcwd(), extra=targets)
        if not found:
            found = [("custom", path) for path in targets]
    for client, path in found:
        servers, error = load_config(client, path)
        result.configs.append(path)
        if error:
            result.findings.append(
                Finding(
                    rule="MCP001",
                    severity="error",
                    message=f"cannot parse config: {error}",
                    path=path,
                    hint="Fix the JSON. mcp-doctor accepts // comments and trailing commas.",
                )
            )
            continue
        result.servers.extend(servers)
    result.findings.extend(run_checks(result.servers))
    result.findings.sort(key=Finding.sort_key)
    return result


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        print(_rule_table())
        return EXIT_OK
    if args.json and args.sarif:
        parser.error("--json and --sarif are mutually exclusive")
    result = scan(args.paths, args.config)
    color = sys.stdout.isatty() and not args.no_color
    if args.json:
        print(render_json(result))
    elif args.sarif:
        print(render_sarif(result))
    else:
        print(render_text(result, color=color, quiet=args.quiet))
    if args.fail_on == "never":
        return EXIT_OK
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in result.findings:
        if SEVERITY_RANK[finding.severity] >= threshold:
            return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
