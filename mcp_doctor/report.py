"""Output formats: human text, JSON, SARIF."""

from __future__ import annotations

import json
import os
from typing import Dict, List

from . import __version__
from .checks import RULES
from .models import Finding, ScanResult

COLORS = {
    "error": "\033[31m",
    "warning": "\033[33m",
    "info": "\033[36m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}

SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def _paint(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{COLORS[color]}{text}{COLORS['reset']}"


def render_text(result: ScanResult, color: bool = False, quiet: bool = False) -> str:
    lines: List[str] = []
    counts = result.counts()
    if not quiet:
        header = (
            f"mcp-doctor {__version__}: {len(result.configs)} config file(s), "
            f"{len(result.servers)} server(s)"
        )
        lines.append(_paint(header, "bold", color))
        lines.append("")
        by_path: Dict[str, List[Finding]] = {}
        for finding in result.findings:
            by_path.setdefault(finding.path, []).append(finding)
        for path in sorted(by_path):
            lines.append(os.path.basename(path) + _paint(f"  ({path})", "dim", color))
            for finding in by_path[path]:
                label = _paint(f"{finding.severity:<7}", finding.severity, color)
                where = f" [{finding.server}]" if finding.server else ""
                lines.append(f"  {label} {finding.rule}{where} {finding.message}")
                if finding.evidence:
                    lines.append(_paint(f"          evidence: {finding.evidence}", "dim", color))
                if finding.hint:
                    lines.append(_paint(f"          hint: {finding.hint}", "dim", color))
            lines.append("")
    summary = (
        f"{counts['error']} error(s), {counts['warning']} warning(s), "
        f"{counts['info']} info in {len(result.servers)} server(s)"
    )
    if counts["error"] == 0 and counts["warning"] == 0 and counts["info"] == 0:
        summary = f"clean: {len(result.servers)} server(s) checked, nothing to fix"
    lines.append(_paint(summary, "bold" if counts["error"] else "dim", color))
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": "mcp-doctor",
        "version": __version__,
        "configs": result.configs,
        "servers": [
            {"name": server.name, "path": server.path, "scope": server.scope}
            for server in result.servers
        ],
        "counts": result.counts(),
        "findings": [finding.to_dict() for finding in result.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(result: ScanResult) -> str:
    used = sorted({finding.rule for finding in result.findings})
    rules = [
        {
            "id": rule,
            "name": RULES[rule]["name"],
            "shortDescription": {"text": RULES[rule]["title"]},
            "defaultConfiguration": {"level": SARIF_LEVEL[RULES[rule]["severity"]]},
            "helpUri": "https://github.com/RGCAMER/mcp-doctor#rules",
        }
        for rule in used
    ]
    results = []
    for finding in result.findings:
        item = {
            "ruleId": finding.rule,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.path},
                    }
                }
            ],
            "properties": {"server": finding.server, "evidence": finding.evidence},
        }
        results.append(item)
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-doctor",
                        "version": __version__,
                        "informationUri": "https://github.com/RGCAMER/mcp-doctor",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
