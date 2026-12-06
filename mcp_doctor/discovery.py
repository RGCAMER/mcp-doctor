"""Find MCP config files and pull server definitions out of them."""

from __future__ import annotations

import os
import sys
from typing import Dict, Iterable, List, Optional, Tuple

from .jsonc import JsoncError, loads
from .models import Server

SERVER_KEYS = ("mcpServers", "servers", "mcp")

# (client label, path, platforms) - "project" means "relative to the scanned
# directory", the rest are user-level configs.
KNOWN_CONFIGS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("Claude Desktop", "~/Library/Application Support/Claude/claude_desktop_config.json", ("darwin",)),
    ("Claude Desktop", "~/.config/Claude/claude_desktop_config.json", ("linux", "freebsd")),
    ("Claude Desktop", "~/AppData/Roaming/Claude/claude_desktop_config.json", ("win32",)),
    ("Claude Code", "~/.claude.json", ("darwin", "linux", "win32")),
    ("Claude Code", ".mcp.json", ("project",)),
    ("Cursor", "~/.cursor/mcp.json", ("darwin", "linux", "win32")),
    ("Cursor", ".cursor/mcp.json", ("project",)),
    ("VS Code", ".vscode/mcp.json", ("project",)),
    ("VS Code", "~/Library/Application Support/Code/User/mcp.json", ("darwin",)),
    ("VS Code", "~/.config/Code/User/mcp.json", ("linux",)),
    ("Windsurf", "~/.codeium/windsurf/mcp_config.json", ("darwin", "linux", "win32")),
    ("Cline", "~/.cline/mcp.json", ("darwin", "linux", "win32")),
    ("Zed", "~/.config/zed/settings.json", ("linux", "darwin")),
)


def _platform() -> str:
    if sys.platform.startswith("win"):
        return "win32"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def candidate_paths(cwd: str) -> List[Tuple[str, str]]:
    """Return ``(client, absolute_path)`` for every config worth checking."""
    found: List[Tuple[str, str]] = []
    plat = _platform()
    for client, raw, platforms in KNOWN_CONFIGS:
        if "project" in platforms:
            path = os.path.join(cwd, raw)
        elif plat in platforms:
            path = os.path.expanduser(raw)
        else:
            continue
        found.append((client, os.path.abspath(path)))
    return found


def discover(cwd: Optional[str] = None, extra: Iterable[str] = ()) -> List[Tuple[str, str]]:
    """Existing config files: known locations plus anything explicitly passed."""
    cwd = os.path.abspath(cwd or os.getcwd())
    seen = set()
    out: List[Tuple[str, str]] = []
    for client, path in candidate_paths(cwd):
        if path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        out.append((client, path))
    for item in extra:
        path = os.path.abspath(os.path.expanduser(item))
        if path in seen:
            continue
        if os.path.isdir(path):
            for client, nested in candidate_paths(path):
                if nested not in seen and os.path.isfile(nested):
                    seen.add(nested)
                    out.append((client, nested))
            continue
        if os.path.isfile(path):
            seen.add(path)
            out.append(("custom", path))
    return out


def extract_servers(data, path: str) -> List[Server]:
    """Pull server entries out of one parsed config file."""
    servers: List[Server] = []
    if not isinstance(data, dict):
        return servers
    for key in SERVER_KEYS:
        block = data.get(key)
        if isinstance(block, dict):
            for name, definition in block.items():
                if isinstance(definition, dict):
                    servers.append(Server(name=str(name), path=path, definition=definition))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project_path, project in projects.items():
            if not isinstance(project, dict):
                continue
            block = project.get("mcpServers")
            if isinstance(block, dict):
                for name, definition in block.items():
                    if isinstance(definition, dict):
                        servers.append(
                            Server(
                                name=str(name),
                                path=path,
                                definition=definition,
                                scope=str(project_path),
                            )
                        )
    return servers


def load_config(client: str, path: str) -> Tuple[List[Server], Optional[str]]:
    """Read one config file. Returns (servers, error message)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as exc:
        return [], f"could not read file: {exc.strerror or exc}"
    if not text.strip():
        return [], None
    try:
        data = loads(text)
    except JsoncError as exc:
        return [], str(exc)
    return extract_servers(data, path), None
