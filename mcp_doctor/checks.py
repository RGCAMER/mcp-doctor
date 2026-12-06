"""The rules. Every rule is a small function so it can be tested alone."""

from __future__ import annotations

import math
import os
import re
import shutil
from collections import defaultdict
from typing import Dict, List, Optional

from .models import Finding, Server, mask

RULES: Dict[str, Dict[str, str]] = {
    "MCP001": {"name": "invalid-config", "severity": "error", "title": "Config file is not valid JSON"},
    "MCP002": {"name": "no-transport", "severity": "error", "title": "Server has neither command nor url"},
    "MCP003": {"name": "command-not-found", "severity": "error", "title": "Server command is not installed"},
    "MCP004": {"name": "unpinned-package", "severity": "warning", "title": "Server package is not pinned to a version"},
    "MCP005": {"name": "plaintext-secret", "severity": "error", "title": "Secret stored in plaintext in the config"},
    "MCP006": {"name": "dangerous-invocation", "severity": "warning", "title": "Server launches a dangerous shell command"},
    "MCP007": {"name": "conflicting-definition", "severity": "warning", "title": "Same server name defined differently in another config"},
    "MCP008": {"name": "insecure-remote", "severity": "warning", "title": "Remote MCP endpoint uses plain HTTP"},
    "MCP009": {"name": "unknown-transport", "severity": "warning", "title": "Unknown transport type"},
    "MCP010": {"name": "broad-filesystem", "severity": "info", "title": "Server gets access to a very broad path"},
    "MCP011": {"name": "missing-env-var", "severity": "warning", "title": "Server expects an environment variable that is not set"},
}

SECRET_PATTERNS = (
    ("OpenAI key", re.compile(r"sk-[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("GitHub fine-grained token", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("Slack token", re.compile(r"xox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("AWS access key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Stripe key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JSON web token", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
)

GENERIC_CANDIDATE = re.compile(r"^[A-Za-z0-9_\-+/=]{16,}$")

SECRET_NAME = re.compile(
    r"(api[_-]?key|apikey|token|secret|passw|credential|private[_-]?key|access[_-]?key|client[_-]?secret)",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"(\$\{|\$[A-Za-z_]|<[^>]*>|your[_-]?|change[_-]?me|placeholder|example|redacted|\*{3,}|^none$|^null$|^true$|^false$)",
    re.IGNORECASE,
)
VERSION_PIN = re.compile(r"@\d+\.\d+|@\d+$|@latest|@next|@canary")

DANGEROUS = (
    (re.compile(r"--privileged\b"), "runs a privileged container"),
    (re.compile(r"\brm\s+-rf\b"), "deletes files recursively"),
    (re.compile(r"\|\s*(?:ba|z|k)?sh\b"), "pipes a download into a shell"),
    (re.compile(r"\b(?:ba|z|k)?sh\s+-c\b"), "wraps a shell command"),
    (re.compile(r"\bsudo\b"), "escalates privileges"),
    (re.compile(r"--dangerously-skip-permissions\b"), "disables agent safety prompts"),
    (re.compile(r"\bchmod\s+777\b"), "makes files world writable"),
)

RUNTIME_PREFIXES = {"npx", "uvx", "pnpx", "bunx", "npm", "pnpm", "uv"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]", "host.docker.internal"}
KNOWN_TRANSPORTS = {"stdio", "sse", "http", "streamable-http", "streamablehttp", "streamable_http", "ws"}
ENV_REFERENCE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Z_][A-Z0-9_]*)")

TOKEN_BUDGET = 0  # unused placeholder kept for API stability


def shannon_entropy(value: str) -> float:
    """Bits per character. Random keys land around 4-6, English around 3."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def looks_like_secret(value: str) -> Optional[str]:
    """Return a human label when the value looks like a real credential."""
    if not value or PLACEHOLDER.search(value):
        return None
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(value):
            return label
    # Generic fallback: only bare token-shaped strings, so package specs such as
    # @scope/server-git@0.6.2 do not look like credentials.
    if GENERIC_CANDIDATE.match(value):
        entropy = shannon_entropy(value)
        if entropy >= 3.5 and re.search(r"[a-z]", value) and re.search(r"[A-Z]", value) and re.search(r"\d", value):
            return "high entropy string"
    return None


def _finding(rule: str, message: str, server: Server, evidence: str = "", hint: str = "") -> Finding:
    meta = RULES[rule]
    return Finding(
        rule=rule,
        severity=meta["severity"],
        message=message,
        path=server.path,
        server=server.label(),
        evidence=evidence,
        hint=hint,
    )


def check_transport(server: Server) -> List[Finding]:
    out: List[Finding] = []
    if not server.command and not server.url:
        out.append(
            _finding(
                "MCP002",
                "server entry has no 'command' and no 'url'",
                server,
                hint="Add a command for a local server, or a url for a remote one.",
            )
        )
    transport = server.transport
    if transport and transport.lower() not in KNOWN_TRANSPORTS:
        out.append(
            _finding(
                "MCP009",
                f"transport '{transport}' is not one mcp-doctor knows",
                server,
                hint="Expected one of: " + ", ".join(sorted(KNOWN_TRANSPORTS)),
            )
        )
    return out


def check_command(server: Server, which=shutil.which) -> List[Finding]:
    command = server.command
    if not command:
        return []
    if "$" in command or "{" in command:
        return []
    if os.path.isabs(command) or os.sep in command:
        if not os.path.exists(command):
            return [
                _finding(
                    "MCP003",
                    f"command path does not exist: {command}",
                    server,
                    evidence=command,
                    hint="Fix the path, or install the server package again.",
                )
            ]
        return []
    if which(command) is None:
        return [
            _finding(
                "MCP003",
                f"'{command}' is not on PATH",
                server,
                evidence=command,
                hint="Install the runtime, or point the config at an absolute path.",
            )
        ]
    return []


def _package_arg(args: List[str]) -> Optional[str]:
    for arg in args:
        if arg.startswith("-"):
            continue
        return arg
    return None


def check_pinning(server: Server) -> List[Finding]:
    command = (server.command or "").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    args = server.args
    if command in {"npx", "pnpx", "bunx", "uvx"}:
        package = _package_arg(args)
        if not package or package.startswith((".", "/", "http")):
            return []
        if "==" in package:
            return []
        name, _, version = package.rpartition("@") if package.count("@") else (package, "", "")
        if package.startswith("@"):
            parts = package.split("@")
            name = "@" + parts[1] if len(parts) > 1 else package
            version = parts[2] if len(parts) > 2 else ""
        if not version:
            return [
                _finding(
                    "MCP004",
                    f"'{package}' is installed without a version",
                    server,
                    evidence=package,
                    hint=f"Pin it, for example {package}@1.4.2, so an update cannot silently change what runs.",
                )
            ]
        if version in {"latest", "next", "canary"}:
            return [
                _finding(
                    "MCP004",
                    f"'{package}' follows the '{version}' tag",
                    server,
                    evidence=package,
                    hint="Pin an exact version instead of a moving tag.",
                )
            ]
        return []
    if command == "docker":
        try:
            index = args.index("run")
        except ValueError:
            return []
        rest = [a for a in args[index + 1 :] if not a.startswith("-")]
        # skip the value of flags like -e KEY=VALUE / --name foo
        image = rest[0] if rest else None
        if not image:
            return []
        if ":" not in image or image.rsplit(":", 1)[1] in {"latest", ""}:
            return [
                _finding(
                    "MCP004",
                    f"docker image '{image}' is not pinned to a tag",
                    server,
                    evidence=image,
                    hint="Use an explicit tag or digest.",
                )
            ]
    return []


def check_secrets(server: Server) -> List[Finding]:
    out: List[Finding] = []
    for key, value in server.env.items():
        if not value:
            continue
        label = looks_like_secret(value)
        if label is None and SECRET_NAME.search(key) and len(value) >= 8:
            label = "credential-shaped value"
        if label:
            out.append(
                _finding(
                    "MCP005",
                    f"env '{key}' holds a {label}",
                    server,
                    evidence=f"{key}={mask(value)}",
                    hint="Move it to your OS keychain or a secrets manager and pass a reference instead.",
                )
            )
    for arg in server.args:
        label = looks_like_secret(arg)
        if label:
            out.append(
                _finding(
                    "MCP005",
                    f"argument holds a {label}",
                    server,
                    evidence=mask(arg),
                    hint="Pass credentials through the environment, not argv (argv is visible in ps).",
                )
            )
    url = server.url or ""
    label = looks_like_secret(url)
    if label:
        out.append(
            _finding(
                "MCP005",
                f"remote url holds a {label}",
                server,
                evidence=mask(url),
                hint="Use an auth header injected by your client instead of a token in the URL.",
            )
        )
    return out


def check_dangerous(server: Server) -> List[Finding]:
    blob = " ".join([server.command or ""] + server.args)
    hits = []
    for pattern, why in DANGEROUS:
        match = pattern.search(blob)
        if match:
            hits.append((match.group(0).strip(), why))
    if not hits:
        return []
    reasons = sorted({why for _, why in hits})
    return [
        _finding(
            "MCP006",
            "server " + " and ".join(reasons),
            server,
            evidence=", ".join(sorted({needle for needle, _ in hits})),
            hint="Review the server source before giving it this level of access.",
        )
    ]


def check_remote(server: Server) -> List[Finding]:
    url = server.url
    if not url or not url.lower().startswith("http://"):
        return []
    host = url.split("//", 1)[-1].split("/", 1)[0].split(":")[0].lower()
    if host in LOCAL_HOSTS:
        return []
    return [
        _finding(
            "MCP008",
            f"remote endpoint uses plain HTTP ({host})",
            server,
            evidence=url,
            hint="Switch to https:// so tool calls and tokens are not sent in clear text.",
        )
    ]


def check_filesystem_scope(server: Server) -> List[Finding]:
    broad = {"/", "~", "$HOME", "C:\\", "C:/"}
    out = []
    for arg in server.args:
        if arg in broad:
            out.append(
                _finding(
                    "MCP010",
                    f"server is given access to '{arg}'",
                    server,
                    evidence=arg,
                    hint="Point it at the project directory it actually needs.",
                )
            )
    return out


def check_env_references(server: Server, environ: Optional[Dict[str, str]] = None) -> List[Finding]:
    environ = os.environ if environ is None else environ
    blob = " ".join([server.command or ""] + server.args + list(server.env.values()))
    missing = []
    for match in ENV_REFERENCE.finditer(blob):
        name = match.group(1) or match.group(2)
        if name and name not in environ and name not in server.env:
            missing.append(name)
    return [
        _finding(
            "MCP011",
            f"references ${name}, which is not set",
            server,
            evidence=name,
            hint="Set it in your shell profile or in the server's env block.",
        )
        for name in dict.fromkeys(missing)
    ]


def _normalise(definition: Dict[str, object]) -> str:
    parts = [str(definition.get("command") or definition.get("url") or "")]
    args = definition.get("args") or []
    if isinstance(args, list):
        parts.extend(str(item) for item in args)
    return " ".join(parts)


def check_duplicates(servers: List[Server]) -> List[Finding]:
    by_name: Dict[str, List[Server]] = defaultdict(list)
    for server in servers:
        by_name[server.name].append(server)
    out = []
    for name, group in by_name.items():
        paths = {server.path for server in group}
        if len(paths) < 2:
            continue
        shapes = {_normalise(server.definition) for server in group}
        if len(shapes) > 1:
            others = ", ".join(sorted(os.path.basename(p) for p in paths))
            out.append(
                Finding(
                    rule="MCP007",
                    severity=RULES["MCP007"]["severity"],
                    message=f"server '{name}' is defined differently in {len(paths)} configs ({others})",
                    path=group[0].path,
                    server=name,
                    evidence=" | ".join(sorted(shapes))[:160],
                    hint="One of these clients is running a different server than you think.",
                )
            )
    return out


def run_checks(servers: List[Server], environ: Optional[Dict[str, str]] = None, which=shutil.which) -> List[Finding]:
    findings: List[Finding] = []
    for server in servers:
        findings.extend(check_transport(server))
        findings.extend(check_command(server, which=which))
        findings.extend(check_pinning(server))
        findings.extend(check_secrets(server))
        findings.extend(check_dangerous(server))
        findings.extend(check_remote(server))
        findings.extend(check_filesystem_scope(server))
        findings.extend(check_env_references(server, environ=environ))
    findings.extend(check_duplicates(servers))
    findings.sort(key=Finding.sort_key)
    return findings
