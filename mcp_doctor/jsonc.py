"""A small JSON-with-comments reader.

MCP client configs are JSON in theory and JSONC in practice: VS Code and
several editors accept ``//`` comments and trailing commas. ``json.loads``
rejects both, which would make mcp-doctor report a perfectly working config as
broken. This module strips comments and trailing commas without touching the
inside of strings.
"""

from __future__ import annotations

import json


class JsoncError(ValueError):
    """Raised when the text is not valid JSON/JSONC."""

    def __init__(self, message: str, lineno: int, colno: int) -> None:
        super().__init__(f"{message} (line {lineno}, column {colno})")
        self.message = message
        self.lineno = lineno
        self.colno = colno


def strip_comments(text: str) -> str:
    """Remove ``//`` and ``/* */`` comments, preserving newlines."""
    out = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_trailing_commas(text: str) -> str:
    """Drop commas that sit directly before ``}`` or ``]``."""
    out = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def loads(text: str):
    """Parse JSONC text, raising :class:`JsoncError` with a position."""
    cleaned = strip_trailing_commas(strip_comments(text))
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise JsoncError(exc.msg, exc.lineno, exc.colno) from None
