"""MCP client config reader (Claude Desktop, Claude Code, Cursor, VS Code).

Supported shapes:

    {"mcpServers": {"name": {"command": "npx", "args": [...], "env": {...}}}}   # Claude, Cursor
    {"servers":    {"name": {"type": "stdio", "command": ..., ...}}}            # VS Code
    {"name": {"url": "https://..."}}  under either key, for remote (HTTP/SSE) servers

VS Code's `mcp.json` is JSONC, so `//` and `/* */` comments and trailing commas are accepted.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache

from promptsast.models import FileKind, ScanTarget

SERVER_KEYS = ("mcpServers", "servers")


@dataclass(frozen=True, slots=True)
class McpServer:
    name: str
    line: int  # 1-based line of the server's key in the file
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    transport: str | None = None  # "stdio", "http", "sse"... when declared

    @property
    def command_line(self) -> str:
        """Command and args as one string, for messages and pattern matching."""
        return " ".join(p for p in (self.command, *self.args) if p)


@dataclass(frozen=True, slots=True)
class McpConfig:
    servers: tuple[McpServer, ...]


@lru_cache(maxsize=128)
def parse(target: ScanTarget) -> McpConfig | None:
    """Parse an MCP config target. Returns None if it is not one or is not valid JSON(C)."""
    if target.kind is not FileKind.MCP_CONFIG:
        return None
    try:
        data = json.loads(strip_jsonc(target.text))
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    servers: list[McpServer] = []
    for key in SERVER_KEYS:
        block = data.get(key)
        if not isinstance(block, dict):
            continue
        block_start = _key_offset(target.text, key)
        for name, spec in block.items():
            if isinstance(spec, dict):
                offset = _key_offset(target.text, name, block_start)
                servers.append(_server(name, spec, target.text.count("\n", 0, offset) + 1))
    return McpConfig(servers=tuple(servers))


def _server(name: str, spec: dict[str, object], line: int) -> McpServer:
    command = spec.get("command")
    args = spec.get("args")
    env = spec.get("env")
    url = spec.get("url")
    transport = spec.get("type", spec.get("transport"))
    return McpServer(
        name=name,
        line=line,
        command=command if isinstance(command, str) else None,
        args=tuple(str(a) for a in args) if isinstance(args, list) else (),
        env={str(k): str(v) for k, v in env.items()} if isinstance(env, dict) else {},
        url=url if isinstance(url, str) else None,
        transport=transport if isinstance(transport, str) else None,
    )


def _key_offset(text: str, key: str, start: int = 0) -> int:
    """Offset of the first `"key":` at or after `start`; `start` if not found."""
    match = re.compile(rf'"{re.escape(key)}"\s*:').search(text, start)
    return match.start() if match else start


def strip_jsonc(text: str) -> str:
    """Remove comments and trailing commas from JSONC, keeping line numbers intact.

    String-aware: `//` inside `"https://..."` is left alone.
    """
    out: list[str] = []
    i, n = 0, len(text)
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
        elif ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.append("\n" * text.count("\n", i, end))  # keep line numbers stable
            i = end
        else:
            out.append(ch)
            i += 1
    return _remove_trailing_commas("".join(out))


def _remove_trailing_commas(text: str) -> str:
    """Drop commas directly before `}` or `]` (outside strings)."""
    out: list[str] = []
    in_string = False
    i, n = 0, len(text)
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
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j >= n or text[j] not in "}]":
                out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)
