"""Tests for the Python AST and MCP config readers."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from promptsast.models import FileKind, ScanTarget
from promptsast.readers import mcp_config, python


def _target(text: str, kind: FileKind, relpath: str = "x") -> ScanTarget:
    return ScanTarget(path=Path(relpath), relpath=relpath, kind=kind, text=text)


# --- Python -----------------------------------------------------------------


def test_python_parse_ok_and_cached() -> None:
    t = _target("x = 1\n", FileKind.PYTHON, "a.py")
    tree = python.parse(t)
    assert isinstance(tree, ast.Module)
    assert python.parse(t) is tree


def test_python_parse_syntax_error_returns_none() -> None:
    assert python.parse(_target("def (:\n", FileKind.PYTHON, "bad.py")) is None


def test_python_parse_wrong_kind_returns_none() -> None:
    assert python.parse(_target("x = 1", FileKind.MCP_CONFIG)) is None


def test_call_names() -> None:
    tree = ast.parse("subprocess.run(x)\nclient.chat.completions.create()\nf()\nget().run()\n")
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    names = {python.call_name(c) for c in calls}
    assert names == {"subprocess.run", "client.chat.completions.create", "f", "get", None}


def test_iter_string_literals_includes_fstring_parts() -> None:
    src = 'a = "plain"\nb = f"hello {name} sk-123"\n'
    lits = list(python.iter_string_literals(ast.parse(src)))
    assert [(s.value, s.line, s.in_fstring) for s in lits] == [
        ("plain", 1, False),
        ("hello ", 2, True),
        (" sk-123", 2, True),
    ]
    assert lits[0].column == 5


def test_source_line() -> None:
    t = _target("a\nb\n", FileKind.PYTHON)
    assert python.source_line(t, 2) == "b"
    assert python.source_line(t, 9) is None


# --- MCP config -------------------------------------------------------------


def test_mcp_claude_desktop_shape() -> None:
    text = json.dumps(
        {
            "mcpServers": {
                "fs": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
                    "env": {"TOKEN": "abc"},
                },
                "remote": {"url": "https://example.com/mcp", "type": "http"},
            }
        },
        indent=2,
    )
    cfg = mcp_config.parse(_target(text, FileKind.MCP_CONFIG, ".mcp.json"))
    assert cfg is not None
    fs, remote = cfg.servers
    assert fs.name == "fs"
    assert fs.command_line == "npx -y @modelcontextprotocol/server-filesystem /"
    assert fs.env == {"TOKEN": "abc"}
    assert fs.line == 3
    assert remote.url == "https://example.com/mcp"
    assert remote.transport == "http"
    assert remote.command is None


def test_mcp_vscode_jsonc_shape() -> None:
    text = """{
  // VS Code style
  "servers": {
    /* local */
    "git": {
      "type": "stdio",
      "command": "uvx",
      "args": ["mcp-server-git", "--url", "https://x.io//path"],
    },
  },
}
"""
    cfg = mcp_config.parse(_target(text, FileKind.MCP_CONFIG, "mcp.json"))
    assert cfg is not None
    [git] = cfg.servers
    assert git.line == 5
    assert git.args == ("mcp-server-git", "--url", "https://x.io//path")
    assert git.transport == "stdio"


def test_mcp_server_line_ignores_earlier_same_name() -> None:
    text = '{\n  "note": "fs",\n  "fs": 1,\n  "mcpServers": {\n    "fs": {"command": "x"}\n  }\n}\n'
    cfg = mcp_config.parse(_target(text, FileKind.MCP_CONFIG))
    assert cfg is not None
    assert cfg.servers[0].line == 5


def test_mcp_invalid_or_empty() -> None:
    assert mcp_config.parse(_target("{not json", FileKind.MCP_CONFIG)) is None
    assert mcp_config.parse(_target("[]", FileKind.MCP_CONFIG)) is None
    cfg = mcp_config.parse(_target("{}", FileKind.MCP_CONFIG))
    assert cfg is not None and cfg.servers == ()


def test_strip_jsonc_keeps_strings_and_lines() -> None:
    text = '{"a": "b // c", /* x\ny */ "d": [1, 2,],}'
    stripped = mcp_config.strip_jsonc(text)
    assert json.loads(stripped) == {"a": "b // c", "d": [1, 2]}
    assert stripped.count("\n") == text.count("\n")
