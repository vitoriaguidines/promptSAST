"""PSAST002: MCP server without a pinned version."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from promptsast.models import Finding
from promptsast.rules.psast002_unpinned_mcp import UnpinnedMcpServer, find_unpinned
from promptsast.scanner import scan


def _scan(tmp_path: Path, command: str, args: list[str], name: str = ".mcp.json") -> list[Finding]:
    config = {"mcpServers": {"srv": {"command": command, "args": args}}}
    (tmp_path / name).write_text(json.dumps(config, indent=2), encoding="utf-8")
    return scan(tmp_path, rules=[UnpinnedMcpServer()])


VULNERABLE: dict[str, tuple[str, list[str], str]] = {
    "npx_no_version": ("npx", ["-y", "@modelcontextprotocol/server-github"], "server-github"),
    "npx_latest": ("npx", ["-y", "some-mcp-server@latest"], "some-mcp-server@latest"),
    "npx_range": ("npx", ["--yes", "some-mcp-server@^1.2.0"], "@^1.2.0"),
    "npx_major_only": ("npx", ["-y", "@scope/server@1"], "@scope/server@1"),
    "npx_package_flag": ("npx", ["--package=@scope/server", "server-bin"], "@scope/server"),
    "npx_windows_path": (r"C:\Program Files\nodejs\npx.cmd", ["-y", "srv"], "srv"),
    "cmd_wrapper": ("cmd", ["/c", "npx", "-y", "mcp-remote"], "mcp-remote"),
    "pnpm_dlx": ("pnpm", ["dlx", "some-server"], "some-server"),
    "github_shorthand": ("npx", ["user/repo"], "user/repo"),
    "uvx_no_version": ("uvx", ["mcp-server-fetch"], "mcp-server-fetch"),
    "uvx_latest": ("uvx", ["mcp-server-fetch@latest"], "@latest"),
    "uvx_range": ("uvx", ["--from", "mcp-server-git>=0.6", "mcp-server-git"], ">=0.6"),
    "uv_tool_run": ("uv", ["tool", "run", "mcp-server-time"], "mcp-server-time"),
    "pipx_run": ("pipx", ["run", "some-server"], "some-server"),
    "docker_no_tag": (
        "docker",
        ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/org/mcp-server"],
        "ghcr.io/org/mcp-server",
    ),
    "docker_latest": ("docker", ["run", "-i", "mcp/fetch:latest"], "mcp/fetch:latest"),
    "podman": ("podman", ["container", "run", "-v", "/a:/b", "mcp/git"], "mcp/git"),
}


@pytest.mark.parametrize(
    ("command", "args", "expected"), VULNERABLE.values(), ids=VULNERABLE.keys()
)
def test_vulnerable(tmp_path: Path, command: str, args: list[str], expected: str) -> None:
    findings = _scan(tmp_path, command, args)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "PSAST002"
    assert f.severity.value == "medium"
    assert expected in f.message
    assert '"srv"' in f.message


SAFE: dict[str, tuple[str, list[str]]] = {
    "npx_exact": ("npx", ["-y", "@modelcontextprotocol/server-github@2025.4.8"]),
    "npx_exact_prerelease": ("npx", ["-y", "some-server@1.2.3-beta.1"]),
    "npx_package_flag_pinned": ("npx", ["-p", "@scope/server@1.0.0", "server-bin"]),
    "npx_local_path": ("npx", ["./tools/server"]),
    "npx_git_commit": ("npx", ["github:user/repo#0a1b2c3d4e5f"]),
    "npx_tarball_url": ("npx", ["https://example.com/server-1.0.0.tgz"]),
    "uvx_exact": ("uvx", ["mcp-server-fetch==2025.1.17"]),
    "uvx_at_version": ("uvx", ["mcp-server-fetch@2025.1.17"]),
    "uvx_from_pinned": ("uvx", ["--from", "mcp-server-git==0.6.2", "mcp-server-git"]),
    "uvx_extras_pinned": ("uvx", ["pkg[cli]==1.0.0"]),
    "uv_run_project": ("uv", ["run", "--directory", "/srv", "server.py"]),
    "docker_tag": ("docker", ["run", "-i", "--rm", "-e", "X", "mcp/fetch:1.4.0"]),
    "docker_digest": ("docker", ["run", "mcp/fetch@sha256:" + "a" * 64]),
    "docker_registry_port": ("docker", ["run", "localhost:5000/server:2.0"]),
    "plain_binary": ("node", ["build/index.js"]),
    "python_script": ("python", ["-m", "my_server"]),
}


@pytest.mark.parametrize(("command", "args"), SAFE.values(), ids=SAFE.keys())
def test_safe(tmp_path: Path, command: str, args: list[str]) -> None:
    assert _scan(tmp_path, command, args) == []


def test_docker_registry_port_without_tag_is_unpinned() -> None:
    [hit] = find_unpinned("docker", ["run", "localhost:5000/server"])
    assert hit.package == "localhost:5000/server"


def test_remote_server_and_invalid_json_are_skipped(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_text(
        '{"servers": {"remote": {"type": "http", "url": "https://mcp.example.com"}}}',
        encoding="utf-8",
    )
    (tmp_path / "claude_desktop_config.json").write_text("{not json", encoding="utf-8")
    assert scan(tmp_path, rules=[UnpinnedMcpServer()]) == []


def test_location_points_at_server_key(tmp_path: Path) -> None:
    [f] = _scan(tmp_path, "npx", ["-y", "srv"])
    assert (f.location.path, f.location.line) == (".mcp.json", 3)
    assert f.snippet == "npx -y srv"


def test_one_finding_per_server(tmp_path: Path) -> None:
    config = {
        "mcpServers": {
            "a": {"command": "npx", "args": ["-y", "a-server"]},
            "b": {"command": "npx", "args": ["-y", "b-server@1.0.0"]},
            "c": {"command": "uvx", "args": ["c-server"]},
        }
    }
    (tmp_path / ".mcp.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    findings = scan(tmp_path, rules=[UnpinnedMcpServer()])
    assert ['"a"' in f.message for f in findings] == [True, False]
    assert '"c"' in findings[1].message
