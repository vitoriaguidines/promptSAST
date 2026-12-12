"""PSAST003: over-privileged MCP server.

Database passwords are fake and assembled from parts only where needed for readability.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from promptsast.models import Finding
from promptsast.rules.psast003_overprivileged_mcp import OverPrivilegedMcpServer, is_broad_path
from promptsast.scanner import scan

FS = "@modelcontextprotocol/server-filesystem@2025.8.21"


def _scan(tmp_path: Path, spec: dict[str, Any]) -> list[Finding]:
    config = {"mcpServers": {"srv": spec}}
    (tmp_path / ".mcp.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    return scan(tmp_path, rules=[OverPrivilegedMcpServer()])


def _run(command: str, *args: str, env: dict[str, str] | None = None) -> dict[str, Any]:
    spec: dict[str, Any] = {"command": command, "args": list(args)}
    if env is not None:
        spec["env"] = env
    return spec


VULNERABLE: dict[str, tuple[dict[str, Any], str]] = {
    "fs_root": (_run("npx", "-y", FS, "/"), "every file under '/'"),
    "fs_home_tilde": (_run("npx", "-y", FS, "./data", "~"), "under '~'"),
    "fs_home_var": (_run("npx", "-y", FS, "${HOME}"), "${HOME}"),
    "fs_windows_drive": (_run("cmd", "/c", "npx", "-y", FS, "C:\\"), "C:\\"),
    "fs_windows_home": (_run("npx", "-y", FS, "C:\\Users\\alice\\"), "C:\\Users\\alice"),
    "fs_linux_home": (_run("npx", "-y", FS, "/home/alice"), "/home/alice"),
    "fs_direct_node": (
        _run("node", "/opt/servers/server-filesystem/dist/index.js", "/"),
        "every file under '/'",
    ),
    "docker_mount_root": (
        _run("docker", "run", "-i", "--rm", "-v", "/:/host", "mcp/git:1.0"),
        "mounts '/'",
    ),
    "docker_mount_flag": (
        _run("docker", "run", "--mount", "type=bind,source=/Users/bob,target=/w", "img:1"),
        "mounts '/Users/bob'",
    ),
    "docker_socket": (
        _run("docker", "run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "img:1"),
        "Docker socket",
    ),
    "docker_privileged": (_run("docker", "run", "--privileged", "img:1"), "--privileged"),
    "docker_cap_add": (_run("docker", "run", "--cap-add=SYS_ADMIN", "img:1"), "SYS_ADMIN"),
    "docker_pid_host": (_run("podman", "run", "--pid", "host", "img:1"), "--pid host"),
    "shell_npm": (_run("npx", "-y", "@wonderwhy-er/desktop-commander@0.2.3"), "shell commands"),
    "shell_uvx": (_run("uvx", "mcp-shell-server==1.0.0"), "shell commands"),
    "shell_commands": (_run("npx", "-y", "mcp-server-commands@0.6.0"), "shell commands"),
    "shell_image": (_run("docker", "run", "-i", "ghcr.io/acme/terminal-mcp:1.2"), "shell"),
    "admin_token_env": (
        _run("npx", "-y", "srv@1.0.0", env={"GITHUB_ADMIN_TOKEN": "${input:t}"}),
        "GITHUB_ADMIN_TOKEN",
    ),
    "service_role_env": (
        _run("npx", "-y", "srv@1.0.0", env={"SUPABASE_SERVICE_ROLE_KEY": "x"}),
        "SUPABASE_SERVICE_ROLE_KEY",
    ),
    "db_superuser_arg": (
        _run("npx", "-y", "@mcp/server-postgres@0.6.2", "postgresql://postgres:pw@db:5432/app"),
        "superuser 'postgres'",
    ),
    "db_superuser_env": (
        _run("uvx", "mysql-mcp==1.0", env={"DATABASE_URL": "mysql://root:pw@localhost/app"}),
        "superuser 'root'",
    ),
}


@pytest.mark.parametrize(("spec", "expected"), VULNERABLE.values(), ids=VULNERABLE.keys())
def test_vulnerable(tmp_path: Path, spec: dict[str, Any], expected: str) -> None:
    findings = _scan(tmp_path, spec)
    assert len(findings) == 1, [f.message for f in findings]
    f = findings[0]
    assert f.rule_id == "PSAST003"
    assert f.severity.value == "high"
    assert expected in f.message
    assert f.message.startswith('MCP server "srv"')


SAFE: dict[str, dict[str, Any]] = {
    "fs_project_dir": _run("npx", "-y", FS, "/home/alice/projects/app", "./data"),
    "fs_windows_project": _run("npx", "-y", FS, "C:\\Users\\alice\\code\\app"),
    "root_path_not_fs_server": _run("npx", "-y", "some-server@1.0.0", "/"),
    "docker_narrow_mount": _run("docker", "run", "-v", "/home/alice/app:/app:ro", "img:1"),
    "docker_named_volume": _run("docker", "run", "-v", "data:/data", "img:1"),
    "docker_cap_drop": _run("docker", "run", "--cap-drop=ALL", "--cap-add", "NET_BIND", "img:1"),
    "github_server": _run("npx", "-y", "@modelcontextprotocol/server-github@2025.4.8"),
    "bash_launcher_direct": _run("bash", "-c", "exec node server.js"),
    "project_root_env": _run("npx", "-y", "srv@1.0.0", env={"PROJECT_ROOT": "/app"}),
    "scoped_token_env": _run("npx", "-y", "srv@1.0.0", env={"GITHUB_TOKEN": "${input:t}"}),
    "db_app_user": _run(
        "npx", "-y", "@mcp/server-postgres@0.6.2", "postgresql://readonly:pw@db/app"
    ),
    "remote_server": {"url": "https://mcp.example.com/sse"},
}


@pytest.mark.parametrize("spec", SAFE.values(), ids=SAFE.keys())
def test_safe(tmp_path: Path, spec: dict[str, Any]) -> None:
    assert _scan(tmp_path, spec) == []


@pytest.mark.parametrize(
    ("path", "broad"),
    [
        ("/", True),
        ("C:/", True),
        ("D:", True),
        ("%USERPROFILE%", True),
        ("/Users/alice/", True),
        ("/etc", True),
        ("/home/alice/app", False),
        ("./data", False),
        ("/srv/mcp", False),
    ],
)
def test_is_broad_path(path: str, broad: bool) -> None:
    assert is_broad_path(path) is broad


def test_several_problems_in_one_server(tmp_path: Path) -> None:
    spec = _run("docker", "run", "--privileged", "-v", "/:/host", "ghcr.io/acme/shell-mcp:1")
    findings = _scan(tmp_path, spec)
    assert len(findings) == 3
    assert {f.location.line for f in findings} == {3}
