"""PSAST003: over-privileged MCP server.

Whatever an MCP server can do, the model can be talked into doing: one prompt injection in a web
page or an issue and the agent uses every permission the server has. The rule flags servers set
up with far more access than a task usually needs:

- filesystem access to `/`, a drive root, `~`/`$HOME` or a whole home directory;
- a container that mounts any of those, or the Docker socket (root on the host), or that runs
  `--privileged`, with `--cap-add ALL/SYS_ADMIN` or `--pid host`;
- a server whose package name says it runs shell commands (`shell`, `terminal`, `commands`...);
- an admin-level credential in `env` (`*_ADMIN_TOKEN`, `SERVICE_ROLE_KEY`, `ROOT_PASSWORD`...) or
  a database URL that logs in as a superuser (`postgres`, `root`, `sa`...).

Only what is written in the config is checked: the scopes of a token loaded from a variable are
not known statically.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import ClassVar

from promptsast.models import FileKind, Finding, RuleMeta, ScanTarget, Severity
from promptsast.readers import mcp_config
from promptsast.readers.mcp_config import McpServer
from promptsast.readers.mcp_launch import (
    DOCKER_VALUE_FLAGS,
    Ecosystem,
    Launch,
    flag_values,
    parse_launch,
)
from promptsast.rules.base import Rule

_FILESYSTEM = re.compile(r"filesystem|(?:^|[-_/])fs(?:[-_/@]|$)", re.IGNORECASE)
_SHELL_WORDS = frozenset(
    {"shell", "terminal", "bash", "zsh", "powershell", "pwsh", "cmd", "exec", "commands", "ssh"}
)
_SHELL_PACKAGES = frozenset({"desktop-commander", "run-command", "command-runner"})
_BROAD_PATHS = frozenset(
    {
        "/",
        "~",
        "$home",
        "${home}",
        "${env:home}",
        "${userhome}",
        "%userprofile%",
        "${env:userprofile}",
        "/home",
        "/users",
        "/root",
        "/etc",
        "/var",
        "/usr",
    }
)
_HOME_DIR = re.compile(r"(?:/home|/users|[a-z]:/users)/[^/]+|[a-z]:(?:/users)?")
_PRIVILEGED_CAPS = frozenset({"ALL", "SYS_ADMIN"})
_ADMIN_ENV = re.compile(r"(?:^|_)(?:ADMIN|ROOT|SUPERUSER|SERVICE_ROLE|MASTER)(?:_|$)", re.I)
_SECRET_ENV = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PWD|CREDENTIAL", re.I)
_DB_URL = re.compile(
    r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|mssql|sqlserver|redshift)"
    r"://(?P<user>[^:@/\s]+)(?::[^@\s]*)?@"
)
_DB_SUPERUSERS = frozenset({"postgres", "root", "sa", "admin", "administrator", "superuser"})


class OverPrivilegedMcpServer(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="PSAST003",
        name="overprivileged-mcp-server",
        short_description="Over-privileged MCP server",
        severity=Severity.HIGH,
        owasp=("LLM06",),
        remediation=(
            "Give the server only what its task needs: the project directories instead of `/` "
            "or the home folder, no host sockets or privileged containers, a read-only or "
            "narrowly scoped token instead of an admin key, and an allowlist or a sandbox for "
            "anything that runs commands. Keep human confirmation on for destructive tools."
        ),
        owasp_uri="https://genai.owasp.org/llmrisk/llm062025-excessive-agency/",
    )
    targets: ClassVar[frozenset[FileKind]] = frozenset({FileKind.MCP_CONFIG})

    def check(self, target: ScanTarget) -> Iterator[Finding]:
        config = mcp_config.parse(target)
        if config is None:
            return
        for server in config.servers:
            for problem in find_problems(server):
                yield self.finding(
                    target,
                    server.line,
                    f'MCP server "{server.name}" {problem}.',
                    snippet=server.command_line or None,
                )


def find_problems(server: McpServer) -> list[str]:
    """Return one short description per excessive permission found in `server`."""
    problems: list[str] = []
    if server.command is not None:
        launch = parse_launch(server.command, server.args)
        problems += _filesystem_problems(launch)
        problems += _container_problems(launch)
        problems += _shell_problems(launch)
    problems += _credential_problems(server)
    return list(dict.fromkeys(problems))  # dedupe, keep order


def is_broad_path(path: str) -> bool:
    """`/`, `C:\\`, `~`, `$HOME`, `/home/alice`, `C:\\Users\\alice`... but not `/home/alice/app`."""
    norm = path.strip().strip("\"'").replace("\\", "/").lower()
    if norm != "/":
        norm = norm.rstrip("/")
    return norm in _BROAD_PATHS or bool(_HOME_DIR.fullmatch(norm))


def _filesystem_problems(launch: Launch) -> list[str]:
    names = (*launch.packages, launch.runner) if launch.packages else (launch.runner,)
    if launch.ecosystem is Ecosystem.DIRECT:
        names = (*names, *launch.server_args)  # e.g. node .../server-filesystem/dist/index.js
    if not any(_FILESYSTEM.search(n) for n in names):
        return []
    found = []
    for arg in launch.server_args:
        value = arg.partition("=")[2] if arg.startswith("-") else arg
        if value and is_broad_path(value):
            found.append(f"can read and write every file under '{value}'")
    return found


def _container_problems(launch: Launch) -> list[str]:
    if launch.ecosystem is not Ecosystem.CONTAINER:
        return []
    found = []
    for flag, value in flag_values(launch.runner_args, DOCKER_VALUE_FLAGS):
        if flag == "--privileged" and value in (None, "true"):
            found.append("runs a --privileged container, which has full access to the host")
        elif flag == "--cap-add" and value and value.upper() in _PRIVILEGED_CAPS:
            found.append(f"adds the {value.upper()} capability to its container")
        elif flag == "--pid" and value == "host":
            found.append("shares the host's process namespace (--pid host)")
        elif flag in {"-v", "--volume", "--mount"} and value:
            source = _mount_source(value) if flag == "--mount" else _volume_source(value)
            if source.endswith("docker.sock"):
                found.append("mounts the Docker socket, which gives root access to the host")
            elif is_broad_path(source):
                found.append(f"mounts '{source}' from the host into its container")
    return found


def _volume_source(value: str) -> str:
    """Host side of `-v SRC:DST[:opts]`, keeping Windows drive letters (`C:\\x:/y`)."""
    if re.match(r"^[A-Za-z]:[\\/]", value):
        return value[:2] + value[2:].split(":", 1)[0]
    return value.split(":", 1)[0]


def _mount_source(value: str) -> str:
    for part in value.split(","):
        key, _, val = part.partition("=")
        if key.strip() in {"source", "src"}:
            return val.strip()
    return ""


def _shell_problems(launch: Launch) -> list[str]:
    if launch.ecosystem is Ecosystem.DIRECT:
        return []
    found = []
    for spec in launch.packages:
        name = _package_name(spec, launch.ecosystem)
        words = set(re.split(r"[-_/.@]", name))
        if words & _SHELL_WORDS or any(p in name for p in _SHELL_PACKAGES):
            found.append(f"('{spec}') lets the model run shell commands")
    return found


def _package_name(spec: str, ecosystem: Ecosystem) -> str:
    """Spec without its version or tag, lowercased."""
    spec = spec.lower()
    if ecosystem is Ecosystem.NPM:
        end = spec.find("@", 1)
        return spec if end == -1 else spec[:end]
    if ecosystem is Ecosystem.PYTHON:
        return re.split(r"[\[=<>~!@ ]", spec, maxsplit=1)[0]
    head, _, last = spec.split("@", 1)[0].rpartition("/")
    return f"{head}/{last.split(':', 1)[0]}" if head else last.split(":", 1)[0]


def _credential_problems(server: McpServer) -> list[str]:
    found = []
    for name in server.env:
        if _ADMIN_ENV.search(name) and _SECRET_ENV.search(name):
            found.append(f"receives an admin-level credential ({name})")
    for value in (*server.env.values(), *server.args):
        match = _DB_URL.search(value)
        if match and match["user"].lower() in _DB_SUPERUSERS:
            found.append(f"connects to the database as superuser '{match['user']}'")
    return found
