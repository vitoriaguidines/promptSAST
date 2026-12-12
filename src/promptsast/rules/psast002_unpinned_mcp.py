"""PSAST002: MCP server launched without a pinned version.

MCP clients start stdio servers through package runners (`npx`, `uvx`, `docker run`...). Without
an exact version, every start can pull new code from the registry: one compromised or broken
release and the agent runs it with all the access the server has.

Pinned:
- npm runners (`npx`, `pnpm dlx`, `yarn dlx`, `bunx`, `npm exec`): `pkg@1.2.3`;
- Python runners (`uvx`, `uv tool run`, `pipx run`): `pkg==1.2.3` or `pkg@1.2.3`;
- containers (`docker run`, `podman run`): a tag other than `latest`, or an `@sha256:` digest;
- git sources: a commit hash (`#abc1234` / `@abc1234`).

Local paths, URLs of remote (HTTP/SSE) servers and commands that aren't runners are skipped.
`cmd /c npx ...` (the usual Windows form) is unwrapped first.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import ClassVar

from promptsast.models import FileKind, Finding, RuleMeta, ScanTarget, Severity
from promptsast.readers import mcp_config
from promptsast.rules.base import Rule

_EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$")
_COMMIT = re.compile(r"[#@][0-9a-fA-F]{7,40}$")
_PY_EXACT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]*(?:\[[^\]]*\])?\s*===?\s*[A-Za-z0-9.!+\-_]+$")
_PY_AT_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]*(?:\[[^\]]*\])?@(?P<version>[^@]+)$")
_PY_VERSION = re.compile(r"v?[0-9][0-9A-Za-z.!+\-]*")
_DRIVE_PATH = re.compile(r"^[A-Za-z]:[\\/]")

_NPM_VALUE_FLAGS = frozenset({"-c", "--call", "--registry", "--cache", "--userconfig", "-w"})
_NPM_PACKAGE_FLAGS = frozenset({"-p", "--package"})
_UV_VALUE_FLAGS = frozenset(
    {
        "--with",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--index",
        "--default-index",
        "--index-url",
        "--extra-index-url",
        "-i",
        "--constraints",
        "-c",
        "--overrides",
        "--env-file",
        "--directory",
        "--project",
        "--python-preference",
    }
)
_UV_PACKAGE_FLAGS = frozenset({"--from", "--spec"})
_DOCKER_VALUE_FLAGS = frozenset(
    {
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "--mount",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--net",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "--entrypoint",
        "-l",
        "--label",
        "--add-host",
        "--cap-add",
        "--cap-drop",
        "--device",
        "--platform",
        "--pull",
        "-m",
        "--memory",
        "--cpus",
        "-h",
        "--hostname",
        "--dns",
        "--security-opt",
        "--tmpfs",
        "--ulimit",
        "--restart",
        "--log-driver",
        "--log-opt",
        "--ipc",
        "--pid",
        "--runtime",
        "--shm-size",
        "--expose",
        "--gpus",
        "--group-add",
        "--cidfile",
    }
)


@dataclass(frozen=True, slots=True)
class Unpinned:
    runner: str  # e.g. "npx", "uvx", "docker run"
    package: str  # the spec as written, e.g. "@scope/server@latest"


class UnpinnedMcpServer(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="PSAST002",
        name="unpinned-mcp-server",
        short_description="MCP server without a pinned version",
        severity=Severity.MEDIUM,
        owasp=("LLM03",),
        remediation=(
            "Pin the exact version the server runs: `npx -y pkg@1.2.3`, `uvx pkg==1.2.3`, or a "
            "container image by digest (`image@sha256:...`). Upgrade on purpose, after reviewing "
            "the release, instead of picking up whatever the registry serves at start-up."
        ),
        help_uri="https://genai.owasp.org/llmrisk/llm032025-supply-chain/",
    )
    targets: ClassVar[frozenset[FileKind]] = frozenset({FileKind.MCP_CONFIG})

    def check(self, target: ScanTarget) -> Iterator[Finding]:
        config = mcp_config.parse(target)
        if config is None:
            return
        for server in config.servers:
            if server.command is None:
                continue
            for hit in find_unpinned(server.command, server.args):
                yield self.finding(
                    target,
                    server.line,
                    f'MCP server "{server.name}" runs {hit.package!r} through {hit.runner} '
                    "without a pinned version: each start may fetch different code. "
                    "Pin an exact version.",
                    snippet=server.command_line,
                )


def find_unpinned(command: str, args: Sequence[str]) -> list[Unpinned]:
    """Return the unpinned packages/images a server command would fetch."""
    name = _program(command)
    rest = list(args)

    # Windows: `cmd /c npx -y pkg` -> `npx -y pkg`.
    if name == "cmd" and rest and rest[0].lower() in {"/c", "/k"} and len(rest) > 1:
        return find_unpinned(rest[1], rest[2:])

    if name in {"npx", "bunx", "pnpx"}:
        return _check_npm(name, rest)
    if name in {"pnpm", "yarn"} and rest[:1] == ["dlx"]:
        return _check_npm(f"{name} dlx", rest[1:])
    if name == "npm" and rest[:1] in (["exec"], ["x"]):
        return _check_npm("npm exec", rest[1:])
    if name == "uvx":
        return _check_python("uvx", rest)
    if name == "uv" and rest[:2] == ["tool", "run"]:
        return _check_python("uv tool run", rest[2:])
    if name == "pipx" and rest[:1] == ["run"]:
        return _check_python("pipx run", rest[1:])
    if name in {"docker", "podman"}:
        if rest[:1] == ["run"]:
            return _check_image(f"{name} run", rest[1:])
        if rest[:2] == ["container", "run"]:
            return _check_image(f"{name} run", rest[2:])
    return []


def _program(command: str) -> str:
    """`C:\\nodejs\\npx.cmd` -> `npx`; `/usr/bin/docker` -> `docker`."""
    base = PureWindowsPath(command).name.lower()  # also splits on "/"
    for ext in (".cmd", ".exe", ".bat", ".ps1"):
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def _split(
    args: Sequence[str], value_flags: frozenset[str], package_flags: frozenset[str]
) -> tuple[list[str], str | None]:
    """Return (packages given by package flags, first positional argument)."""
    packages: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return packages, args[i + 1] if i + 1 < len(args) else None
        if arg.startswith("-"):
            flag, eq, value = arg.partition("=")
            if flag in package_flags:
                if eq:
                    packages.append(value)
                elif i + 1 < len(args):
                    packages.append(args[i + 1])
                    i += 1
            elif flag in value_flags and not eq:
                i += 1
            i += 1
            continue
        return packages, arg
    return packages, None


def _check_npm(runner: str, args: Sequence[str]) -> list[Unpinned]:
    packages, positional = _split(args, _NPM_VALUE_FLAGS, _NPM_PACKAGE_FLAGS)
    # With --package, the positional is the binary to run, not a package.
    specs = packages or ([positional] if positional else [])
    return [Unpinned(runner, s) for s in specs if not _npm_pinned(s)]


def _npm_pinned(spec: str) -> bool:
    if _is_local(spec):
        return True
    if spec.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:")) or (
        "/" in spec and not spec.startswith("@")
    ):
        return bool(_COMMIT.search(spec))
    name_end = spec.find("@", 1)  # skip the "@" of a scope
    if name_end == -1:
        return False
    return bool(_EXACT_SEMVER.match(spec[name_end + 1 :]))


def _check_python(runner: str, args: Sequence[str]) -> list[Unpinned]:
    packages, positional = _split(args, _UV_VALUE_FLAGS, _UV_PACKAGE_FLAGS)
    specs = packages or ([positional] if positional else [])
    return [Unpinned(runner, s) for s in specs if not _python_pinned(s)]


def _python_pinned(spec: str) -> bool:
    if _is_local(spec):
        return True
    if spec.startswith("git+"):
        return bool(_COMMIT.search(spec))
    if _PY_EXACT.match(spec):
        return "*" not in spec
    # uvx also accepts `pkg@1.2.3` (and `pkg@latest`, which is not a pin).
    match = _PY_AT_VERSION.match(spec)
    return match is not None and bool(_PY_VERSION.fullmatch(match["version"]))


def _check_image(runner: str, args: Sequence[str]) -> list[Unpinned]:
    _, image = _split(args, _DOCKER_VALUE_FLAGS, frozenset())
    if image is None or _image_pinned(image):
        return []
    return [Unpinned(runner, image)]


def _image_pinned(image: str) -> bool:
    if "@sha256:" in image:
        return True
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return False
    return last.rsplit(":", 1)[1] != "latest"


def _is_local(spec: str) -> bool:
    """Paths and tarball URLs: nothing is resolved from a registry by name."""
    if spec.startswith(("git+", "git:")):
        return False
    return (
        spec.startswith((".", "/", "~", "\\", "file:"))
        or "://" in spec
        or bool(_DRIVE_PATH.match(spec))
    )
