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
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import ClassVar

from promptsast.models import FileKind, Finding, RuleMeta, ScanTarget, Severity
from promptsast.readers import mcp_config
from promptsast.readers.mcp_launch import Ecosystem, parse_launch
from promptsast.rules.base import Rule

_EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$")
_COMMIT = re.compile(r"[#@][0-9a-fA-F]{7,40}$")
_PY_EXACT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]*(?:\[[^\]]*\])?\s*===?\s*[A-Za-z0-9.!+\-_]+$")
_PY_AT_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]*(?:\[[^\]]*\])?@(?P<version>[^@]+)$")
_PY_VERSION = re.compile(r"v?[0-9][0-9A-Za-z.!+\-]*")
_DRIVE_PATH = re.compile(r"^[A-Za-z]:[\\/]")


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
        owasp_uri="https://genai.owasp.org/llmrisk/llm032025-supply-chain/",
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
                    f"MCP server \"{server.name}\" runs '{hit.package}' through {hit.runner} "
                    "without a pinned version: each start may fetch different code. "
                    "Pin an exact version.",
                    snippet=server.command_line,
                )


def find_unpinned(command: str, args: Sequence[str]) -> list[Unpinned]:
    """Return the unpinned packages/images a server command would fetch."""
    launch = parse_launch(command, args)
    pinned = _PINNED.get(launch.ecosystem)
    if pinned is None:
        return []
    return [Unpinned(launch.runner, p) for p in launch.packages if not pinned(p)]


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


_PINNED = {
    Ecosystem.NPM: _npm_pinned,
    Ecosystem.PYTHON: _python_pinned,
    Ecosystem.CONTAINER: _image_pinned,
}
