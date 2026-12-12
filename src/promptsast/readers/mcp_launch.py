"""Understand how an MCP stdio server is launched: which runner, which package, which args.

    npx -y @scope/server@1.0.0 /data        -> npm,       packages=("@scope/server@1.0.0",)
    uvx --from pkg==1.0 pkg-bin --flag      -> python,    packages=("pkg==1.0",)
    docker run -i --rm -v /a:/b image:1.0   -> container, packages=("image:1.0",)
    cmd /c npx -y pkg                       -> unwrapped to `npx -y pkg` first (Windows)

Anything else (`node index.js`, `python -m server`) is a direct launch: no package is fetched.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PureWindowsPath


class Ecosystem(StrEnum):
    NPM = "npm"
    PYTHON = "python"
    CONTAINER = "container"
    DIRECT = "direct"


@dataclass(frozen=True, slots=True)
class Launch:
    runner: str  # "npx", "uv tool run", "docker run", or the program itself for direct launches
    ecosystem: Ecosystem
    packages: tuple[str, ...]  # package specs or container images, as written
    runner_args: tuple[str, ...]  # flags given to the runner (docker's `-v`, `-e`...)
    server_args: tuple[str, ...]  # args passed on to the server itself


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
DOCKER_VALUE_FLAGS = frozenset(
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


def parse_launch(command: str, args: Sequence[str]) -> Launch:
    name = program_name(command)
    rest = list(args)

    if name == "cmd" and len(rest) > 1 and rest[0].lower() in {"/c", "/k"}:
        return parse_launch(rest[1], rest[2:])

    if name in {"npx", "bunx", "pnpx"}:
        return _package_launch(name, Ecosystem.NPM, rest)
    if name in {"pnpm", "yarn"} and rest[:1] == ["dlx"]:
        return _package_launch(f"{name} dlx", Ecosystem.NPM, rest[1:])
    if name == "npm" and rest[:1] in (["exec"], ["x"]):
        return _package_launch("npm exec", Ecosystem.NPM, rest[1:])
    if name == "uvx":
        return _package_launch("uvx", Ecosystem.PYTHON, rest)
    if name == "uv" and rest[:2] == ["tool", "run"]:
        return _package_launch("uv tool run", Ecosystem.PYTHON, rest[2:])
    if name == "pipx" and rest[:1] == ["run"]:
        return _package_launch("pipx run", Ecosystem.PYTHON, rest[1:])
    if name in {"docker", "podman"}:
        if rest[:1] == ["run"]:
            return _container_launch(f"{name} run", rest[1:])
        if rest[:2] == ["container", "run"]:
            return _container_launch(f"{name} run", rest[2:])
    return Launch(name, Ecosystem.DIRECT, (), (), tuple(rest))


def program_name(command: str) -> str:
    """`C:\\nodejs\\npx.cmd` -> `npx`; `/usr/bin/docker` -> `docker`."""
    base = PureWindowsPath(command).name.lower()  # also splits on "/"
    for ext in (".cmd", ".exe", ".bat", ".ps1"):
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def flag_values(args: Sequence[str], value_flags: frozenset[str]) -> list[tuple[str, str | None]]:
    """Pair runner flags with values: `-v a:b --rm` -> `[("-v", "a:b"), ("--rm", None)]`."""
    pairs: list[tuple[str, str | None]] = []
    i = 0
    while i < len(args):
        flag, eq, value = args[i].partition("=")
        if eq:
            pairs.append((flag, value))
        elif flag in value_flags and i + 1 < len(args):
            pairs.append((flag, args[i + 1]))
            i += 1
        else:
            pairs.append((flag, None))
        i += 1
    return pairs


def _split(
    args: Sequence[str], value_flags: frozenset[str], package_flags: frozenset[str]
) -> tuple[list[str], int]:
    """Return (packages given by package flags, index of the first positional argument)."""
    packages: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return packages, i + 1
        if not arg.startswith("-"):
            return packages, i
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
    return packages, len(args)


def _package_launch(runner: str, ecosystem: Ecosystem, args: Sequence[str]) -> Launch:
    value_flags, package_flags = (
        (_NPM_VALUE_FLAGS, _NPM_PACKAGE_FLAGS)
        if ecosystem is Ecosystem.NPM
        else (_UV_VALUE_FLAGS, _UV_PACKAGE_FLAGS)
    )
    packages, pos = _split(args, value_flags, package_flags)
    positional = args[pos] if pos < len(args) else None
    # With --package/--from, the positional is the binary to run, not a package.
    if not packages and positional is not None:
        packages = [positional]
    return Launch(
        runner=runner,
        ecosystem=ecosystem,
        packages=tuple(packages),
        runner_args=tuple(args[:pos]),
        server_args=tuple(args[pos + 1 :]),
    )


def _container_launch(runner: str, args: Sequence[str]) -> Launch:
    _, pos = _split(args, DOCKER_VALUE_FLAGS, frozenset())
    image = args[pos] if pos < len(args) else None
    return Launch(
        runner=runner,
        ecosystem=Ecosystem.CONTAINER,
        packages=(image,) if image else (),
        runner_args=tuple(args[:pos]),
        server_args=tuple(args[pos + 1 :]),
    )
