"""Command-line interface: `promptsast scan <path>`."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from promptsast import __version__
from promptsast.models import Finding, Severity
from promptsast.reporters import sarif, terminal
from promptsast.rules import ALL_RULES
from promptsast.scanner import scan

app = typer.Typer(
    help="SAST for LLM apps: prompts, MCP configs and model output handling.",
    no_args_is_help=True,
    add_completion=False,
)


class FailOn(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    NEVER = "never"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"promptsast {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """PromptSAST command-line tool."""


@app.command("scan")
def scan_cmd(
    path: Annotated[
        Path,
        typer.Argument(exists=True, help="File or directory to scan."),
    ] = Path("."),
    fail_on: Annotated[
        FailOn,
        typer.Option(help="Exit with code 1 if any finding has at least this severity."),
    ] = FailOn.HIGH,
    sarif_path: Annotated[
        Path | None,
        typer.Option(
            "--sarif",
            dir_okay=False,
            help="Also write findings as SARIF 2.1.0 to this file (for GitHub code scanning).",
        ),
    ] = None,
) -> None:
    """Scan a project and print findings."""
    findings = scan(path)
    terminal.render(findings, Console())
    if sarif_path is not None:
        log = sarif.to_sarif(findings, [rule.meta for rule in ALL_RULES], root=path)
        sarif.write(sarif_path, log)
    if should_fail(findings, fail_on):
        raise typer.Exit(code=1)


def should_fail(findings: list[Finding], fail_on: FailOn) -> bool:
    if fail_on is FailOn.NEVER:
        return False
    threshold = Severity(fail_on.value).rank
    return any(f.severity.rank >= threshold for f in findings)
