"""Tests for discovery, scanner, terminal reporter and CLI (no real rules needed)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import ClassVar

import pytest
from rich.console import Console
from typer.testing import CliRunner

from promptsast import cli
from promptsast.discovery import discover
from promptsast.models import FileKind, Finding, RuleMeta, ScanTarget, Severity
from promptsast.reporters import terminal
from promptsast.rules import Rule
from promptsast.scanner import scan


class FlagEvalRule(Rule):
    """Toy rule used only in tests: flags every line containing 'eval('."""

    meta: ClassVar[RuleMeta] = RuleMeta(
        id="TEST001",
        name="toy-eval",
        short_description="Toy rule",
        severity=Severity.HIGH,
        owasp=("LLM05",),
        remediation="Don't.",
    )
    targets: ClassVar[frozenset[FileKind]] = frozenset({FileKind.PYTHON})

    def check(self, target: ScanTarget) -> Iterator[Finding]:
        for n, line in enumerate(target.text.splitlines(), start=1):
            if "eval(" in line:
                yield self.finding(target, n, "eval call", snippet=line)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text("x = 1\ny = eval(x)\n", encoding="utf-8")
    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")
    (tmp_path / "notes.md").write_text("eval(", encoding="utf-8")
    venv = tmp_path / ".venv" / "lib"
    venv.mkdir(parents=True)
    (venv / "dep.py").write_text("eval(1)", encoding="utf-8")
    return tmp_path


def test_discover_classifies_and_skips(project: Path) -> None:
    found = {t.relpath: t.kind for t in discover(project)}
    assert found == {".mcp.json": FileKind.MCP_CONFIG, "app.py": FileKind.PYTHON}


def test_discover_single_file(project: Path) -> None:
    [target] = discover(project / "app.py")
    assert target.relpath == "app.py"


def test_scan_runs_rules_only_on_their_targets(project: Path) -> None:
    findings = scan(project, rules=[FlagEvalRule()])
    assert len(findings) == 1
    f = findings[0]
    assert (f.rule_id, f.location.path, f.location.line) == ("TEST001", "app.py", 2)


def test_terminal_reporter(project: Path) -> None:
    console = Console(record=True, width=200)
    terminal.render(scan(project, rules=[FlagEvalRule()]), console)
    out = console.export_text()
    assert "HIGH" in out and "TEST001" in out and "app.py:2:1" in out
    assert "1 finding(s): 1 high" in out


def test_terminal_reporter_empty() -> None:
    console = Console(record=True)
    terminal.render([], console)
    assert "No findings." in console.export_text()


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [
        (cli.FailOn.HIGH, True),
        (cli.FailOn.LOW, True),
        (cli.FailOn.NEVER, False),
    ],
)
def test_should_fail(project: Path, fail_on: cli.FailOn, expected: bool) -> None:
    findings = scan(project, rules=[FlagEvalRule()])
    assert cli.should_fail(findings, fail_on) is expected


def test_should_fail_below_threshold() -> None:
    medium = Finding.model_validate(
        {
            "rule_id": "X",
            "severity": "medium",
            "message": "m",
            "location": {"path": "a.py", "line": 1},
        }
    )
    assert cli.should_fail([medium], cli.FailOn.HIGH) is False
    assert cli.should_fail([medium], cli.FailOn.MEDIUM) is True


def test_cli_scan_clean_project(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("print('hi')\n", encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["scan", str(tmp_path)])
    assert result.exit_code == 0
    assert "No findings." in result.output


def test_cli_version() -> None:
    result = CliRunner().invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert result.output.startswith("promptsast ")
