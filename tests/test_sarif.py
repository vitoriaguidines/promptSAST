"""SARIF reporter: valid against the official 2.1.0 schema and shaped for GitHub."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner

from promptsast import cli
from promptsast.models import Finding, Location, Severity
from promptsast.reporters import sarif
from promptsast.rules import ALL_RULES

SCHEMA = json.loads(
    (Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)
RULES = [rule.meta for rule in ALL_RULES]

VULNERABLE_APP = (
    "def run(client, q):\n"
    "    code = client.messages.create(model='m', messages=[q]).content[0].text\n"
    "    eval(code)\n"
)


def _finding(
    rule_id: str = "PSAST004",
    path: str = "app.py",
    line: int = 3,
    snippet: str | None = "    eval(code)",
    severity: Severity = Severity.HIGH,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message="m",
        location=Location(path=path, line=line, column=5),
        snippet=snippet,
    )


def _validate(log: dict[str, Any]) -> None:
    jsonschema.Draft4Validator(SCHEMA).validate(log)


def test_empty_log_is_valid_and_lists_every_rule(tmp_path: Path) -> None:
    log = sarif.to_sarif([], RULES, root=tmp_path, cwd=tmp_path)
    _validate(log)
    run = log["runs"][0]
    assert run["results"] == []
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [
        "PSAST001",
        "PSAST002",
        "PSAST003",
        "PSAST004",
        "PSAST005",
    ]


def test_rule_metadata_for_github(tmp_path: Path) -> None:
    log = sarif.to_sarif([], RULES, root=tmp_path, cwd=tmp_path)
    rules = {r["id"]: r for r in log["runs"][0]["tool"]["driver"]["rules"]}
    high, medium = rules["PSAST004"], rules["PSAST005"]
    assert high["defaultConfiguration"]["level"] == "error"
    assert high["properties"]["security-severity"] == "8.0"
    assert medium["defaultConfiguration"]["level"] == "warning"
    assert medium["properties"]["security-severity"] == "5.5"
    assert "owasp-llm05" in high["properties"]["tags"]
    assert high["helpUri"].endswith("/docs/rules.md#psast004-unsafe-model-output")
    assert "Treat model output as untrusted input" in high["help"]["markdown"]
    assert (
        "(https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/)"
        in (high["help"]["markdown"])
    )


def _github_anchor(heading: str) -> str:
    """How GitHub turns a Markdown heading into a link anchor."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def test_every_rule_has_a_docs_section() -> None:
    docs = (Path(__file__).parents[1] / "docs" / "rules.md").read_text(encoding="utf-8")
    anchors = {_github_anchor(h) for h in re.findall(r"^## (.+)$", docs, re.MULTILINE)}
    for meta in RULES:
        assert meta.docs_uri.rsplit("#", 1)[1] in anchors, meta.id


def test_result_fields(tmp_path: Path) -> None:
    log = sarif.to_sarif([_finding()], RULES, root=tmp_path, cwd=tmp_path)
    _validate(log)
    [result] = log["runs"][0]["results"]
    assert result["ruleId"] == "PSAST004"
    assert result["ruleIndex"] == 3
    assert result["level"] == "error"
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"] == {"uri": "app.py", "uriBaseId": "%SRCROOT%"}
    assert loc["region"] == {
        "startLine": 3,
        "startColumn": 5,
        "snippet": {"text": "    eval(code)"},
    }
    assert sarif.FINGERPRINT_KEY in result["partialFingerprints"]


def test_paths_are_relative_to_working_directory(tmp_path: Path) -> None:
    sub = tmp_path / "src" / "agent"
    sub.mkdir(parents=True)
    log = sarif.to_sarif([_finding()], RULES, root=sub, cwd=tmp_path)
    uri = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert uri["uri"] == "src/agent/app.py"


def test_single_file_scan_uses_its_folder(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    file = tmp_path / "pkg" / "app.py"
    file.write_text("", encoding="utf-8")
    log = sarif.to_sarif([_finding()], RULES, root=file, cwd=tmp_path)
    uri = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert uri["uri"] == "pkg/app.py"


def test_root_outside_working_directory_uses_absolute_uri(tmp_path: Path) -> None:
    (tmp_path / "repo").mkdir()
    (tmp_path / "elsewhere").mkdir()
    log = sarif.to_sarif([_finding()], RULES, root=tmp_path / "elsewhere", cwd=tmp_path / "repo")
    _validate(log)
    artifact = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
    assert artifact["uri"].startswith("file://")
    assert artifact["uri"].endswith("/elsewhere/app.py")
    assert "uriBaseId" not in artifact


def _fingerprints(findings: list[Finding], tmp_path: Path) -> list[str]:
    log = sarif.to_sarif(findings, RULES, root=tmp_path, cwd=tmp_path)
    return [r["partialFingerprints"][sarif.FINGERPRINT_KEY] for r in log["runs"][0]["results"]]


def test_fingerprint_ignores_line_moves(tmp_path: Path) -> None:
    [before] = _fingerprints([_finding(line=3)], tmp_path)
    [after] = _fingerprints([_finding(line=40, snippet="  eval(code)  ")], tmp_path)
    assert before == after


@pytest.mark.parametrize(
    "other",
    [
        _finding(rule_id="PSAST001"),
        _finding(path="other.py"),
        _finding(snippet="    exec(code)"),
    ],
    ids=["rule", "file", "code"],
)
def test_fingerprint_changes_with_rule_file_or_code(tmp_path: Path, other: Finding) -> None:
    [a] = _fingerprints([_finding()], tmp_path)
    [b] = _fingerprints([other], tmp_path)
    assert a != b


def test_identical_code_twice_gets_distinct_fingerprints(tmp_path: Path) -> None:
    a, b = _fingerprints([_finding(line=3), _finding(line=9)], tmp_path)
    assert a != b


def test_cli_writes_sarif(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text(VULNERABLE_APP, encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    out = tmp_path / "reports" / "promptsast.sarif"
    result = CliRunner().invoke(cli.app, ["scan", "project", "--sarif", str(out)])

    assert result.exit_code == 1  # a high finding still fails the run
    log = json.loads(out.read_text(encoding="utf-8"))
    _validate(log)
    [res] = log["runs"][0]["results"]
    assert res["ruleId"] == "PSAST004"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "project/app.py"


def test_cli_writes_empty_sarif_for_clean_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "ok.py").write_text("print('hi')\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli.app, ["scan", ".", "--sarif", "out.sarif"])
    assert result.exit_code == 0
    log = json.loads((tmp_path / "out.sarif").read_text(encoding="utf-8"))
    _validate(log)
    assert log["runs"][0]["results"] == []
