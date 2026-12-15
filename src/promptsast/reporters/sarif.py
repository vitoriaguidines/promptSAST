"""SARIF 2.1.0 output, shaped for GitHub code scanning.

GitHub reads a few optional SARIF fields to show alerts well, so this reporter always fills them:

- every rule goes in `tool.driver.rules`, even rules with no finding, so the Security tab can
  describe them and close alerts that were fixed;
- `properties.security-severity` sets the severity GitHub shows (high 7.0-8.9, medium 4.0-6.9,
  low 0.1-3.9); `level` alone only says error/warning/note;
- `help` carries the fix and the OWASP reference, shown on the alert page;
- `partialFingerprints` lets GitHub keep tracking an alert when unrelated lines move.

Paths in findings are relative to the scanned folder. GitHub needs them relative to the
repository root, which in a workflow is the working directory, so they are prefixed with the
scanned folder's path relative to the working directory.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from promptsast import __version__
from promptsast.models import Finding, RuleMeta, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/vitoriaguidines/promptSAST"
FINGERPRINT_KEY = "promptsast/v1"

_SECURITY_SEVERITY = {Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0"}

SarifLog = dict[str, Any]


def to_sarif(
    findings: Sequence[Finding],
    rules: Sequence[RuleMeta],
    *,
    root: Path,
    cwd: Path | None = None,
) -> SarifLog:
    """Build a SARIF log. `root` is the path that was scanned (file or folder)."""
    srcroot = (cwd or Path.cwd()).resolve()
    prefix = _uri_prefix(root, srcroot)
    index = {meta.id: i for i, meta in enumerate(rules)}
    seen: Counter[str] = Counter()

    results = []
    for f in findings:
        uri = prefix + f.location.path
        results.append(_result(f, uri, index.get(f.rule_id), seen))

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PromptSAST",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [_rule(meta) for meta in rules],
                    }
                },
                "originalUriBaseIds": {"%SRCROOT%": {"uri": srcroot.as_uri() + "/"}},
                "invocations": [{"executionSuccessful": True}],
                "results": results,
            }
        ],
    }


def write(path: Path, log: SarifLog) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(log, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _uri_prefix(root: Path, srcroot: Path) -> str:
    """POSIX path of the folder findings are relative to, as seen from `srcroot`."""
    base = root.resolve()
    if base.is_file():
        base = base.parent
    try:
        rel = base.relative_to(srcroot).as_posix()
    except ValueError:
        # Scanned folder is outside the working directory: fall back to an absolute URI.
        return base.as_uri() + "/"
    return "" if rel == "." else rel + "/"


def _rule(meta: RuleMeta) -> dict[str, Any]:
    owasp = ", ".join(meta.owasp)
    return {
        "id": meta.id,
        "name": meta.name,
        "shortDescription": {"text": meta.short_description},
        "fullDescription": {"text": f"{meta.short_description} (OWASP {owasp})."},
        "help": {
            "text": f"{meta.remediation}\n\nOWASP Top 10 for LLM Applications: {owasp}.",
            "markdown": (
                f"**{meta.short_description}**\n\n{meta.remediation}\n\n"
                f"OWASP Top 10 for LLM Applications: [{owasp}]({meta.owasp_uri}).\n\n"
                f"[Full rule documentation]({meta.docs_uri})"
            ),
        },
        "helpUri": meta.docs_uri,
        "defaultConfiguration": {"level": meta.severity.sarif_level},
        "properties": {
            "tags": ["security", "llm", *(f"owasp-{o.lower()}" for o in meta.owasp)],
            "security-severity": _SECURITY_SEVERITY[meta.severity],
        },
    }


def _result(f: Finding, uri: str, rule_index: int | None, seen: Counter[str]) -> dict[str, Any]:
    artifact: dict[str, Any] = {"uri": uri}
    if "://" not in uri:  # a base id only applies to relative URIs
        artifact["uriBaseId"] = "%SRCROOT%"
    region: dict[str, Any] = {"startLine": f.location.line, "startColumn": f.location.column}
    if f.snippet:
        region["snippet"] = {"text": f.snippet}
    result: dict[str, Any] = {
        "ruleId": f.rule_id,
        "level": f.severity.sarif_level,
        "message": {"text": f.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": artifact,
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {FINGERPRINT_KEY: _fingerprint(f, uri, seen)},
        "properties": {"security-severity": _SECURITY_SEVERITY[f.severity]},
    }
    if rule_index is not None:
        result["ruleIndex"] = rule_index
    return result


def _fingerprint(f: Finding, uri: str, seen: Counter[str]) -> str:
    """Stable id for an alert: rule, file and code text, not the line number.

    The same code flagged twice in one file gets an occurrence number so both stay distinct.
    """
    code = " ".join((f.snippet or f.message).split())
    base = hashlib.sha256(f"{f.rule_id}\0{uri}\0{code}".encode()).hexdigest()
    seen[base] += 1
    return f"{base[:32]}:{seen[base]}"
