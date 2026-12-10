"""Run rules over discovered files."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from promptsast.discovery import discover
from promptsast.models import Finding
from promptsast.rules import Rule, default_rules


def scan(root: Path, rules: Iterable[Rule] | None = None) -> list[Finding]:
    """Scan `root` and return findings sorted by file, line and rule."""
    active = list(default_rules() if rules is None else rules)
    findings: list[Finding] = []
    for target in discover(root):
        for rule in active:
            if target.kind in rule.targets:
                findings.extend(rule.check(target))
    findings.sort(key=lambda f: (f.location.path, f.location.line, f.location.column, f.rule_id))
    return findings
