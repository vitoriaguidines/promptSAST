"""Base class every rule implements."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from typing import ClassVar

from promptsast.models import FileKind, Finding, Location, RuleMeta, ScanTarget


class Rule(ABC):
    """A detection rule.

    Subclasses set `meta` and `targets`, and implement `check`, which yields
    zero or more findings for a single file.
    """

    meta: ClassVar[RuleMeta]
    targets: ClassVar[frozenset[FileKind]]

    @abstractmethod
    def check(self, target: ScanTarget) -> Iterator[Finding]: ...

    def finding(
        self,
        target: ScanTarget,
        line: int,
        message: str,
        *,
        column: int = 1,
        snippet: str | None = None,
    ) -> Finding:
        """Build a finding for this rule, so rules don't repeat boilerplate."""
        return Finding(
            rule_id=self.meta.id,
            severity=self.meta.severity,
            message=message,
            location=Location(path=target.relpath, line=line, column=column),
            snippet=snippet,
        )
