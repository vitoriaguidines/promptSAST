"""Core data types shared by readers, rules and reporters."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict


class Severity(StrEnum):
    """How bad a finding is. Ordered: LOW < MEDIUM < HIGH."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @property
    def sarif_level(self) -> str:
        """SARIF `level` value used by GitHub code scanning."""
        return _SARIF_LEVEL[self]


# Rule documentation; each rule has a section whose anchor is `<id>-<name>`.
RULES_DOCS_URL = "https://github.com/vitoriaguidines/promptSAST/blob/main/docs/rules.md"

_SEVERITY_RANK = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3}
_SARIF_LEVEL = {Severity.LOW: "note", Severity.MEDIUM: "warning", Severity.HIGH: "error"}


class FileKind(StrEnum):
    """Kinds of files PromptSAST knows how to analyse."""

    PYTHON = "python"
    MCP_CONFIG = "mcp_config"


@dataclass(frozen=True, slots=True)
class RuleMeta:
    """Static description of a rule. This is what shows up in GitHub's alert."""

    id: str
    name: str
    short_description: str
    severity: Severity
    owasp: tuple[str, ...]
    remediation: str
    owasp_uri: str = "https://genai.owasp.org/llm-top-10/"

    @property
    def docs_uri(self) -> str:
        """Link to this rule's section in docs/rules.md (GitHub heading anchor)."""
        return f"{RULES_DOCS_URL}#{self.id.lower()}-{self.name}"


@dataclass(frozen=True, slots=True)
class ScanTarget:
    """A file to scan, already read from disk."""

    path: Path  # absolute path on disk
    relpath: str  # POSIX path relative to the scan root, used in reports
    kind: FileKind
    text: str


class Location(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str  # POSIX path relative to the scan root
    line: int  # 1-based
    column: int = 1  # 1-based


class Finding(BaseModel):
    """One problem found by one rule at one place."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    severity: Severity
    message: str
    location: Location
    snippet: str | None = None
