"""Registry of all built-in rules."""

from __future__ import annotations

from promptsast.rules.base import Rule
from promptsast.rules.psast001_secrets import SecretInPrompt
from promptsast.rules.psast002_unpinned_mcp import UnpinnedMcpServer
from promptsast.rules.psast003_overprivileged_mcp import OverPrivilegedMcpServer
from promptsast.rules.psast004_unsafe_output import UnsafeModelOutput
from promptsast.rules.psast005_input_in_system_prompt import UserInputInSystemPrompt

# Each new rule is imported above and added here.
ALL_RULES: tuple[type[Rule], ...] = (
    SecretInPrompt,
    UnpinnedMcpServer,
    OverPrivilegedMcpServer,
    UnsafeModelOutput,
    UserInputInSystemPrompt,
)


def default_rules() -> list[Rule]:
    return [rule_cls() for rule_cls in ALL_RULES]


__all__ = ["ALL_RULES", "Rule", "default_rules"]
