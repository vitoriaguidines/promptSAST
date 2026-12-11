"""Registry of all built-in rules."""

from __future__ import annotations

from promptsast.rules.base import Rule
from promptsast.rules.psast001_secrets import SecretInPrompt

# Each new rule is imported above and added here.
ALL_RULES: tuple[type[Rule], ...] = (SecretInPrompt,)


def default_rules() -> list[Rule]:
    return [rule_cls() for rule_cls in ALL_RULES]


__all__ = ["ALL_RULES", "Rule", "default_rules"]
