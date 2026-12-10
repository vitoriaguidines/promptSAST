"""Registry of all built-in rules."""

from __future__ import annotations

from promptsast.rules.base import Rule

# Each new rule is added here, e.g. `from promptsast.rules.psast001_secrets import ...`.
ALL_RULES: tuple[type[Rule], ...] = ()


def default_rules() -> list[Rule]:
    return [rule_cls() for rule_cls in ALL_RULES]


__all__ = ["ALL_RULES", "Rule", "default_rules"]
