"""PSAST001: secret hardcoded inside a prompt or prompt template.

Anything placed in a prompt can come back out: the model can repeat it, it lands in provider
and observability logs, and prompt injection can ask for it directly.

The rule looks at string literals (including the literal parts of f-strings) in a *prompt
context*:

- assigned to a name such as `system_prompt`, `PROMPT`, `self.instructions`, `template`;
- passed as a keyword such as `system=`, `prompt=`, `instructions=`, `content=`, `messages=`;
- a `"content"` / `"system"` / `"prompt"` value in a dict (chat message format);
- an argument of a prompt class/factory (`PromptTemplate`, `SystemMessage`, `from_template`...);
- returned from a function whose name mentions prompt, system, instruction or template.

Out of scope for v0.1: a secret stored in a variable and interpolated later (`f"key: {KEY}"`).
That needs data flow; a plain hardcoded-secret scanner already catches the variable itself.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import ClassVar

from promptsast.models import FileKind, Finding, RuleMeta, ScanTarget, Severity
from promptsast.readers import python
from promptsast.rules.base import Rule

_PROMPT_NAME = re.compile(r"prompt|system|instruction|template|persona|preamble", re.IGNORECASE)
_PROMPT_KEYWORDS = frozenset(
    {"system", "prompt", "instructions", "content", "messages", "template", "preamble", "input"}
)
_PROMPT_DICT_KEYS = frozenset({"content", "system", "prompt", "instructions", "template"})
_PROMPT_CALLS = frozenset(
    {
        "PromptTemplate",
        "ChatPromptTemplate",
        "SystemMessage",
        "HumanMessage",
        "AIMessage",
        "SystemMessagePromptTemplate",
        "HumanMessagePromptTemplate",
        "from_template",
        "from_messages",
    }
)


@dataclass(frozen=True, slots=True)
class SecretPattern:
    label: str
    regex: re.Pattern[str]


# Order matters: the first match wins, so specific formats come before generic ones.
SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    SecretPattern(
        "OpenAI API key", re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")
    ),
    SecretPattern("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    SecretPattern("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    SecretPattern("GitHub token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}")),
    SecretPattern("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    SecretPattern("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    SecretPattern("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    SecretPattern("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    SecretPattern(
        "credential",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|api[_\- ]?key|secret|access[_\- ]?token)\b"
            r"\s*(?:is|=|:)\s*['\"]?(?P<value>[^\s'\"{}<>]{8,})"
        ),
    ),
)

# Values that are obviously examples, not real secrets.
_PLACEHOLDER = re.compile(
    r"(?i)x{4,}|\*{3,}|\.{3}|your|example|placeholder|changeme|dummy|redacted"
)


class SecretInPrompt(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="PSAST001",
        name="secret-in-prompt",
        short_description="Secret inside a prompt or prompt template",
        severity=Severity.HIGH,
        owasp=("LLM02", "LLM07"),
        remediation=(
            "Remove the secret from the prompt and rotate it. The model never needs a "
            "credential: keep it in the environment or a secret manager and use it in your "
            "own code (for example inside a tool), outside what the model can see or repeat."
        ),
        owasp_uri="https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/",
    )
    targets: ClassVar[frozenset[FileKind]] = frozenset({FileKind.PYTHON})

    def check(self, target: ScanTarget) -> Iterator[Finding]:
        tree = python.parse(target)
        if tree is None:
            return
        seen: set[tuple[int, int]] = set()
        for root in _prompt_expressions(tree):
            for lit in python.iter_string_literals(root):
                hit = find_secret(lit.value)
                if hit is None:
                    continue
                label, secret, offset = hit
                line = lit.line + lit.value.count("\n", 0, offset)
                if (line, lit.column) in seen:
                    continue
                seen.add((line, lit.column))
                yield self.finding(
                    target,
                    line,
                    f"{label} hardcoded in a prompt: the model can repeat it and it ends up "
                    "in prompt logs. Remove it and rotate the secret.",
                    column=lit.column,
                    snippet=_redacted_line(target, line, secret),
                )


def find_secret(text: str) -> tuple[str, str, int] | None:
    """Return (label, secret, offset) for the first secret in `text`, or None."""
    for pattern in SECRET_PATTERNS:
        for match in pattern.regex.finditer(text):
            group = "value" if "value" in pattern.regex.groupindex else 0
            secret = match.group(group)
            if not _PLACEHOLDER.search(secret):
                return pattern.label, secret, match.start(group)
    return None


def redact(secret: str) -> str:
    return secret[:4] + "…" if len(secret) > 8 else "…"


def _redacted_line(target: ScanTarget, line: int, secret: str) -> str | None:
    text = python.source_line(target, line)
    return text.replace(secret, redact(secret)) if text is not None else None


def _is_prompt_target(node: ast.expr) -> bool:
    if isinstance(node, ast.Name):
        return bool(_PROMPT_NAME.search(node.id))
    if isinstance(node, ast.Attribute):
        return bool(_PROMPT_NAME.search(node.attr))
    if isinstance(node, ast.Subscript):
        key = node.slice
        return isinstance(key, ast.Constant) and key.value in _PROMPT_DICT_KEYS
    return False


def _prompt_expressions(tree: ast.Module) -> Iterator[ast.AST]:
    """Yield expressions whose string contents end up in a prompt."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if any(_is_prompt_target(t) for t in node.targets):
                yield node.value
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None and _is_prompt_target(node.target):
                yield node.value
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in _PROMPT_KEYWORDS:
                    yield kw.value
            name = python.call_name(node)
            if name is not None and name.rsplit(".", 1)[-1] in _PROMPT_CALLS:
                yield from node.args
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if isinstance(key, ast.Constant) and key.value in _PROMPT_DICT_KEYS:
                    yield value
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if _PROMPT_NAME.search(node.name):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and sub.value is not None:
                        yield sub.value
