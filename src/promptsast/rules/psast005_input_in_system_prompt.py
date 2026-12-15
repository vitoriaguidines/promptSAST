"""PSAST005: user input interpolated into the system prompt.

The system prompt is the one place the model treats as the developer's voice. Building it with
user text (`f"You are a helper. The user asked: {question}"`) lets the user write instructions
with that authority: "ignore the rules above" now comes from the system prompt itself. User text
belongs in a `user` message, where the model knows it is untrusted.

The rule looks for user input in a *system prompt context*:

- the `system=`, `system_prompt=`, `system_instruction=`, `instructions=` or `preamble=`
  argument of a call (Anthropic, Gemini, OpenAI Responses/Agents, Cohere...);
- the `content` of a chat message whose role is `system` or `developer`, as a dict or a
  `("system", ...)` tuple;
- `SystemMessage(...)` and `SystemMessagePromptTemplate.from_template(...)`;
- a value assigned to a name such as `system_prompt`, `SYSTEM`, `self.instructions`.

User input is a call such as `input()`, `request.get_json()` or `st.chat_input()`, or a name
that says it holds user text (`user_input`, `query`, `question`, `message`, `request`...). It is
followed through assignments inside the same function, like PSAST004.

Out of scope for v0.1: template placeholders filled later (`"{question}"` in a
`ChatPromptTemplate`), and input that reaches the prompt through another function.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from typing import ClassVar

from promptsast.models import FileKind, Finding, RuleMeta, ScanTarget, Severity
from promptsast.readers import python
from promptsast.rules.base import Rule

_SYSTEM_KEYWORDS = frozenset(
    {"system", "system_prompt", "system_message", "system_instruction", "instructions", "preamble"}
)
_SYSTEM_ROLES = frozenset({"system", "developer"})
_SYSTEM_CALLS = frozenset({"SystemMessage", "SystemMessagePromptTemplate"})
_SYSTEM_NAME_TOKENS = frozenset({"system", "instruction", "instructions", "persona", "preamble"})

# A name is user input when one of its words is in _USER_WORDS, or it pairs "user" with a word
# in _USER_PAIRED (`user_text`, `userPrompt`), its last word is not in _NOT_INPUT and no word is
# in _NOT_USER.
_USER_WORDS = frozenset(
    {
        "input",
        "query",
        "question",
        "message",
        "msg",
        "request",
        "req",
        "comment",
        "feedback",
        "utterance",
        "q",
    }
)
_USER_PAIRED = frozenset({"text", "prompt", "content"})
_NOT_INPUT = frozenset(
    {
        "id",
        "ids",
        "count",
        "type",
        "types",
        "role",
        "len",
        "length",
        "engine",
        "template",
        "builder",
        "client",
        "parser",
        "handler",
        "factory",
        "schema",
        "model",
        "class",
        "fn",
        "func",
    }
)
# Words that mark text written by the app or the model, not the user (`error_message`).
_NOT_USER = frozenset(
    {"system", "assistant", "bot", "ai", "error", "welcome", "default", "greeting", "status", "log"}
)
_INPUT_CALLS = frozenset(
    {
        "input",
        "sys.stdin.read",
        "sys.stdin.readline",
        "st.text_input",
        "st.text_area",
        "st.chat_input",
        "request.get_json",
        "request.get_data",
    }
)
_SANITIZERS = frozenset({"int", "float", "bool", "len"})

_WORD = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")


class UserInputInSystemPrompt(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="PSAST005",
        name="user-input-in-system-prompt",
        short_description="User input interpolated into the system prompt",
        severity=Severity.MEDIUM,
        owasp=("LLM01",),
        remediation=(
            "Keep the system prompt fixed and send user text in a separate `user` message. "
            "If the system prompt must vary, choose it from an allowlist of values you control "
            "instead of inserting what the user typed."
        ),
        owasp_uri="https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
    )
    targets: ClassVar[frozenset[FileKind]] = frozenset({FileKind.PYTHON})

    def check(self, target: ScanTarget) -> Iterator[Finding]:
        tree = python.parse(target)
        if tree is None:
            return
        for scope in python.iter_scopes(tree):
            nodes = python.scope_nodes(scope)
            tainted = python.propagate(nodes, _user_input, _is_sanitizer)
            reported: set[str] = set()
            for line, column, expr in _system_prompt_values(nodes):
                origin = python.trace(expr, tainted, _user_input, _is_sanitizer)
                # One finding per input per scope: `system_prompt = f"...{q}"` followed by
                # `create(system=system_prompt)` is one mistake, reported where it is built.
                if origin is None or origin in reported:
                    continue
                reported.add(origin)
                yield self.finding(
                    target,
                    line,
                    f"User input `{origin}` is inserted into the system prompt: the user can "
                    "rewrite the model's instructions. Send it in a `user` message instead.",
                    column=column,
                    snippet=python.source_line(target, line),
                )


def _words(name: str) -> list[str]:
    return [w.lower() for part in name.split("_") for w in _WORD.findall(part)]


def is_user_input_name(name: str) -> bool:
    """True if a variable or attribute name says it holds text typed by a user."""
    words = _words(name)
    if not words or words[-1] in _NOT_INPUT or _NOT_USER & set(words):
        return False
    if any(w in _USER_WORDS for w in words):
        return True
    return "user" in words and any(w in _USER_PAIRED for w in words)


def _user_input(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        name = python.call_name(node)
        return f"{name}()" if name in _INPUT_CALLS else None
    if isinstance(node, ast.Name) and is_user_input_name(node.id):
        return node.id
    if isinstance(node, ast.Attribute) and is_user_input_name(node.attr):
        return python.dotted_name(node) or node.attr
    return None


def _is_sanitizer(call: ast.Call) -> bool:
    return python.call_name(call) in _SANITIZERS


def _is_system_name(target: ast.expr) -> bool:
    names = list(python.target_names(target))
    return any(_SYSTEM_NAME_TOKENS & set(_words(n.rsplit(".", 1)[-1])) for n in names)


def _const(node: ast.expr | None) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def _system_prompt_values(nodes: list[ast.AST]) -> Iterator[tuple[int, int, ast.expr]]:
    """(line, column, expression) for every value that becomes system prompt text."""
    for node in nodes:
        if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if node.value is not None and any(_is_system_name(t) for t in targets):
                yield node.lineno, node.col_offset + 1, node.value
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in _SYSTEM_KEYWORDS:
                    yield kw.value.lineno, kw.value.col_offset + 1, kw.value
            chain = python.attr_chain(node.func)
            if any(part in _SYSTEM_CALLS for part in chain[-2:]):
                for arg in node.args:
                    yield arg.lineno, arg.col_offset + 1, arg
                for kw in node.keywords:
                    if kw.arg in {"content", "template"}:
                        yield kw.value.lineno, kw.value.col_offset + 1, kw.value
        elif isinstance(node, ast.Dict):
            fields = {_const(k): v for k, v in zip(node.keys, node.values, strict=True)}
            content = fields.get("content")
            if _const(fields.get("role")) in _SYSTEM_ROLES and content is not None:
                yield content.lineno, content.col_offset + 1, content
        elif isinstance(node, ast.Tuple) and len(node.elts) == 2:
            role, content = node.elts
            if _const(role) in _SYSTEM_ROLES:
                yield content.lineno, content.col_offset + 1, content
