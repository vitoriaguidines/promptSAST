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
  `system_info` or `last_system_role` hold something else and are ignored.

User input is a call such as `input()`, `request.get_json()` or `st.chat_input()`, or a name
that says it holds user text (`user_input`, `query`, `question`, `message`, `request`...). It is
followed through assignments inside the same function, like PSAST004.

Not user input, although the name matches: classes and constants (`InputField`), the system
prompt carried by a request object (`request.system`), the model's reply
(`response.choices[0].message`) and the variable of a loop over chat messages (`for msg in
messages`), which can have any role.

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
# An assigned name is a system prompt when its last word is in _SYSTEM_LAST, or when it has the
# word "system" and ends in a word for text (`system_prompt`, `system_msg`).
_SYSTEM_LAST = frozenset({"system", "instructions", "persona", "preamble"})
_SYSTEM_TEXT = frozenset(
    {"prompt", "message", "msg", "instruction", "text", "content", "template", "str"}
)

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
        "field",
        "fields",
        "name",
        "names",
        "tokens",
    }
)
# Objects whose `.message` is the model's reply (`response.choices[0].message`).
_MODEL_REPLY = frozenset({"response", "resp", "completion", "choice", "choices"})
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
            chat_messages = _chat_message_loop_names(nodes)

            def origin_of(node: ast.AST, skip: frozenset[str] = chat_messages) -> str | None:
                if isinstance(node, ast.Name) and node.id in skip:
                    return None
                return _user_input(node)

            tainted = python.propagate(nodes, origin_of, _ends_flow)
            reported: set[str] = set()
            for line, column, expr in _system_prompt_values(nodes):
                origin = python.trace(expr, tainted, origin_of, _ends_flow)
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
    if name[:1].isupper():  # a class or a constant, written by the developer
        return False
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
    if (
        isinstance(node, ast.Attribute)
        and is_user_input_name(node.attr)
        and not _is_model_reply(node)
    ):
        return python.dotted_name(node) or node.attr
    return None


def _is_model_reply(node: ast.Attribute) -> bool:
    """`response.message`, `resp.choices[0].message`: text from the model, not from the user."""
    base = node.value
    while isinstance(base, ast.Subscript):
        base = base.value
    chain = python.attr_chain(base)
    return bool(chain) and bool(_MODEL_REPLY & set(_words(chain[-1])))


def _chat_message_loop_names(nodes: list[ast.AST]) -> frozenset[str]:
    """Loop variables such as `msg` in `for msg in messages`: chat messages of any role."""
    return frozenset(
        name
        for node in nodes
        if isinstance(node, ast.For | ast.AsyncFor | ast.comprehension)
        for name in python.target_names(node.target)
        if {"msg", "message"} & set(_words(name))
    )


def _ends_flow(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        return python.call_name(node) in _SANITIZERS
    # `request.system` is the system prompt someone else built, not the user's text.
    return isinstance(node, ast.Attribute) and is_system_prompt_name(node.attr)


def _is_system_name(target: ast.expr) -> bool:
    return any(is_system_prompt_name(n.rsplit(".", 1)[-1]) for n in python.target_names(target))


def is_system_prompt_name(name: str) -> bool:
    """True if a variable or attribute name says it holds the system prompt."""
    words = _words(name)
    if not words:
        return False
    if words == ["instruction"]:
        return True
    return words[-1] in _SYSTEM_LAST or ("system" in words and words[-1] in _SYSTEM_TEXT)


def _const(node: ast.expr | None) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def _system_prompt_values(nodes: list[ast.AST]) -> Iterator[tuple[int, int, ast.expr]]:
    """(line, column, expression) for every value that becomes system prompt text."""
    for node in nodes:
        if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
            for targets, value in python.assignments([node]):
                # `prompt, system = render(q)`: no way to tell which element holds the input.
                if isinstance(value, ast.Call) and isinstance(targets[0], ast.Tuple | ast.List):
                    continue
                if any(_is_system_name(t) for t in targets):
                    yield node.lineno, node.col_offset + 1, value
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
