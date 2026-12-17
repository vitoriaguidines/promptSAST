"""PSAST004: model output used without validation.

Model output is untrusted input: anyone who can put text in front of the model (a user, a web
page, a document in a RAG index) can steer what it returns. Passing that output to `eval`, a shell,
a SQL string or raw HTML turns a prompt injection into code execution, SQL injection or XSS.

The rule follows the response of a known LLM call inside one function (or the module body):

- **sources:** `*.messages.create`, `*.chat.completions.create`, `*.completions.create`,
  `*.responses.create`, `generate_content`, `litellm.completion`, `ollama.chat`, and LangChain's
  `invoke` on an object named like a model, chain or agent;
- **propagation:** a name or attribute assigned from an expression that uses the response
  (`text = resp.content[0].text`, `cmd = f"ls {text}"`, `for block in resp.content`) carries it
  on; `int()`, `float()`, `bool()`, `len()`, `shlex.quote()` and HTML escaping stop it;
- **sinks:** `eval`/`exec`/`compile`, `os.system`/`os.popen`/`subprocess.*`, the query argument
  of `*.execute`/`*.executemany`/`*.executescript`, and `Markup`/`mark_safe`/
  `render_template_string`/`unsafe_allow_html=True`.

The analysis is flow-insensitive and stays within one function: it does not see an allowlist
check before the sink, and it does not follow the output into another function or across
`self` attributes set in a different method.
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

# Attribute-chain endings that identify an LLM call, whatever the client object is called.
_SOURCE_SUFFIXES: tuple[tuple[str, ...], ...] = (
    ("messages", "create"),
    ("messages", "stream"),
    ("chat", "completions", "create"),
    ("chat", "completions", "parse"),
    ("completions", "create"),
    ("responses", "create"),
    ("generate_content",),
    ("generate_content_async",),
)
_SOURCE_NAMES = frozenset(
    {
        "litellm.completion",
        "litellm.acompletion",
        "ollama.chat",
        "ollama.generate",
        "completion",
        "acompletion",
    }
)
_LANGCHAIN_METHODS = frozenset({"invoke", "ainvoke", "predict", "run"})
_LANGCHAIN_RECEIVER = re.compile(r"llm|model|chain|chat|agent|runnable", re.IGNORECASE)

_CODE_SINKS = frozenset({"eval", "exec", "compile", "builtins.eval", "builtins.exec"})
_SHELL_SINKS = frozenset(
    {
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
    }
)
_SQL_METHODS = frozenset({"execute", "executemany", "executescript"})
_HTML_SINKS = frozenset({"Markup", "mark_safe", "render_template_string"})

# Calls whose result no longer carries attacker-controlled text.
_SANITIZERS = frozenset(
    {
        "int",
        "float",
        "bool",
        "len",
        "shlex.quote",
        "html.escape",
        "escape",
        "markupsafe.escape",
        "bleach.clean",
    }
)


@dataclass(frozen=True, slots=True)
class _Sink:
    name: str
    kind: str  # "code execution", "a shell command", ...
    args: tuple[ast.expr, ...]  # the arguments that must not carry model output


class UnsafeModelOutput(Rule):
    meta: ClassVar[RuleMeta] = RuleMeta(
        id="PSAST004",
        name="unsafe-model-output",
        short_description="Model output used without validation",
        severity=Severity.HIGH,
        owasp=("LLM05",),
        remediation=(
            "Treat model output as untrusted input. Never pass it to eval/exec or a shell; "
            "parse it into a strict schema and map it to an allowlist of actions. Use "
            "parameterized SQL queries and escape it before rendering as HTML."
        ),
        owasp_uri="https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/",
    )
    targets: ClassVar[frozenset[FileKind]] = frozenset({FileKind.PYTHON})

    def check(self, target: ScanTarget) -> Iterator[Finding]:
        tree = python.parse(target)
        if tree is None:
            return
        for scope in python.iter_scopes(tree):
            nodes = python.scope_nodes(scope)
            tainted = python.propagate(nodes, _llm_output, _is_sanitizer)
            for node in nodes:
                if not isinstance(node, ast.Call):
                    continue
                sink = _sink(node)
                if sink is None:
                    continue
                source = next(
                    (
                        s
                        for a in sink.args
                        if (s := python.trace(a, tainted, _llm_output, _is_sanitizer))
                    ),
                    None,
                )
                if source is None:
                    continue
                yield self.finding(
                    target,
                    node.lineno,
                    f"Output of `{source}` reaches `{sink.name}` ({sink.kind}) without "
                    "validation: a prompt injection can control what runs.",
                    column=node.col_offset + 1,
                    snippet=python.source_line(target, node.lineno),
                )


def _llm_output(node: ast.AST) -> str | None:
    """A display name for `node` if it is a call to a known LLM API, else None."""
    if not isinstance(node, ast.Call):
        return None
    chain = python.attr_chain(node.func)
    if not chain:
        return None
    for suffix in _SOURCE_SUFFIXES:
        if tuple(chain[-len(suffix) :]) == suffix:
            return ".".join(chain[-len(suffix) - 1 :]) if len(chain) > len(suffix) else chain[-1]
    name = ".".join(chain)
    if name in _SOURCE_NAMES:
        return name
    if len(chain) >= 2 and chain[-1] in _LANGCHAIN_METHODS:
        if _LANGCHAIN_RECEIVER.search(chain[-2]):
            return ".".join(chain[-2:])
    return None


def _is_sanitizer(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and python.call_name(node) in _SANITIZERS


def _sink(call: ast.Call) -> _Sink | None:
    name = python.call_name(call)
    first = tuple(call.args[:1])
    if name in _CODE_SINKS:
        return _Sink(name, "code execution", first)
    if name in _SHELL_SINKS:
        return _Sink(name, "a shell command", (*call.args, *(k.value for k in call.keywords)))
    if name is not None and name.rsplit(".", 1)[-1] in _HTML_SINKS:
        return _Sink(name, "raw HTML", first)
    chain = python.attr_chain(call.func)
    if isinstance(call.func, ast.Attribute) and chain and chain[-1] in _SQL_METHODS:
        query = first or tuple(k.value for k in call.keywords if k.arg in {"sql", "query"})
        return _Sink(".".join(chain[-2:]), "a SQL query", query)
    unsafe_html = any(
        k.arg == "unsafe_allow_html" and isinstance(k.value, ast.Constant) and k.value.value
        for k in call.keywords
    )
    if unsafe_html and chain:
        return _Sink(".".join(chain[-2:]), "raw HTML", first)
    return None
