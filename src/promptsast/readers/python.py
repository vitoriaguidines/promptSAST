"""Python source reader: parse once, plus small AST helpers shared by rules."""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import lru_cache

from promptsast.models import FileKind, ScanTarget


@lru_cache(maxsize=128)
def parse(target: ScanTarget) -> ast.Module | None:
    """Parse a Python target. Returns None for non-Python or unparsable files.

    Cached so several rules scanning the same file share one tree.
    """
    if target.kind is not FileKind.PYTHON:
        return None
    try:
        return ast.parse(target.text, filename=target.relpath)
    except (SyntaxError, ValueError):
        return None


def dotted_name(node: ast.AST) -> str | None:
    """Return `a.b.c` for a Name/Attribute chain, or None for anything else.

    `subprocess.run` -> "subprocess.run"; `client.chat.completions.create` -> same text;
    `get_client().run` -> None (the base is a call, not a name).
    """
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def call_name(call: ast.Call) -> str | None:
    """Dotted name of the function being called, if it is a plain name chain."""
    return dotted_name(call.func)


@dataclass(frozen=True, slots=True)
class StringLiteral:
    """A string constant in the source, including the literal parts of f-strings."""

    value: str
    line: int  # 1-based
    column: int  # 1-based
    in_fstring: bool


def iter_string_literals(tree: ast.AST) -> Iterator[StringLiteral]:
    """Yield every string constant in `tree`, in source order.

    Docstrings are included; rules decide whether they matter.
    """
    fstring_parts: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            fstring_parts.update(id(v) for v in node.values if isinstance(v, ast.Constant))

    found = [
        StringLiteral(
            value=node.value,
            line=node.lineno,
            column=node.col_offset + 1,
            in_fstring=id(node) in fstring_parts,
        )
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    found.sort(key=lambda s: (s.line, s.column))
    yield from found


def source_line(target: ScanTarget, line: int) -> str | None:
    """Return the 1-based `line` of the target's text, for snippets."""
    lines = target.text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1]
    return None


# --- Intra-function data flow ------------------------------------------------
#
# Small, flow-insensitive taint tracking shared by rules that follow a value from where it comes
# from (an LLM response, user input) to where it is used. A "label" names the origin and ends up
# in the finding message.

Origin = Callable[[ast.AST], str | None]  # label if this node is itself an origin, else None
Stop = Callable[[ast.AST], bool]  # True for nodes that end the flow (int(), shlex.quote()...)


def iter_scopes(tree: ast.Module) -> Iterator[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef]:
    """The module body and every function, each analysed as its own scope."""
    yield tree
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            yield node


def scope_nodes(scope: ast.AST) -> list[ast.AST]:
    """Every node in `scope`, without entering nested functions (they are their own scope)."""
    found: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        found.append(node)
        stack.extend(ast.iter_child_nodes(node))
    found.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
    return found


def attr_chain(node: ast.expr) -> list[str]:
    """Names at the end of an attribute chain, even when its base is a call.

    `OpenAI().chat.completions.create` -> ["chat", "completions", "create"];
    `client.messages.create` -> ["client", "messages", "create"].
    """
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return list(reversed(parts))


def target_names(target: ast.AST) -> Iterator[str]:
    """Dotted names bound by an assignment target, unpacking tuples and lists."""
    if isinstance(target, ast.Tuple | ast.List):
        for elt in target.elts:
            yield from target_names(elt)
    elif isinstance(target, ast.Starred):
        yield from target_names(target.value)
    elif isinstance(target, ast.Name | ast.Attribute):
        name = dotted_name(target)
        if name is not None:
            yield name


def _pair(target: ast.expr, value: ast.expr) -> Iterator[tuple[list[ast.expr], ast.expr]]:
    """Match `a, b = x, y` element by element, so `x` does not flow into `b`."""
    if (
        isinstance(target, ast.Tuple | ast.List)
        and isinstance(value, ast.Tuple | ast.List)
        and len(target.elts) == len(value.elts)
        and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts))
    ):
        for t, v in zip(target.elts, value.elts, strict=True):
            yield from _pair(t, v)
    else:
        yield [target], value


def assignments(nodes: list[ast.AST]) -> Iterator[tuple[list[ast.expr], ast.expr]]:
    """(targets, value) pairs for every way a name can receive a value in the scope."""
    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                yield from _pair(target, node.value)
        elif isinstance(node, ast.AnnAssign | ast.AugAssign):
            if node.value is not None:
                yield [node.target], node.value
        elif isinstance(node, ast.NamedExpr):
            yield [node.target], node.value
        elif isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
            yield [node.target], node.iter
        elif isinstance(node, ast.With | ast.AsyncWith):
            for item in node.items:
                if item.optional_vars is not None:
                    yield [item.optional_vars], item.context_expr


def _value_children(node: ast.AST) -> Iterator[ast.AST]:
    """Children of `node` whose value can end up in the value of `node`.

    Left out: conditions and comparisons (they choose a value, they are not part of it), the key
    of a lookup (`TONES[key]`, `TONES.get(key)`: the result comes from the table) and the name of
    a called function (`db.query(...)` is not a query).
    """
    if isinstance(node, ast.Compare):
        return
    if isinstance(node, ast.IfExp):
        yield node.body
        yield node.orelse
    elif isinstance(node, ast.Subscript):
        yield node.value
    elif isinstance(node, ast.comprehension):
        yield node.iter
    elif isinstance(node, ast.Call):
        args = node.args
        if isinstance(node.func, ast.Attribute):
            yield node.func.value
            if node.func.attr == "get":
                args = args[1:]
        elif not isinstance(node.func, ast.Name):
            yield node.func
        yield from args
        yield from node.keywords
    else:
        yield from ast.iter_child_nodes(node)


def trace(expr: ast.AST, tainted: dict[str, str], origin: Origin, stop: Stop) -> str | None:
    """Label of the first origin whose value flows into `expr`, or None."""
    stack: list[ast.AST] = [expr]
    while stack:
        node = stack.pop()
        if stop(node):
            continue
        label = origin(node)
        if label is not None:
            return label
        if isinstance(node, ast.Name | ast.Attribute):
            name = dotted_name(node)
            if name is not None and name in tainted:
                return tainted[name]
        stack.extend(_value_children(node))
    return None


def propagate(nodes: list[ast.AST], origin: Origin, stop: Stop) -> dict[str, str]:
    """Map each name in the scope that carries an origin's value to that origin's label.

    Flow-insensitive: a fixpoint over all assignments, so statement order does not matter.
    """
    tainted: dict[str, str] = {}
    pairs = list(assignments(nodes))
    changed = True
    while changed:
        changed = False
        for targets, value in pairs:
            label = trace(value, tainted, origin, stop)
            if label is None:
                continue
            for target in targets:
                for name in target_names(target):
                    if name not in tainted:
                        tainted[name] = label
                        changed = True
    return tainted
