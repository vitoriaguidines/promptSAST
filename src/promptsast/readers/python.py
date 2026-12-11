"""Python source reader: parse once, plus small AST helpers shared by rules."""

from __future__ import annotations

import ast
from collections.abc import Iterator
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
