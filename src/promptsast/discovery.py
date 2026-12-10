"""Find the files under a directory that PromptSAST can analyse."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

from promptsast.models import FileKind, ScanTarget

# Directories that never contain the user's own code.
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        ".tox",
        "build",
        "dist",
        "site-packages",
    }
)

# File names used by MCP clients (Claude Desktop, Claude Code, Cursor, VS Code...).
MCP_CONFIG_NAMES = frozenset({".mcp.json", "mcp.json", "claude_desktop_config.json"})

MAX_FILE_BYTES = 1_000_000


def classify(path: Path) -> FileKind | None:
    """Return the kind of file, or None if PromptSAST ignores it."""
    if path.suffix == ".py":
        return FileKind.PYTHON
    if path.name in MCP_CONFIG_NAMES:
        return FileKind.MCP_CONFIG
    return None


def discover(root: Path) -> Iterator[ScanTarget]:
    """Yield every analysable file under `root` (or `root` itself if it is a file)."""
    root = root.resolve()
    if root.is_file():
        target = _load(root, root.parent)
        if target is not None:
            yield target
        return

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune in place so os.walk does not descend into skipped dirs. Sorted for stable output.
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            target = _load(Path(dirpath) / name, root)
            if target is not None:
                yield target


def _load(path: Path, root: Path) -> ScanTarget | None:
    kind = classify(path)
    if kind is None:
        return None
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return ScanTarget(
        path=path,
        relpath=path.relative_to(root).as_posix(),
        kind=kind,
        text=text,
    )
