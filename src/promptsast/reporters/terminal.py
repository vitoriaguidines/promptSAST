"""Human-readable output for the terminal."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from rich.console import Console
from rich.markup import escape

from promptsast.models import Finding, Severity

_STYLE = {Severity.HIGH: "bold red", Severity.MEDIUM: "yellow", Severity.LOW: "cyan"}


def render(findings: Sequence[Finding], console: Console) -> None:
    if not findings:
        console.print("[green]No findings.[/green]")
        return

    for f in findings:
        loc = f"{f.location.path}:{f.location.line}:{f.location.column}"
        sev = f.severity.value.upper()
        console.print(
            f"[{_STYLE[f.severity]}]{sev:<6}[/] [bold]{f.rule_id}[/] {escape(loc)}  "
            f"{escape(f.message)}"
        )
        if f.snippet:
            console.print(f"       [dim]{escape(f.snippet.strip())}[/dim]")

    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s.value}" for s in reversed(Severity) if counts[s])
    console.print(f"\n{len(findings)} finding(s): {summary}")
