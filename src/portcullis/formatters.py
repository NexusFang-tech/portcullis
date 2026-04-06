"""Output formatting for portcullis findings."""

from __future__ import annotations

import csv
import io
import json

from rich.console import Console
from rich.table import Table

from portcullis.models import Finding

SEVERITY_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "blue",
}


def format_table(findings: list[Finding], *, console: Console | None = None) -> str:
    """Render findings as a rich table.

    Returns the rendered string (also prints to console if provided).
    """
    if console is None:
        console = Console(file=io.StringIO(), force_terminal=True, width=140)

    if not findings:
        console.print("[green]No secrets detected.[/green]")
        output = console.file.getvalue() if isinstance(console.file, io.StringIO) else ""
        return output

    table = Table(title="Portcullis Scan Results", show_lines=True)
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Rule", width=28)
    table.add_column("File", width=35)
    table.add_column("Line", width=6, justify="right")
    table.add_column("Preview", width=40)
    if any(f.commit_sha for f in findings):
        table.add_column("Commit", width=12)

    has_commits = any(f.commit_sha for f in findings)

    for f in findings:
        color = SEVERITY_COLORS.get(f.severity, "white")
        row = [
            f"[{color}]{f.severity.upper()}[/{color}]",
            f.rule_name,
            f.file_path,
            str(f.line_number),
            f.redacted_preview,
        ]
        if has_commits:
            row.append(f.commit_sha or "")
        table.add_row(*row)

    console.print(table)
    console.print(f"\n[bold]Total: {len(findings)} finding(s)[/bold]")

    output = console.file.getvalue() if isinstance(console.file, io.StringIO) else ""
    return output


def format_json(findings: list[Finding]) -> str:
    """Render findings as JSON."""
    return json.dumps(
        {"findings": [f.to_dict() for f in findings], "total": len(findings)},
        indent=2,
    )


def format_csv(findings: list[Finding]) -> str:
    """Render findings as CSV."""
    output = io.StringIO()
    fieldnames = [
        "rule_id",
        "rule_name",
        "severity",
        "file_path",
        "line_number",
        "redacted_preview",
        "commit_sha",
        "commit_message",
        "commit_author",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for f in findings:
        writer.writerow(f.to_dict())
    return output.getvalue()


def format_findings(
    findings: list[Finding], fmt: str = "table", *, console: Console | None = None
) -> str:
    """Format findings in the specified format."""
    if fmt == "json":
        return format_json(findings)
    elif fmt == "csv":
        return format_csv(findings)
    else:
        return format_table(findings, console=console)
