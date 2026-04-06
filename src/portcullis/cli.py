"""Command-line interface for portcullis."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console

from portcullis import __version__
from portcullis.config import load_config
from portcullis.formatters import format_findings
from portcullis.models import SEVERITY_ORDER
from portcullis.rules import load_builtin_rules, load_rules_from_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portcullis",
        description="Secrets and credential scanner for git repositories and local file trees.",
    )
    parser.add_argument("--version", action="version", version=f"portcullis {__version__}")
    parser.add_argument(
        "--config", type=Path, default=None, help="Path to .portcullis.yml config file"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # ── scan subcommand ────────────────────────────────────────────────
    scan_parser = subparsers.add_parser("scan", help="Scan a directory for secrets")
    scan_parser.add_argument(
        "--path", type=Path, default=Path("."), help="Directory to scan (default: current dir)"
    )
    scan_parser.add_argument(
        "--depth", type=int, default=None, help="Maximum directory depth to scan"
    )
    scan_parser.add_argument(
        "--exclude", nargs="*", default=[], help="Glob patterns of paths to exclude"
    )
    scan_parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Minimum severity to report",
    )
    scan_parser.add_argument(
        "--format",
        dest="output_format",
        choices=["table", "json", "csv"],
        default="table",
        help="Output format (default: table)",
    )

    # ── audit subcommand ───────────────────────────────────────────────
    audit_parser = subparsers.add_parser("audit", help="Scan git commit history for secrets")
    audit_parser.add_argument(
        "--path", type=Path, default=Path("."), help="Path to git repository (default: current dir)"
    )
    audit_parser.add_argument(
        "--max-commits", type=int, default=None, help="Maximum number of commits to scan"
    )
    audit_parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Minimum severity to report",
    )
    audit_parser.add_argument(
        "--format",
        dest="output_format",
        choices=["table", "json", "csv"],
        default="table",
        help="Output format (default: table)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    config = load_config(args.config)

    # Load rules
    rules = load_builtin_rules()
    for rule_file in config.custom_rule_files:
        rules.extend(load_rules_from_path(Path(rule_file)))

    # Merge severity filter (CLI takes precedence)
    severity = args.severity or config.severity_filter

    console = Console(stderr=True)

    if args.command == "scan":
        from portcullis.scanner import scan_directory

        scan_path = args.path.resolve()
        if not scan_path.is_dir():
            console.print(f"[red]Error:[/red] {scan_path} is not a directory")
            return 1

        exclude_patterns = list(config.exclude_patterns) + list(args.exclude)
        depth = args.depth if args.depth is not None else config.max_depth

        console.print(f"[bold]Scanning[/bold] {scan_path} ...", highlight=False)
        findings = scan_directory(
            scan_path,
            rules,
            depth=depth,
            exclude_patterns=exclude_patterns,
            severity_filter=severity,
        )

    elif args.command == "audit":
        from portcullis.audit import audit_repo

        repo_path = args.path.resolve()
        console.print(f"[bold]Auditing git history[/bold] at {repo_path} ...", highlight=False)

        try:
            findings = audit_repo(
                repo_path,
                rules,
                severity_filter=severity,
                max_commits=args.max_commits,
            )
        except Exception as e:
            console.print(f"[red]Error:[/red] {e}")
            return 1

    # Sort by severity
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    # Output
    output = format_findings(findings, args.output_format)
    print(output)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
