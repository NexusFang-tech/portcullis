"""Core scanning engine for portcullis."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

from portcullis.entropy import is_high_entropy
from portcullis.models import Finding, Rule

# Binary file extensions to skip
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".flac",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".o", ".a",
    ".pyc", ".pyo", ".class", ".jar",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".sqlite", ".db",
}

# Default directories to exclude
DEFAULT_EXCLUDES = [
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
    "*.egg-info",
]


def _should_exclude(path: Path, exclude_patterns: list[str]) -> bool:
    """Check if a path matches any exclusion pattern."""
    path_str = str(path)
    for pattern in exclude_patterns:
        for part in path.parts:
            if fnmatch.fnmatch(part, pattern):
                return True
        if fnmatch.fnmatch(path_str, pattern):
            return True
    return False


def _is_binary(path: Path) -> bool:
    """Check if a file is likely binary."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with open(path, "rb") as f:
            chunk = f.read(8192)
            return b"\x00" in chunk
    except (OSError, PermissionError):
        return True


def _redact(text: str) -> str:
    """Redact a matched secret, showing only first and last 2 chars."""
    text = text.strip()
    if len(text) <= 8:
        return text[:2] + "****" + text[-1:]
    return text[:3] + "*" * min(len(text) - 5, 20) + text[-2:]


def _extract_match_text(match: re.Match) -> str:
    """Extract the most relevant matched text from a regex match.

    Prefers the first capture group if present, otherwise uses the full match.
    """
    if match.lastindex and match.lastindex >= 1:
        return match.group(1)
    return match.group(0)


def _check_false_positives(text: str, rule: Rule) -> bool:
    """Return True if the matched text is a false positive."""
    for fp_pattern in rule.compiled_fp_filters:
        if fp_pattern.search(text):
            return True
    return False


def scan_content(
    content: str,
    rules: list[Rule],
    file_path: str,
    *,
    severity_filter: str | None = None,
    commit_sha: str | None = None,
    commit_message: str | None = None,
    commit_author: str | None = None,
) -> list[Finding]:
    """Scan text content against a list of rules.

    Args:
        content: The text content to scan.
        rules: List of detection rules to apply.
        file_path: Path of the file being scanned (for reporting).
        severity_filter: Minimum severity level to report.
        commit_sha: Optional git commit SHA (for audit mode).
        commit_message: Optional git commit message.
        commit_author: Optional git commit author.

    Returns:
        List of findings.
    """
    from portcullis.models import SEVERITY_ORDER

    findings: list[Finding] = []
    lines = content.split("\n")

    for rule in rules:
        if severity_filter and SEVERITY_ORDER.get(rule.severity, 99) > SEVERITY_ORDER.get(
            severity_filter, 99
        ):
            continue

        for line_num, line in enumerate(lines, start=1):
            for match in rule.compiled_pattern.finditer(line):
                matched_text = _extract_match_text(match)

                if _check_false_positives(matched_text, rule):
                    continue

                if rule.entropy_threshold is not None:
                    if not is_high_entropy(matched_text, rule.entropy_threshold):
                        continue

                findings.append(
                    Finding(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        file_path=file_path,
                        line_number=line_num,
                        matched_text=matched_text,
                        redacted_preview=_redact(matched_text),
                        commit_sha=commit_sha,
                        commit_message=commit_message,
                        commit_author=commit_author,
                    )
                )

    return findings


def scan_file(path: Path, rules: list[Rule], **kwargs) -> list[Finding]:
    """Scan a single file for secrets."""
    if _is_binary(path):
        return []
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, PermissionError):
        return []
    return scan_content(content, rules, str(path), **kwargs)


def scan_directory(
    root: Path,
    rules: list[Rule],
    *,
    depth: int | None = None,
    exclude_patterns: list[str] | None = None,
    severity_filter: str | None = None,
) -> list[Finding]:
    """Recursively scan a directory for secrets.

    Args:
        root: Root directory to scan.
        rules: Detection rules.
        depth: Maximum directory depth (None = unlimited).
        exclude_patterns: Glob patterns of paths to exclude.
        severity_filter: Minimum severity to report.

    Returns:
        List of all findings.
    """
    root = root.resolve()
    excludes = list(DEFAULT_EXCLUDES)
    if exclude_patterns:
        excludes.extend(exclude_patterns)

    findings: list[Finding] = []

    for path in _walk_directory(root, excludes, depth):
        findings.extend(scan_file(path, rules, severity_filter=severity_filter))

    return findings


def _walk_directory(root: Path, excludes: list[str], max_depth: int | None) -> list[Path]:
    """Walk directory tree respecting depth and exclusion constraints."""
    files: list[Path] = []
    root_depth = len(root.parts)

    for path in root.rglob("*"):
        if max_depth is not None:
            current_depth = len(path.parts) - root_depth
            if current_depth > max_depth:
                continue

        rel = path.relative_to(root)
        if _should_exclude(rel, excludes):
            continue

        if path.is_file():
            files.append(path)

    return files
