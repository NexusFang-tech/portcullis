"""Git history auditing for portcullis."""

from __future__ import annotations

from pathlib import Path

from git import Repo
from git.exc import GitCommandError

from portcullis.models import Finding, Rule
from portcullis.scanner import scan_content


def audit_repo(
    repo_path: Path,
    rules: list[Rule],
    *,
    severity_filter: str | None = None,
    max_commits: int | None = None,
) -> list[Finding]:
    """Walk all commits in a git repo and scan each file's content for secrets.

    Args:
        repo_path: Path to the git repository.
        rules: Detection rules.
        severity_filter: Minimum severity to report.
        max_commits: Maximum number of commits to scan (None = all).

    Returns:
        List of findings across git history.
    """
    repo = Repo(repo_path)
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()  # (blob_sha, rule_id, line_num)

    commits = list(repo.iter_commits("--all"))
    if max_commits:
        commits = commits[:max_commits]

    for commit in commits:
        try:
            blobs = _get_blobs(commit.tree)
        except GitCommandError:
            continue

        for blob_path, blob in blobs:
            try:
                content = blob.data_stream.read().decode("utf-8", errors="replace")
            except (OSError, UnicodeDecodeError):
                continue

            commit_sha = commit.hexsha[:8]
            commit_msg = commit.message.strip().split("\n")[0][:80]
            commit_author = str(commit.author)

            file_findings = scan_content(
                content,
                rules,
                blob_path,
                severity_filter=severity_filter,
                commit_sha=commit_sha,
                commit_message=commit_msg,
                commit_author=commit_author,
            )

            for finding in file_findings:
                dedup_key = (blob.hexsha, finding.rule_id, str(finding.line_number))
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    findings.append(finding)

    return findings


def _get_blobs(tree, prefix: str = "") -> list[tuple[str, object]]:
    """Recursively get all blobs from a git tree."""
    blobs: list[tuple[str, object]] = []
    for item in tree:
        path = f"{prefix}/{item.name}" if prefix else item.name
        if item.type == "blob":
            blobs.append((path, item))
        elif item.type == "tree":
            blobs.extend(_get_blobs(item, path))
    return blobs
