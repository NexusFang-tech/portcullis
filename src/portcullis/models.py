"""Data models for portcullis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Rule:
    """A detection rule for secrets scanning."""

    id: str
    name: str
    severity: str  # critical, high, medium, low
    pattern: str
    entropy_threshold: float | None = None
    false_positive_filters: list[str] = field(default_factory=list)
    description: str = ""

    _compiled: re.Pattern | None = field(default=None, repr=False, compare=False)
    _fp_compiled: list[re.Pattern] | None = field(default=None, repr=False, compare=False)

    @property
    def compiled_pattern(self) -> re.Pattern:
        if self._compiled is None:
            self._compiled = re.compile(self.pattern, re.IGNORECASE)
        return self._compiled

    @property
    def compiled_fp_filters(self) -> list[re.Pattern]:
        if self._fp_compiled is None:
            self._fp_compiled = [
                re.compile(fp, re.IGNORECASE) for fp in self.false_positive_filters
            ]
        return self._fp_compiled


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    """A detected secret finding."""

    rule_id: str
    rule_name: str
    severity: str
    file_path: str
    line_number: int
    matched_text: str
    redacted_preview: str
    commit_sha: str | None = None
    commit_message: str | None = None
    commit_author: str | None = None

    def to_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "redacted_preview": self.redacted_preview,
        }
        if self.commit_sha:
            d["commit_sha"] = self.commit_sha
            d["commit_message"] = self.commit_message
            d["commit_author"] = self.commit_author
        return d
