"""Tests for output formatters."""

import json

from portcullis.formatters import format_csv, format_json, format_table
from portcullis.models import Finding


def _make_finding(**kwargs) -> Finding:
    defaults = {
        "rule_id": "test-rule",
        "rule_name": "Test Rule",
        "severity": "high",
        "file_path": "config.py",
        "line_number": 10,
        "matched_text": "secret123456",
        "redacted_preview": "sec*********56",
    }
    defaults.update(kwargs)
    return Finding(**defaults)


class TestFormatTable:
    def test_no_findings(self):
        output = format_table([])
        assert "No secrets" in output

    def test_with_findings(self):
        output = format_table([_make_finding()])
        assert "Test Rule" in output
        assert "config.py" in output

    def test_with_commit_info(self):
        f = _make_finding(commit_sha="abc123", commit_message="oops", commit_author="dev")
        output = format_table([f])
        assert "abc123" in output


class TestFormatJson:
    def test_structure(self):
        data = json.loads(format_json([_make_finding()]))
        assert data["total"] == 1
        assert len(data["findings"]) == 1
        assert data["findings"][0]["rule_id"] == "test-rule"

    def test_empty(self):
        data = json.loads(format_json([]))
        assert data["total"] == 0
        assert data["findings"] == []

    def test_no_full_secret(self):
        f = _make_finding(matched_text="SUPER_SECRET_VALUE")
        output = format_json([f])
        assert "SUPER_SECRET_VALUE" not in output


class TestFormatCsv:
    def test_has_header_and_row(self):
        output = format_csv([_make_finding()])
        lines = output.strip().split("\n")
        assert len(lines) == 2
        assert "rule_id" in lines[0]
        assert "test-rule" in lines[1]
