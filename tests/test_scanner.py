"""Tests for the scanning engine."""

from pathlib import Path

from portcullis.models import Rule
from portcullis.scanner import (
    _redact,
    _should_exclude,
    scan_content,
    scan_directory,
    scan_file,
)


def _make_rule(**kwargs) -> Rule:
    defaults = {
        "id": "test-rule",
        "name": "Test Rule",
        "severity": "high",
        "pattern": r"SECRET_KEY\s*=\s*['\"]([A-Za-z0-9]{20,})['\"]",
    }
    defaults.update(kwargs)
    return Rule(**defaults)


class TestRedact:
    def test_short_string(self):
        result = _redact("abcdefgh")
        assert "abcdefgh" not in result
        assert "*" in result

    def test_long_string(self):
        result = _redact("a" * 50)
        assert len(result) < 50
        assert "*" in result

    def test_very_short(self):
        result = _redact("abcd")
        assert "*" in result


class TestShouldExclude:
    def test_matches_directory(self):
        assert _should_exclude(Path("node_modules/foo.js"), ["node_modules"])

    def test_no_match(self):
        assert not _should_exclude(Path("src/main.py"), ["node_modules"])

    def test_glob_pattern(self):
        assert _should_exclude(Path("foo.egg-info/PKG-INFO"), ["*.egg-info"])


class TestScanContent:
    def test_detects_secret(self):
        rules = [_make_rule()]
        content = "SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'"
        findings = scan_content(content, rules, "test.py")
        assert len(findings) == 1
        assert findings[0].rule_id == "test-rule"
        assert findings[0].line_number == 1
        assert "AbCdEfGhIjKlMnOpQrStUvWx" not in findings[0].redacted_preview

    def test_no_match(self):
        rules = [_make_rule()]
        content = "x = 42\nprint('hello')"
        findings = scan_content(content, rules, "test.py")
        assert findings == []

    def test_multi_line(self):
        rules = [_make_rule()]
        content = "line1\nline2\nSECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'\nline4"
        findings = scan_content(content, rules, "test.py")
        assert len(findings) == 1
        assert findings[0].line_number == 3

    def test_false_positive_filter(self):
        rules = [
            _make_rule(
                pattern=r"AKIA[A-Z0-9]{16}",
                false_positive_filters=["AKIAIOSFODNN7EXAMPLE"],
            )
        ]
        content = "key = AKIAIOSFODNN7EXAMPLE"
        findings = scan_content(content, rules, "test.py")
        assert findings == []

    def test_entropy_threshold_filters_low_entropy(self):
        rules = [
            _make_rule(
                pattern=r"token\s*=\s*['\"]([A-Za-z0-9]{20,})['\"]",
                entropy_threshold=4.0,
            )
        ]
        content = "token = 'aaaaaaaaaaaaaaaaaaaa'"
        findings = scan_content(content, rules, "test.py")
        assert findings == []

    def test_entropy_threshold_keeps_high_entropy(self):
        rules = [
            _make_rule(
                pattern=r"token\s*=\s*['\"]([A-Za-z0-9]{20,})['\"]",
                entropy_threshold=3.0,
            )
        ]
        content = "token = 'aB3xZ9kL2mN7pQ4rSuVw'"
        findings = scan_content(content, rules, "test.py")
        assert len(findings) == 1

    def test_severity_filter(self):
        rules = [_make_rule(severity="low")]
        content = "SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'"
        findings = scan_content(content, rules, "test.py", severity_filter="high")
        assert findings == []

    def test_commit_info_attached(self):
        rules = [_make_rule()]
        content = "SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'"
        findings = scan_content(
            content,
            rules,
            "test.py",
            commit_sha="abc123",
            commit_message="added key",
            commit_author="dev",
        )
        assert findings[0].commit_sha == "abc123"


class TestScanFile:
    def test_scan_text_file(self, tmp_path):
        f = tmp_path / "config.py"
        f.write_text("SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'")
        rules = [_make_rule()]
        findings = scan_file(f, rules)
        assert len(findings) == 1

    def test_skip_binary_file(self, tmp_path):
        f = tmp_path / "image.png"
        f.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
        rules = [_make_rule()]
        findings = scan_file(f, rules)
        assert findings == []


class TestScanDirectory:
    def test_finds_secrets_in_tree(self, tmp_path):
        sub = tmp_path / "src"
        sub.mkdir()
        (sub / "app.py").write_text("SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'")
        (tmp_path / "clean.py").write_text("x = 1")

        rules = [_make_rule()]
        findings = scan_directory(tmp_path, rules)
        assert len(findings) == 1
        assert "app.py" in findings[0].file_path

    def test_excludes_patterns(self, tmp_path):
        vendor = tmp_path / "vendor"
        vendor.mkdir()
        (vendor / "lib.py").write_text("SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'")

        rules = [_make_rule()]
        findings = scan_directory(tmp_path, rules, exclude_patterns=["vendor"])
        assert findings == []

    def test_respects_depth(self, tmp_path):
        deep = tmp_path / "a" / "b" / "c"
        deep.mkdir(parents=True)
        (deep / "secret.py").write_text("SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'")

        rules = [_make_rule()]
        findings = scan_directory(tmp_path, rules, depth=2)
        assert findings == []
