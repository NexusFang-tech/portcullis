"""Tests for the git history audit module."""

from pathlib import Path

from git import Repo

from portcullis.audit import audit_repo
from portcullis.models import Rule


def _make_rule(**kwargs) -> Rule:
    defaults = {
        "id": "test-rule",
        "name": "Test Rule",
        "severity": "high",
        "pattern": r"SECRET_KEY\s*=\s*['\"]([A-Za-z0-9]{20,})['\"]",
    }
    defaults.update(kwargs)
    return Rule(**defaults)


def _init_repo(tmp_path: Path) -> Repo:
    """Create a fresh git repo with an initial commit."""
    repo = Repo.init(tmp_path)
    repo.config_writer().set_value("user", "name", "Test").release()
    repo.config_writer().set_value("user", "email", "test@test.com").release()
    readme = tmp_path / "README.md"
    readme.write_text("# Test")
    repo.index.add(["README.md"])
    repo.index.commit("Initial commit")
    return repo


class TestAuditRepo:
    def test_finds_secret_in_history(self, tmp_path):
        repo = _init_repo(tmp_path)

        # Add a secret in a commit
        config = tmp_path / "config.py"
        config.write_text("SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'")
        repo.index.add(["config.py"])
        repo.index.commit("Add config")

        # Remove it in a later commit
        config.write_text("SECRET_KEY = os.environ['SECRET_KEY']")
        repo.index.add(["config.py"])
        repo.index.commit("Remove hardcoded secret")

        rules = [_make_rule()]
        findings = audit_repo(tmp_path, rules)

        # Should still find the secret from the earlier commit
        assert len(findings) >= 1
        assert any(f.rule_id == "test-rule" for f in findings)
        assert any(f.commit_sha is not None for f in findings)

    def test_no_secrets(self, tmp_path):
        repo = _init_repo(tmp_path)
        clean = tmp_path / "app.py"
        clean.write_text("x = 42")
        repo.index.add(["app.py"])
        repo.index.commit("Clean code")

        rules = [_make_rule()]
        findings = audit_repo(tmp_path, rules)
        assert findings == []

    def test_max_commits(self, tmp_path):
        repo = _init_repo(tmp_path)

        # Create multiple commits with secrets
        for i in range(5):
            f = tmp_path / f"file{i}.py"
            f.write_text(f"SECRET_KEY = 'AbCdEfGhIjKlMnOpQr{i:02d}UvWx'")
            repo.index.add([f"file{i}.py"])
            repo.index.commit(f"Commit {i}")

        rules = [_make_rule()]
        all_findings = audit_repo(tmp_path, rules)
        limited = audit_repo(tmp_path, rules, max_commits=2)

        assert len(limited) <= len(all_findings)

    def test_deduplicates_across_commits(self, tmp_path):
        repo = _init_repo(tmp_path)

        config = tmp_path / "config.py"
        config.write_text("SECRET_KEY = 'AbCdEfGhIjKlMnOpQrStUvWx'")
        repo.index.add(["config.py"])
        repo.index.commit("Add config")

        # Touch another file but don't change config
        other = tmp_path / "other.py"
        other.write_text("x = 1")
        repo.index.add(["other.py"])
        repo.index.commit("Add other")

        rules = [_make_rule()]
        findings = audit_repo(tmp_path, rules)

        # Same blob in multiple commits should only appear once
        config_findings = [f for f in findings if "config.py" in f.file_path]
        assert len(config_findings) == 1
