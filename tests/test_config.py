"""Tests for config file loading."""

from portcullis.config import load_config


class TestLoadConfig:
    def test_missing_file_returns_defaults(self, tmp_path):
        config = load_config(tmp_path / ".portcullis.yml")
        assert config.exclude_patterns == []
        assert config.severity_filter is None

    def test_loads_config(self, tmp_path):
        cfg = tmp_path / ".portcullis.yml"
        cfg.write_text(
            """
exclude:
  - vendor
  - "*.min.js"
severity: high
max_depth: 5
custom_rules:
  - rules/custom.yml
"""
        )
        config = load_config(cfg)
        assert "vendor" in config.exclude_patterns
        assert config.severity_filter == "high"
        assert config.max_depth == 5
        assert "rules/custom.yml" in config.custom_rule_files

    def test_empty_file(self, tmp_path):
        cfg = tmp_path / ".portcullis.yml"
        cfg.write_text("")
        config = load_config(cfg)
        assert config.exclude_patterns == []
