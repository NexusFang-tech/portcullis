"""Tests for the CLI interface."""

from portcullis.cli import build_parser, main


class TestBuildParser:
    def test_scan_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--path", "/tmp", "--format", "json"])
        assert args.command == "scan"
        assert args.output_format == "json"

    def test_audit_subcommand(self):
        parser = build_parser()
        args = parser.parse_args(["audit", "--path", "/tmp", "--max-commits", "10"])
        assert args.command == "audit"
        assert args.max_commits == 10

    def test_severity_filter(self):
        parser = build_parser()
        args = parser.parse_args(["scan", "--severity", "critical"])
        assert args.severity == "critical"


class TestMainScan:
    def test_scan_clean_directory(self, tmp_path):
        (tmp_path / "clean.py").write_text("x = 42")
        rc = main(["scan", "--path", str(tmp_path), "--format", "json"])
        assert rc == 0

    def test_scan_with_secret(self, tmp_path):
        (tmp_path / "config.py").write_text(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
        )
        rc = main(["scan", "--path", str(tmp_path), "--format", "json"])
        assert rc == 1

    def test_scan_invalid_path(self, tmp_path):
        rc = main(["scan", "--path", str(tmp_path / "nonexistent")])
        assert rc == 1
