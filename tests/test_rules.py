"""Tests for built-in rules and rule loading."""

from portcullis.rules import load_builtin_rules
from portcullis.scanner import scan_content


class TestBuiltinRules:
    def test_loads_rules(self):
        rules = load_builtin_rules()
        assert len(rules) > 10
        for rule in rules:
            assert rule.id
            assert rule.name
            assert rule.severity in ("critical", "high", "medium", "low")
            # Ensure pattern compiles
            assert rule.compiled_pattern

    def test_rule_ids_unique(self):
        rules = load_builtin_rules()
        ids = [r.id for r in rules]
        dupes = [x for x in ids if ids.count(x) > 1]
        assert len(ids) == len(set(ids)), f"Duplicate rule IDs: {dupes}"


class TestBuiltinDetection:
    """Verify built-in rules detect known secret patterns."""

    def _scan(self, content: str) -> list:
        rules = load_builtin_rules()
        return scan_content(content, rules, "test.txt")

    def test_aws_access_key(self):
        findings = self._scan("aws_key = AKIA1234567890ABCDEF")
        assert any(f.rule_id == "aws-access-key" for f in findings)

    def test_aws_access_key_in_env_assignment(self):
        """Regression: a key directly after '=' (the usual .env format) was missed."""
        findings = self._scan("AWS_KEY=AKIA1234567890ABCDEF")
        hits = [f for f in findings if f.rule_id == "aws-access-key"]
        assert len(hits) == 1
        assert hits[0].matched_text == "AKIA1234567890ABCDEF"

    def test_aws_example_key_filtered(self):
        findings = self._scan("aws_key = AKIAIOSFODNN7EXAMPLE")
        aws_findings = [f for f in findings if f.rule_id == "aws-access-key"]
        assert aws_findings == []

    def test_github_pat(self):
        token = "ghp_" + "A" * 36
        findings = self._scan(f"token = {token}")
        assert any(f.rule_id == "github-pat" for f in findings)

    def test_private_key_pem(self):
        findings = self._scan("-----BEGIN RSA PRIVATE KEY-----")
        assert any(f.rule_id == "private-key-pem" for f in findings)

    def test_jwt_token(self):
        header = "eyJhbGciOiJIUzI1NiJ9"
        payload = "eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        sig = "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        jwt = f"{header}.{payload}.{sig}"
        findings = self._scan(f"auth = {jwt}")
        assert any(f.rule_id == "jwt-token" for f in findings)

    def test_slack_webhook(self):
        # Build URL dynamically to avoid GitHub push protection
        url = "https://hooks.slack.com/services/" + "T" + "0" * 8 + "/" + "B" + "0" * 8 + "/" + "X" * 24
        findings = self._scan(f"webhook = {url}")
        assert any(f.rule_id == "slack-webhook" for f in findings)

    def test_database_url(self):
        findings = self._scan("DATABASE_URL=postgres://admin:s3cret@db.prod.internal:5432/mydb")
        assert any(f.rule_id == "database-url" for f in findings)

    def test_database_url_localhost_filtered(self):
        findings = self._scan("DATABASE_URL=postgres://user:pass@localhost:5432/dev")
        db_findings = [f for f in findings if f.rule_id == "database-url"]
        assert db_findings == []

    def test_stripe_key(self):
        # Build key dynamically to avoid GitHub push protection
        key = "sk_live_" + "abcdefghijklmnopqrstuvwxyz"
        findings = self._scan(f"stripe_key = {key}")
        assert any(f.rule_id == "stripe-secret-key" for f in findings)

    def test_google_api_key(self):
        findings = self._scan("key = AIzaSyA1234567890abcdefghijklmnopqrstuvw")
        assert any(f.rule_id == "google-api-key" for f in findings)

    def test_sendgrid_api_key(self):
        key = "SG.abcdefghijklmnopqrstuv.abcdefghijklmnopqrstuvwxyz01234567890123456"
        findings = self._scan(f"sendgrid = {key}")
        assert any(f.rule_id == "sendgrid-api-key" for f in findings)
