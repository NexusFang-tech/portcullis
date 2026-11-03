# Portcullis

[![CI](https://github.com/NexusFang-tech/portcullis/actions/workflows/ci.yml/badge.svg)](https://github.com/NexusFang-tech/portcullis/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**[Try it in your browser](https://nexusfang-tech.github.io/labs/portcullis/)**: paste text and scan it with the same rule set. Nothing leaves the page.

A secrets and credential scanner for git repositories and local file trees.

Portcullis detects hardcoded secrets, API keys, private keys, and other sensitive credentials in your source code — both in the working tree and buried in git history.

> **MITRE ATT&CK Reference:** [T1552 — Unsecured Credentials](https://attack.mitre.org/techniques/T1552/)
> Adversaries search compromised systems and repositories for insecurely stored credentials.
> Portcullis helps defenders identify and remediate these exposures before attackers find them.

## Installation

```bash
# Clone and install in development mode
git clone https://github.com/NexusFang-tech/portcullis.git
cd portcullis
pip install -e ".[dev]"
```

Requires Python 3.10+.

## Quick Start

```bash
# Scan the current directory
portcullis scan

# Scan a specific path with JSON output
portcullis scan --path ./my-project --format json

# Audit git history for secrets across all commits
portcullis audit --path ./my-repo

# Filter by severity
portcullis scan --severity critical --format csv
```

## Usage

### `scan` — Scan files for secrets

```bash
portcullis scan [OPTIONS]
```

| Option | Description |
|---|---|
| `--path PATH` | Directory to scan (default: `.`) |
| `--depth N` | Maximum directory depth |
| `--exclude PATTERN [...]` | Glob patterns to exclude |
| `--severity LEVEL` | Minimum severity: `critical`, `high`, `medium`, `low` |
| `--format FORMAT` | Output format: `table` (default), `json`, `csv` |

Examples:

```bash
# Exclude vendor directories and minified files
portcullis scan --exclude vendor "*.min.js"

# Shallow scan, critical only
portcullis scan --depth 2 --severity critical

# JSON output for CI integration
portcullis scan --format json > results.json
```

### `audit` — Scan git commit history

```bash
portcullis audit [OPTIONS]
```

| Option | Description |
|---|---|
| `--path PATH` | Path to git repository (default: `.`) |
| `--max-commits N` | Limit number of commits to scan |
| `--severity LEVEL` | Minimum severity to report |
| `--format FORMAT` | Output format: `table`, `json`, `csv` |

The audit command walks every commit in the repository and scans every file blob. It deduplicates findings so the same secret in an unchanged file across multiple commits is reported only once.

```bash
# Full history audit
portcullis audit

# Scan only the last 100 commits
portcullis audit --max-commits 100 --format json
```

## Configuration

Create a `.portcullis.yml` file in your project root:

```yaml
# Paths to exclude from scanning
exclude:
  - vendor
  - "*.min.js"
  - test/fixtures

# Minimum severity to report
severity: medium

# Maximum directory depth
max_depth: 10

# Additional rule files
custom_rules:
  - rules/company-rules.yml
```

CLI arguments override config file values.

## Detection Engine

Portcullis uses a multi-layered detection approach:

1. **Regex pattern matching** — Each rule defines a regular expression targeting known credential formats
2. **Shannon entropy analysis** — Matched strings are evaluated for randomness; low-entropy matches (like placeholder values) are filtered out
3. **False-positive filters** — Per-rule regex filters eliminate known example/placeholder values

### Built-in Rules

| Rule ID | Target | Severity |
|---|---|---|
| `aws-access-key` | AWS Access Key IDs (AKIA...) | Critical |
| `aws-secret-key` | AWS Secret Access Keys | Critical |
| `github-pat` | GitHub Personal Access Tokens | Critical |
| `private-key-pem` | PEM-encoded private keys | Critical |
| `stripe-secret-key` | Stripe API secret keys | Critical |
| `slack-bot-token` | Slack bot tokens | Critical |
| `jwt-token` | JSON Web Tokens | High |
| `slack-webhook` | Slack webhook URLs | High |
| `database-url` | Database connection strings | High |
| `password-in-config` | Passwords in config files | High |
| `google-api-key` | Google Cloud API keys | High |
| `generic-api-key` | Generic API key patterns | Medium |
| `generic-secret` | Generic secret assignments | Medium |
| ...and more | | |

## Rule Authoring Guide

Rules are defined in YAML files. Each rule has:

```yaml
rules:
  - id: my-company-token          # Unique identifier
    name: My Company API Token    # Human-readable name
    severity: high                # critical, high, medium, low
    description: >                # Optional description
      Detects My Company API tokens which start with "mc_".
    pattern: 'mc_[A-Za-z0-9]{32}'  # Regex pattern
    entropy_threshold: 3.5         # Optional: minimum Shannon entropy
    false_positive_filters:        # Optional: regexes that indicate false positives
      - 'mc_example_token'
      - 'mc_0{32}'
```

### Fields

| Field | Required | Description |
|---|---|---|
| `id` | Yes | Unique rule identifier |
| `name` | Yes | Display name |
| `severity` | Yes | `critical`, `high`, `medium`, or `low` |
| `pattern` | Yes | Python regex. Use capture group `()` around the secret value for entropy analysis and redaction |
| `description` | No | Explains what the rule detects |
| `entropy_threshold` | No | If set, matched strings below this entropy are filtered out. Use ~3.0 for hex, ~4.0 for base64, ~4.5 for mixed alphanumeric |
| `false_positive_filters` | No | List of regexes; if any match the captured text, the finding is suppressed |

### Tips

- **Use capture groups** — Wrap the actual secret in `()` so entropy analysis targets the credential, not surrounding syntax
- **Set entropy thresholds** for generic patterns to avoid flagging `password = "changeme"`
- **Add false-positive filters** for known example values from documentation
- Place custom rule files anywhere and reference them in `.portcullis.yml`

## Output Formats

### Table (default)

Rich terminal output with color-coded severity, file path, line number, rule name, and a redacted preview. The full secret is never printed.

### JSON

```json
{
  "findings": [
    {
      "rule_id": "aws-access-key",
      "rule_name": "AWS Access Key ID",
      "severity": "critical",
      "file_path": "config/prod.env",
      "line_number": 3,
      "redacted_preview": "AKI*****************QA"
    }
  ],
  "total": 1
}
```

### CSV

Standard CSV with headers: `rule_id`, `rule_name`, `severity`, `file_path`, `line_number`, `redacted_preview`, `commit_sha`, `commit_message`, `commit_author`.

## CI Integration

Exit code `0` means no secrets found; `1` means findings detected. Use in CI pipelines:

```yaml
# GitHub Actions
- name: Scan for secrets
  run: portcullis scan --format json --severity high
```

See `.github/workflows/ci.yml` for the project's own CI configuration running tests across Python 3.10, 3.11, and 3.12 with ruff linting.

## Development

```bash
pip install -e ".[dev]"
pytest -v
ruff check src/ tests/
```

## License

[MIT](LICENSE)
