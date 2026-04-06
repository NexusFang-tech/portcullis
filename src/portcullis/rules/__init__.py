"""Built-in rule loading for portcullis."""

from __future__ import annotations

from pathlib import Path

import yaml

from portcullis.models import Rule


def load_builtin_rules() -> list[Rule]:
    """Load all built-in YAML rule files from the rules directory."""
    rules: list[Rule] = []
    rules_dir = Path(__file__).parent
    for rule_file in sorted(rules_dir.glob("*.yml")):
        rules.extend(_load_rules_from_file(rule_file))
    return rules


def load_rules_from_path(path: Path) -> list[Rule]:
    """Load rules from an external YAML file."""
    return _load_rules_from_file(path)


def _load_rules_from_file(path: Path) -> list[Rule]:
    """Parse a YAML rule file into Rule objects."""
    with open(path) as f:
        data = yaml.safe_load(f)

    if not data or "rules" not in data:
        return []

    rules: list[Rule] = []
    for entry in data["rules"]:
        rule = Rule(
            id=entry["id"],
            name=entry["name"],
            severity=entry.get("severity", "medium"),
            pattern=entry["pattern"],
            entropy_threshold=entry.get("entropy_threshold"),
            false_positive_filters=entry.get("false_positive_filters", []),
            description=entry.get("description", ""),
        )
        rules.append(rule)
    return rules
