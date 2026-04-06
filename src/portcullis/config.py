"""Configuration file support for portcullis."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class PortcullisConfig:
    """Parsed .portcullis.yml configuration."""

    exclude_patterns: list[str] = field(default_factory=list)
    severity_filter: str | None = None
    custom_rule_files: list[str] = field(default_factory=list)
    max_depth: int | None = None


def load_config(path: Path | None = None) -> PortcullisConfig:
    """Load configuration from a .portcullis.yml file.

    Args:
        path: Explicit config path. If None, searches for .portcullis.yml in CWD.

    Returns:
        Parsed configuration, or defaults if no config file found.
    """
    if path is None:
        path = Path.cwd() / ".portcullis.yml"

    if not path.exists():
        return PortcullisConfig()

    with open(path) as f:
        data = yaml.safe_load(f)

    if not data:
        return PortcullisConfig()

    return PortcullisConfig(
        exclude_patterns=data.get("exclude", []),
        severity_filter=data.get("severity", None),
        custom_rule_files=data.get("custom_rules", []),
        max_depth=data.get("max_depth", None),
    )
