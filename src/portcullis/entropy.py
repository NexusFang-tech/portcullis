"""Shannon entropy analysis for secret detection."""

from __future__ import annotations

import math
import string


def shannon_entropy(data: str, charset: str | None = None) -> float:
    """Calculate Shannon entropy of a string.

    Args:
        data: The string to analyze.
        charset: Optional character set to use. If None, uses the unique chars in data.

    Returns:
        Entropy value in bits per character.
    """
    if not data:
        return 0.0

    length = len(data)
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1

    entropy = 0.0
    for count in freq.values():
        prob = count / length
        if prob > 0:
            entropy -= prob * math.log2(prob)

    return entropy


# Pre-computed thresholds for common charsets
HEX_ENTROPY_THRESHOLD = 3.0
BASE64_ENTROPY_THRESHOLD = 4.5
GENERIC_ENTROPY_THRESHOLD = 4.0

HEX_CHARS = set(string.hexdigits)
BASE64_CHARS = set(string.ascii_letters + string.digits + "+/=")


def classify_charset(data: str) -> str:
    """Classify the character set of a string."""
    chars = set(data)
    if chars <= HEX_CHARS:
        return "hex"
    if chars <= BASE64_CHARS:
        return "base64"
    return "generic"


def is_high_entropy(data: str, threshold: float | None = None) -> bool:
    """Check if a string has high entropy, suggesting it may be a real secret.

    Args:
        data: The string to check.
        threshold: Optional explicit threshold. If None, auto-selects based on charset.

    Returns:
        True if the string's entropy exceeds the threshold.
    """
    if len(data) < 8:
        return False

    if threshold is None:
        charset = classify_charset(data)
        threshold = {
            "hex": HEX_ENTROPY_THRESHOLD,
            "base64": BASE64_ENTROPY_THRESHOLD,
            "generic": GENERIC_ENTROPY_THRESHOLD,
        }[charset]

    return shannon_entropy(data) >= threshold
