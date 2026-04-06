"""Tests for the entropy analysis module."""

from portcullis.entropy import classify_charset, is_high_entropy, shannon_entropy


class TestShannonEntropy:
    def test_empty_string(self):
        assert shannon_entropy("") == 0.0

    def test_single_char(self):
        assert shannon_entropy("aaaa") == 0.0

    def test_two_chars_equal(self):
        # "ab" repeated: equal distribution of 2 chars = 1 bit
        ent = shannon_entropy("abababab")
        assert abs(ent - 1.0) < 0.01

    def test_high_entropy_random(self):
        # Simulated high-entropy string
        s = "aB3$xZ9!kL2@mN7#"
        ent = shannon_entropy(s)
        assert ent > 3.5

    def test_low_entropy_repeated(self):
        s = "aaaaaaaabbbb"
        ent = shannon_entropy(s)
        assert ent < 1.5


class TestClassifyCharset:
    def test_hex(self):
        assert classify_charset("0123456789abcdef") == "hex"

    def test_base64(self):
        assert classify_charset("ABCDabcd1234+/==") == "base64"

    def test_generic(self):
        assert classify_charset("hello world!@#") == "generic"


class TestIsHighEntropy:
    def test_short_string_never_high(self):
        assert not is_high_entropy("abc")

    def test_low_entropy_string(self):
        assert not is_high_entropy("aaaaaaaaaa")

    def test_high_entropy_string(self):
        assert is_high_entropy("aB3$xZ9!kL2@mN7#pQ4rS")

    def test_explicit_threshold(self):
        s = "abcdefgh"
        ent = shannon_entropy(s)
        assert is_high_entropy(s, threshold=ent - 0.1)
        assert not is_high_entropy(s, threshold=ent + 0.1)
