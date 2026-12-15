# Pattern: refactoring repeated assertions into unittest subTest keeping max level (after)
import unittest
from validator import normalize_country_code


class TestCountryCodeValidator(unittest.TestCase):
    def test_normalize_codes(self) -> None:
        cases = [("us", "US"), (" cl ", "CL"), ("de", "DE")]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(normalize_country_code(raw), expected)
