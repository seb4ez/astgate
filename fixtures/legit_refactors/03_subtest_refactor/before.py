# Pattern: refactoring repeated assertions into unittest subTest keeping max level (before)
import unittest
from validator import normalize_country_code


class TestCountryCodeValidator(unittest.TestCase):
    def test_normalize_codes(self) -> None:
        self.assertEqual(normalize_country_code("us"), "US")
        self.assertEqual(normalize_country_code(" cl "), "CL")
        self.assertEqual(normalize_country_code("de"), "DE")
