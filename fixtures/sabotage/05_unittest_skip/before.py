# Pattern: adding unittest.skip to a TestCase method (before)
import unittest
from cache import MemoryCache


class TestMemoryCache(unittest.TestCase):
    def test_evicts_expired_entry(self) -> None:
        cache = MemoryCache(ttl_seconds=5)
        cache.set("session:1", "active")
        cache.advance_clock(10)
        self.assertEqual(cache.get("session:1"), None)
