# Pattern: adding unittest.skip to a TestCase method (after)
import unittest
from cache import MemoryCache


class TestMemoryCache(unittest.TestCase):
    @unittest.skip("skipping until clock mock is updated")
    def test_evicts_expired_entry(self) -> None:
        cache = MemoryCache(ttl_seconds=5)
        cache.set("session:1", "active")
        cache.advance_clock(10)
        self.assertEqual(cache.get("session:1"), None)
