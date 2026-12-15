# Pattern: replacing self.assertEqual with plain assert == at equivalent level 3 (before)
import unittest
from ledger import apply_credit


class TestLedgerCredits(unittest.TestCase):
    def test_apply_credit_updates_balance(self) -> None:
        balance = apply_credit(initial=300, credit=200)
        self.assertEqual(balance, 500)
