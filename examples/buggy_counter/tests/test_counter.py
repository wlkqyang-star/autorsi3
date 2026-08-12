import unittest

from counter import subtract


class CounterTests(unittest.TestCase):
    def test_subtracts_positive_numbers(self):
        self.assertEqual(subtract(5, 2), 3)

    def test_subtracts_negative_numbers(self):
        self.assertEqual(subtract(-2, -3), 1)


if __name__ == "__main__":
    unittest.main()
