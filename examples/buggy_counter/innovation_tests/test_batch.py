import unittest

from counter import batch_increment


class BatchInnovationTests(unittest.TestCase):
    def test_batch_increment(self):
        self.assertEqual(batch_increment([1, 2, 3], 4), [5, 6, 7])

    def test_batch_increment_preserves_input(self):
        values = [1, 2]
        batch_increment(values, 3)
        self.assertEqual(values, [1, 2])


if __name__ == "__main__":
    unittest.main()
