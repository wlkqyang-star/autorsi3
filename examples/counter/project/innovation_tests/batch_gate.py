from counter import batch_increment


raise SystemExit(0 if batch_increment([1, 3, 5], 2) == [3, 5, 7] else 1)
