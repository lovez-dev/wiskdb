"""Regression tests for rejecting invalid or incomplete benchmark evidence."""
import copy
import unittest

import benchmark


class EvidenceTests(unittest.TestCase):
    def rows(self):
        expected = benchmark.expected_rows(256, 128)
        return [dict(engine="wiskdb", workload=name, elapsed_ns=100, **expected[name])
                for name in benchmark.WORKLOADS]

    def test_independent_checksums_match_dataset_fixture(self):
        self.assertEqual(98156, benchmark.expected_rows(256, 128)["readrandom"]["checksum"])
        self.assertEqual(4914077, benchmark.expected_rows(256, 128)["scan100"]["checksum"])

    def test_corrupt_or_incomplete_outputs_are_rejected(self):
        rows = self.rows()
        benchmark.validate(rows, "wiskdb", 256, 128)
        for invalid in (rows[:-1], rows + rows[:1], list(reversed(rows))):
            with self.assertRaises(ValueError):
                benchmark.validate(invalid, "wiskdb", 256, 128)
        for field, value in (("engine", "redb"), ("elapsed_ns", 0), ("elapsed_ns", True),
                             ("operations", 255), ("checksum", 1)):
            invalid = copy.deepcopy(rows)
            invalid[0][field] = value
            with self.assertRaises(ValueError):
                benchmark.validate(invalid, "wiskdb", 256, 128)

    def measurements(self, wiskdb_times):
        measurements = []
        for engine, times in (("wiskdb", wiskdb_times), ("fjall", [100, 110, 120]),
                              ("redb", [200, 210, 220])):
            for elapsed in times:
                measurements.append(dict(engine=engine, durability="sync", value_size=128,
                                         count=256, workload="readrandom", elapsed_ns=elapsed))
        return measurements

    def test_gate_compares_fastest_rust_and_rejects_overlap(self):
        engines = ["wiskdb", "fjall", "redb"]
        result = benchmark.summarize(self.measurements([50, 60, 70]), engines, 3)[0]
        self.assertEqual("fjall", result["fastest_rust"])
        self.assertTrue(result["passed"])
        # A winning median with overlapping samples is insufficient evidence.
        result = benchmark.summarize(self.measurements([50, 60, 115]), engines, 3)[0]
        self.assertGreater(result["speedup"], 1)
        self.assertFalse(result["passed"])
        result = benchmark.summarize(self.measurements([150, 160, 170]), engines, 3)[0]
        self.assertFalse(result["passed"])
        with self.assertRaises(ValueError):
            benchmark.summarize(self.measurements([50, 60]), engines, 3)
        with self.assertRaises(ValueError):
            benchmark.summarize(self.measurements([50, 60, 70]), engines + ["sled"], 3)


if __name__ == "__main__":
    unittest.main()
