import tempfile
import unittest
from pathlib import Path

from zk_ngn_auth.benchmark import run_benchmark, write_csv, write_json


class BenchmarkTests(unittest.TestCase):
    def test_small_benchmark_and_outputs(self):
        result = run_benchmark(iterations=10, warmup=1)
        self.assertEqual(result["iterations"], 10)
        self.assertIn("zkp_prove", result["metrics"])
        self.assertGreater(
            result["payload_bytes"]["zkp_authentication_json"],
            result["payload_bytes"]["hmac_authentication_json"],
        )
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "result.json"
            csv_path = Path(directory) / "result.csv"
            write_json(result, json_path)
            write_csv(result, csv_path)
            self.assertGreater(json_path.stat().st_size, 100)
            self.assertGreater(csv_path.stat().st_size, 100)


if __name__ == "__main__":
    unittest.main()

