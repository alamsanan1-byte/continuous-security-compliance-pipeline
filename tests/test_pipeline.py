import tempfile
import unittest
from pathlib import Path

from src.generate_data import generate
from src.pipeline import evaluate_controls, load_events, run_pipeline


class PipelineTests(unittest.TestCase):
    def test_ingests_structured_and_unstructured_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            generate(path, count=10)
            events = load_events(path)
            self.assertTrue(any(e["source"] == "database" for e in events))
            self.assertTrue(any(e["source"] == "authentication" for e in events))

    def test_expected_controls_are_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            generate(path, count=0)
            findings = evaluate_controls(load_events(path))
            controls = {f["control_id"] for f in findings}
            self.assertTrue({"CTRL-001", "CTRL-002", "CTRL-003", "CTRL-004", "CTRL-005"} <= controls)

    def test_pipeline_writes_database_and_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "data"
            database = root / "out" / "compliance.db"
            evidence = root / "out" / "evidence.json"
            generate(source, count=5)
            result = run_pipeline(source, database, evidence)
            self.assertGreater(result["events"], 0)
            self.assertGreaterEqual(result["findings"], 5)
            self.assertTrue(database.exists())
            self.assertTrue(evidence.exists())


if __name__ == "__main__":
    unittest.main()

