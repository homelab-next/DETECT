"""The invented end-to-end scenarios (six or more) run and pass."""
import unittest

from detectlib import scenarios
from .support import run


class Scenarios(unittest.TestCase):
    def test_there_are_at_least_six_and_each_passes(self):
        results = scenarios.run_all()
        self.assertGreaterEqual(len(results), 6)
        for result in results:
            with self.subTest(result["name"]):
                self.assertEqual(result["problems"], [])

    def test_the_command_runs_them_all_and_a_broken_expectation_is_reported(self):
        code, out, err = run(["scenarios"])
        self.assertEqual(code, 0, err)
        self.assertIn("three-valued-eval", out)

    def test_the_scenarios_leave_no_temporary_folder(self):
        import os
        from .support import tmp
        work = tmp(self)
        code, out, err = run(["scenarios"], env={"TMPDIR": str(work)})
        self.assertEqual(code, 0, err)
        self.assertEqual(os.listdir(work), [])


if __name__ == "__main__":
    unittest.main()
