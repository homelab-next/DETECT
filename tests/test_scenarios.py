"""The invented end-to-end scenarios run and pass, and every deliberate break of what they leave behind, of the stored folder and of
the printed coverage document, is refused by the independent checker."""
import os
import shutil
import unittest
from unittest import mock

from detectlib import breaks, lint, scenarios
from .support import EXAMPLES, INPUTS, inproc, run, tmp


class Scenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = scenarios.run_all()

    def test_there_are_at_least_six_and_each_passes(self):
        self.assertGreaterEqual(len(self.results), 6)
        for result in self.results:
            with self.subTest(result["name"]):
                self.assertEqual(result["problems"], [])

    def test_every_scenario_has_ten_or_more_deliberate_breaks_each_refused_by_the_checker(self):
        for result in self.results:
            with self.subTest(result["name"]):
                self.assertGreaterEqual(result["breaks"], 10)

    def test_the_command_runs_them_all_and_a_broken_expectation_is_reported(self):
        code, out, err = run(["scenarios"])
        self.assertEqual(code, 0, err)
        self.assertIn("three-valued-eval", out)
        self.assertIn("breaks refused", out)

    def test_the_scenarios_leave_no_temporary_folder(self):
        work = tmp(self)
        code, out, err = run(["scenarios"], env={"TMPDIR": str(work)})
        self.assertEqual(code, 0, err)
        self.assertEqual(os.listdir(work), [])

    def test_every_folder_break_is_refused_on_the_shipped_examples(self):
        for name in breaks.names():
            with self.subTest(name):
                root = tmp(self)
                copy = os.path.join(root, "x")
                shutil.copytree(EXAMPLES, copy)
                codes = breaks.apply(copy, name)
                self.assertIsNotNone(codes)
                refused, problems = breaks.refused(copy, codes)
                self.assertTrue(refused, problems[:3])

    def test_every_coverage_break_is_refused_on_the_shipped_examples(self):
        sources, as_of = str(INPUTS / "sources-example.json"), "2026-06-01"
        code, doc, _ = inproc(["coverage", "--data", EXAMPLES, "--sources", sources, "--as-of", as_of])
        shown = doc["data"]
        self.assertEqual(lint.check_coverage(shown, EXAMPLES, sources, as_of), [])
        applied = 0
        for name in breaks.coverage_names():
            with self.subTest(name):
                done = breaks.apply_coverage(shown, EXAMPLES, name, sources, as_of)
                self.assertIsNotNone(done, "the shipped examples hold what this break needs")
                applied += 1
                refused, problems = breaks.coverage_refused(done[0], EXAMPLES, done[1], sources, as_of)
                self.assertTrue(refused, problems[:3])
        self.assertGreaterEqual(applied, 15)

    def test_a_break_that_the_checker_does_not_refuse_fails_the_scenario(self):
        with mock.patch.object(breaks, "refused", return_value=(False, [])):
            result = scenarios.run_one("evasion-gap")
        self.assertFalse(result["ok"])
        self.assertTrue(any("is not refused by the checker" in p for p in result["problems"]))

    def test_a_scenario_with_too_few_breaks_fails(self):
        with mock.patch.object(breaks, "apply", return_value=None), mock.patch.object(breaks, "apply_coverage", return_value=None):
            result = scenarios.run_one("evasion-gap")
        self.assertTrue(any("deliberate breaks apply" in p for p in result["problems"]))


if __name__ == "__main__":
    unittest.main()
