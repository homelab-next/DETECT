"""The checker over folders: the clean folder lints as expected; each invariant fires on a one-break mutation; the derived
states, fixtures words and coverage (every uncounted reason); the answer and coverage checks; the command line."""
import contextlib
import copy
import io
import json
import os
import unittest

from detectlib import lint
from . import lintdata as L

KIND = {"rules": "rule", "fixtures": "fixture", "correlations": "correlation", "requests": "request"}
LOGIC_NOTES = 2        # the clean folder holds one invalid and one over-limit rule: each is noted, as the design says


def codes(lines):
    return {line.split()[0] for line in lines}


def edit(recs, sub, name, change, reseal=True):
    out = copy.deepcopy(recs)
    change(out[sub][name])
    if reseal and sub in KIND:
        L.seal(KIND[sub], out[sub][name])
    return out


def rename(recs, sub, old, new, new_id):
    out = copy.deepcopy(recs)
    rec = out[sub].pop(old)
    rec["id"] = new_id
    if sub in KIND:
        L.seal(KIND[sub], rec)
    out[sub][new] = rec
    return out


class Base(unittest.TestCase):
    def folder(self, recs=None):
        work = L.tmp(self)
        self.work = work
        folder = os.path.join(work, "f")
        L.write(folder, recs if recs is not None else L.records())
        self.snap = os.path.join(work, "s.json")
        L.write_snapshot(self.snap)
        self.src = os.path.join(work, "src.json")
        L.write_sources(self.src)
        return folder

    def lint(self, recs=None, snap=True, **kw):
        folder = self.folder(recs)
        return lint.check_folder(folder, [self.snap] if snap else [], kw.get("sources", self.src))

    def assertFires(self, recs, code, snap=True):
        problems, notes = self.lint(recs, snap)
        self.assertIn(code, codes(problems), (problems, notes))

    def assertNotes(self, recs, code, snap=True):
        problems, notes = self.lint(recs, snap)
        self.assertEqual(problems, [], problems)
        self.assertIn(code, codes(notes), notes)


class CleanFolder(Base):
    def test_the_clean_folder_has_no_problem_and_only_the_two_logic_notes(self):
        problems, notes = self.lint()
        self.assertEqual(problems, [])
        self.assertEqual(len(notes), LOGIC_NOTES, notes)
        self.assertEqual(codes(notes), {"D66", "D67"})

    def test_without_the_snapshot_the_checked_record_is_noted_as_not_known_fresh(self):
        problems, notes = self.lint(snap=False)
        self.assertEqual(problems, [])
        self.assertTrue(any(n.startswith("D42") and "not known" in n for n in notes), notes)

    def test_the_checker_is_deterministic(self):
        folder = self.folder()
        a = lint.check_folder(folder, [self.snap], self.src)
        self.assertEqual(a, lint.check_folder(folder, [self.snap], self.src))

    def test_an_empty_folder_is_noted_not_refused(self):
        w = L.tmp(self)
        problems, notes = lint.check_folder(w)
        self.assertEqual(problems, [])
        self.assertTrue(notes)

    def test_an_unreadable_folder_raises(self):
        with self.assertRaises(lint.FolderUnreadable):
            lint.check_folder(os.path.join(L.tmp(self), "nothing-here"))


class Ids(Base):
    def test_d01_rule_id_shape(self):
        self.assertFires(rename(L.records(), "rules", "det.no-fixtures@1.json", "det.Bad@1.json", "det.Bad"), "D01")

    def test_d02_fixture_id_shape(self):
        self.assertFires(rename(L.records(), "fixtures", "fix.failed-few.json", "fix.Bad.json", "fix.Bad"), "D02")

    def test_d03_correlation_id_shape(self):
        self.assertFires(rename(L.records(), "correlations", "corr.login-then-archive.json", "corr.-x.json", "corr.-x"), "D03")

    def test_d04_request_id_shape(self):
        self.assertFires(rename(L.records(), "requests", "DRQ-0002.json", "DRQ-2.json", "DRQ-2"), "D04")

    def test_d05_decision_id_shape(self):
        self.assertFires(rename(L.records(), "decisions", "DEC-0001.json", "DEC-1.json", "DEC-1"), "D05")

    def test_the_file_name_must_say_the_id(self):
        recs = L.records()
        recs["rules"]["det.other@1.json"] = recs["rules"].pop("det.no-fixtures@1.json")
        self.assertFires(recs, "D01")

    def test_d38_one_id_and_version_in_two_files(self):
        recs = L.records()
        recs["rules"]["det.many-failed-logins@02.json"] = copy.deepcopy(recs["rules"]["det.many-failed-logins@2.json"])
        problems, _ = self.lint(recs)
        self.assertTrue(any(p.startswith("D38") and "duplicate id" in p for p in problems), problems)

    def test_two_versions_of_one_id_are_not_a_duplicate(self):
        problems, _ = self.lint()
        self.assertFalse(any(p.startswith("D38") for p in problems))

    def test_a_rule_without_a_version_in_its_name_is_refused(self):
        recs = L.records()
        recs["rules"]["det.no-fixtures.json"] = recs["rules"].pop("det.no-fixtures@1.json")
        self.assertFires(recs, "D01")

    def test_version_must_be_an_integer(self):
        for bad in ("1", 1.5, True, 0, -1, None):
            with self.subTest(bad=bad):
                recs = edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r.update(version=bad))
                self.assertFires(recs, "D01")

    def test_the_name_and_the_version_must_agree(self):
        recs = edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r.update(version=2))
        self.assertFires(recs, "D01")


class Hashes(Base):
    def test_d06_rule(self):
        self.assertFires(edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(title="Changed"),
                              reseal=False), "D06")

    def test_d07_fixture(self):
        self.assertFires(edit(L.records(), "fixtures", "fix.failed-few.json", lambda r: r.update(reason="Changed"),
                              reseal=False), "D07")

    def test_d08_correlation(self):
        self.assertFires(edit(L.records(), "correlations", "corr.login-then-archive.json",
                              lambda r: r.update(threshold=71), reseal=False), "D08")

    def test_d09_request(self):
        self.assertFires(edit(L.records(), "requests", "DRQ-0002.json", lambda r: r.update(why="Changed"),
                              reseal=False), "D09")

    def test_d39_a_hash_recomputes(self):
        self.assertFires(edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(title="Changed"),
                              reseal=False), "D39")

    def test_the_hash_is_over_the_defined_keys_only_an_unknown_key_is_a_note(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(extra_key="x"), reseal=False)
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any("unknown key `extra_key`" in n for n in notes), notes)

    def test_a_wrong_hash_definition_is_not_accepted(self):
        # the hash of the whole record, content_hash set to nothing, is not the family's definition
        def wrong(r):
            body = {k: v for k, v in r.items() if k != "content_hash"}
            body["content_hash"] = ""
            r["content_hash"] = L.sha(body)
        self.assertFires(edit(L.records(), "rules", "det.archive-in-temp@1.json", wrong, reseal=False), "D06")

    def test_a_float_has_no_canonical_json(self):
        recs = edit(L.records(), "fixtures", "fix.failed-few.json", lambda r: r["event"].update(ratio=0.5), reseal=False)
        self.assertFires(recs, "D06")

    def test_d10_a_computed_field_in_a_record(self):
        for sub, name in (("rules", "det.archive-in-temp@1.json"), ("fixtures", "fix.failed-few.json"),
                          ("correlations", "corr.login-then-archive.json"), ("requests", "DRQ-0002.json")):
            for key in ("state", "trust_status", "logic_status", "fixtures_result", "coverage"):
                with self.subTest(sub=sub, key=key):
                    self.assertFires(edit(L.records(), sub, name, lambda r: r.update({key: "x"}), reseal=False), "D10")

    def test_a_hand_added_state_cannot_raise_a_state(self):
        recs = edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r.update(state="approved-stated"), reseal=False)
        folder = self.folder(recs)
        self.assertEqual(lint.derive_states(folder)["det.no-fixtures@1"]["state"], "draft")


class Text(Base):
    def test_d34_a_control_character_in_a_stored_text_is_hard(self):
        for bad in ("a\tb", "a\nb", "a\x07b", "a​b"):
            with self.subTest(bad=bad):
                recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(title=bad))
                self.assertFires(recs, "D34")

    def test_d18_a_text_over_the_cap_is_hard(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(summary="a" * 1001))
        self.assertFires(recs, "D18")

    def test_a_text_at_the_cap_is_fine(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(summary="a" * 1000))
        problems, _ = self.lint(recs)
        self.assertEqual(problems, [])

    def test_a_text_that_is_not_folded_is_a_note(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(title="two  spaces"))
        self.assertNotes(recs, "D19")

    def test_d20_a_text_imitating_the_withheld_placeholder_is_a_note(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(summary="[withheld: wipe]"))
        self.assertNotes(recs, "D20")

    def test_event_content_is_data_a_control_character_is_a_note(self):
        recs = edit(L.records(), "fixtures", "fix.failed-few.json", lambda r: r["event"]["user"].update(name="a\x07b"))
        self.assertNotes(recs, "D34")

    def test_d18_a_gap_note_that_is_not_one_line(self):
        recs = edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r["gap_notes"].append("a\nb"))
        self.assertFires(recs, "D18")

    def test_d37_caps_on_lists(self):
        for sub, name, key, entry in (("rules", "det.no-fixtures@1.json", "gap_notes", "n"),
                                      ("rules", "det.no-fixtures@1.json", "attack", "T1105"),
                                      ("rules", "det.no-fixtures@1.json", "fixtures", "fix.x")):
            cap = {"gap_notes": 21, "attack": 51, "fixtures": 51}[key]
            with self.subTest(key=key):
                recs = edit(L.records(), sub, name, lambda r: r.update({key: [entry] * cap}))
                self.assertFires(recs, "SCHEMA")

    def test_d23_a_date_that_is_not_a_date(self):
        for bad in ("2026-13-01", "2026-1-01", "tomorrow", "2026-02-30"):
            with self.subTest(bad=bad):
                self.assertFires(edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r.update(created=bad)), "SCHEMA")

    def test_d33_a_gap_note_wording_the_design_does_not_give(self):
        recs = edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r["gap_notes"].append("something odd"))
        self.assertNotes(recs, "D33")

    def test_d33_a_gap_note_the_record_does_not_show(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r["gap_notes"].append("rule has no ATT&CK tags"))
        self.assertNotes(recs, "D33")

    def test_d33_a_gap_the_record_shows_but_does_not_state(self):
        recs = edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r.update(gap_notes=[]))
        self.assertNotes(recs, "D33")

    def test_d33_a_missing_optional_key_is_a_note_not_a_problem(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.pop("summary"))
        self.assertNotes(recs, "D33")

    def test_an_unknown_severity_is_a_note_never_a_problem(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(severity="urgent"))
        self.assertNotes(recs, "D33")

    def test_an_unknown_expect_is_a_note_never_a_problem(self):
        recs = edit(L.records(), "fixtures", "fix.failed-few.json", lambda r: r.update(expect="sometimes"))
        self.assertNotes(recs, "D33")

    def test_an_attack_tag_of_an_unknown_shape_is_a_note(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r["attack"].append("X-7"))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any("attack tag `X-7`" in n for n in notes))

    def test_a_wrong_type_is_a_problem(self):
        for field, bad in (("title", 5), ("attack", "T1110"), ("severity", None), ("telemetry", []), ("fixtures", "x"),
                           ("created", 20260201), ("defaults", {})):
            with self.subTest(field=field):
                recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update({field: bad}))
                self.assertFires(recs, "SCHEMA")


class Files(Base):
    def folder_with(self, sub, name, text):
        folder = self.folder()
        with open(os.path.join(folder, sub, name), "w", encoding="utf-8") as fh:
            fh.write(text)
        return folder

    def test_a_file_that_is_not_json(self):
        folder = self.folder_with("fixtures", "fix.broken.json", "{not json")
        problems, _ = lint.check_folder(folder, [self.snap], self.src)
        self.assertIn("FILE", codes(problems))

    def test_a_json_key_twice(self):
        folder = self.folder_with("fixtures", "fix.twice.json", '{"id": "a", "id": "b"}')
        self.assertIn("FILE", codes(lint.check_folder(folder)[0]))

    def test_not_an_object(self):
        folder = self.folder_with("fixtures", "fix.list.json", "[1]")
        self.assertIn("FILE", codes(lint.check_folder(folder)[0]))

    def test_the_wrong_schema(self):
        recs = edit(L.records(), "fixtures", "fix.failed-few.json", lambda r: r.update(schema="detect-rule/1"))
        self.assertFires(recs, "SCHEMA")

    def test_a_file_that_is_not_json_by_name_is_a_note(self):
        folder = self.folder_with("rules", "README.txt", "hello")
        problems, notes = lint.check_folder(folder, [self.snap], self.src)
        self.assertEqual(problems, [])
        self.assertTrue(any("README.txt" in n for n in notes))

    def test_a_huge_file_is_refused_not_read(self):
        folder = self.folder_with("fixtures", "fix.huge.json", "[" + "0," * (1 << 20) + "0]")
        self.assertIn("FILE", codes(lint.check_folder(folder)[0]))

    def test_a_deeply_nested_file_is_refused_without_a_traceback(self):
        folder = self.folder_with("fixtures", "fix.nest.json", "[" * 100000 + "]" * 100000)
        self.assertIn("FILE", codes(lint.check_folder(folder)[0]))

    def test_a_symlinked_record_folder_is_refused(self):
        folder = self.folder()
        os.rename(os.path.join(folder, "requests"), os.path.join(self.work, "elsewhere"))
        os.symlink(os.path.join(self.work, "elsewhere"), os.path.join(folder, "requests"))
        self.assertIn("FILE", codes(lint.check_folder(folder)[0]))


class References(Base):
    NAME = "det.rare-service-start@1.json"

    def test_d40_checked_without_a_catalogue_object(self):
        self.assertFires(edit(L.records(), "rules", self.NAME, lambda r: r.update(catalogue=None)), "D40")

    def test_d40_checked_without_an_item_hash(self):
        self.assertFires(edit(L.records(), "rules", self.NAME, lambda r: r.update(item_sha256=None)), "D40")

    def test_d40_the_reference_is_not_an_item_of_the_snapshot(self):
        def change(r):
            r["triage"]["hunt_refs"] = ["hunt:T9999"]
        self.assertFires(edit(L.records(), "rules", self.NAME, change), "D40")

    def test_d40_the_item_hash_is_not_the_snapshots(self):
        self.assertFires(edit(L.records(), "rules", self.NAME, lambda r: r.update(item_sha256=L.sha("other"))), "D40")

    def test_d41_unchecked_with_a_catalogue_and_no_row_that_says_why(self):
        def change(r):
            r.update(catalogue={"library": "clear", "version": "1", "content_sha256": L.sha("x")}, defaults=[])
        self.assertFires(edit(L.records(), "rules", "det.archive-in-temp@1.json", change), "D41")

    def test_d41_unchecked_with_an_item_hash(self):
        self.assertFires(edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(item_sha256=L.sha("x"))), "D41")

    def test_d42_stale_when_the_snapshot_has_moved_on(self):
        folder = self.folder()
        moved = L.snapshot(item_sha=L.sha("a changed item"))
        moved["content_sha256"] = L.sha("another snapshot")
        L.write_snapshot(self.snap, moved)
        problems, notes = lint.check_folder(folder, [self.snap], self.src)
        self.assertEqual(problems, [])
        self.assertTrue(any(n.startswith("D42") and "stale" in n for n in notes), notes)

    def test_d42_an_item_that_left_the_snapshot_is_stale(self):
        folder = self.folder()
        moved = L.snapshot()
        moved["content_sha256"] = L.sha("another snapshot")
        moved["items"] = moved["items"][1:]
        L.write_snapshot(self.snap, moved)
        problems, notes = lint.check_folder(folder, [self.snap], self.src)
        self.assertEqual(problems, [])
        self.assertTrue(any("no longer in the hunt catalogue" in n for n in notes), notes)

    def test_a_snapshot_that_is_not_readable_counts_as_not_supplied(self):
        folder = self.folder()
        with open(self.snap, "w") as fh:
            fh.write("{broken")
        problems, notes = lint.check_folder(folder, [self.snap], self.src)
        self.assertEqual(problems, [])
        self.assertTrue(any("not readable" in n for n in notes))
        self.assertTrue(any(n.startswith("D42") for n in notes))

    def test_a_reference_without_a_token_is_a_note(self):
        def change(r):
            r["triage"]["hunt_refs"] = ["T1543.003"]
        self.assertNotes(edit(L.records(), "rules", "det.archive-in-temp@1.json", change), "D40")


class Fixtures(Base):
    def test_a_rule_naming_a_fixture_that_is_not_stored_is_a_gap_note(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r["fixtures"].append("fix.nowhere"))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any("fix.nowhere" in n and "not stored" in n for n in notes), notes)

    def test_a_fixture_naming_a_rule_that_is_not_stored_is_a_gap_note(self):
        recs = edit(L.records(), "fixtures", "fix.failed-few.json", lambda r: r.update(rule_id="det.nowhere"))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any("det.nowhere" in n for n in notes), notes)

    def test_a_fixture_no_rule_lists_is_a_note(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(fixtures=["fix.archive-fire"]))
        self.assertNotes(recs, "D33")

    def test_a_fixture_is_named_by_id_or_file_name_but_linked_by_its_rule_id(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json",
                    lambda r: r.update(fixtures=["fixtures/fix.archive-fire.json", "fix.archive-quiet.json"]))
        folder = self.folder(recs)
        problems, notes = lint.check_folder(folder)
        self.assertFalse([n for n in notes if "archive-in-temp" in n and "which is not stored" in n])
        got = lint.derive_fixture_results(folder)["det.archive-in-temp@1"]
        # K8: the third fixture is not named by the rule but says it belongs to it: it is run (and a note says it is unlisted)
        self.assertEqual(got, {"fix.archive-fire": "met", "fix.archive-quiet": "met", "fix.archive-renamed": "not-met"})

    def test_d70_an_event_over_a_limit_makes_the_fixture_invalid(self):
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": 1}}}}}}}}}
        recs = edit(L.records(), "fixtures", "fix.archive-fire.json", lambda r: r.update(event=deep))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any(n.startswith("D70") for n in notes))
        folder = self.folder(recs)
        self.assertEqual(lint.derive_fixture_results(folder)["det.archive-in-temp@1"]["fix.archive-fire"], "invalid")
        cov = lint.derive_coverage(folder)
        self.assertIn({"rule_id": "det.archive-in-temp@1",
                       "reason": "fixture fix.archive-fire is invalid: event deeper than 8 levels"}, cov["uncounted"])

    def test_d60_a_value_shaped_like_a_flag_or_a_command_line_is_noted(self):
        def change(r):
            r["logic"] = L.cond("contains", "file.path", "tool -x --flag")
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", change)
        problems, notes = self.lint(recs)
        self.assertTrue(any(n.startswith("D60") and "nothing of that shape is required" in n for n in notes), notes)
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json",
                    lambda r: r.update(logic=L.cond("contains", "file.path", "(?i)abc")))
        self.assertTrue(any(n.startswith("D60") for n in self.lint(recs)[1]))

    def test_logic_reading_a_field_telemetry_does_not_list_is_a_note(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r["telemetry"]["fields"].remove("file.name"))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any(n.startswith("D58") and "file.name" in n for n in notes))


class Correlations(Base):
    NAME = "corr.login-then-archive.json"

    def test_d58_window_out_of_range(self):
        for bad in (0, 86401, -5):
            with self.subTest(bad=bad):
                self.assertNotes(edit(L.records(), "correlations", self.NAME, lambda r: r.update(window_seconds=bad)), "D58")

    def test_d58_boundaries_are_fine(self):
        for ok in (1, 86400):
            recs = edit(L.records(), "correlations", self.NAME, lambda r: r.update(window_seconds=ok))
            self.assertEqual(self.lint(recs)[0], [])

    def test_d58_threshold_and_score_out_of_range(self):
        self.assertNotes(edit(L.records(), "correlations", self.NAME, lambda r: r.update(threshold=101)), "D58")
        self.assertNotes(edit(L.records(), "correlations", self.NAME, lambda r: r.update(threshold=0)), "D58")
        self.assertNotes(edit(L.records(), "correlations", self.NAME, lambda r: r["scores"][0].update(score=0)), "D58")
        self.assertNotes(edit(L.records(), "correlations", self.NAME, lambda r: r["scores"][0].update(score=101)), "D58")

    def test_d58_a_rule_that_is_not_stored_is_a_gap_note(self):
        recs = edit(L.records(), "correlations", self.NAME, lambda r: r["rules"].append("det.nowhere"))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any("det.nowhere" in n for n in notes))

    def test_d58_the_entity_field_must_be_in_each_rules_telemetry_fields(self):
        recs = edit(L.records(), "correlations", self.NAME, lambda r: r.update(entity_field="host.name"))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertEqual(sum("entity field" in n for n in notes), 2)

    def test_d58_a_threshold_that_can_never_be_reached_is_a_note(self):
        self.assertNotes(edit(L.records(), "correlations", self.NAME, lambda r: r.update(threshold=90)), "D58")

    def test_d58_a_rule_that_is_replaced_is_not_live(self):
        recs = L.records()
        newer = copy.deepcopy(recs["rules"]["det.no-fixtures@1.json"])
        newer["id"] = "det.no-fixtures-next"
        newer["replaces"] = "det.no-fixtures"
        L.seal("rule", newer)
        recs["rules"]["det.no-fixtures-next@1.json"] = newer
        recs = edit(recs, "correlations", self.NAME, lambda r: r["rules"].append("det.no-fixtures"))
        problems, notes = self.lint(recs)
        self.assertTrue(any("not live" in n for n in notes), notes)


class Decisions(Base):
    def test_d12_a_decision_naming_a_record_that_is_not_stored_is_hard(self):
        self.assertFires(edit(L.records(), "decisions", "DEC-0001.json", lambda r: r.update(target="det.nowhere@1"), False), "D12")

    def test_d12_a_bare_rule_id_names_no_version(self):
        self.assertFires(edit(L.records(), "decisions", "DEC-0001.json", lambda r: r.update(target="det.many-failed-logins"), False), "D12")

    def test_d12_a_stale_decision_is_a_note_never_a_refusal(self):
        recs = edit(L.records(), "rules", "det.many-failed-logins@2.json", lambda r: r.update(title="A newer title"))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any("stale: the decision was written against a different version" in n for n in notes))
        folder = self.folder(recs)
        self.assertEqual(lint.derive_states(folder)["det.many-failed-logins@2"]["state"], "draft")

    def test_d12_a_decision_hash_covers_content_hash_too(self):
        def change(r):
            r["target_sha256"] = L.sha({k: v for k, v in L.records()["rules"]["det.many-failed-logins@2.json"].items()
                                        if k != "content_hash"})
        recs = edit(L.records(), "decisions", "DEC-0001.json", change, False)
        self.assertNotes(recs, "D12")

    def test_d12_a_decision_on_a_fixture_is_a_note(self):
        fx = L.records()["fixtures"]["fix.failed-few.json"]
        recs = L.records()
        d = L.decision(6, "fixture", fx, "approve")
        recs["decisions"]["DEC-0006.json"] = d
        self.assertNotes(recs, "D12")

    def test_d14_by_and_date_are_required(self):
        self.assertFires(edit(L.records(), "decisions", "DEC-0001.json", lambda r: r.pop("by"), False), "D14")
        self.assertFires(edit(L.records(), "decisions", "DEC-0001.json", lambda r: r.update(by="  "), False), "D14")
        self.assertFires(edit(L.records(), "decisions", "DEC-0001.json", lambda r: r.pop("date"), False), "D14")

    def test_d14_a_rejection_needs_a_reason(self):
        self.assertFires(edit(L.records(), "decisions", "DEC-0002.json", lambda r: r.update(reason=None), False), "D14")
        self.assertFires(edit(L.records(), "decisions", "DEC-0002.json", lambda r: r.update(reason=" "), False), "D14")

    def test_an_unknown_decision_word_counts_for_nothing_and_is_a_note(self):
        recs = edit(L.records(), "decisions", "DEC-0001.json", lambda r: r.update(decision="maybe"), False)
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        folder = self.folder(recs)
        self.assertEqual(lint.derive_states(folder)["det.many-failed-logins@2"]["state"], "draft")

    def test_the_winning_decision_is_the_later_date_then_the_higher_number(self):
        recs = L.records()
        r2 = recs["rules"]["det.archive-in-temp@1.json"]
        recs["decisions"]["DEC-0006.json"] = L.decision(6, "rule", r2, "reject", date="2026-03-04", reason="Second thoughts.")
        folder = self.folder(recs)
        # DEC-0004 approve and DEC-0006 reject share a date: the higher number wins
        self.assertEqual(lint.derive_states(folder)["det.archive-in-temp@1"]["state"], "rejected-stated")
        recs["decisions"]["DEC-0006.json"] = L.decision(6, "rule", r2, "reject", date="2026-03-02", reason="Earlier.")
        folder = self.folder(recs)
        self.assertEqual(lint.derive_states(folder)["det.archive-in-temp@1"]["state"], "approved-stated")

    def test_a_decision_naming_a_decision_is_hard(self):
        recs = edit(L.records(), "decisions", "DEC-0001.json", lambda r: r.update(target="DEC-0002"), False)
        self.assertFires(recs, "D12")

    def test_d36_a_cycle_of_replaces_is_hard(self):
        recs = L.records()
        a = copy.deepcopy(recs["rules"]["det.no-fixtures@1.json"])
        b = copy.deepcopy(a)
        a["id"], b["id"] = "det.cycle-a", "det.cycle-b"
        a["replaces"], b["replaces"] = "det.cycle-b", "det.cycle-a"
        recs["rules"]["det.cycle-a@1.json"] = L.seal("rule", a)
        recs["rules"]["det.cycle-b@1.json"] = L.seal("rule", b)
        self.assertFires(recs, "D36")

    def test_d36_replaces_a_record_that_is_not_stored_is_a_gap_note(self):
        recs = edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r.update(replaces="det.nowhere"))
        problems, notes = self.lint(recs)
        self.assertEqual(problems, [])
        self.assertTrue(any(n.startswith("D36") for n in notes))

    def test_d36_replaces_makes_the_old_rule_superseded(self):
        recs = L.records()
        newer = copy.deepcopy(recs["rules"]["det.no-fixtures@1.json"])
        newer["id"] = "det.no-fixtures-next"
        newer["replaces"] = "det.no-fixtures"
        recs["rules"]["det.no-fixtures-next@1.json"] = L.seal("rule", newer)
        folder = self.folder(recs)
        states = lint.derive_states(folder)
        self.assertEqual(states["det.no-fixtures@1"]["state"], "superseded")
        self.assertEqual(states["det.no-fixtures-next@1"]["state"], "draft")

    def test_a_request_is_closed_by_its_decisions_a_stored_status_is_a_computed_field(self):
        recs = edit(L.records(), "requests", "DRQ-0002.json", lambda r: r.update(status="closed"))
        self.assertFires(recs, "D10")
        recs = edit(L.records(), "requests", "DRQ-0002.json", lambda r: r.update(closed_by="DEC-0005"))
        self.assertFires(recs, "D10")


class States(Base):
    def test_the_derived_states(self):
        got = lint.derive_states(self.folder())
        want = {"det.many-failed-logins@1": "superseded", "det.many-failed-logins@2": "approved-stated",
                "det.archive-in-temp@1": "approved-stated", "det.failing-rule@1": "rejected-stated",
                "det.rare-service-start@1": "draft", "DRQ-0001": "approved-stated", "DRQ-0002": "draft",
                "corr.login-then-archive": "draft"}
        for key, state in want.items():
            self.assertEqual(got[key]["state"], state, key)

    def test_the_highest_version_is_live(self):
        got = lint.derive_states(self.folder())
        self.assertEqual(got["det.many-failed-logins@1"]["state"], "superseded")
        self.assertNotEqual(got["det.many-failed-logins@2"]["state"], "superseded")

    def test_a_decision_on_a_superseded_version_does_not_lift_it(self):
        recs = L.records()
        r1 = recs["rules"]["det.many-failed-logins@1.json"]
        recs["decisions"]["DEC-0006.json"] = L.decision(6, "rule", r1, "approve")
        self.assertEqual(lint.derive_states(self.folder(recs))["det.many-failed-logins@1"]["state"], "superseded")

    def test_logic_and_fixtures_words(self):
        got = lint.derive_states(self.folder())
        for key, logic, fixtures in (("det.archive-in-temp@1", "valid", "pass"), ("det.invalid-empty-any@1", "invalid", "fail"),
                                     ("det.over-depth@1", "over-limit", "fail"), ("det.failing-rule@1", "valid", "fail"),
                                     ("det.no-quiet-fixture@1", "valid", "missing"), ("det.no-fixtures@1", "valid", "missing"),
                                     ("det.inconclusive@1", "valid", "fail")):
            self.assertEqual((got[key]["logic"], got[key]["fixtures"]), (logic, fixtures), key)

    def test_the_words_are_never_approved_or_rejected_or_tested(self):
        for facts in lint.derive_states(self.folder()).values():
            self.assertIn(facts["state"], ("draft", "approved-stated", "rejected-stated", "superseded"))

    def test_the_fixture_results(self):
        got = lint.derive_fixture_results(self.folder())
        self.assertEqual(got["det.failing-rule@1"], {"fix.failing-fire": "not-met", "fix.failing-quiet": "met"})
        self.assertEqual(got["det.inconclusive@1"], {"fix.inconclusive-fire": "met", "fix.inconclusive-quiet": "inconclusive"})
        self.assertEqual(got["det.archive-in-temp@1"]["fix.archive-renamed"], "not-met")
        self.assertEqual(got["det.failed-logins-none" if False else "det.many-failed-logins@2"]["fix.failed-upper-case"], "met")
        self.assertEqual(set(got["det.invalid-empty-any@1"].values()), {"inconclusive"})
        self.assertNotIn("det.no-fixtures@1", got)

    def test_a_must_not_fire_fixture_is_met_only_by_a_definite_false(self):
        # an unknown root does not meet it
        got = lint.derive_fixture_results(self.folder())
        self.assertEqual(got["det.inconclusive@1"]["fix.inconclusive-quiet"], "inconclusive")
        recs = edit(L.records(), "fixtures", "fix.inconclusive-quiet.json", lambda r: r.update(event={"host": {"zone": "core"}}))
        self.assertEqual(lint.derive_fixture_results(self.folder(recs))["det.inconclusive@1"]["fix.inconclusive-quiet"], "met")


class Coverage(Base):
    def cov(self, recs=None, sources=True, as_of=None):
        folder = self.folder(recs)
        return lint.derive_coverage(folder, self.src if sources else None, as_of)

    def reasons(self, cov):
        return {u["rule_id"]: u["reason"] for u in cov["uncounted"]}

    def test_the_clean_folders_coverage(self):
        cov = self.cov(as_of="2026-12-08")
        self.assertEqual(cov["schema"], "detect-coverage/1")
        self.assertEqual(cov["generated"], "2026-12-08")
        self.assertEqual(cov["counted"], [
            {"technique": "T1074", "rules": ["det.archive-in-temp@1"]},
            {"technique": "T1110", "rules": ["det.many-failed-logins@2"]}])
        self.assertEqual(self.reasons(cov), {
            "det.many-failed-logins@1": "superseded by det.many-failed-logins@2",
            "det.rare-service-start@1": "not approved",
            "det.failing-rule@1": "must_fire fixture fix.failing-fire did not fire",
            "det.inconclusive@1": "a fixture is inconclusive",
            "det.invalid-empty-any@1": "rule has invalid logic: empty any node at logic",
            "det.no-fixtures@1": "rule names no fixtures",
            "det.no-quiet-fixture@1": "no must_not_fire fixture",
            "det.over-depth@1": "rule has over-limit logic: depth over 10"})
        self.assertEqual(cov["awaiting_source"], [{"rule_id": "det.awaiting@1", "source": "name resolution events"}])
        self.assertEqual([(g["rule_id"], g["fixture_id"]) for g in cov["evasion_gaps"]],
                         [("det.archive-in-temp@1", "fix.archive-renamed")])
        self.assertEqual(cov["notes"], [])

    def test_a_superseded_rule_does_not_count_and_is_listed_uncounted_with_what_replaces_it(self):
        cov = self.cov()
        self.assertNotIn("det.many-failed-logins@1", {r for row in cov["counted"] for r in row["rules"]})
        self.assertEqual(self.reasons(cov)["det.many-failed-logins@1"], "superseded by det.many-failed-logins@2")

    def test_awaiting_source_is_apart_and_never_counted_or_uncounted(self):
        cov = self.cov()
        self.assertNotIn("det.awaiting@1", self.reasons(cov))
        self.assertFalse(any("det.awaiting@1" in row["rules"] for row in cov["counted"]))

    def test_without_sources_nothing_is_awaiting_and_the_note_says_so(self):
        cov = self.cov(sources=False)
        self.assertEqual(cov["awaiting_source"], [])
        self.assertTrue(any("not checked" in n for n in cov["notes"]))
        self.assertIn("T1071", {row["technique"] for row in cov["counted"]})      # the approved rule without a source list
        self.assertEqual(cov["sources"], [])

    def test_a_sources_file_that_cannot_be_read_counts_as_not_supplied(self):
        folder = self.folder()
        cov = lint.derive_coverage(folder, os.path.join(self.work, "no-such-file.json"))
        self.assertEqual(cov["awaiting_source"], [])
        self.assertTrue(cov["notes"])

    def test_sources_may_be_a_list_too(self):
        folder = self.folder()
        cov = lint.derive_coverage(folder, ["file events"])
        self.assertTrue({a["rule_id"] for a in cov["awaiting_source"]} >= {"det.awaiting@1", "det.rare-service-start@1"})

    def test_reason_no_must_fire(self):
        recs = edit(L.records(), "fixtures", "fix.archive-fire.json", lambda r: r.update(expect="must_not_fire"))
        self.assertEqual(self.reasons(self.cov(recs))["det.archive-in-temp@1"], "no must_fire fixture")

    def test_reason_must_not_fire_fired(self):
        recs = edit(L.records(), "fixtures", "fix.archive-quiet.json", lambda r: r.update(event=copy.deepcopy(
            L.records()["fixtures"]["fix.archive-fire.json"]["event"])))
        self.assertEqual(self.reasons(self.cov(recs))["det.archive-in-temp@1"], "must_not_fire fixture fix.archive-quiet fired")

    def test_reason_no_logic(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.pop("logic"))
        self.assertEqual(self.reasons(self.cov(recs))["det.archive-in-temp@1"], "rule has no logic")
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(logic=None))
        self.assertEqual(self.reasons(self.cov(recs))["det.archive-in-temp@1"], "rule has no logic")

    def test_a_rule_counts_only_with_both_kinds_every_one_met(self):
        recs = edit(L.records(), "fixtures", "fix.archive-fire.json", lambda r: r.update(event={"file": {}}))
        self.assertNotIn("det.archive-in-temp@1", {r for row in self.cov(recs)["counted"] for r in row["rules"]})

    def test_an_evasion_fixture_never_changes_coverage(self):
        recs = edit(L.records(), "fixtures", "fix.archive-renamed.json", lambda r: r.update(
            event=copy.deepcopy(L.records()["fixtures"]["fix.archive-fire.json"]["event"])))
        cov = self.cov(recs)
        self.assertEqual(cov["evasion_gaps"], [])
        self.assertIn("T1074", {row["technique"] for row in cov["counted"]})

    def test_an_evasion_fixture_that_is_unknown_is_a_gap(self):
        recs = edit(L.records(), "fixtures", "fix.archive-renamed.json", lambda r: r.update(event={}))
        gaps = self.cov(recs)["evasion_gaps"]
        self.assertEqual([g["fixture_id"] for g in gaps], ["fix.archive-renamed"])

    def test_tags_alone_never_count(self):
        recs = edit(L.records(), "rules", "det.no-fixtures@1.json", lambda r: r["attack"].append("T9999"))
        cov = self.cov(recs)
        self.assertNotIn("T9999", {row["technique"] for row in cov["counted"]})
        self.assertNotIn("T1566", {row["technique"] for row in cov["counted"]})     # only an uncounted rule tags it

    def test_a_tactic_group_or_software_tag_is_not_a_covered_technique(self):
        techniques = {row["technique"] for row in self.cov()["counted"]}
        self.assertFalse(techniques & {"TA0006", "TA0009", "TA0003"})

    def test_approval_is_needed_to_count_a_draft_or_rejected_rule_that_passes_is_not_approved(self):
        cov = self.cov()
        self.assertEqual(self.reasons(cov)["det.rare-service-start@1"], "not approved")        # a draft that passes
        self.assertNotIn("T1543", {row["technique"] for row in cov["counted"]})
        recs = L.records()
        r = recs["rules"]["det.rare-service-start@1.json"]
        recs["decisions"]["DEC-0007.json"] = L.decision(7, "rule", r, "reject", reason="Not now.")
        cov = self.cov(recs)
        self.assertEqual(self.reasons(cov)["det.rare-service-start@1"], "not approved")        # rejected-stated
        recs["decisions"]["DEC-0008.json"] = L.decision(8, "rule", r, "approve", date="2026-04-01")
        self.assertIn("T1543", {row["technique"] for row in self.cov(recs)["counted"]})        # the later approval wins


class AnswerChecks(Base):
    def envelope(self, **kw):
        doc = {"schema": "library-answer/1", "library": "detect", "version": "0.1.0", "command": "get", "ok": True,
               "private": False, "trust": None, "data": {}, "notes": [], "cut": False}
        doc.update(kw)
        return doc

    def check(self, doc):
        return lint.check_answer(doc, self.folder())

    def test_a_clean_answer_has_no_problem(self):
        doc = self.envelope(data={"items": [{"id": "det.archive-in-temp@1", "state": "approved-stated", "logic": "valid",
                                             "fixtures": "pass"}]}, notes=["stated: this decision is a claim written in a file"])
        self.assertEqual(self.check(doc), [])

    def test_d11_a_state_that_is_not_the_derived_one(self):
        doc = self.envelope(data={"id": "det.archive-in-temp@1", "state": "draft"})
        self.assertTrue(any(p.startswith("D11") for p in self.check(doc)))

    def test_d11_a_bare_id_is_read_as_the_live_version(self):
        doc = self.envelope(data={"id": "det.many-failed-logins", "state": "superseded"})
        self.assertTrue(any(p.startswith("D11") for p in self.check(doc)))

    def test_the_logic_word_and_the_fixtures_word_shown(self):
        doc = self.envelope(data={"id": "det.over-depth@1", "logic": "valid"})
        self.assertTrue(any(p.startswith("D66") for p in self.check(doc)))
        doc = self.envelope(data={"id": "det.failing-rule@1", "fixtures": "pass"}, notes=["stated"])
        self.assertTrue(any(p.startswith("D56") for p in self.check(doc)))

    def test_d13_a_stated_state_without_the_word_stated_in_the_notes(self):
        doc = self.envelope(data={"id": "det.archive-in-temp@1", "state": "approved-stated"})
        self.assertTrue(any(p.startswith("D13") for p in self.check(doc)))

    def test_d13_a_decision_shown_without_stated(self):
        doc = self.envelope(data={"items": [{"id": "DEC-0001", "target": "det.many-failed-logins@2", "decision": "approve"}]})
        self.assertTrue(any(p.startswith("D13") for p in self.check(doc)))

    def test_d13_the_reserved_words(self):
        for word in ("approved", "rejected"):
            doc = self.envelope(data={"id": "det.archive-in-temp@1", "state": word})
            self.assertTrue(any(p.startswith("D13") for p in self.check(doc)))

    def test_d15_trust_words(self):
        for word in ("reviewed", "tested"):
            doc = self.envelope(data={"id": "det.archive-in-temp@1", "trust_status": word})
            self.assertTrue(any(p.startswith("D15") for p in self.check(doc)))
        doc = self.envelope(data={"id": "det.archive-in-temp@1", "trust_status": "drafted"})
        self.assertEqual(self.check(doc), [])

    def test_d29_the_envelope_keys(self):
        for key in ("schema", "library", "version", "command", "ok", "private", "notes", "cut"):
            doc = self.envelope()
            del doc[key]
            self.assertTrue(any(p.startswith("D29") for p in self.check(doc)), key)

    def test_d30_an_error_answer(self):
        doc = self.envelope(ok=False, error={"code": "unknown-id", "message": "no such record"})
        del doc["data"]
        self.assertEqual(self.check(doc), [])
        doc["error"] = {"code": "oops", "message": "x"}
        self.assertTrue(any(p.startswith("D30") for p in self.check(doc)))
        doc.pop("error")
        self.assertTrue(any(p.startswith("D30") for p in self.check(doc)))

    def test_d31_a_cut_is_counted(self):
        self.assertTrue(any(p.startswith("D31") for p in self.check(self.envelope(cut=True, data={}))))
        self.assertEqual(self.check(self.envelope(cut=True, data={"more": 3}, notes=["cut: 3 not shown"])), [])
        self.assertTrue(any(p.startswith("D37") for p in self.check(self.envelope(cut=False, data={"more": 3}))))
        self.assertTrue(any(p.startswith("D37") for p in self.check(self.envelope(notes=["cut: 3 files not processed"]))))

    def test_d35_a_path_a_user_a_clock_time(self):
        folder = self.folder()
        for text in (folder, self.work, "/" + "tmp/x", os.path.expanduser("~") + "/y"):
            doc = self.envelope(notes=[f"read {text}"])
            self.assertTrue(any(p.startswith("D35") for p in lint.check_answer(doc, folder)), text)
        for text in ("at 12:30", "run 2026-03-01T10:20:30Z"):
            self.assertTrue(any(p.startswith("D35") for p in lint.check_answer(self.envelope(notes=[text]), folder)), text)
        self.assertEqual(lint.check_answer(self.envelope(notes=["on 2026-03-01"]), folder), [])

    def test_d34_and_d21(self):
        self.assertTrue(any(p.startswith("D34") for p in self.check(self.envelope(notes=["a\x07b"]))))
        self.assertTrue(any(p.startswith("D21") for p in self.check(self.envelope(notes=["Traceback (most recent call last)"]))))

    def test_a_json_text_is_read_too(self):
        folder = self.folder()
        self.assertEqual(lint.check_answer(json.dumps(self.envelope()), folder), [])
        self.assertTrue(lint.check_answer("{bad", folder))
        self.assertTrue(lint.check_answer("[]", folder))

    def test_d73_a_test_answer_equals_the_derived_per_fixture_results(self):
        data = {"rule": "det.failing-rule@1", "fixtures": [{"id": "fix.failing-fire", "result": "not-met"},
                                                           {"id": "fix.failing-quiet", "result": "met"}]}
        self.assertEqual(self.check(self.envelope(command="test", data=data)), [])
        data["fixtures"][0]["result"] = "met"
        self.assertTrue(any(p.startswith("D73") for p in self.check(self.envelope(command="test", data=data))))
        data = {"rule": "det.failing-rule@1", "fixtures": {"fix.failing-fire": "not-met"}}
        self.assertTrue(any("not shown" in p for p in self.check(self.envelope(command="test", data=data))))
        data = {"rule": "det.nowhere@1", "fixtures": []}
        self.assertTrue(any(p.startswith("D73") for p in self.check(self.envelope(command="test", data=data))))


class CoverageChecks(Base):
    def doc(self):
        folder = self.folder()
        cov = lint.derive_coverage(folder, self.src, "2026-12-08")
        cov.pop("notes")
        self.folder_path = folder
        return copy.deepcopy(cov)

    def check(self, doc):
        return lint.check_coverage(doc, self.folder_path, self.src, "2026-12-08")

    def test_the_derived_document_passes(self):
        self.assertEqual(self.check(self.doc()), [])

    def test_d72_a_counted_invalid_or_over_limit_rule(self):
        for rid, code in (("det.invalid-empty-any@1", "D72"), ("det.over-depth@1", "D72")):
            doc = self.doc()
            doc["counted"][0]["rules"].append(rid)
            self.assertTrue(any(p.startswith(code) for p in self.check(doc)), rid)

    def test_d73_a_counted_failing_missing_or_inconclusive_rule(self):
        for rid in ("det.failing-rule@1", "det.no-quiet-fixture@1", "det.inconclusive@1", "det.no-fixtures@1"):
            doc = self.doc()
            doc["counted"][0]["rules"].append(rid)
            self.assertTrue(any(p.startswith("D73") for p in self.check(doc)), rid)

    def test_d51_a_counted_rule_that_is_not_live(self):
        doc = self.doc()
        doc["counted"].append({"technique": "T1110", "rules": ["det.many-failed-logins@1"]})
        self.assertTrue(any(p.startswith("D51") for p in self.check(doc)))

    def test_d53_a_counted_rule_awaiting_source(self):
        doc = self.doc()
        doc["counted"].append({"technique": "T1071", "rules": ["det.awaiting@1"]})
        self.assertTrue(any(p.startswith("D53") for p in self.check(doc)))

    def test_d54_nothing_counted_from_tags_alone(self):
        doc = self.doc()
        doc["counted"][0]["rules"].append("det.rare-service-start@1")          # does not tag T1074
        self.assertTrue(any(p.startswith("D54") for p in self.check(doc)))
        doc = self.doc()
        doc["counted"].append({"technique": "T9999", "rules": ["det.failing-rule@1"]})
        self.assertTrue(any(p.startswith("D54") for p in self.check(doc)))

    def test_d74_a_technique_covered_by_uncounted_rules_only(self):
        doc = self.doc()
        doc["counted"].append({"technique": "T1566", "rules": ["det.inconclusive@1"]})
        self.assertTrue(any(p.startswith("D74") for p in self.check(doc)))

    def test_d51_every_uncounted_rule_is_listed_with_a_reason(self):
        doc = self.doc()
        doc["uncounted"].pop()
        self.assertTrue(any("is not listed with its reason" in p for p in self.check(doc)))
        doc = self.doc()
        doc["uncounted"][0]["reason"] = ""
        self.assertTrue(any(p.startswith("D51") for p in self.check(doc)))
        doc = self.doc()
        doc["uncounted"][0]["reason"] = "felt wrong"
        self.assertTrue(any(p.startswith("D51") for p in self.check(doc)))
        doc = self.doc()
        doc["uncounted"][0]["reason"] = "no must_fire fixture"
        self.assertTrue(any(p.startswith("D51") for p in self.check(doc)))

    def test_d50_a_rule_that_counts_but_is_left_out(self):
        doc = self.doc()
        doc["counted"].pop(0)
        self.assertTrue(any(p.startswith("D50") for p in self.check(doc)))

    def test_d52_evasion_gaps_are_listed(self):
        doc = self.doc()
        doc["evasion_gaps"] = []
        self.assertTrue(any(p.startswith("D52") for p in self.check(doc)))
        doc = self.doc()
        doc["evasion_gaps"].append({"rule_id": "det.archive-in-temp@1", "fixture_id": "fix.archive-fire", "reason": "x"})
        self.assertTrue(any(p.startswith("D52") for p in self.check(doc)))

    def test_d53_awaiting_source_is_listed_and_the_sources_are_those_used(self):
        doc = self.doc()
        doc["awaiting_source"] = []
        self.assertTrue(any(p.startswith("D53") for p in self.check(doc)))
        doc = self.doc()
        doc["sources"] = ["file events"]
        self.assertTrue(any(p.startswith("D53") for p in self.check(doc)))

    def test_the_shape_of_the_document(self):
        for key in ("counted", "uncounted", "evasion_gaps", "awaiting_source", "sources"):
            doc = self.doc()
            doc[key] = "x"
            self.assertTrue(any(p.startswith("D50") for p in self.check(doc)), key)
        doc = self.doc()
        doc["schema"] = "other/1"
        self.assertTrue(self.check(doc))
        self.assertTrue(lint.check_coverage("{bad", self.folder_path))
        self.assertTrue(lint.check_coverage([], self.folder_path))

    def test_an_unknown_rule_counted(self):
        doc = self.doc()
        doc["counted"][0]["rules"].append("det.nowhere@1")
        self.assertTrue(any(p.startswith("D72") for p in self.check(doc)))


class CommandLine(Base):
    def run_main(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = lint.main(list(argv))
        return code, out.getvalue()

    def test_exit_3_when_only_notes(self):
        folder = self.folder()
        code, out = self.run_main("--data", folder, "--catalogue", self.snap, "--sources", self.src)
        self.assertEqual(code, 3)
        self.assertIn("0 problems, 2 notes", out)

    def test_exit_0_clean(self):
        folder = self.folder(self.drop_logic_rules())
        self.assertEqual(self.run_main("--data", folder, "--catalogue", self.snap)[0], 0)

    def drop_logic_rules(self):
        recs = L.records()
        for name in ("det.invalid-empty-any@1.json", "det.over-depth@1.json"):
            del recs["rules"][name]
        for name in [n for n in recs["fixtures"] if n.startswith(("fix.empty", "fix.depth"))]:
            del recs["fixtures"][name]
        return recs

    def test_exit_1_a_problem(self):
        recs = edit(L.records(), "rules", "det.archive-in-temp@1.json", lambda r: r.update(title="Changed"), reseal=False)
        folder = self.folder(recs)
        code, out = self.run_main("--data", folder, "--catalogue", self.snap)
        self.assertEqual(code, 1)
        self.assertIn("problem: D06", out)

    def test_exit_2_an_unreadable_folder(self):
        code, out = self.run_main("--data", os.path.join(L.tmp(self), "none"))
        self.assertEqual(code, 2)

    def test_exit_2_a_bad_argument(self):
        folder = self.folder()
        self.assertEqual(self.run_main("--data", folder, "--as-of", "yesterday")[0], 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.run_main("--bogus")[0], 2)

    def test_json_output(self):
        folder = self.folder()
        code, out = self.run_main("--data", folder, "--catalogue", self.snap, "--sources", self.src, "--json", "--as-of", "2026-12-08")
        doc = json.loads(out)
        self.assertEqual(code, 3)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["problems"], [])
        self.assertEqual(len(doc["notes"]), 2)

    def test_the_output_names_no_path(self):
        folder = self.folder()
        code, out = self.run_main("--data", folder, "--catalogue", self.snap, "--sources", self.src)
        self.assertNotIn(self.work, out)

    def test_runs_as_a_module(self):
        import subprocess
        import sys
        folder = self.folder()
        done = subprocess.run([sys.executable, "-B", "-m", "detectlib.lint", "--data", folder, "--catalogue", self.snap,
                               "--sources", self.src, "--json"], capture_output=True, timeout=60,
                              cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": os.environ.get("PATH", "")})
        self.assertEqual(done.returncode, 3, done.stderr)
        self.assertTrue(json.loads(done.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
