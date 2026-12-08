"""The store and the derived state: versions, supersession, decisions, hashes, odd folders."""
import json
import unittest

from detectlib import serve, state, store
from .records import decision, make, pair, put
from .support import inproc, tmp


def lib(root, as_of=None):
    return serve.Library(str(root), True, as_of)


class Versions(unittest.TestCase):
    def test_the_highest_version_is_live_and_the_earlier_ones_are_superseded(self):
        root = tmp(self)
        for v in (1, 2, 3):
            put(root, make("rule", "det.a", v, title=f"v{v}"))
        d = lib(root).derived
        self.assertEqual([d.state[f"det.a@{v}"] for v in (1, 2, 3)], ["superseded", "superseded", "draft"])
        self.assertEqual(d.replaced_by["det.a@1"], ["det.a@3"])

    def test_a_gap_in_versions_is_kept_and_the_highest_still_wins(self):
        root = tmp(self)
        put(root, make("rule", "det.a", 1))
        put(root, make("rule", "det.a", 5))
        self.assertEqual(lib(root).derived.state["det.a@5"], "draft")
        self.assertEqual(lib(root).store.next_version("rule", "det.a"), 6)

    def test_replaces_supersedes_every_version_of_another_id(self):
        root = tmp(self)
        put(root, make("rule", "det.old", 1))
        put(root, make("rule", "det.old", 2))
        put(root, make("rule", "det.new", 1, replaces="det.old"))
        d = lib(root).derived
        self.assertEqual(d.state["det.old@1"], d.state["det.old@2"])
        self.assertEqual(d.state["det.old@2"], "superseded")
        self.assertEqual(d.state["det.new@1"], "draft")

    def test_a_cycle_of_replaces_is_said_and_leaves_nothing_live(self):
        root = tmp(self)
        put(root, make("rule", "det.a", 1, replaces="det.b"))
        put(root, make("rule", "det.b", 1, replaces="det.a"))
        d = lib(root).derived
        self.assertEqual({d.state["det.a@1"], d.state["det.b@1"]}, {"superseded"})
        self.assertTrue(any("replace each other" in n for n in d.notes))

    def test_a_record_that_replaces_itself_or_a_missing_one_is_a_note_not_a_refusal(self):
        root = tmp(self)
        put(root, make("rule", "det.a", 1, replaces="det.a"))
        put(root, make("rule", "det.b", 1, replaces="det.missing"))
        d = lib(root).derived
        self.assertEqual(d.state["det.a@1"], "draft")
        self.assertTrue(any("names itself" in n for n in d.notes) and any("not stored" in n for n in d.notes))


class Decisions(unittest.TestCase):
    def setUp(self):
        self.root = tmp(self)
        self.rule = make("rule", "det.a", 1)
        put(self.root, self.rule)

    def state(self):
        return lib(self.root).derived.state["det.a@1"]

    def test_the_winner_is_the_non_stale_decision_with_the_later_date_then_the_higher_number(self):
        put(self.root, decision(1, self.rule, "approve", "2026-02-01"))
        self.assertEqual(self.state(), "approved-stated")
        put(self.root, decision(2, self.rule, "reject", "2026-02-02"))
        self.assertEqual(self.state(), "rejected-stated")
        put(self.root, decision(3, self.rule, "approve", "2026-02-02"))
        self.assertEqual(self.state(), "approved-stated")        # equal dates: the higher number wins
        put(self.root, decision(4, self.rule, "reject", "2026-01-01"))
        self.assertEqual(self.state(), "approved-stated")        # an earlier date does not win

    def test_a_decision_bound_to_another_hash_is_stale_and_counts_for_nothing(self):
        put(self.root, decision(1, self.rule, target_sha256="0" * 64))
        d = lib(self.root).derived
        self.assertEqual((d.state["det.a@1"], d.standing["DEC-0001"]), ("draft", "stale"))

    def test_a_decision_naming_nothing_or_a_decision_is_an_orphan_with_a_note(self):
        put(self.root, decision(1, self.rule, target="det.zzz@1"))
        put(self.root, decision(2, self.rule, target="DEC-0001"))
        d = lib(self.root).derived
        self.assertEqual({d.standing["DEC-0001"], d.standing["DEC-0002"]}, {"orphan"})
        self.assertEqual(len(d.notes), 2)

    def test_a_decision_on_a_superseded_version_counts_for_nothing(self):
        put(self.root, decision(1, self.rule))
        put(self.root, make("rule", "det.a", 2))
        d = lib(self.root).derived
        self.assertEqual((d.state["det.a@1"], d.standing["DEC-0001"], d.state["det.a@2"]), ("superseded", "superseded", "draft"))

    def test_an_unknown_decision_word_is_unrecognised_never_a_state(self):
        put(self.root, decision(1, self.rule, "bless"))
        d = lib(self.root).derived
        self.assertEqual((d.state["det.a@1"], d.standing["DEC-0001"]), ("draft", "unrecognised"))

    def test_a_hand_added_state_trust_or_status_key_changes_nothing(self):
        path = put(self.root, make("rule", "det.b", 1))
        said = json.loads(path.read_text())
        said.update({"state": "approved-stated", "trust_status": "tested", "status": "closed", "fixtures_result": "pass"})
        path.write_text(json.dumps(said))
        library = lib(self.root)
        self.assertEqual(library.derived.state["det.b@1"], "draft")
        self.assertEqual(library.derived.trust(library.store.find("det.b@1")), "drafted")
        self.assertTrue(any("unknown keys in det.b@1 ignored" in n for n in library.store.notes))
        self.assertEqual(library.store.find("det.b@1").sha256, lib(self.root).store.find("det.b@1").sha256)

    def test_the_decision_hash_covers_content_hash_and_the_record_hash_does_not(self):
        from detectlib.canon import sha256
        record = store.read(str(self.root)).find("det.a@1")
        keys = {k: v for k, v in self.rule.items()}
        self.assertEqual(record.sha256, sha256(keys))
        self.assertEqual(self.rule["content_hash"], sha256({k: v for k, v in keys.items() if k != "content_hash"}))


class OddFolders(unittest.TestCase):
    def test_two_files_of_one_key_leave_both_out(self):
        root = tmp(self)
        put(root, make("rule", "det.a", 1))
        put(root, make("rule", "det.a", 1), name="copy.json")
        library = lib(root)
        self.assertIsNone(library.store.find("det.a@1"))
        self.assertTrue(any("duplicate id: det.a@1 appears in two files" in n for n in library.store.notes))
        code, doc, _ = inproc(["get", "det.a@1", "--data", root])
        self.assertEqual((code, doc["error"]["code"]), (1, "rejected"))

    def test_a_wrong_schema_or_id_or_version_or_not_json_is_left_out_and_counted(self):
        root = tmp(self)
        (root / "rules").mkdir()
        (root / "rules" / "a.json").write_text("{not json")
        (root / "rules" / "b.json").write_text(json.dumps({"schema": "detect-rule/1", "id": "nope", "version": 1}))
        (root / "rules" / "c.json").write_text(json.dumps({"schema": "detect-rule/1", "id": "det.c", "version": "1"}))
        (root / "rules" / "d.json").write_text(json.dumps({"schema": "other/1", "id": "det.d", "version": 1}))
        (root / "rules" / "e.txt").write_text("x")
        library = lib(root)
        self.assertEqual(library.store.left_out, 5)
        code, doc, _ = inproc(["list", "--data", root])
        self.assertEqual(code, 3)

    def test_a_missing_or_wrong_typed_field_is_read_as_its_default_with_a_note(self):
        root = tmp(self)
        record = make("rule", "det.a", 1)
        record["attack"] = "T1000"
        del record["summary"]
        put(root, record)
        library = lib(root)
        self.assertEqual(library.store.find("det.a@1").fields["attack"], [])
        notes = " ".join(library.store.notes)
        self.assertIn("bad value: attack of det.a@1", notes)
        self.assertIn("missing field: summary of det.a@1", notes)

    def test_a_content_hash_that_is_not_the_hash_of_the_content_is_a_note(self):
        root = tmp(self)
        put(root, make("rule", "det.a", 1, content_hash="0" * 64))
        self.assertTrue(any("content_hash of det.a@1 is not the hash" in n for n in lib(root).store.notes))

    def test_a_missing_data_folder_is_unreadable_exit_2(self):
        root = tmp(self)
        code, doc, _ = inproc(["list", "--data", root / "nothing"])
        self.assertEqual((code, doc["error"]["code"]), (2, "bad-input"))

    def test_a_linked_folder_or_file_is_never_followed(self):
        root = tmp(self)
        outside = tmp(self)
        put(outside, make("rule", "det.a", 1))
        (root / "rules").symlink_to(outside / "rules")
        library = lib(root)
        self.assertEqual(library.store.records["rule"], {})
        self.assertTrue(any("not a folder" in n for n in library.store.notes))


class Trust(unittest.TestCase):
    def test_only_skeleton_and_drafted_exist_whatever_a_file_says(self):
        root = tmp(self)
        put(root, make("rule", "det.a", 1, title="", summary="", attack=[], logic=None,
                       telemetry={"source": "", "event_class": "", "fields": []}))
        put(root, make("rule", "det.b", 1))
        library = lib(root)
        self.assertEqual([library.derived.trust(library.store.find(k)) for k in ("det.a@1", "det.b@1")], ["skeleton", "drafted"])

    def test_passing_fixtures_do_not_make_a_rule_more_than_drafted(self):
        root = tmp(self)
        pair(root, "a")
        library = lib(root)
        self.assertTrue(library.run(library.store.find("det.a@1"))["uncounted"] is None)
        self.assertEqual(library.derived.trust(library.store.find("det.a@1")), "drafted")


if __name__ == "__main__":
    unittest.main()
