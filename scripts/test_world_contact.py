import unittest
from dataclasses import replace

from world_contact import Scene, contact
from world_observer import View


def sample():
    scene = Scene(View("save-a", "load-a", 3, "ref-a", 90), "hall", 7)
    row = dict(playthrough="save-a", session="load-a", generation=3, observer="ref-a",
               subject="ref-b", event="look", time=90, cell="hall", revision=7, target_cell="hall",
               observer_loaded=True, loaded=True, modality="sight", source="engine-los",
               door="open", occluded=False, los_ok=True, detected=True, witness=True,
               distance=8, range=8, relation="friendly")
    return scene, row


class VisualContact(unittest.TestCase):
    def test_same_name_and_relation(self):
        scene, row = sample()
        row["name"] = "Guard"
        seen = contact(scene, "ref-b", row)
        self.assertEqual((seen.confidence, seen.relation), ("verified", "friendly"))
        self.assertNotIn("name", seen.evidence)
        self.assertIsNone(contact(scene, "ref-c", row).evidence)
        del row["relation"]
        self.assertEqual(contact(scene, "ref-b", row).relation, "unknown")

    def test_door_and_load_boundaries(self):
        scene, row = sample()
        for field, value in dict(door="closed", occluded=True, los_ok=False, loaded=False,
                                 observer_loaded=False, target_cell="street", distance=9,
                                 detected=False, generation=2, witness=False).items():
            with self.subTest(field=field):
                self.assertIsNone(contact(scene, "ref-b", dict(row, **{field:value})).evidence)
        for moved in [replace(scene, cell="yard"), replace(scene, revision=9),
                      replace(scene, view=replace(scene.view, generation=4))]:
            self.assertIsNone(contact(moved, "ref-b", row).evidence)

    def test_no_inference_from_distance(self):
        scene, row = sample()
        guess = contact(scene, "ref-b", dict(row, source="distance-estimate"))
        self.assertEqual((guess.confidence, guess.reason, guess.evidence),
                         ("approximate", "distance-only", None))
        del row["los_ok"]
        self.assertEqual(contact(scene, "ref-b", row).reason, "query-failed")
