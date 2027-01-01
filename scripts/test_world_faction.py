import unittest
from world_faction import faction
from world_observer import View


class Factions(unittest.TestCase):
    def setUp(self):
        self.view = View("world", "load", 1, "ref-a", 5)
        scope = dict(playthrough="world", session="load", observer="ref-a", generation=1, time=5)
        self.state = dict(scope, subject="ref-a", source="authored-state", masks=["imperial"], view="dissent")
        self.badge = dict(scope, subject="ref-b", event="badge", cell="gate", source="engine-los",
                          modality="sight", distance=3, range=4, witness=True, detected=True,
                          occluded=False, insignia="stormcloak")

    def test_dissent_and_appearance(self):
        result = faction(self.view, dict(self.state, rank="general", grants=["arrest"]), "ref-b", self.badge)
        self.assertEqual(result, dict(membership="imperial", personal_view="dissent",
                                      perceived_insignia="stormcloak", grants=()))
        for badge in (None, dict(self.badge, subject="ref-c"), dict(self.badge, occluded=True)):
            self.assertEqual(faction(self.view, self.state, "ref-b", badge)["perceived_insignia"], "unknown")

    def test_mask_conflict(self):
        for masks, expected in [(["neutral"], "neutral"), (["stormcloak"], "stormcloak"),
                                ([], "unknown"), (["stormcloak","imperial"], "unknown")]:
            result = faction(self.view, dict(self.state, masks=masks, view=None), "ref-b")
            self.assertEqual((result["membership"], result["personal_view"]), (expected, "unknown"))
        for bad in (dict(self.state, generation=2), dict(self.state, subject="ref-c"),
                    dict(self.state, source="model")):
            self.assertIsNone(faction(self.view, bad, "ref-b"))
