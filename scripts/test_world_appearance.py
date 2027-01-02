import unittest

from test_world_contact import sample
from world_appearance import Mark, appearance


class VisibleEquipment(unittest.TestCase):
    def setUp(self):
        self.scene, self.row = sample()
        self.catalog = {("coat", "red"): Mark("wolf", "guard"),
                        ("coat", "blue"): Mark("wolf", "courier"),
                        ("hood", "dark"): Mark("cowl", conceals=True)}
        self.coat = dict(record="coat", variant="red", exposed=True)

    def see(self, slots, **changes):
        outfit = dict(self.row, visible=slots, face_visible=True)
        return appearance(self.scene, "ref-b", self.row, outfit | changes, self.catalog)

    def test_borrowing_does_not_identify(self):
        look = self.see([self.coat])
        self.assertEqual((look.possible_affiliation, look.confidence), ("guard", "tentative"))
        self.assertEqual(look, self.see([self.coat], borrowed=True, secret="hidden"))
        self.assertEqual(self.see([dict(self.coat, exposed=False)]).symbols, ())

    def test_similar_marks_and_disguise(self):
        blue = dict(self.coat, variant="blue")
        self.assertEqual(self.see([blue]).possible_affiliation, "courier")
        self.assertIsNone(self.see([blue, self.coat]).possible_affiliation)
        self.assertFalse(self.see([self.coat]).concealed)
        self.assertTrue(self.see([dict(record="hood", variant="dark", exposed=True)]).concealed)
        self.assertTrue(self.see([], face_visible=False).concealed)

    def test_binding_and_limits(self):
        for key in ("subject", "observer", "event", "session"):
            self.assertIsNone(self.see([self.coat], **{key: "wrong"}))
        self.assertIsNone(self.see([self.coat]*33))
        self.assertEqual(self.see([self.coat]*32).symbols, ("wolf",))
        self.row["occluded"] = True
        self.assertIsNone(self.see([self.coat]))
