import unittest
from dataclasses import replace
from test_world_contact import sample
from world_appearance import Mark
from world_recognition import Recognition, RecognitionIndex


class RecognitionCases(unittest.TestCase):
    def setUp(self):
        self.scene, self.sight = sample()
        self.index = RecognitionIndex(self.scene.view, 8)
        self.catalog = {("coat", "red"): Mark("wolf", "guard"),
                        ("hood", "dark"): Mark("cowl", conceals=True)}
        self.coat = dict(record="coat", variant="red", exposed=True)
        self.hood = dict(record="hood", variant="dark", exposed=True)

    def inputs(self, observer, disguised=False):
        scene = replace(self.scene, view=replace(self.scene.view, observer=observer))
        sight = dict(self.sight, observer=observer)
        outfit = dict(sight, presentation="masked" if disguised else "red", face_visible=True,
                      visible=[self.coat, self.hood] if disguised else [self.coat],
                      hidden_identity="canary", fame=999)
        return scene, "ref-b", sight, outfit, self.catalog

    def heard(self, **changes):
        return dict(self.sight, source="engine-audibility", modality="hearing", kind="introduction",
                    event="hello", sighting="look", public=True, label="Mira") | changes

    def test_two_observers(self):
        regular = self.inputs("ref-a")
        masked = self.inputs("ref-a", True)
        stranger = self.inputs("ref-c")
        self.assertTrue(self.index.remember(*regular, self.heard()))
        self.assertEqual(self.index.lookup(*regular), Recognition("Mira", None, True, "guard"))
        self.assertEqual(self.index.lookup(*stranger), Recognition(None, None, False, "guard"))
        self.assertEqual(self.index.lookup(*masked), Recognition(None, None, False, "guard"))
        alias = self.heard(kind="alias", label="Fox")
        self.assertTrue(self.index.remember(*masked, alias))
        self.assertEqual(self.index.lookup(*masked), Recognition(None, "Fox", True, "guard"))
        self.assertEqual(self.index.lookup(*regular).known_name, "Mira")
        self.assertIsNone(self.index.lookup(*self.inputs("ref-c", True)).public_alias)

    def test_no_unsolicited_link(self):
        args = self.inputs("ref-a")
        for field in [dict(public=False), dict(witness=False), dict(observer="ref-c"),
                      dict(subject="ref-c"), dict(sighting="other"), dict(kind="secret")]:
            self.assertFalse(self.index.remember(*args, self.heard(**field)))
        self.assertFalse(self.index.remember(*self.inputs("ref-a", True), self.heard()))
        self.assertEqual(self.index.lookup(*args), Recognition(None, None, False, "guard"))
        for change in (dict(playthrough="other"), dict(generation=4)):
            view = replace(self.scene.view, **change)
            self.assertIsNone(self.index.lookup(replace(self.scene, view=view), *args[1:]))

    def test_budget_and_replay(self):
        index = RecognitionIndex(self.scene.view, 1)
        args = self.inputs("ref-a")
        self.assertFalse(index.remember(*args, self.heard()))
        self.assertFalse(index.lookup(*args).familiar_appearance)
        self.assertTrue(index.remember(*args))
        self.assertTrue(index.remember(*args))
        self.assertEqual(index.lookup(*args), Recognition(None, None, True, "guard"))

    def test_alias_does_not_name_a_stranger_even_in_the_same_uniform(self):
        args = self.inputs("ref-a", True)
        self.assertTrue(self.index.remember(*args, self.heard(kind="alias", label="Fox")))
        scene, _, row, outfit, catalog = args
        different = self.index.lookup(scene, "ref-d", dict(row, subject="ref-d"),
                                      dict(outfit, subject="ref-d"), catalog)
        self.assertEqual(different, Recognition(None, None, False, "guard"))
        self.assertIsNone(self.index.lookup(scene, "ref-b", dict(row, loaded=False), outfit, catalog))
        self.assertIsNone(self.index.lookup(scene, "ref-b", row, dict(outfit, revision=6), catalog))
