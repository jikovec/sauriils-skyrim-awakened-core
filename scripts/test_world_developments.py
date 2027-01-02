import unittest
from dataclasses import replace
from test_world_contact import sample
from world_developments import attribute, developments


class Developments(unittest.TestCase):
    def setUp(self):
        self.scene, self.sight = sample()
        self.death = dict(self.sight, kind="death", source="engine", disclosable=True, confirmed=True, dead=True)

    def test_hidden_and_partial_quest(self):
        quest = dict(self.death, kind="quest", quest="story-a", stage=200, completed=False)
        self.assertIsNone(attribute(self.scene, dict(quest, disclosable=False), self.sight))
        self.assertIsNone(attribute(self.scene, quest, dict(self.sight, witness=False)))
        self.assertEqual(attribute(self.scene, quest, self.sight), ("look","story-a","witnessed","in-progress"))
        party = dict(self.sight, source="engine-participation", participant="ref-a", quest="story-a")
        self.assertEqual(attribute(self.scene, dict(quest, completed=True), party),
                         ("look","story-a","participated","completed"))
        self.assertIsNone(attribute(self.scene, quest, dict(party, participant="ref-b")))

    def test_discovery_does_not_imply_witnessing(self):
        pair = (self.death, self.sight)
        self.assertEqual(developments(self.scene, [pair, pair]), (("look","ref-b","witnessed-death","dead"),))
        self.assertIsNone(attribute(self.scene, dict(self.death, dead=False), self.sight))
        self.assertIsNone(attribute(self.scene, self.death, dict(self.sight, occluded=True)))
        later = replace(self.scene, view=replace(self.scene.view, game_time=95))
        body, sight = [dict(x, time=95, event="found") for x in pair]
        self.assertIsNone(attribute(later, *pair))
        self.assertEqual(attribute(later, dict(body, kind="body"), sight)[2], "found-body")
        conflict = (dict(self.death, kind="body"), self.sight)
        for items in ([pair, conflict], [conflict, pair, pair]):
            self.assertEqual(developments(self.scene, items), ())

    def test_hearsay(self):
        heard = dict(self.sight, event="news", modality="hearing", source="engine-audibility", subject="ref-c")
        report = dict(self.death, source="report", event="news", reporter="ref-c", origin="look",
                      dead=False, private_witness="hidden")
        self.assertEqual(attribute(self.scene, report, heard), ("news","ref-b","reported-death","unverified"))
        for key, value in dict(origin=None, reporter="other", disclosable=False, generation=4).items():
            self.assertIsNone(attribute(self.scene, dict(report, **{key:value}), heard))
        self.assertIsNone(attribute(self.scene, report, dict(heard, witness=False)))
        with self.assertRaises(ValueError):
            developments(self.scene, [(report, heard)]*33)

    def test_report_after_a_cell_change(self):
        later = replace(self.scene, view=replace(self.scene.view, game_time=110), cell="inn", revision=9)
        report = dict(self.death, source="report", reporter="ref-c", origin="battle",
                      event="retelling", time=110, cell="inn", revision=9)
        ear = dict(report, source="engine-audibility", modality="hearing", subject="ref-c")
        self.assertIsNone(attribute(self.scene, report, ear))
        self.assertEqual(developments(later, [(report, ear)] * 2),
                         (("retelling", "ref-b", "reported-death", "unverified"),))
        self.assertIsNone(attribute(later, report, dict(ear, generation=2)))
