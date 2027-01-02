import unittest
from dataclasses import replace
from test_world_contact import sample
from world_surroundings import surroundings


class Surroundings(unittest.TestCase):
    def setUp(self):
        self.scene, self.sight = sample()
        self.zone = dict(self.sight, source="engine-zone", weather="rain", light="lit", interior=False)
        self.event = dict(self.sight, source="engine-event", kind="injury")

    def read(self, **fields):
        pair = dict(sighting=self.sight, event=self.event)
        return surroundings(self.scene, self.zone, [pair | fields])

    def test_weather_and_light(self):
        self.assertEqual(self.read()["weather"], "rain")
        self.zone["interior"] = True
        self.assertIsNone(self.read()["weather"])
        self.assertEqual(self.read()["observed"], [dict(subject="ref-b", event="look", kind="injury")])
        for light in ("dark", None):
            self.zone["light"] = light
            self.assertEqual(self.read()["observed"], [])

    def test_local_and_current(self):
        combat = dict(self.event, kind="combat", private_cause="hidden")
        self.assertEqual(self.read(event=combat)["observed"],
                         [dict(subject="ref-b", event="look", kind="combat")])
        self.assertEqual(self.read(event=dict(self.event, kind="interaction"))["observed"][0]["kind"],
                         "interaction")
        for field in [dict(distance=99), dict(occluded=True), dict(witness=False), dict(time=89)]:
            self.assertEqual(self.read(sighting=self.sight | field, event=combat)["observed"], [])
        for field in [dict(event="other"), dict(subject="ref-c"), dict(observer="ref-c"), dict(time=89)]:
            self.assertEqual(self.read(event=combat | field)["observed"], [])
        self.scene = replace(self.scene, cell="yard", revision=8)
        self.assertIsNone(self.read())
        self.zone.update(cell="yard", revision=8)
        self.assertEqual(self.read()["observed"], [])

    def test_bound(self):
        with self.assertRaises(ValueError):
            surroundings(self.scene, self.zone, [{}]*33)
