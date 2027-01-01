import unittest
from world_observer import View, conversation_events, project


class Observation(unittest.TestCase):
    def setUp(self):
        self.view = View("world", "session", 2, "ref-a", 100)
        self.row = dict(playthrough="world", session="session", generation=2, time=100,
                        event="bell", cell="hall", subject="ref-c", observer="ref-a",
                        detected=True, witness=True, modality="hearing", source="engine-audibility",
                        range=100, distance=100, occluded=False)

    def test_missing_is_unknown(self):
        for key in self.row:
            with self.subTest(key=key):
                incomplete = self.row.copy()
                del incomplete[key]
                self.assertIsNone(project(self.view, incomplete, "hearing"))

    def test_no_inferred_hearing(self):
        self.assertIsNone(project(self.view, self.row, []))
        for key, value in dict(observer="ref-b", time=101, session="old", generation=True, witness=False,
                               playthrough="elsewhere", distance=-1, range=99, occluded=True,
                               source="playback", detected=1).items():
            with self.subTest(key=key):
                self.assertEqual(conversation_events(self.view, [dict(self.row, **{key: value})]), ())

    def test_receiver_projection(self):
        sight = dict(self.row, source="engine-los", modality="sight", event="lantern")
        self.assertIsNotNone(project(self.view, sight, "sight"))
        self.assertIsNone(project(self.view, self.row, "sight"))
        self.assertEqual(conversation_events(self.view, [sight, self.row]), ("bell",))
        self.assertNotIn("hidden", project(self.view, dict(self.row, hidden=True), "hearing"))
