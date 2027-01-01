import unittest
from dataclasses import replace
from world_tiers import Pass, Snapshot, transition


class Admission(unittest.TestCase):
    def test_rights_and_vetoes(self):
        for tier, trigger, loaded, expected in [
            ("direct", "turn", True, "turn-proposal"),
            ("nearby", "event", True, "reaction-proposal"),
            ("settlement", "coalesced", False, "abstract-update"),
            ("distant", "game-clock", False, "abstract-update"),
            ("unloaded", "reentry", False, "retain"),
        ]:
            with self.subTest(tier=tier):
                row = Snapshot("actor", "town", tier, trigger, 2, 20, loaded, True, False, False)
                queue = Pass(2, 20, 3, 1, 2)
                for key, value in dict(protected=True, combat=True, generation=1, game_time=19,
                                       trigger="poll", reconciled=False).items():
                    self.assertEqual(queue.admit(replace(row, **{key: value})), "hold")
                self.assertEqual(queue.admit(row), expected)
                self.assertEqual(queue.admit(row), "defer")

    def test_reservations(self):
        row = Snapshot("a", "town", "nearby", "event", 2, 20, True, True, False, False)
        queue = Pass(2, 20, 4, 1, 2)
        self.assertEqual(queue.admit(replace(row, loaded=False)), "hold")
        self.assertEqual(queue.admit(row), "reaction-proposal")
        self.assertEqual(queue.admit(replace(row, actor="b", tier="settlement", trigger="coalesced")), "defer")
        self.assertEqual(queue.admit(replace(row, actor="b", settlement="other")), "defer")
        self.assertEqual(queue.admit(replace(row, actor="b", tier="direct", trigger="turn")), "turn-proposal")
        self.assertEqual(transition("nearby", "unloaded"), "cancel-and-retain")
        self.assertEqual(transition("unloaded", "direct"), "cancel-and-revalidate")


if __name__ == "__main__":
    unittest.main()
