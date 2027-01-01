from pathlib import Path
import runpy
import unittest

from jsonschema import ValidationError
from world_regression import WorldV1


class Regression(unittest.TestCase):
    def test_fixture_identity(self):
        world = WorldV1()
        self.assertEqual((world.fixture_version, world.oracle_version, world.producer, world.model, world.prompt),
                         (1, 1, "deterministic-replay-v1", None, None))

    def test_older_generation_remains_excluded_after_reload(self):
        self.assertEqual(WorldV1(generation=3).replay()["heard"], ("bell",))

    def test_seeded_boundaries(self):
        for seed in range(71, 103):
            with self.subTest(seed=seed):
                world = WorldV1(seed)
                actual = world.replay()
                self.assertEqual(world.replay(), actual)
                self.assertEqual(actual["heard"], ("bell",))
                self.assertEqual(actual["knowledge"], ("disputed", None,
                                 (("writer-a","writer-a"), ("writer-b","writer-b"))))
                self.assertEqual(actual["identity"], {
                    "membership":"imperial", "personal_view":"dissent",
                    "perceived_insignia":"unknown", "grants":(),
                })
                self.assertEqual(actual["independent"], "reaction-proposal")
                self.assertEqual(world.replay(protected=True)["independent"], "hold")

    def test_only_matching_native_completion(self):
        core = runpy.run_path(str(Path(__file__).with_name("verify-contracts.py")))
        event = core["validator"]("event-v1.schema.json")
        receipt = core["validator"]("receipt-v1.schema.json")
        world = WorldV1()
        core["verify"](world.trace(), event, receipt)
        for key, bad in dict(actor="ref-b", request="other", playthrough="world-b", event="other",
                             producer="inference", kind="started", version=2).items():
            with self.subTest(key=key):
                trace = world.trace()
                trace["events"][0][key] = bad
                with self.assertRaises((ValueError, ValidationError)):
                    core["verify"](trace, event, receipt)
        missing = world.trace()
        missing["events"] = []
        with self.assertRaises(ValueError):
            core["verify"](missing, event, receipt)
