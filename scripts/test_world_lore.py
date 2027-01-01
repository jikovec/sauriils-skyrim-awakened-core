import itertools
import unittest
from world_lore import Claim, Source, resolve


class Attribution(unittest.TestCase):
    def setUp(self):
        self.catalog = {
            key: Source(kind, "edition-a", "r1", key, rights, "synthetic-01")
            for key, kind, rights in [
                ("ledger", "game", "owned"), ("scribe", "book", "owned"),
                ("traveller", "book", "licensed-local"), ("gloss", "commentary", "owned"),
                ("uncleared", "game", "metadata-only")
            ]
        }
        self.records = [Claim("gate", "scribe", "open"), Claim("gate", "traveller", "closed"),
                        Claim("gate", "gloss", "closed")]

    def test_conflict_and_precedence(self):
        for order in itertools.permutations(self.records):
            self.assertEqual(resolve(self.catalog, "gate", order),
                             ("disputed", None, (("scribe","scribe"), ("traveller","traveller"))))
            self.assertEqual(resolve(self.catalog, "gate", (*order, Claim("gate", "ledger", "closed"))),
                             ("game", "closed", (("ledger","ledger"),)))
        self.assertEqual(resolve(self.catalog, "gate", self.records[::2]),
                         ("attributed", "open", (("scribe","scribe"),)))
        self.assertEqual(resolve(self.catalog, "gate", self.records[2:])[0], "commentary")

    def test_exclusions_and_limits(self):
        excluded = [Claim("gate", "uncleared", "open"), Claim("gate", "model", "open"),
                    Claim("another", "ledger", "closed")]
        self.assertEqual(resolve(self.catalog, "gate", excluded), ("unknown", None, ()))
        for kind, revision in [("generated", "r1"), ("book", ""), ("game", "x"*129)]:
            with self.assertRaises(ValueError):
                Source(kind, "edition-a", revision, "scribe", "owned", "test")
        with self.assertRaises(ValueError):
            resolve(self.catalog, "gate", self.records*11)
