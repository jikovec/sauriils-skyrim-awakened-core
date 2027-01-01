"""Executable admission rules for one simulation pass. No engine effects."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Tier:
    owner: str
    trigger: str
    freshness: str
    slots: int
    permission: str


TIERS = {
    "direct": Tier("dialogue", "turn", "live", 1, "turn-proposal"),
    "nearby": Tier("simulation", "event", "live", 1, "reaction-proposal"),
    "settlement": Tier("simulation", "coalesced", "snapshot", 0, "abstract-update"),
    "distant": Tier("simulation", "game-clock", "snapshot", 0, "abstract-update"),
    "unloaded": Tier("persistence", "reentry", "reconcile", 0, "retain"),
}


def transition(previous, current):
    if previous not in TIERS or current not in TIERS:
        return "hold"
    if previous == current:
        return "keep"
    return "cancel-and-revalidate" if TIERS[current].freshness == "live" else "cancel-and-retain"


@dataclass(frozen=True)
class Snapshot:
    actor: str
    settlement: str
    tier: str
    trigger: str
    generation: int
    game_time: int
    loaded: bool
    reconciled: bool
    protected: bool
    combat: bool


class Pass:
    """One playthrough and session. Identity bindings come from the resolver."""

    def __init__(self, generation, game_time, actors, per_settlement, slots):
        values = generation, game_time, actors, per_settlement, slots
        if (any(type(x) is not int for x in values) or min(values) < 0
                or min(actors, generation, per_settlement) < 1 or slots > actors):
            raise ValueError("invalid clock or budget")
        self.clock = generation, game_time
        self.limit, self.local_limit, self.slots = actors, per_settlement, slots
        self.seen, self.counts = set(), {}

    def admit(self, s):
        tier = TIERS.get(s.tier)
        if (not tier or not s.actor or s.trigger != tier.trigger
                or (s.generation, s.game_time) != self.clock
                or s.reconciled is not True or s.protected is not False or s.combat is not False
                or (tier.freshness == "live" and s.loaded is not True)
                or (s.tier == "unloaded" and s.loaded is not False)):
            return "hold"
        optional = tier.owner != "dialogue"
        count = self.counts.get(s.settlement, 0)
        if tier.owner == "simulation" and not s.settlement:
            return "hold"
        if (s.actor in self.seen or len(self.seen) >= self.limit - int(optional)
                or (tier.owner == "simulation" and count >= self.local_limit)
                or (tier.slots and self.slots <= int(optional))):
            return "defer"
        self.seen.add(s.actor)
        if tier.owner == "simulation":
            self.counts[s.settlement] = count + 1
        self.slots -= tier.slots
        return tier.permission
