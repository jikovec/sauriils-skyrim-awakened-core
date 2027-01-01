"""Small deterministic world. Expectations are specified independently in tests."""
from dataclasses import dataclass
from random import Random

from world_faction import faction
from world_lore import Claim, Source, resolve
from world_observer import View, conversation_events
from world_tiers import Pass, Snapshot


@dataclass(frozen=True)
class WorldV1:
    fixture_version = 1
    oracle_version = 1
    producer = "deterministic-replay-v1"
    model = None
    prompt = None
    seed: int = 71
    time: int = 100
    generation: int = 2
    playthrough: str = "world-a"
    session: str = "session-a"

    def inputs(self, *, protected=False):
        rng = Random(self.seed)
        scope = dict(playthrough=self.playthrough, session=self.session, generation=self.generation,
                     time=self.time, observer="ref-a")
        view = View(self.playthrough, self.session, self.generation, "ref-a", self.time)
        heard = dict(scope, subject="ref-c", event="bell", modality="hearing",
                     source="engine-audibility", distance=4, range=4, cell="gate",
                     detected=True, witness=True, occluded=False)
        history = [heard, dict(heard, time=self.time+1, event="future"),
                   dict(heard, observer="ref-b", event="hidden"),
                   dict(heard, modality=None, event="missing"), dict(heard, event="late", generation=self.generation-1)]
        rng.shuffle(history)
        sources = {key: Source("book", "first", "r1", key, "owned", "fixture-v1")
                   for key in ("writer-a", "writer-b")}
        accounts = [Claim("gate", "writer-a", "open"), Claim("gate", "writer-b", "closed")]
        rng.shuffle(accounts)
        personal = dict(scope, subject="ref-a", masks=["imperial"], view="dissent",
                        source="authored-state", culture="nord", grants=["arrest"])
        task = Snapshot("ref-c", "town", "nearby", "event", self.generation, self.time,
                        True, True, protected, False)
        return view, history, sources, accounts, personal, task

    def replay(self, *, protected=False):
        view, history, sources, accounts, personal, task = self.inputs(protected=protected)
        scheduler = Pass(self.generation, self.time, 3, 1, 2)
        return {
            "heard": conversation_events(view, history),
            "knowledge": resolve(sources, "gate", accounts),
            "identity": faction(view, personal, "ref-c"),
            "independent": scheduler.admit(task),
        }

    def trace(self):
        binding = dict(version=1, playthrough=self.playthrough, actor="ref-c", request="move-a")
        event = dict(binding, event="arrival", producer="native", kind="completed",
                     occurred_at="2000-01-01T00:00:00Z", game_time=self.time)
        receipt = dict(binding, kind="world-action", state="completed",
                       evidence={"source":"engine", "event":"arrival"})
        return {"events":[event], "receipts":[receipt]}
