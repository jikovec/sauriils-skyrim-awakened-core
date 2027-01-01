"""Observer projection from trusted, already assigned witness evidence."""
from dataclasses import dataclass

SOURCES = {"sight": "engine-los", "hearing": "engine-audibility"}


def handle(value):
    return isinstance(value, str) and value.isprintable() and 0 < len(value.encode()) <= 128 and bool(value.strip())


@dataclass(frozen=True)
class View:
    playthrough: str
    session: str
    generation: int
    observer: str
    game_time: int

    def __post_init__(self):
        if (not all(map(handle, (self.playthrough, self.session, self.observer)))
                or type(self.generation) is not int or self.generation < 1
                or type(self.game_time) is not int or self.game_time < 0):
            raise ValueError("unresolved view")

    def current(self, row):
        return (isinstance(row, dict) and row.get("playthrough") == self.playthrough
                and row.get("session") == self.session and row.get("observer") == self.observer
                and type(row.get("generation")) is int and row["generation"] == self.generation
                and type(row.get("time")) is int and 0 <= row["time"] <= self.game_time)


def project(view, row, modality):
    if (not view.current(row) or not isinstance(modality, str) or modality not in SOURCES or row.get("modality") != modality
            or row.get("source") != SOURCES[modality] or row.get("witness") is not True
            or row.get("detected") is not True or row.get("occluded") is not False):
        return None
    if not all(handle(row.get(k)) for k in ("event", "cell", "subject")):
        return None
    if (type(row.get("distance")) is not int or type(row.get("range")) is not int
            or row["range"] <= 0 or not 0 <= row["distance"] <= row["range"]):
        return None
    return {k: row[k] for k in ("event", "cell", "subject", "observer", "playthrough", "generation",
                               "session", "time", "source", "modality", "distance", "range", "occluded")}


def conversation_events(view, assigned_rows):
    """The conversation sees audible evidence handles only, never raw event rows."""
    return tuple(p["event"] for row in assigned_rows if (p := project(view, row, "hearing")))
