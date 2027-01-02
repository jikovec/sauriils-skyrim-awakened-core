"""Resolve a current visual contact from one assigned native snapshot."""
from dataclasses import dataclass

from world_observer import View, handle, project


@dataclass(frozen=True)
class Scene:
    view: View
    cell: str
    revision: int  # advances on a crossing, including a return to the same cell

    def __post_init__(self):
        if not handle(self.cell) or type(self.revision) is not int or self.revision < 1:
            raise ValueError("unresolved scene")

    def current(self, row):
        return (self.view.current(row) and row["time"] == self.view.game_time
                and row.get("cell") == self.cell and type(row.get("revision")) is int
                and row["revision"] == self.revision)


@dataclass(frozen=True)
class Contact:
    confidence: str
    reason: str
    evidence: dict | None = None
    relation: str = "unknown"


def contact(scene, target, row):
    """The input is one changed candidate from a bounded neighbor query."""
    if not scene.current(row):
        return Contact("unknown", "stale-scene")
    if not handle(target) or target == scene.view.observer or row.get("subject") != target:
        return Contact("unknown", "reference")
    if (row.get("loaded") is not True or row.get("target_cell") != scene.cell
            or row.get("observer_loaded") is not True):
        return Contact("unknown", "unloaded-or-separated")
    if row.get("door") not in ("open", "none") or row.get("occluded") is not False:
        return Contact("unknown", "blocked-or-unknown")
    if row.get("source") == "distance-estimate":
        return Contact("approximate", "distance-only")
    if row.get("los_ok") is not True:
        return Contact("unknown", "query-failed")
    evidence = project(scene.view, row, "sight")
    if evidence is None:
        return Contact("unknown", "unverified")
    relation = row.get("relation")
    if relation not in ("friendly", "neutral", "hostile"):
        relation = "unknown"
    return Contact("verified", "engine-los", evidence, relation)
