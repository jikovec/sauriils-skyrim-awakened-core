"""Directed recognition edges for one loaded, identity-resolved playthrough."""
from dataclasses import dataclass

from world_appearance import appearance
from world_observer import handle, project


@dataclass(frozen=True)
class Recognition:
    known_name: str | None
    public_alias: str | None
    familiar_appearance: bool
    possible_affiliation: str | None


class RecognitionIndex:
    """One bounded projection per load. Restore durable bindings from that save only."""

    def __init__(self, view, limit):
        if type(limit) is not int or limit < 1:
            raise ValueError("positive edge budget required")
        self.scope = view.playthrough, view.session, view.generation
        self.limit = limit
        self.edges = {}

    def _keys(self, scene, target, sight, outfit, catalog):
        view = scene.view
        if self.scope != (view.playthrough, view.session, view.generation):
            return None
        look = appearance(scene, target, sight, outfit, catalog)
        if look is None or not handle(outfit.get("presentation")):
            return None
        prefix = view.observer, target
        face = None if look.concealed else (*prefix, "face")
        return look, (*prefix, "presentation", outfit["presentation"]), face

    def remember(self, scene, target, sight, outfit, catalog, introduction=None):
        keys = self._keys(scene, target, sight, outfit, catalog)
        if not keys:
            return False
        _, presentation, face = keys
        updates = {presentation: self.edges.get(presentation)}
        if introduction is not None:
            if not scene.current(introduction):
                return False
            heard = project(scene.view, introduction, "hearing")
            if (not heard or heard["subject"] != target or introduction.get("sighting") != sight["event"]
                    or introduction.get("public") is not True or not handle(introduction.get("label"))):
                return False
            kind = introduction.get("kind")
            if kind == "alias":
                updates[presentation] = introduction["label"]
            elif kind == "introduction" and face is not None:
                updates[face] = introduction["label"]
            else:
                return False
        if len(self.edges) + sum(k not in self.edges for k in updates) > self.limit:
            return False
        self.edges.update(updates)
        return True

    def lookup(self, scene, target, sight, outfit, catalog):
        keys = self._keys(scene, target, sight, outfit, catalog)
        if not keys:
            return None
        look, presentation, face = keys
        return Recognition(self.edges.get(face), self.edges.get(presentation),
                           presentation in self.edges, look.possible_affiliation)
