"""One current visible outfit. The catalog belongs to the loaded content revision."""
from dataclasses import dataclass

from world_contact import contact
from world_observer import handle


@dataclass(frozen=True)
class Mark:
    symbol: str
    suggests: str | None = None
    conceals: bool = False

    def __post_init__(self):
        if not handle(self.symbol) or (self.suggests is not None and not handle(self.suggests)):
            raise ValueError("invalid catalog mark")


@dataclass(frozen=True)
class Impression:
    symbols: tuple
    possible_affiliation: str | None
    confidence: str
    concealed: bool


def appearance(scene, target, row, outfit, catalog):
    """The producer sends changed visible slots, never an inventory or faction record."""
    seen = contact(scene, target, row).evidence
    if not seen or not isinstance(outfit, dict) or not scene.current(outfit):
        return None
    if outfit.get("subject") != target or outfit.get("event") != seen["event"]:
        return None
    slots = outfit.get("visible")
    if not isinstance(slots, list) or len(slots) > 32:
        return None
    symbols, hints = set(), set()
    concealed = outfit.get("face_visible") is not True
    for slot in slots:
        if not isinstance(slot, dict) or slot.get("exposed") is not True:
            continue
        key = slot.get("record"), slot.get("variant")
        mark = catalog.get(key) if all(map(handle, key)) else None
        if mark is None:
            continue
        symbols.add(mark.symbol)
        concealed |= mark.conceals
        if mark.suggests:
            hints.add(mark.suggests)
    hint = next(iter(hints)) if len(hints) == 1 else None
    return Impression(tuple(sorted(symbols)), hint, "tentative" if hint else "unknown", concealed)
