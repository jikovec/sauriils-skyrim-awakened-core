"""Civil War context projection. All inputs are supplied by the owning adapters."""
from world_observer import handle, project


SIDES = ("imperial", "stormcloak", "neutral")
VIEWS = ("support", "dissent", "neutral")


def faction(view, state, other, badge=None):
    if (not view.current(state) or state.get("subject") != view.observer
            or state.get("source") != "authored-state"):
        return None
    masks = state.get("masks")
    membership = "unknown"
    if isinstance(masks, list) and len(masks) == 1 and masks[0] in SIDES:
        membership = masks[0]
    stance = state.get("view")
    seen = project(view, badge, "sight")
    impression = "unknown"
    if seen and handle(other) and seen["subject"] == other and badge.get("insignia") in SIDES:
        impression = badge["insignia"]
    return dict(membership=membership, personal_view=stance if stance in VIEWS else "unknown",
                perceived_insignia=impression, grants=())
