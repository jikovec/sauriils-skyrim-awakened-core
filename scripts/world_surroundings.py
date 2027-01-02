"""Public environmental hints and observer-only scene features."""
import re
from world_contact import contact
from world_observer import handle


def surroundings(scene, zone, events):
    """Project one bounded scene slice. Call on changes to light, place or observed actors."""
    if (not scene.current(zone) or zone.get("source") != "engine-zone"
            or type(zone.get("interior")) is not bool):
        return None
    if not isinstance(events, list) or len(events) > 32:
        raise ValueError("expected at most 32 changed observations")
    light = zone.get("light")
    if light not in ("daylight", "lit", "dark"):
        light = "unknown"
    weather = zone.get("weather")
    result = {"cell": scene.cell, "time": scene.view.game_time, "interior": zone["interior"],
              "weather": weather if not zone["interior"] and handle(weather) and re.fullmatch(r"[a-z0-9_.:-]+", weather, re.I | re.ASCII) else None,
              "light": light, "observed": []}
    if light in ("unknown", "dark"):
        return result
    for item in events:
        if not isinstance(item, dict):
            continue
        row, event = item.get("sighting"), item.get("event")
        if not scene.current(event) or event.get("source") != "engine-event":
            continue
        kind = event.get("kind")
        if kind not in ("injury", "combat", "interaction"):
            continue
        seen = contact(scene, event.get("subject"), row).evidence
        if not seen or seen["event"] != event.get("event"):
            continue
        result["observed"].append({"subject": seen["subject"], "event": seen["event"], "kind": kind})
    return result
