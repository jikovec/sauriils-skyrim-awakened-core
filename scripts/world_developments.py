"""One observer's bounded projection from a trusted event ledger slice."""
from world_contact import contact
from world_observer import handle, project


def attribute(scene, record, evidence):
    """No mutation of quest or actor state. Reporters get their own evidence events."""
    if not scene.current(record) or not scene.current(evidence):
        return None
    event, subject = record.get("event"), record.get("subject")
    if (not handle(event) or not handle(subject) or event != evidence.get("event")
            or record.get("disclosable") is not True):
        return None
    kind = record.get("kind")
    if kind not in ("quest", "death", "body"):
        return None
    if record.get("source") == "report":
        heard = project(scene.view, evidence, "hearing")
        if (not heard or kind == "body" or not handle(record.get("reporter"))
                or record["reporter"] != heard["subject"] or not handle(record.get("origin"))
                or record["origin"] == event):
            return None
        return event, subject, "reported-" + kind, "unverified"
    if record.get("source") != "engine" or record.get("confirmed") is not True:
        return None
    if kind == "quest":
        if not handle(record.get("quest")) or type(record.get("stage")) is not int or record["stage"] < 0:
            return None
        if type(record.get("completed")) is not bool:
            return None
        if (evidence.get("source") == "engine-participation"
                and evidence.get("participant") == scene.view.observer
                and evidence.get("quest") == record["quest"]):
            route = "participated"
        elif contact(scene, subject, evidence).evidence:
            route = "witnessed"
        else:
            return None
        return event, record["quest"], route, "completed" if record["completed"] else "in-progress"
    if record.get("dead") is not True or not contact(scene, subject, evidence).evidence:
        return None
    return event, subject, "witnessed-death" if kind == "death" else "found-body", "dead"


def developments(scene, pairs):
    """One result per event. Contradictory projections for the same key are withheld."""
    if not isinstance(pairs, list) or len(pairs) > 32:
        raise ValueError("unbounded slice")
    by_event = {}
    for record, evidence in pairs:
        fact = attribute(scene, record, evidence)
        if fact:
            event = fact[0]
            if by_event.setdefault(event, fact) != fact:
                by_event[event] = None
    return tuple(by_event[key] for key in sorted(by_event) if by_event[key])
