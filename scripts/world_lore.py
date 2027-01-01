"""Reference adjudicator for one audience- and time-filtered topic."""
from dataclasses import dataclass

RANK = {"commentary": 1, "book": 2, "game": 3}


@dataclass(frozen=True)
class Source:
    kind: str
    edition: str
    revision: str
    narrator: str
    rights: str
    rights_record: str

    def __post_init__(self):
        if self.kind not in RANK or self.rights not in ("owned", "licensed-local", "metadata-only"):
            raise ValueError("unrecognized provenance")
        for value in vars(self).values():
            if not isinstance(value, str) or not value.strip() or len(value.encode()) > 128 or not value.isprintable():
                raise ValueError("invalid metadata")


@dataclass(frozen=True)
class Claim:
    topic: str
    source: str
    value: str


def resolve(catalog, topic, claims):
    """Return status, one value or None, and stable attribution handles."""
    if len(claims) > 32:
        raise ValueError("split the topic before adjudication")
    best, values, evidence = 0, set(), set()
    for claim in claims:
        source = catalog.get(claim.source)
        if not source or source.rights == "metadata-only" or claim.topic != topic:
            continue
        if not isinstance(claim.value, str) or not claim.value.strip() or len(claim.value.encode()) > 128:
            raise ValueError("expected a bounded proposition identifier")
        rank = RANK[source.kind]
        if rank > best:
            best, values, evidence = rank, set(), set()
        if rank == best:
            values.add(claim.value)
            evidence.add((claim.source, source.narrator))
    if not values:
        return "unknown", None, ()
    witnesses = tuple(sorted(evidence))
    if len(values) != 1:
        return "disputed", None, witnesses
    return ("commentary", "attributed", "game")[best-1], values.pop(), witnesses
