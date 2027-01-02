# Local scene context

[Scene projection](../../scripts/world_surroundings.py) consumes one current engine zone and up to 32 changed observations for one observer. On zone, door, lighting or actor changes, invalidate the old snapshot before building context. Indoor weather is withheld. Unknown lighting and darkness withhold visual claims. Public place and time information can still be used.

Each injury, combat or interaction needs its own [verified sighting](contact.md) tied to the same event, subject, observer, location and time. Distant combat, an actor beyond a closed door or an injury from an earlier cell cannot appear in the new scene. Project only the kind and evidence handles. The receiver gets no hidden cause, health value or combat permissions. [Tests](../../scripts/test_world_surroundings.py) cover these boundaries without starting encounters.
