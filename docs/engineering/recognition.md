# Who recognizes whom

The [recognition index](../../scripts/world_recognition.py) is scoped to one playthrough, session and load generation. The resolver supplies stable actor bindings and an opaque presentation handle that changes with disguise. Never derive that handle from a name or badge. Keep it internal. Read only the changed observer and subject pair, with a bounded edge budget. Discard the index on reload and hydrate only from the matching save.

A verified [appearance](appearance.md) can become familiar without revealing a name. A public alias is remembered for that presentation alone. Learning a name requires a public introduction heard from that same subject, linked to the sighting with the face visible. Concealment withholds the name even from an acquaintance. Removing a disguise restores eligible prior recognition. The result cannot change an authored relationship, confirm faction membership or expose a private identity.

[Controls](../../scripts/test_world_recognition.py) cover two observers, a cowl, a uniform, an introduction, an alias, unsolicited secret fields, save isolation and atomic refusal at capacity.
