# Current visual contact

[Visual contact](../../scripts/world_contact.py) consumes one changed neighbor from the native bridge. The caller binds stable observer and subject handles, the loaded scene, game clock and a scene revision. Advance the revision whenever either actor crosses a cell boundary or a door changes. Revalidate at consumption, even after returning to the same location. Discard work from earlier loads.

A successful line-of-sight query and its positive result are separate fields. Check both actors, the door state, distance, occlusion and [observer assignment](observer.md) before returning a verified contact. A proximity estimate never returns an actor fact. Unavailable inputs return a reason. The optional relation is an engine attitude at the time of the sighting and cannot establish membership or identity.

[Controls](../../scripts/test_world_contact.py) exercise crossed doors, two guards sharing a display name, missing and approximate signals, unload and revisiting a cell. Call only on relevant changes in an already bounded neighborhood. The reference contract does not poll the world or retain images.
