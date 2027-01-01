# Observer evidence

[Projection](../../scripts/world_observer.py) consumes an indexed slice of resolved observer events from the current playthrough and load. It preserves witness assignment from [#61](https://github.com/jikovec/sauriils-skyrim-awakened-core/issues/61). An evidence producer must bind the observer and subject to stable references before projection. A name match never chooses a witness.

| Modality | Producer evidence | Insufficient input |
| --- | --- | --- |
| Sight | Native line of sight, cell and distance at game time | Nearby actor list, model description |
| Hearing | Native audibility and an assigned listener | Playback completion, sound file, visible mouth movement |
| Abstract activity | No physical observation | Goal, route or schedule |

The cell and distance are event-time position evidence. Distance and positive range use the same engine units. Occlusion must be explicitly clear. Missing, stale, future, foreign or mismatched evidence returns unknown. Only projected audible event handles reach the conversation receiver. [Tests](../../scripts/test_world_observer.py) exercise each required field and exact range limits. The native producer and rendered audio need independent qualification.
