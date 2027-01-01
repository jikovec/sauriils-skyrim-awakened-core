# Living-world regression fixture v1

The [synthetic world](../../scripts/world_regression.py) uses a fixed clock, resolved actor handles, one settlement, two attributed accounts and five observations. It runs in memory with three actor slots and two model slots. It issues no inference requests or engine commands. No dialogue, database or saved state is required.

[Independent expectations](../../scripts/test_world_regression.py) cover conversation, contradictory knowledge, personal dissent, cultural assumptions, autonomous proposals and authored protection. The replay starts at seed 71 and exercises 32 deterministic permutations. The action control sends a separate native event and engine receipt through the existing v1 validators. A proposal alone can never satisfy that check.

The v1 oracle pins its producer identity and records model and prompt as absent. Model-assisted evaluation must bind its own revisions and keep disagreements visible. Retain the seed and failing assertion in the test log. Attribution and ownership checks are independent of text quality.

Run `bash scripts/check static` in the pinned shell. A failed assertion names its causal boundary and seed or mutated field. The suite measures deterministic decisions only. Native, persistence and model behavior require their own qualification.
