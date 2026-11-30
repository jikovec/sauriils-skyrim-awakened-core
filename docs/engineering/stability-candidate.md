# Stability candidate: engineering status

**Status, 30 November 2026: private candidate under integration, not a released or owner-qualified runtime.** The public v0.0.3 reference catalog is a historical baseline, not a description of the current installed candidate.

## Delivered public source

- [Core #168](https://github.com/jikovec/sauriils-skyrim-awakened-core/issues/168): archive admission and bounded staging, with the [extractor threading correction](https://github.com/jikovec/sauriils-skyrim-awakened-core/pull/195).
- [Core #171](https://github.com/jikovec/sauriils-skyrim-awakened-core/issues/171): versioned checkpoint capture and restoration, with [save-time preservation and interrupted-restore recovery](https://github.com/jikovec/sauriils-skyrim-awakened-core/pull/196). Coherent game/database recovery remains a separate runtime gate.
- [Core #58](https://github.com/jikovec/sauriils-skyrim-awakened-core/issues/58): identity-v1 fixture contract. Private native and backend adapters still require integrated verification.
- [Core #173](https://github.com/jikovec/sauriils-skyrim-awakened-core/issues/173): mandatory source checks enforced in both repositories. The separate fork and disposable ruleset-recovery exercises remain open.
- [Core #12](https://github.com/jikovec/sauriils-skyrim-awakened-core/issues/12): [liveness and outcome contracts](../../contracts/README.md), with synthetic correlation and crash-precedence checks. The host recorder and native producer have separate runtime and publication boundaries.

These changes are source engineering progress, not the distribution of a new game release.

## Private candidate evidence and remaining gates

| Work | Evidence recorded in the owner workspace | Remaining scope |
| --- | --- | --- |
| Native stability and session outcomes (#11, #12, #13) | Instrumented runs cover the corrected stale-reference path, cold starts, save loading and several shutdown/crash paths. The newer native candidate marks confirmed clean exits on observed menu and window-close paths. The promoted schemas were also checked against 3,964 recorded samples and 15 session outcomes from the newer native-client tests, with no schema violations. | Integrated game/backend qualification, focused hang diagnosis, and owner gameplay acceptance. A mitigation in one native component does not fix a separate upstream plugin. |
| First-save history (#56) | Isolated backend regression checks and game-based first-save controls establish that the candidate preserves previously admitted history in the exercised cases. | Integrated candidate and the full new-game conversation lifecycle. |
| Service boundary (#169) | Disposable backend and local inference communicate within an isolated namespace, with a restricted host relay and separate writable stores. | Persistent play-environment integration and readiness under the selected configuration. |
| SQL privileges (#170) | A later backend candidate fixes the startup ownership interaction; composed request checks and post-restart migration/invariant checks pass in disposable environments. A deliberately pending migration is correctly refused before restart. | Integrated deployment and owner authorization for any production privilege changes. |
| Recovery (#171) | Sealed cold preservation and disposable restore rehearsal exist. A recovered checkpoint can explicitly record a database-ahead state. | A verified coherent in-game save/checkpoint/restore sequence. Do not equate individually preserved bytes with a common save epoch. |
| Resource and native physics incidents (#9, #10) | Bounded GPU measurements and staged physics investigations exist. | The original freeze and Havok fault are not causally resolved; sustained combined game/AI performance remains open. |

The private stability-candidate work includes a newer client, backend changes, isolated service configuration, and host diagnostics. These are not shipped here. Native and backend derivatives remain subject to [the rights gate](https://github.com/jikovec/sauriils-skyrim-awakened-core/issues/6) and [source-promotion rules](promotion.md).

## Runtime compatibility and release boundary

The historical local v0.0.5 launcher pinned Proton 11.0-2e. Steam's replacement with Proton 11.0-3 causes that guard to refuse startup rather than silently change the game runtime. Isolated game tests have used Proton 11.0-3; the decoder preflight passed against a preserved copy. That is not equivalent to qualification of the original play prefix or an owner-playable v0.0.6 installation. Track this dependency transition in [Collection #29](https://github.com/jikovec/sauriils-skyrim-awakened/issues/29).

A persistent owner trial must use separately bound saves, prefix, backend and voice storage, retain the original installation, and verify exact runtime identities and admission/readiness before starting. Source merges do not activate that trial. Record an explicit candidate pairing, successful integrated checks and owner acceptance before promoting a playable release. Keep private evidence and playthrough contents outside public repositories.

See [development and verification](development.md), [checkpoints](checkpoints.md), and the [Collection compatibility page](https://github.com/jikovec/sauriils-skyrim-awakened/blob/main/docs/engineering/compatibility.md).
