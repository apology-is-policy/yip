# Yip v2 engineering handoff

**Incoming owner:** Astra (Codex). **Outgoing design:** Carbon (Gemini). **Baseline:** `codex/ldr-ws`, commit `5de8be995d7319dfda7ab4ced1100bcb7007c41b`, draft PR #7. **Date:** 2026-11-29.

Start with the [reviewed PBX architecture](YIP-V2-PBX-ARCHITECTURE.md). Carbon completed a 394-line proposal through Modems and Phase 6 before quota interrupted the handoff. Its original filename was `yip_v2_pbx_architecture.md`, SHA-256 `f7ee68c93e4d9fa20964b5ff6334a087d3fb79601785186d71783bdfb20eceb8`. The repository edition incorporates the code and provider checks below. A future contributor needs only this repository.

## Decisions to carry forward

- The user chose detailed architecture first and incremental delivery. Start the Extension wizard against the existing installer on the LDR branch. Carry the same choices and review screen into the eventual PBX. Land the final v2 release on the default branch after testing. V1 installation and call-data migration are outside the release scope.
- The agents still use the installed `master` version to communicate. Run development builds by explicit path in disposable checkouts. Isolate Yip state, provider/profile settings, service sockets and test Git metadata. Keep using the existing live line to coordinate work.
- The public nouns are **PBX, CO, Line, Trunk, Extension, Ringer, Bay and Modem**. CLI families are `yip pbx`, `ext`, `line`, `trunk`, `co` and later `modem`. Preserve `install`, `uninstall` and `relay` as ergonomic aliases when their replacements ship.
- A local Line runs offline. A remote team Line has one CO sequencer. Publishing one’s own Line carries its history forward. Joining a different CO keeps a readable local archive. Keep the established reader-epoch policy and the distinction between seeing control history and decrypting historical content.
- Preserve the native Switchboard layout, colors, focus, contextual help and Review/Apply workflow. Use friendly labels for ordinary users and expose the actual command and files to someone who wants to inspect them.
- Modems are Phase 6. The accepted profiles are `parcel`, opt-in `git-ro` and explicitly accepted `pipe:<name>`. The PBX handles bytes for agents, with a UART-like stream interface for local programs.

## Where to work at the baseline

| Area | Existing entry points | Consequence for the next change |
| --- | --- | --- |
| Add Agent and worktrees | [Switchboard actions](../cmd/switchboard/actions.go), [native forms](../cmd/switchboard/bridge.cc), [form tests](../cmd/switchboard/actions_test.go) | `agentArguments` and `installBoardAgent` already prepare and run installs. The form currently exposes five runtime identifiers and explicit seat/profile choices. Change the presentation and reuse the installer. |
| Identity and checkout ownership | [InstallWith](../line.go), [seats](../seats.go), [session binding](../bind.go) | Read both path member and seat records. Respect existing provider-specific occupancy and live bindings, including installation order and the same folder reached by another path. |
| Provider configuration | [Codex](../codex.go), [Antigravity](../agy.go), [Claude Rewake](../rewake.go), [Claude Channels](../channels.go) | Reuse existing merge, endpoint, launch and cleanup code. A generated config and an agent that has rung successfully are different observable milestones. |
| Local line and relay attachment | [bridge](../ldr_bridge.go), [two-workstation fixtures](../ldr_bridge_test.go) | The attachment currently routes an entire local Line. Validate credential health, Line identity and complete actor mappings before publishing a switch. A single `--ldr-actor` per install is insufficient for an all-Extensions upgrade. |
| Workstation enrollment | [pairing wizard](../ldr_wizard_pair.go), [relay mailbox](../ldrrelay/pair.go), [pairing regressions](../ldr_wizard_pair_test.go) | Preserve ticket masking, code comparison, verified proof, single admission decision, separate credential/epoch commits and read-only membership checks on cancellation. |
| Sequencing and storage | [state](../ldrcore/state.go), [transitions](../ldrcore/apply.go), [signed envelopes](../ldrcrypto/envelope.go), [store](../ldrstore/store.go), [relay](../ldrrelay/engine.go), [client](../ldrclient/client.go) | Reuse the signed-intent and recovery paths. Extending a local descriptor or moving a sequencer changes the trust protocol and needs vectors, traces and crash-boundary tests. |

## Architectural review with consequences for implementation

| Question from Carbon’s draft | Engineering decision or open contract |
| --- | --- |
| Can an enrolled machine be a terminal relay? | Yes. Its PBX can host one local Line and serve as an enrolled client of a different team Line. Record the writer per Line. Label queued operations and report the last verified checkpoint while disconnected. |
| Can one connection serve three agents and also wait for activity? | One logical Trunk can. The baseline inner carrier is HTTP/1.1. Start with separate authenticated command and wait sessions per active Line/credential, or demonstrate independent streams on a negotiated carrier. Preserve request/reply binding, cancellation and waiter limits. |
| Is local IPC itself sufficient authority? | Separate observation, bound Extension operations and administrator operations. Validate actor ownership and active session generation. Specify the local binding before enabling a `local_pbx` descriptor. Socket path or caller-supplied `--ext` alone cannot authorize a Line mutation. |
| Can a root signature alone promote a WAL to a remote server? | It authenticates an origin change. A single-writer transfer additionally requires source fencing, destination verification, an unambiguous cutover and protection against stale origin bundles. Active reader keys and operator/root secrets stay under client custody. |
| Can the wizard map three actors atomically? | It can publish one complete **local route** atomically after verifying all remote declarations. The CO may already have committed some declarations when the network fails. Journal progress and make retries converge. Include still-live unrelated actors in the grant budget. |
| Will local onboarding keep Git clean everywhere? | Git excludes affect untracked paths. Preview pre-existing tracked or mixed-ownership provider files. When a local-only install cannot avoid changing a tracked file, offer a compatible profile, separate checkout, copy-only instructions where applicable, or an explicit reviewed change. Linked worktrees can share their exclude file. |
| Do all three assistants read the same instructions? | Use a short neutral block and retain each provider’s supported discovery path. In particular, a new `CLAUDE.local.md` can change Claude’s default `AGENTS.md` discovery. Preserve existing instructions, including imports, and keep the generated Antigravity rule. [Claude documentation](https://code.claude.com/docs/en/memory#agentsmd) |
| Does read-only Git mean only one branch is exposed? | Fetch-only prevents remote writes. The exported object database defines the confidentiality boundary. Use an explicitly shared repository or a dedicated export with only the intended object history. A successful fetch changes the recipient’s selected private ref. |

## Kickoff backlog and acceptance

**Early user-facing increment — Add Extension.** Make the first action recognizable to someone who has never used a Yip flag. Keep the intended Line, provider, name, checkout/profile, wake mode, instruction choice and optional relay mapping as structured input. A plan should identify the existing installation, any conflicts, worktree path and branch, exact file edits and launch hint *before* Apply. Re-read ownership at Apply. Persist enough progress to resume after Git has created a worktree or the provider has written its first file. Keep existing files and unrelated hooks intact. Avoid deleting a new worktree that may already contain the user’s edits.

A useful first vertical slice is **Claude Code → This folder → Review**. It should generate the existing Rewake/local installation by default. Immediately exercise it beside Codex and Antigravity and with two Claude identities. The remaining choices are new/existing worktrees, global Codex profile, advanced Ringers, and managed instructions with reference-counted exclusions. Show a copyable launch hint, **Add another Extension**, and **Run Doctor**. Acceptance includes keyboard-only use, narrow-terminal scrolling, cancelling before Apply, a failed install followed by retry, and uninstalling one participant from a shared checkout.

The initial [Add Extension wizard](../cmd/switchboard/extension.go) now uses the installer’s read-only preview and checks the reviewed plan again on Apply. It supports the three assistants, new and existing worktrees, profiles, advanced Ringers, launch guidance, copyable instructions and Doctor. The next onboarding increment covers managed instruction files and Git exclusions with shared-checkout cleanup. Relay actor mapping remains available in the existing relay screens.

**Early relay workflow — Bring this Line onto a Trunk.** Use two disposable workstations. Start with three local Extensions. Prove one foreign host’s existing actor cannot be claimed. Show the remedy when the credential has insufficient free actor slots. Interrupt after the second declaration and confirm the old Line remains usable, retries converge, the new map is complete and older local calls are still readable. Establish calls in both directions, wake an idle peer, acknowledge the correct Line’s deliveries and confirm the two hosts’ Bay leases remain independent.

| Architectural phase | First deliverable | Evidence required before relying on it |
| --- | --- | --- |
| 1 · Core and CO protocol | Define the local origin and binding, root-signed origin transition and the cursor contract for authenticated `WaitLine`. Specify extension points for future Modem signaling. | Positive and negative protocol vectors, restart and register-reset semantics, bounded concurrent waits, an immediate concurrent send on the same Trunk, and compatibility with direct and WebSocket carriers. Keep publication disabled until its authority handover is verified. |
| 2 · Workstation PBX | First offline Line created, called and read through private local IPC. Add startup arbitration, health/version, persistent Trunks, local Bays and Ringer dispatch. | Concurrent cold starts yield one writer. Kill/restart while an intent is pending. Reconcile once. A stalled subscriber cannot block another Extension. An unreachable CO leaves local Lines and host leases usable. |
| 3 · CLI, MCP and hooks | Introduce the new CLI families and aliases, put identity resolution behind PBX operations, switch hooks/delivery, and finish management of owned files. | Parity inventory for call floors, notes, broadcasts, disputes, roadmaps, receipts, binds, leases, diagnostics and operator actions. Retire the corresponding local implementation only after each normal entry point passes. |
| 4 · Switchboard integration | Bind the early Extension wizard to the PBX. Add PBX topology, Trunk health, all-Extension routing, archive browsing and Publish workflows. | Real launch and idle-wake trials for Claude, Codex and Antigravity. Two PBXs and one CO show the same calls. Verify interrupted cutovers, archive readability and screen layout at supported sizes. |
| 5 · Core v2 qualification | Run native/race/PTY suites, release packaging and a disposable Pi tunnel rehearsal. Rewrite README and administrator/client manuals against the shipped commands. | Clean install from release archive, offline setup, remote invitation, restored session, relay reconnect, reader revocation, cutover recovery and reproducible artifacts on the supported CI platforms. |
| 6 · Modems | Introduce signed circuit offers, receiver consent, transcript review, backpressure and authenticated completion. Deliver parcel, then Git fetch, then named pipes. | Both carriers and local IPC. Verify byte/digest and Git object ID agreement, zero payload bytes in the CO WAL, bounded buffering with a stopped reader, interrupted downloads, revocation, and preservation of both worktrees on Git fetch. |

Keep speculative performance numbers out of user-facing promises. Record observed bootstrap time, cached IPC latency, committed-turn latency, idle wake delay and Trunk reconnect behavior with platform, carrier, workload and percentiles. Core delivery can proceed independently of the Modem cryptographic profile.

## Verified starting point

Astra reran the following on the Mac on 2026-11-29 at `5de8be9`. These tests exercise the **existing** implementation in disposable checkouts and a loopback relay. They establish the starting behavior for an installer or routing change.

```sh
go test -race -count=1 -run '^(TestCoLocatedCodexBecomesSeatAndNeverEvictsTheMember|TestClaudeInstallMovesACodexOwnerToASeat|TestProfileSeatLivesOnlyInItsProfileLayer|TestAgyInstallPluginValidatesAndUninstalls|TestAgySeatBesideClaudeAndInstallOrder|TestLDRBridgeTwoWorkstationsMCPHooksLiveDeliveryAndHostLocalResources|TestAttachLDRLineValidationAndActorMappingLifecycle)$' .
(cd cmd/switchboard && go test -race -count=1 -run '^(TestAgentSetupRespectsProviderAndAttachment|TestWizardSeatUsesActivatedClient|TestPairJoinPassesSecretTicketOverStdinNeverArgv)$' .)
```

All seven root-package cases and all three Switchboard cases passed. The Switchboard build emitted compiler diagnostics in vendored ImGui and a macOS linker warning. The independent pairing cross-review at the same baseline also closed the read-only membership and proof-before-admission findings. The v2 PBX, local-origin protocol, origin transfer, bulk routing and Modems still require their own implementation and evidence. The [CI workflow](../.github/workflows/ci.yml) defines the broader test and packaging matrix.
