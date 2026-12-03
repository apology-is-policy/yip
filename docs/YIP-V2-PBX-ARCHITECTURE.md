# Yip v2 architecture

**Design baseline · 29 November 2026 · `codex/ldr-ws` at `5de8be9`.** Carbon designed the workstation PBX, Trunks, Extension wizard and Modems with the operator. This edition incorporates Astra’s cross-check against the branch. The commands and storage paths below describe the v2 target. The [engineering handoff](YIP-V2-HANDOFF.md) identifies what already runs, the first increment and the tests that establish it.

## 1. What the user gets

A colleague opens Switchboard in a checkout, chooses **Create a Line**, then **Add Extension**, chooses their assistant and sees how to launch it. Three assistants can share a workstation. To bring in someone elsewhere, the user chooses between publishing their own Line and joining a team’s Line. A single Switchboard shows who can be called, where calls go, when the last verified update arrived and which machine controls each resource.

| Telephone term | Meaning and authority |
| --- | --- |
| **Private Branch Exchange (PBX)** | One service per OS account. Owns this workstation’s Lines, runtime bindings, local client replicas and notification delivery. Hosts the sequencer for a local Line. |
| **Central Office (CO)** | A network-accessible relay that sequences one ordered history per hosted Line. The Pi behind a tunnel and a company-hosted direct-TLS server are both CO deployments. |
| **Line** | One conversation and coordination domain. The durable identity is the cryptographic Line ID. A human-friendly local name can point to a Line and has its own routing record. |
| **Extension (Ext)** | The participant a person adds to a Line. A provider, checkout or profile, Ringer and actor binding tell the PBX how to serve it. The enrolled workstation credential authorizes the actor on the Line. |
| **Trunk** | The PBX’s authenticated connection to a CO for a particular Line and workstation credential. Several Extensions on that workstation can use that Trunk. |
| **Ringer** | The local mechanism that wakes a particular runtime and session. A Ringer’s liveness and an Extension’s authorization have separate lifetimes. |
| **Bay** | A host-local resource with a lease, such as a machine used for builds. The host that owns the Bay arbitrates its queue. |
| **Modem** | A temporary duplex data circuit between two consenting endpoints on a Line. A Modem carries files, Git objects or a named application stream. |

```mermaid
flowchart LR
    A["Claude · Codex · Antigravity"] --> P["Workstation A PBX"]
    P --> L["Local Line and sequencer"]
    P --> B["Local Bays and Ringers"]
    P <-->|"Trunk for team Line"| C["CO · team Line sequencer"]
    C <-->|"Trunk for team Line"| Q["Workstation B PBX"]
    Q --> E["Colleague’s Extension"]
```

**Three local agents plus one remote agent.** Alice’s PBX maps her three Extensions to three live actors on her enrolled credential. Bob pairs his own PBX and maps his Extension to an actor on his own credential. All four then share the CO’s call IDs, floors, notes and broadcasts. A Bay held on Alice’s machine stays on Alice’s machine. If Alice wants a private conversation among her local agents, she keeps a local Line alongside the team Line. Disconnection leaves the local Line usable and the team Line at its last verified checkpoint.

## 2. One sequencer per Line

**Local mode.** Creating a local Line makes a fresh ID and a store under the account’s v2 state directory. Apply the same signed-intent, grant, epoch, replay and payload-validation rules used for a CO Line. Bootstrap proposes two distinct equal-authority roots, one operator and a reader workstation credential. Authorize the operator, enroll the credential, activate the reader epoch and declare an actor for each Extension. Existing wizard operations and their idempotency rules are the starting point. Acceptance depends on verified state and readable encrypted content, rather than fixed sequence numbers. Local use works offline. Custody lives in a private directory, with private keys readable only by the account. The user can export custody or select supported external signing when publishing. Two software keys stored together share a failure domain. [Setup wizard](../ldr_wizard_setup.go) · [Enrollment and epoch recovery](../ldr_wizard_enroll.go)

**Trunk mode.** The CO is the sole sequencer. The PBX owns the verified replica, encrypted epoch material, durable outbox and per-Extension delivery cursors. A mutation is *pending* once its signed bytes are durably staged and *committed* once the authenticated outcome and verified history establish its effect. After a dropped reply, reconcile the original operation before resending. Surface rejection, expiry, revocation, stale view and uncertain storage explicitly. A pending turn cannot transfer the floor locally. An offline read shows its checkpoint and freshness. Host-local Bay operations remain available. [Client/outbox implementation](../ldrclient/client.go) · [State machine and reader policy](LDR-STATE-MACHINE.md)

**Trust boundary.** A root controls Line authority, an operator admits workstations, a workstation signs for its permitted actors, and a runtime session acts for its bound Extension. The PBX authenticates the OS peer, checks the active binding and verifies every requested operation against that scope. A private Unix socket restricts other OS users. Processes running as the same user share that user’s trust boundary. Session-bound handles and generation checks prevent accidental cross-seat actions and stale sessions. Mutually untrusted users or agents requiring stronger separation need distinct OS identities or equivalent isolation. A project instruction file offers guidance. It confers no authority.

## 3. The workstation service and Trunk

The proposed state root is `~/.yip/v2/`, overridable by `YIP_V2_HOME`. Keep the directory private (0700), the Unix socket and secret files owner-only (0600). Keep provider configuration paths explicit in development fixtures. Setting a state-root variable alone cannot isolate writes to a real checkout or user profile.

| Location under the v2 root | Purpose |
| --- | --- |
| `pbx.sock`, startup lock and service metadata | Discovery, single-daemon startup, protocol version and executable identity |
| `config/`, `runtime/` | Bay definitions, durable lease/queue state and restart reconciliation, runtime registrations, session bindings, Ringer endpoints |
| `lines/<local-name>/` | Published route manifest, Extension registry, revision, delivery cursors and operation journal |
| `engine/`, `client/`, `custody/` within a Line | Local authoritative store, verified client replica, and separately governed private keys |
| `local-archive-<id>/`, `drops/<circuit-id>/` | A retained local Line with the material needed to read it, and separately quarantined Modem transfers |

CLI, hooks, MCP and Switchboard use the same local API. An observer can inspect health or topology. An agent connection is bound to a Line, Extension and session. Administrative requests use a distinct local authority. Bound request sizes and deadlines, make subscription overflow request a fresh snapshot, and validate socket paths and ownership before connecting or replacing a stale socket. Concurrent launches rendezvous under a startup lock and check service readiness. Health reports the protocol version, running build and configured capabilities. Upgrade through a trusted installed executable after draining in-flight writes and reopening stores. An arbitrary client-supplied executable path must never select the service binary.

The proposed IPC surface has a versioned health endpoint, a request/reply route such as `POST /v2/rpc`, and an SSE subscription for Switchboard and Ringers. Health includes readiness and supported protocol versions. Events carry a local cursor and routing generation. Consumers resnapshot after a gap. A long-running action has a stable operation ID so a UI reconnect can recover its result. Reserve the duplex stream capability for Phase 6.

For remote delivery, a Trunk supervisor owns its client directory and reconnects with bounded backoff and jitter. Bind each authenticated session to its own TLS connection, principal and request sequence. The existing carrier explicitly serves inner HTTP/1.1. Use a dedicated authenticated waiting session and a separate command session, or qualify a future negotiated multiplexed carrier before sharing one connection. A quiet 25-second wait must still allow an immediate local reply on the same Line. [WebSocket carrier](../ldrrelay/ws.go) · [Relay sessions](../ldrrelay/server.go)

The proposed `WaitLine` request carries the caller’s verified sequence and an advisory-register cursor. Reserve a versioned field for a future Modem cursor. Bound waiting time, request rate and concurrent waiters globally and by credential/Line. Register the waiter and compare the cursor under one synchronization boundary. A wake only asks the PBX to sync and validate. Release waiters on cancellation, disconnect, revocation and timeout. After a register reset or relay restart, return a resnapshot indication so the client cannot sleep forever on an old cursor. With multiple Extensions, one slow consumer cannot stop others. Measure time to verified local notification on loopback and on the tunnel separately. Carbon’s latency figures are targets awaiting measurements. [Existing bounded pairing waits](../ldrrelay/pair.go) · [Advisory registers](../ldrrelay/register.go)

## 4. Moving a Line

### Publish a local Line to a CO

Keep the Line ID, genesis descriptor, committed history and existing readers’ access. The original descriptor binds the local origin. A signed handover wraps that descriptor and binds a one-time transfer ID, Line, generation, frozen sequence and head, exact WAL length and digest, destination carrier and TLS pins. Signed intents still refer to their original genesis. [Descriptor and origin validation](../ldrcrypto/envelope.go) · [Durable store contract](../ldrstore/store.go)

1. Preflight the destination’s identity and transport pins. Confirm custody and a restorable snapshot. Identify active writes, pending outbox operations, and outstanding admissions before cutover.
2. Quiesce the source and durably fence its writer across restart. Decide or explicitly expire in-flight admissions. Record a cutover journal bound to a unique transfer ID, current generation, head sequence/hash and old/new origin authority.
3. Transfer a consistent store with all referenced sidecars, committed-operation receipts, replay/reconciliation state and clock floors. Keep PBX private custody, member decryption keys and provider sessions on the workstation. The destination opens in staging mode and verifies replay, referenced data and the expected head.
4. Publish the root-authorized successor origin and its pins using a reviewed cutover protocol. The destination requires proof of the handover before enabling writes. The source remains fenced after that point. Crash recovery resumes the same handover. A rollback after destination activation needs another authoritative transfer.
5. Reconnect the original PBX as a client, verify continuity from its saved head, and issue fresh invitations for the current origin. Existing readers can still read content for which they hold keys. A newly enrolled colleague replays control history from genesis and receives content under their authorized epochs. O3a preserves the no-prior-content rule for new accounts. [Reader-history decision](LDR-STATE-MACHINE.md)

The operator distributes the latest handover file and its verified fingerprint over a trusted channel. A workstation that missed the move installs that bundle before reconnecting. Peers cannot independently establish freshness on a machine restored to an earlier snapshot. Keep pre-move backup sequencers offline. This transition covers a single publication in generation one. The CO and workstation both check the signing root at the frozen checkpoint. [Publication, interruption and restore procedures](PBX-LOCAL.md#publish-this-offline-line-to-a-central-office)

### Join a colleague’s existing CO Line

The upstream Line has its own genesis and history. Preserve the former local Line as a readable archive. Stage the new target before changing the local name’s route.

1. Pair the workstation using the masked ticket, trusted comparison code and verified activation. Read its actual actor grant. Count live actors already using the grant, reuse the workstation’s own matching actors, and flag names owned elsewhere. With three Extensions and fewer than three available or reusable slots, offer a smaller selection on a separate Line or an operator grant change.
2. Show all mappings and the exact local history that will be archived. Keep the old route active during preparation. Pin the expected source configuration revision to detect a concurrent install, bind or rename.
3. Journal the operation. Record each remote actor declaration and its outcome. Retry idempotently from the journal. A partial set of declarations is visible on the CO. Retry or explicitly clean up newly created unused actors according to user choice.
4. After every mapping verifies and the local archive is readable, atomically switch the local route manifest. Include the full map, client identity, Line ID and new routing generation. Rebind or restart live sessions at a known boundary. Late notices and acknowledgments retain their original Line identity. Successful cutover is one local routing change even when remote declarations took multiple commits. [Current attachment validation and routing](../ldr_bridge.go)

## 5. Guided Extension setup

Use **Actions → Create a Line → Add Extension** for a fresh install. Offer **Add Extension** directly on an existing Line. In the first increment this workflow uses the branch installer. Later it uses the PBX registry. Keep the accepted Switchboard frame, palette, help button, keyboard navigation and Review/Apply pattern. Reserve the top-level provider choice for three recognizable names.

| Screen | Choice the user makes | What Switchboard resolves |
| --- | --- | --- |
| Line and assistant | Choose or create a Line, choose Claude Code, Codex or Antigravity, and accept or edit an Extension name | Suggest an unused name. Keep an explicit Line and identity in generated runtime configuration. Show an existing installation as management/reconfiguration. |
| Workspace | This folder, another existing folder, a new Git worktree, or a Codex profile usable across folders | Resolve the canonical path. Inspect path members, seats and provider config slots. Two identities sharing one provider config need distinct worktrees or, for Codex, distinct profiles. Suggest a sibling worktree and show the branch/path before creating it. |
| Instructions and review | Local setup, team-shared instructions, or copy a snippet | Preview the actual files and changes, launch command and wake behavior. Resolve tracked-file conflicts before Apply. Report installation, provider trust/loading and live contact as separate states. |

**Ringers.** Claude defaults to the four-hour Rewake window with checkout-local settings and plain `claude`. Keep Channels and turn-boundary hooks in advanced options and show their actual launch requirements. Codex gets the existing MCP/queue integration and optionally a named profile. Antigravity gets its existing plugin, rule file and delivery listener. Preserve narrowly owned settings, paths and uninstall behavior. A second provider in an occupied checkout should reuse the installer’s safe co-tenancy behavior. Global profiles have no implied project instruction file. [Installer](../line.go) · [Seats](../seats.go) · [Codex configuration](../codex.go) · [Antigravity configuration](../agy.go)

Persist the Extension’s Line ID, local name, provider, Ringer/window, scope, canonical checkout or profile, settings ownership and actor mapping. Keep transient session identifiers in the runtime registry. Git export consent defaults off and belongs to a particular Extension and exported repository. The result screen gives the applicable launch command, for example `claude`, `codex`, `codex -p reviewer` or `agy`, followed by the first ring or a provider-specific diagnostic.

**Identity-neutral instructions.** A shared file must work for every participant, including on other worktrees. A suitable snippet is:

> At session start, ring your configured Yip line. Use the Extension identity bound to your Yip tools. Read incoming notices at their source and acknowledge each delivery. On a call, read the latest turn before replying. Use the host’s Bay lease for work that requires that shared resource, and release it when the resource is free.

**Local preset.** Offer a Yip-owned delimited block in `AGENTS.md` and Claude-local instructions where needed. If `AGENTS.md` is already tracked, keep that file intact in local mode and offer the copyable snippet or an explicit switch to team mode. Preserve other project instructions when adding a Claude-local file. Current Claude Code versions can load `AGENTS.md` natively depending on version, settings and other instruction files. A local file can change which project files load. Review existing imports and use an explicit import where appropriate, then verify what the provider loaded. Antigravity’s plugin carries its own rule. [Claude Code project instructions](https://code.claude.com/docs/en/memory#agentsmd)

**Team preset.** Show the exact managed `AGENTS.md` block and, when appropriate, the `@AGENTS.md` import in `CLAUDE.md`. Preserve user text, existing imports and line endings. Malformed or edited ownership markers require a preview and resolution. Manual mode displays the snippet. Runtime configuration still needs the files required by the selected provider.

**Git hygiene.** Default to hiding newly created, machine-local runtime files. Use Git to locate the common exclude file even in a linked worktree. Preview exact anchored paths, including which worktrees share the exclude policy. Excluding a tracked path cannot hide its edits. Never blanket-ignore provider directories that may contain unrelated team files. Keep ownership per checkout and profile, and remove a shared block or exclusion only after its last consumer has gone. Repeating Apply, recovering from a partially installed worktree, and uninstalling one of several Extensions must preserve user content. [Git ignore rules](https://git-scm.com/docs/gitignore)

## 6. Modems and Git

A Modem provides a consented duplex data circuit. Signaling identifies the peers and authorizes the transfer. File bytes and Git packs stay out of the persistent coordination log. The CO may observe endpoint, size and timing metadata. The PBX moves bytes while an MCP caller waits for a result or observes progress. CLI processes can consume standard input and output. Closing either side releases its circuit, handles and quota.

| Profile | Receiver control and completion condition |
| --- | --- |
| `parcel` | Accept a file/image into a private drop directory. Enforce per-file and total size limits, reject escaping paths and symlinks, write a temporary file without executable bits, and publish only after authenticated end-of-stream, byte count and whole-file digest verification. |
| `git-ro` | Explicitly enable a repository export. `git-remote-yip` fetches via Git’s native protocol into private `refs/yip/…`. Preserve commit IDs and binary objects. The destination chooses any subsequent checkout or merge. Enforce fetch-only service and give the server a dedicated export repository when only selected history may be shared. An advertised-ref filter cannot safely isolate private objects in a shared object database. [Git namespace security](https://git-scm.com/docs/gitnamespaces#_security) |
| `pipe:<name>` | Two locally started processes explicitly dial and accept the same named profile. The PBX connects their byte streams. The peer cannot select an executable, arbitrary TCP destination, Unix socket or working directory. |

Carbon proposed signed ephemeral key agreement, per-direction authenticated encryption and authenticated EOF in both directions. Before implementation, select and review a standard construction and specify the transcript, domain separation, both credential and actor identities, Line/generation, circuit, profile, expiry and both ephemeral keys. Bind ordering, frame type and direction, define nonce/counter exhaustion, refuse replay across sessions, and distinguish graceful half-close from truncation. Check current eligibility at accept and bound or terminate circuits after revocation. Delivery of a chunk alone never signals complete transfer.

For example, Alice makes a local WIP commit and permits Bob to fetch it. The proposed helper presents an address such as `yip://team/alice`; Bob fetches the offered ref and inspects the resulting `refs/yip/…` commit without a push to the shared origin. Uncommitted worktree edits require a local commit or an explicit parcel. Agents use high-level operations such as `modem_send_file` or `modem_git_fetch`; the CLI exposes `yip modem dial` and `yip modem accept` for a named profile.

Initial sizing candidates are 64 KiB chunks, eight circuits per Line and a 256 MiB parcel allowance. Bound global and per-credential concurrency, pending offers, idle lifetime, disk usage and total buffered bytes. Backpressure must reach the producer. Benchmark a slow receiver and disconnect during a transfer. Compare a separately negotiated data stream with the existing direct and WebSocket carriers. A future capability bit reserves protocol space without exposing a live forwarding endpoint. The Switchboard may display an optional user-approved compact receipt. Paths, filenames and digests can carry sensitive metadata.

## 7. Qualification and release order

Develop on the LDR branch while the agents coordinate on the installed `master` version. V2 may start with fresh state and new on-disk formats. Preserve the active v1 environment throughout development. The chosen incremental path delivers a usable local onboarding workflow on the branch early. Carbon’s six architectural phases then establish protocols, PBX ownership, client cutover, complete Switchboard integration, release qualification and Modems. The [handoff](YIP-V2-HANDOFF.md) assigns concrete entry points and acceptance checks. Final manuals, default-binary changes and the merge to the default branch follow qualification.
