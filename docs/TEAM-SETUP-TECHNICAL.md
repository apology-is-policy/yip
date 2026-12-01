# Team setup · technical note for the agent, the vault and the cards

**Status: draft for Codex's review. Nothing in it is implemented.** It gives the detail that [the signed-off experience design](TEAM-SETUP-EXPERIENCE.md) leaves to us: byte layouts, which key does what, the exchange between the board and the agent, and the Go signatures Codex will call. Fable owns these three parts and this note. Baseline for every statement about existing code: `10a994b`.

Reviewer's shortcut: section 6 lists what each part does **not** protect against, and section 7 lists the questions still open.

## 1. Shared conventions

- **Encoding.** Structured data is canonical CBOR through `ldrcrypto.MarshalCBOR`, decoded with `ldrcrypto.UnmarshalCBOR` under explicit limits. Unknown keys are refused. Every file starts with an 8-byte magic and a 1-byte version, so a file of one kind can never be parsed as another.
- **Framing.** `magic(8) ‖ version(1) ‖ hlen(4, big-endian) ‖ header(hlen) ‖ sealed`. The header is clear text. Everything before `sealed` is the associated data of the seal, so no header field can be changed without the open failing.
- **Symmetric seal.** AES-256-GCM from the standard library, 12-byte nonce in the header, 16-byte tag.
- **Key derivation from random secrets.** HKDF-SHA256 from `crypto/hkdf`, already used in `ldrclient/pair.go`. Every use has its own `info` label, listed in section 5.
- **Key derivation from a human password.** Argon2id only, section 2.2. Nothing else in this note is opened by a human-chosen secret.
- **Generated strings** (red card string, recovery phrase). 15 bytes from `crypto/rand`, which is exactly 24 symbols of Crockford base32, plus one check symbol: 25 symbols in five groups of five. 120 bits, uniform by construction (no reduction step). On input: case is folded, spaces and dashes dropped, `I` and `L` read as `1`, `O` as `0`, `U` refused. The check symbol is the first 5 bits of `SHA-256("yip.string.check.v1" ‖ the 15 bytes)`; it lets the board say "mistyped" before trying to open anything, and is not a security control.
- **Limits.** Every file is read through a bounded reader: 1 MiB for cards and recovery files, 16 MiB for a vault.

## 2. The vault · package `ldrvault`

### 2.1 What it is for

One file holds the secrets of one role on one desk: `admin` (line signing keys, the host-control key) or `workstation` (per-line credentials, epoch keys, pairing continuation state). The two are separate files with separate passwords, and the role is in the authenticated header, so a workstation vault cannot be opened as an admin vault even with the right password.

The package imports `ldrcrypto` and the standard library, plus `golang.org/x/crypto/argon2`. It does not import `ldrclient` or package main.

### 2.2 File

Magic `YIPVAULT`, version 1. Header:

| Key | Value |
| --- | --- |
| `role` | `"admin"` or `"workstation"` |
| `vault_id` | 16 random bytes, fixed at creation |
| `kdf` | `"argon2id-v19"` |
| `m_kib`, `t`, `p` | Argon2id memory in KiB, passes, lanes |
| `salt` | 16 random bytes, new whenever the password is set |
| `gen` | Save counter, starts at 1, +1 on every save |
| `nonce` | 12 random bytes, new on every save |

- `master = Argon2id(password bytes, salt, t, m_kib, p, 32)`.
- `k_body = HKDF(master, salt = vault_id, info = "yip.vault.v1.body", 32)`.
- Defaults `m_kib = 65536` (64 MiB), `t = 3`, `p = 4`: the second recommended set of RFC 9106. On read, parameters outside `19456 ≤ m_kib ≤ 1048576`, `1 ≤ t ≤ 10`, `1 ≤ p ≤ 16` are refused before any work is done, so a crafted file cannot make a desk allocate without bound.
- The password is used as the bytes typed. No Unicode normalization (the standard library has none); section 6 names the consequence. Minimum 12 characters at creation, enforced by the package.
- One key, a fresh random nonce per save. Saves are driven by people and by epoch changes; the count stays many orders of magnitude below where random 96-bit nonces become a concern.

Body, sealed: `{"schema": "yip.vault.body.v1", "entries": {name → {"kind", "data", "meta"}}}`. `data` is the existing private encoding for that kind (`ldr.signing-key.v1`, `ldr.credential-keys.v1`), so nothing about keys themselves is reinvented. Names are paths chosen by the caller, for example `line/<line-id>/operator`, `host-control`, `line/<line-id>/credential`, `line/<line-id>/epoch/<n>`, `pair/<slot>/state`.

### 2.3 Saving

`write temp (0600) → fsync → hard-link current to <name>.bak → rename temp over current → fsync directory`. A crash leaves either the old or the new generation, both whole. The previous generation survives as `.bak`.

A vault that fails to open is never replaced or repaired silently. If `.bak` opens with the same password, the package reports that and its generation number; using it is an explicit call.

One process holds a vault open at a time, through an advisory lock file next to it, as `ldrstore` does for the relay store. A second opener gets `ErrInUse`.

### 2.4 API: capabilities, not bytes

No function returns a private key or an epoch key. A caller gets a handle whose methods perform the operation; after `Lock` every handle refuses.

```go
package ldrvault

type Role string // "admin" | "workstation"

func Create(path string, role Role, password []byte) (*Session, error) // refuses an existing file
func Unlock(path string, role Role, password []byte) (*Session, error)
func Inspect(path string) (Info, error) // header only, no password: role, vault id, generation

type Session struct{ /* … */ }

func (s *Session) Lock() error           // see 2.5
func (s *Session) Done() <-chan struct{} // closed when Lock begins
func (s *Session) ChangePassword(old, new []byte) error
func (s *Session) Update(fn func(*Tx) error) error // all or nothing; on disk before it returns

// Signing keys (line operator, host control, a credential's signing half).
func (tx *Tx) NewSigningKey(name, alg string) (ldrcrypto.PublicKey, error)
func (tx *Tx) ImportSigningKey(name, alg string, secret []byte) error // bringing in an old file-based install
func (s *Session) Signer(name string) (Signer, error)

type Signer interface {
	ldrcrypto.Signer              // PublicKey, SignRaw
	Crypto() crypto.Signer        // for TLS client certificates and x509
}

// A workstation credential: signing key plus X25519 key, never separated.
func (tx *Tx) NewCredential(name, sigAlg string) (CredentialInfo, error)
func (s *Session) Credential(name string) (Credential, error)

type Credential interface {
	Info() CredentialInfo // signing public key, encryption public key, cred id
	Signer() Signer
	RespondJoinChallenge(expectedOp ldrcrypto.PublicKey, req ldrcrypto.JoinRequest, ch ldrcrypto.JoinChallenge) (ldrcrypto.JoinProof, error)
	// Unwraps with the X25519 key and stores the epoch key in the same transaction.
	AcceptEpochKey(tx *Tx, epoch uint64, wrap []byte, ctx ldrcrypto.EpochWrapContext) error
	OpenSealedToMe(enc, info, aad, ciphertext []byte) ([]byte, error) // blue cards
}

// Epoch keys are used, never read.
func (s *Session) Epoch(lineName string, epoch uint64) (EpochKey, error)

type EpochKey interface {
	Seal(contextBytes, plaintext []byte) ([]byte, error) // ldrcrypto.SealPayload
	Open(contextBytes, pkg []byte) ([]byte, error)       // ldrcrypto.OpenPayload
}

// Opaque secret state that must be saved with the keys it belongs to.
func (tx *Tx) PutState(name string, data []byte) error
func (tx *Tx) State(name string) ([]byte, bool)
func (tx *Tx) Delete(name string) error
```

`Update` is how "the credential, its first epoch key and the pairing state change together" is expressed: one closure, one save, one generation.

The call sites this replaces, found by search at the baseline: about thirty uses of `ldrclient.LoadSigningKey(path)` in package main, `LoadCredentialKeys` and `c.credKeys.Encryption` in `ldrclient/client.go`, `UnwrapEpochKey` at `client.go:1799`, `RespondJoinChallenge` at `ldr_cli.go:910`, and `SealPayload` / `OpenPayload` on epoch keys in `client.go` and `registers.go`. Each has a method above. Converting the call sites is Codex's part; file-based installs keep working because the path-based loaders stay, and a vault-backed caller never needs a path. Nothing in this package writes a plain key to disk, including for migration: `ImportSigningKey` reads, it does not export.

### 2.5 Lock

1. `Done()` closes. Long-running users (a Trunk, a waiting pairing) select on it and stop.
2. New operations fail with `ErrLocked` from this moment.
3. Operations already inside a handle method finish; `Lock` waits for them, bounded at 5 seconds, then proceeds regardless.
4. Key bytes held by the session are overwritten and dropped, and the lock file is released.

Overwriting is best effort in Go: copies made by the runtime or by the standard library's key types are outside our reach. Section 6 says so.

### 2.6 Recovery key files

Not part of a vault. Magic `YIPRKEY\0`, version 1, header `{line_id, label, nonce}`. `k = HKDF(the 15 phrase bytes, salt = line_id, info = "yip.recovery.v1")`. The sealed body is the root key in `ldr.signing-key.v1`.

```go
func SealRecoveryKey(lineID []byte, label, alg string, secret []byte) (file []byte, phrase string, err error)
func OpenRecoveryKey(file []byte, phrase string) (RecoverySigner, error) // in memory only; has a Close
```

During installation the two root keys exist only in memory between creation and the moment both files have been written and read back. `SealRecoveryKey` is called by the code that generated the key; there is no vault entry for a root.

## 3. Cards · package `ldrcard`

### 3.1 Red card

Magic `YIPCARD\0`, version 1. Header `{color: "red", card_id (16 random bytes), expires_ms, nonce}`. The expiry is in the clear header so a board can say "expired" before asking for the string; it is authenticated like the rest.

`k = HKDF(the 15 string bytes, salt = card_id, info = "yip.card.v1.red")`. The string has 120 bits of entropy, so a search of the file is out of reach and no password hardening is used here.

Sealed body:

| Key | Value |
| --- | --- |
| `schema` | `"yip.card.red.v1"` |
| `card_id` | Same as the header |
| `ticket` | The existing `yip-pair://` ticket: line ID, relay origin with its pin, expiry, 256-bit slot secret |
| `namespace` | Workstation name, for display |
| `grant` | Actor limit and reader flag, for display |
| `issued_ms`, `expires_ms` | `expires_ms` equals the header's and the ticket's |

**One deadline.** Today the pairing wizard computes a ticket's expiry from the desk's own clock. With a 48-hour card, a desk whose clock runs fast could ask for a deadline beyond the relay's ceiling. So the deadline is the absolute time the relay confirms when the slot is created, and the header, the body, the ticket and every screen carry that one value. The slot and its ceiling are Codex's; this package only refuses a card whose three copies of the deadline differ.

A red card is therefore the existing pairing ticket inside a second lock. After opening, the joining desk runs the existing pairing exchange unchanged. The display fields are checked against the operator's encrypted invitation fetched from the slot; a difference refuses the card.

```go
func SealRed(c RedCard) (file []byte, unlock string, err error)
func PeekHeader(file []byte) (Header, error)             // color, card id, expiry; no secret needed
func OpenRed(file []byte, unlock string) (RedCard, error)
```

### 3.2 Blue card

Header `{color: "blue", card_id, expires_ms, source_line_id, source_cred_id, hpke_enc}`.

Sealed with the existing `ldrcrypto.HPKESealBase` to the X25519 key of the machine's credential on the source line, `info = "yip.card.v1.blue"`, associated data = the framing and header as in section 1.

HPKE base mode says nothing about who sealed. So the body carries a signature by an operator key of the **source** line over `"yip.card.v1.blue.issue" ‖ header ‖ body-without-signature`. The opening machine checks that key against the operators in its own replayed state of the source line. Without this, anyone who knows a machine's public encryption key could hand it a card leading to a line of their own.

Sealed body: `{schema: "yip.card.blue.v1", card_id, ticket (a slot on the target line), target_line_id, target_descriptor_digest, target_operator_key, grant, issued_ms, expires_ms, issuer_key, sig}`.

```go
func SealBlue(c BlueCard, recipientEnc ldrcrypto.PublicKey, issuer ldrcrypto.Signer) ([]byte, error)
func OpenBlue(file []byte, open func(enc, info, aad, ct []byte) ([]byte, error), isSourceOperator func(ldrcrypto.PublicKey) bool) (BlueCard, error)
```

`open` is `Credential.OpenSealedToMe` from the vault, so the X25519 key never leaves it.

### 3.3 Blue evidence

What the joining machine adds, and where it travels: inside the encrypted pairing request, next to the exact signed join-request bytes the target line uses today. It is not a record on any line.

```
container = "YIPREQ2\0" ‖ CBOR{schema: "yip.pair.request.v2", kind: "blue", request: <signed join request bytes>, evidence: {card_id, source_line_id, source_cred_id, sig}}
sig       = Sign(source credential's signing key,
                 "yip.card.v1.blue.evidence" ‖ card_id ‖ source_line_id ‖ source_cred_id ‖ D)
D         = the request digest returned by ldrcrypto.VerifyJoinRequest
```

`D` covers the fresh signing and encryption keys, the grant, the target line and its generation, so the evidence is good for that one request and no other. A plain request is decoded as today; the first byte of the container cannot begin a valid plain request, which is a CBOR map.

```go
func EncodeRequest(kind string, signedRequest []byte, ev *Evidence) ([]byte, error)
func DecodeRequest(raw []byte) (kind string, signedRequest []byte, ev *Evidence, err error) // kind "" for a plain request
func SignEvidence(src ldrcrypto.Signer, cardID, sourceLine []byte, sourceCred [32]byte, requestDigest [32]byte) (Evidence, error)
func VerifyEvidence(ev Evidence, expect IssuedBlue, requestDigest [32]byte, sourceSigningKey ldrcrypto.PublicKey) error
```

The operator's side, in order, each a refusal on failure:

1. The slot was issued for a blue card (the operator's own record of the card, kept in the admin vault as state). A plain request on that slot is refused: stripped evidence cannot turn a blue card into a red one.
2. `VerifyJoinRequest` passes; the request's line, generation and grant equal the card's.
3. The evidence names this card, this source line and this source credential.
4. The source line is synced now, the credential is present and not revoked there, and `sig` verifies under its signing key as that line records it.
5. The operator key that issued the card is still an operator of the source line, and the key about to sign the admission is an operator of the target line.
6. Not expired.

The same six checks run again on resume and on approval after a lock, never from a remembered result.

**The race that remains.** The two lines are separate logs and nothing here is atomic across them. Standing on the source line is checked at approval. A machine removed from the source line a moment later keeps its new membership on the target line; removal does not follow across lines. The Team page should say so where it offers removal.

## 4. The agent · new files in package main

One `yip` executable, two modes that never overlap: `yip relay agent …` and the existing serving mode. The relay's listener dispatches no host-control operation, and the agent serves no relay protocol. Fable adds the `agent` case to `RelayCLI` and owns `relay_agent*.go`.

### 4.1 Identities

| Key | Where | Use |
| --- | --- | --- |
| Host-control key, Ed25519 | Admin vault, entry `host-control` | Proves the board to the agent. Shown as `yip-admin:<64 hex>`, the complete public key. Never signs anything on a line. |
| Agent identity | Host, `<workspace>/agent/`, created on first start, mode 0600 | Proves the agent to the board. Its fingerprint is SHA-256 of the certificate's public key info, 64 hex. Not the relay's TLS key. |
| Owner record | Host, `<workspace>/agent/owner`, written create-only on first start | The one administrator this agent accepts. |

A later start with a different `--owner` is refused. Replacing the owner is a separate local command on the host that says what it does and asks for confirmation; nothing over the network can do it.

The agent prints `yip-ria://<address>#<fingerprint>`.

### 4.2 Transport

TLS 1.3 only, ALPN `yip-ria/1`.

- The agent presents a self-signed certificate for its identity. The board accepts it only if the fingerprint equals the pasted one.
- The board presents a self-signed certificate whose key is the host-control key, signed through `Signer.Crypto()` from the vault. The agent requires a client certificate and accepts it only if its public key equals the owner's, byte for byte.

Both private keys are proven by the handshake itself. Knowing the address, the owner's public key or the agent's line opens nothing. No certificate authority, name or date is trusted on either side.

### 4.3 Operations

HTTP/1.1 over that connection, JSON, one request at a time, bodies bounded (1 MiB for a signed line, 4 KiB otherwise). The whole list:

| Request | Effect | Repeat |
| --- | --- | --- |
| `GET /v1/state` | Build, workspace stage, whether a relay runs, lines it holds | Read only |
| `POST /v1/identity` `{url, tunnel}` | Create the relay's TLS identity for that address; return its address and pin | Same answer; another address is refused |
| `POST /v1/line` (signed descriptor bytes) | Verify it, require that it names this relay's identity, store it for the relay | Identical bytes are a no-op; another descriptor for the same line is refused |
| `POST /v1/finish` | Stop listening, start the relay detached, wait for its local admin socket, report, exit | — |
| `POST /v1/abort` | Exit. In maintenance, start the relay again as it was first | — |

There is no operation that takes a path, a command or a file name. The workspace is fixed when the agent starts. Each operation calls the code behind today's `wizard host`, `wizard provision` and `wizard serve`.

**Port handover.** On `finish` the agent closes its listening socket, keeps the one established connection to the board, starts the relay, and answers on that connection once the relay's local admin socket reports the expected lines. Then it exits. The two programs never listen at once and never hold the store at once; the store's own lock would refuse it in any case.

**Idle.** Fifteen minutes without an authenticated request ends the agent, by the `abort` path.

**Maintenance.** `yip relay agent --maintenance` first says which lines will be interrupted and asks at the console, then stops the relay, waits until the port and the store lock are free, and only then listens. `finish` and `abort` both bring the relay back.

**After a reboot.** `yip relay start --workspace …` on the host starts the relay detached with the identity and lines it had. It opens no port of its own and needs no administrator.

### 4.4 Board side

```go
func agentDial(ctx context.Context, line string, hostControl ldrvault.Signer) (*agentConn, error) // parses yip-ria://…#…
func (c *agentConn) State(ctx context.Context) (agentState, error)
func (c *agentConn) Identity(ctx context.Context, url string, tunnel bool) (wizardHost, error)
func (c *agentConn) Line(ctx context.Context, signedDescriptor []byte) (lineID []byte, digest [32]byte, err error)
func (c *agentConn) Finish(ctx context.Context) (agentState, error)
func (c *agentConn) Abort(ctx context.Context) error
```

Codex's board calls these between its own steps (creating keys, the recovery screen, signing with `ldrcrypto.SignCreationDescriptor`, initializing). The build check is `State().Build == serverVersion`, reported and refused on difference; the stamp `ci` alone does not prove the same revision, and the board says that instead of claiming equality.

## 5. Labels

Every derivation and signature has its own label; none is reused.

| Label | Use |
| --- | --- |
| `yip.vault.v1.body` | Vault body key from the Argon2id output |
| `yip.recovery.v1` | Recovery file key from its phrase |
| `yip.card.v1.red` | Red card key from its string |
| `yip.card.v1.blue` | HPKE `info` for a blue card |
| `yip.card.v1.blue.issue` | Operator's signature on a blue card |
| `yip.card.v1.blue.evidence` | Machine's signature linking a request to a blue card |
| `yip.string.check.v1` | Check symbol of a generated string |

## 6. What these parts do not protect against

- **An unlocked desk.** While a vault is unlocked, a program running as the same user can ask it to sign. The vault protects keys at rest.
- **Memory.** Go gives no guarantee that overwritten key bytes have no copies. Lock is best effort; a swap file or a core dump can hold keys.
- **A weak master password.** Argon2id raises the cost of each guess; it does not make a short password safe. The 12-character minimum is a floor, not a judgment.
- **Password bytes.** The same visible password typed with a different keyboard composition can be different bytes and will be refused.
- **Rollback.** Someone who can write the vault file can put back an older generation. They gain no key the owner never had; the desk may lose its newest epoch keys and has to fetch them again.
- **Conversation copies.** Only keys are in a vault.
- **A red card whose file and string travel together.** Then it is one lock, and the operator's confirmation is the only check left.
- **The relay's clock.** Card expiry is enforced by the relay. A relay that lies about time can accept a late request; it still cannot admit anyone, because the operator's key signs admission.
- **The host account.** The agent trusts the account it runs under. Whoever controls that account can replace the owner record, the agent or the relay.
- **A stolen admin vault with its password.** That is the operator. Recovery keys exist to take the line back.

## 7. Open questions for review

1. Is a handle-only API workable for `ldrclient`, in particular `AcceptEpochKey` storing the key inside the caller's transaction, or does the client need the unwrap and the store as two steps?
2. Argon2id defaults (64 MiB, 3 passes, 4 lanes) on the smallest machine we expect a workstation to be. A Raspberry Pi is in the trial notes.
3. The blue card's issuer signature uses an operator key of the source line. If a line can have operators the machine has not yet replayed, the open fails until it syncs. Acceptable?
4. `finish` answers over a connection whose listener is already closed. Sound on Linux and macOS as far as I know; I will prove it in a test before relying on it, and fall back to "answer, then hand over, then let the board probe" if it is not.
5. One host-control key per admin vault, used for every host, or one per host?
6. The dependency: `golang.org/x/crypto` pinned to a tagged release with checksums, only `argon2` imported, which brings `blake2b` and `golang.org/x/sys/cpu`. BSD-3-Clause. No vendor tree.

## 8. Tests planned, all with stand-ins

- **Vault.** Round trip; wrong password; wrong role; every header field and a body byte altered; truncation; parameters out of bounds; second opener; a save interrupted at each step; `.bak` reported and never used silently; every handle after `Lock`; `Lock` with an operation in flight; a transaction that fails leaves the file untouched.
- **Strings.** Uniformity of the encoding by construction and by a frequency test; every tolerated mistyping; the check symbol.
- **Cards.** Wrong string; right string on another card; altered header; expired; blue for another machine; blue with a signer that is not a source operator; evidence replayed on another request, another card, another source; stripped evidence on a blue slot.
- **Agent.** Wrong client key; wrong pin on the board; owner mismatch on restart; every route not in the table; oversize bodies; operations out of order; idle exit; the port handover with a real relay in a temporary folder on loopback; maintenance bringing the relay back on abort.
- Then break checks of my own on each part, as before, and Codex's probes.
