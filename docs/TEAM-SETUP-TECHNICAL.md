# Team setup · technical note for the agent, the vault and the cards

**Status: section 2 (the vault) and the shared conventions of section 1 are implemented, in `ldrvault` and `internal/sealfile`. Codex has reviewed the vault twice. The first review found five defects and the second found two more; all seven are repaired and section 7 lists them. Codex independently repeated the two permission failures and verified recovery after access returned, including the original vault and backup bytes. Section 3 (cards) is implemented and reviewed in `ldrcard`. Section 4 (the agent) is implemented in `relay_agent*.go`, including maintenance of a running relay and replacing the owner; the end of 4.3 lists what is left out. Codex's review of the agent found three defects, and its check of the repair found a fourth, which it repaired itself; section 7 lists all four. Codex has not yet reviewed maintenance or the replacing of the owner.** The design is the third draft, agreed with Codex after two rounds of review (Yip call 0012, turns 23 and 25). Where building a part changed it, the text below says what was built, and section 7 lists the changes. It gives the detail that [the signed-off experience design](TEAM-SETUP-EXPERIENCE.md) leaves to us: byte layouts, which key does what, the exchange between the board and the agent, and the Go signatures Codex will call. Fable owns these three parts and this note. Baseline for every statement about existing code: `10a994b`.

Reviewer's shortcut: section 6 lists what each part does **not** protect against, and section 7 lists what was settled in review and what is still open.

## 1. Shared conventions

- **Encoding.** Structured data is canonical CBOR through `ldrcrypto.MarshalCBOR`, decoded with `ldrcrypto.UnmarshalCBOR` under explicit limits. Unknown keys are refused. Every file starts with an 8-byte magic and a 1-byte version, so a file of one kind can never be parsed as another.
- **Framing.** `magic(8) ‖ version(1) ‖ hlen(4, big-endian) ‖ header(hlen) ‖ sealed`. The header is clear text. Everything before `sealed` is the associated data of the seal, so no header field can be changed without the open failing. Until the open has succeeded, a header is a claim and nothing more.
- **Limits, checked before anything is allocated.** Opening a file never waits and only a regular file is read. On Unix the file is opened without blocking and the open descriptor is then examined, so a named pipe put where a file is expected is refused at once, whatever the name pointed to a moment earlier. On other systems the kind is looked at before the open, which leaves a moment in which the name can change; the vault does not open there anyway (2.1). The file's size is taken from the open descriptor and compared with its kind's limit before a byte is read; `hlen` is compared with its limit before the header is read; CBOR is decoded with the depth and item limits below.

| Kind | Magic | Whole file | Header | CBOR depth · items |
| --- | --- | --- | --- | --- |
| Vault | `YIPVAULT` | 16 MiB | 4 KiB | 8 · 65 536 |
| Recovery key | `YIPRKEY\0` | 64 KiB | 4 KiB | 4 · 16 |
| Card | `YIPCARD\0` | 64 KiB | 4 KiB | 6 · 64 |
| Request container | `YIPREQ2\0` | 16 128 bytes | none | 6 · 32 |

- **Symmetric seal.** AES-256-GCM from the standard library, 12-byte random nonce in the header, 16-byte tag. Every derived key seals a small, bounded number of times: once for a card or a recovery file, and for a vault once per generation plus retries (2.2).
- **Key derivation from random secrets.** HKDF-SHA256 from `crypto/hkdf`, already used in `ldrclient/pair.go`. Every use has its own `info` label, listed in section 5.
- **Key derivation from a human password.** Argon2id only, section 2.2. Nothing else in this note is opened by a human-chosen secret.
- **Signatures.** Every signature in this note is `ldrcrypto.SignDomain(signer, purpose, 1, body)`, where `body` is the canonical CBOR of an array with fixed positions. No raw fields are concatenated. `SignDomain` is the only caller of `Signer.SignRaw` in the tree (`ldrcrypto/sign.go:510`), so every message a key is asked to sign is the small array `[purpose, version, "sha-512", length, digest]`. A vault handle reads the purpose out of that array and refuses the ones not on its list (2.4).
- **Generated strings** (red card string, recovery phrase). 15 bytes from `crypto/rand`, which is exactly 24 symbols of Crockford base32, plus one check symbol: 25 symbols in five groups of five. 120 bits, uniform by construction (no reduction step). On input: case is folded, spaces and dashes dropped, `I` and `L` read as `1`, `O` as `0`, `U` refused. The check symbol is the first 5 bits of `SHA-256("yip.string.check.v1" ‖ the 15 bytes)`; it lets the board say "mistyped" before trying to open anything, and is not a security control. The function that generates a string also performs the one seal under it and returns both, so a string never seals twice.

## 2. The vault · package `ldrvault`

### 2.1 What it holds, and who holds it open

One file holds the secrets of one role on one desk. The two roles are separate files with separate passwords, and the role is in the authenticated header, so a workstation vault cannot be opened as an admin vault even with the right password.

| Role | Keys | State |
| --- | --- | --- |
| `admin` | Per line: the operator signing key; the admin's own reader credential (signing key and X25519 key) and the epoch keys it has accepted. Per host: a host-control key. | One record per card issued (3.4) |
| `workstation` | Per line: this desk's member credential and its epoch keys | A joining desk's continuation |

The admin's reader credential is a third thing, distinct from the operator signing key and from the same person's ordinary workstation: today it is what `AttachAdminReaderKeys` attaches, and epoch activation has to run on it (`ldrclient/client.go:2181`).

**Who holds a session.** The admin vault is opened only by the board's own process, in admin mode, from a password a person typed. The package has no listener and no inter-process interface, and the board must not build one: nothing in PBX or MCP reaches an admin session. An unlocked admin vault is not a standing permission to sign as the operator (state spec G7; what this does and does not achieve is in section 6). Which process holds the workstation vault, and how the password reaches it, is Codex's part; the package requires only that there is one holder.

The package imports `ldrcrypto`, `ldrstore` (only for its file and directory sync), `internal/sealfile` (the framing, seal and generated strings of section 1, shared with the cards) and `golang.org/x/crypto/argon2`. It does not import `ldrclient` or package main.

**Platforms.** The lock in 2.3 is `flock`, so the package opens vaults on Unix systems only. On Windows it compiles, refuses to open a vault and says so; nothing there is silently unlocked.

### 2.2 File

Magic `YIPVAULT`, version 1. Header:

| Key | Value |
| --- | --- |
| `role` | `"admin"` or `"workstation"` |
| `vault_id` | 16 random bytes, fixed at creation |
| `kdf` | `"argon2id-v19"` |
| `m_kib`, `t`, `p` | Argon2id memory in KiB, passes, lanes. Must equal a listed profile. |
| `salt` | 16 random bytes, new whenever the password is set |
| `gen` | Save counter, starts at 1, +1 on every save |
| `nonce` | 12 random bytes, new on every write |

- `master = Argon2id(password bytes, salt, t, m_kib, p, 32)`.
- `k_gen = HKDF(master, salt = vault_id, info = CBOR["yip.vault.v1.body", gen], 32)`. **One key per generation.** A generation is sealed once; a save that failed and is retried seals the same generation again under a fresh nonce. So the number of seals under any one key is the number of retries of one save, not the life of the vault. After a restore (2.3) the generation numbers above the restored one are used a second time under the same master key, so their keys seal different contents once more. Every seal has a fresh random 12-byte nonce, so this is the same case as a retried save. **The bound, stated:** one key `k_gen` seals once per attempt to save generation `gen`: the first attempt, each retry after `ErrNotSaved`, and one more for every restore that took the vault back below `gen`. That is a handful in the life of a vault. Random 96-bit nonces under one AES-GCM key are safe far beyond that (the usual limit is 2^32 seals for a collision chance below 2^-32). The package does not count seals per key and does not need to; it would need to if a generation were ever sealed in a loop.
- **Profiles.** Version 1 lists exactly one: `m_kib = 65536` (64 MiB), `t = 3`, `p = 4`, the second recommended set of RFC 9106. A file whose three numbers are not a listed profile is refused before any work is done, so a header cannot make a small desk run a 1 GiB job. The profile is provisional: it is measured on disposable small hardware before any latency is promised, and if a second profile is needed it is added to the list in code, not accepted from a file.
- **One derivation at a time** in a process, behind a package-wide gate, so repeated attempts cannot stack 64 MiB allocations. Pacing of attempts in the interface is Codex's side.
- The password is used as the bytes typed. No Unicode normalization (the standard library has none); section 6 names the consequence. Minimum 12 code points at creation and at change, enforced by the package.

Body, sealed, with keys and caller state in two separate collections:

```
{"schema": "yip.vault.body.v1",
 "keys":  [ {"kind", "ref", "data"} … ],
 "state": { name → bytes } }
```

- `kind` is `operator`, `credential`, `epoch` or `host-control`. `data` is the existing private encoding for that kind (`ldr.signing-key.v1`, `ldr.credential-keys.v1`), so nothing about keys themselves is reinvented.
- `ref` is typed and stable: the line's ID, and with it the public key (operator), the credential ID (credential), or the generation and epoch number (epoch key); a random 16-byte host ID for a host-control key. No reference contains a name a person can change.
- `state` is opaque to the package. The state functions cannot name, read, replace or delete an entry in `keys`.

### 2.3 Files on disk

**The names.** For a vault at `<vault>` the package manages these files and no others:

| Name | What it is |
| --- | --- |
| `<vault>` | The vault |
| `<vault>.lock` | The lock file |
| `<vault>.bak` | The generation before the newest save |
| `<vault>.replaced` | What a restore replaced, with a note of the vault file that replaced it. Kept until the vault next changes |
| `<vault>.bak.new` and `<vault>.tmp-` followed by 16 lowercase hexadecimal digits | Scratch files of work in progress |

- **Scratch files are the only files ever removed as leftovers,** and only regular files with exactly one of those two names. A file beside the vault whose name merely begins the same way, such as `<vault>.tmp-notes`, is not the package's and is never touched.
- **A vault may not be given one of these names.** `Create`, `Unlock`, `RestoreBackup` and `UndoRestore` refuse a path whose file name ends in `.lock`, `.bak`, `.bak.new` or `.replaced`, or in `.tmp-` and 16 hexadecimal digits. Case is ignored, because the usual Mac file system ignores it. With that rule the files of two vaults in one folder never coincide.
- **The vault, the backup and the replaced file change in one way only:** a complete, synced scratch file is renamed over the name. None of them is ever open for writing.
- **A file that could not be read is not a bad file.** When the package looks at one of these files to decide something, there are exactly three things it may conclude: nothing is there; a file is there and these are its bytes; or something is there that cannot be a file of that kind, because it is over the size limit or not a regular file. Any other outcome, such as a refused permission or a disk error, tells it nothing about the file. The operation then stops with `ErrUnreadable` before it has changed anything, the cause stays in the error for `errors.Is`, and the same call can be made again. `Unlock`, `RestoreBackup`, `UndoRestore` and `Create` follow this for every file they look at; a save that cannot read the file it is about to replace returns `ErrNotSaved` with the same cause.

**The lock file.** `<vault>.lock` is created once and then never renamed, replaced or removed. An exclusive, non-blocking lock on it is held from `Create` or `Unlock` until the session is fully locked, and for the length of a `RestoreBackup` or `UndoRestore`. A second opener gets `ErrInUse`. The lock is on this file and not on the vault file, because the vault file is a new file after every save. Nothing is created for a path that holds no vault: `Unlock`, `RestoreBackup` and `UndoRestore` look first. A creation that fails can leave the empty lock file behind; it holds nothing.

**Creating.** Build the whole file under a scratch name, sync it, then `link` it to the vault's name, which fails if that name exists; remove the scratch name; sync the directory. An interrupted creation leaves no vault or a whole one, and never overwrites one. Where the file system has no hard links, the vault's name is created directly, still create-only; a crash inside that one write can leave a partial file, which then fails to open and is never overwritten. `Create` also refuses, with `ErrBackupPresent`, a path beside which a `.bak` or `.replaced` file lies. The first save of the new vault would replace that file, and it may be the only copy of an earlier vault's keys. The person restores it or moves it away.

**Saving generation g+1.**

1. Write a scratch file (mode 0600, create-only), sync, close.
2. Make the current file the backup: remove any leftover `<vault>.bak.new`, write a **copy** of the current file to `<vault>.bak.new`, sync it, rename that over `<vault>.bak`.
3. Rename the scratch file over the vault. **This is the commit point.**
4. Sync the directory.

- A failure in steps 1 or 2 returns `ErrNotSaved`: the vault on disk and the session in memory are as before the transaction.
- A failure in step 3 or 4 returns `ErrUncertain`: the new generation may or may not survive a power loss. The session then refuses everything except `Lock`. The caller locks, unlocks again, sees which generation is there, and reconciles (2.6).
- After any number of saves the directory holds the vault at generation g and `.bak` at g−1 (or at g, between steps 2 and 3 of an interrupted save). Leftover scratch files are never read as a vault; `Inspect` reports them and the next successful unlock removes them.
- **The backup is a copy, never a second name for the vault's file.** The second draft made it a hard link. A test showed the consequence: two names for one file mean that damage to one is damage to both, and that writing to the backup in place rewrites the vault. Hard links are now used only to publish a new vault without overwriting.
- **A damaged vault never replaces a good backup.** Before copying, the save checks that the file on disk still opens under the session's key. If it does not, the backup is left as it is and the save goes on. The same holds when the vault's file has gone missing under an open session: there is nothing to copy, the backup stays, and the save writes the vault again.
- **A vault that cannot be read is not replaced.** If the current file cannot be read in step 2, the save stops with `ErrNotSaved`. That file may be the newest generation on disk, and step 3 would replace it without a copy.
- After step 4 a `.replaced` file, if there is one, is removed: the vault has changed, so the restore that left it can no longer be undone. If that removal fails the save has still succeeded; the file names a vault file that is no longer the vault, so nothing will use it (see undoing, below), and the next unlock removes it.

**Opening** reads the vault's own name only. It never falls back to `.bak` by itself, and a vault that fails to open is never replaced or repaired silently.

**Tidying after a successful open.** With the vault open and its lock held, `Unlock` deals with what earlier work left. It goes by whether a file opens and what its bytes are, never by what a header claims, and it looks at everything before it changes anything:

- Scratch files are removed.
- A `.replaced` file is kept while its note names the vault file that just opened. If the note names another file, the vault has changed since that restore, and the file is removed. So is anything at that name that is not a replaced file.
- A backup that does not open under the vault's password setting is replaced by a copy of the vault. It is what an interrupted password change leaves, or a damaged file; either way it is of no use as a backup and may open with an older password.

If the backup or the replaced file cannot be read, `Unlock` fails with `ErrUnreadable` and has removed and replaced nothing. The person makes the file readable or moves it away and unlocks again. The alternative, opening the vault and leaving a neighbour unexamined, would break the promise that no managed file still opens with an older password.

**Changing the password.** New salt, new master key, a normal save. Then every other file this package manages for the vault is dealt with, because each may still open with the old password: a `.replaced` file is removed, the managed `.bak` is replaced by a copy of the new file, and scratch files are removed. The directory is synced after that, and the call returns only then. If that last part fails, the password has still changed and the call returns `ErrCleanupIncomplete`. The next successful unlock completes it by the rules above. Copies made outside the package (a system backup, a copied folder) still open with the old password and hold the same keys; section 6 says what follows from that.

**Restoring the backup** is an explicit call, `RestoreBackup`. It requires the role and the vault ID the desk expects, opens `.bak` with the password and refuses on any difference. The board keeps the expected role and vault ID outside the vault; they are public. Then:

1. It looks at what is at the vault's name, by the table below.
2. A file worth keeping is written to `<vault>.replaced` together with a note of the file that replaces it (scratch file, sync, rename), and the directory is synced, so this is settled before the vault's name changes. With nothing to keep, nothing is written here.
3. The backup's bytes are written to a scratch file, synced and renamed over the vault. The directory is synced.

| At the vault's name | Kept as `.replaced` | `Info` says | Needs `AcceptOtherPassword` |
| --- | --- | --- | --- |
| Nothing | No | `ReplacedNothing` | No |
| Exactly the backup's bytes already | Unchanged | `ReplacedSame`; nothing is written | No |
| A vault file that opens with the same password | Yes | `ReplacedKept` | No |
| A vault file under the same password setting that does not open | No | `ReplacedDiscarded` | No |
| A vault file under another password setting, which cannot be checked with this password | Yes | `ReplacedKept`, `OtherPasswordSet` | Yes, else `ErrBackupOtherPassword` |
| Read, and not a vault file: empty, over the size limit, not a regular file, a header that does not parse | No | `ReplacedDiscarded`, `PasswordSetUnknown` | Yes, else `ErrBackupPasswordUnknown` |
| Cannot be read: permission refused, a disk error | Nothing changes | The call fails with `ErrUnreadable` | The option does not apply |

- **The backup is not written, moved or removed at any step.** The first build installed a restore by the four steps of a save, and step 2 of a save makes the file being replaced the new backup. Codex's review showed the result: when the last rename failed, the backup held the wrong generation, and a second call then reported success for that one. Now the file being restored stays at its own name whatever happens, and the same call can be made again after any failure. A failure before the rename in step 3 is `ErrNotSaved`; from the rename on it is `ErrUncertain`.
- **A restore removes nothing.** With nothing to keep, a `.replaced` file from an earlier restore stays as it is. If that earlier restore installed the same bytes, the file can still be put back, which is the case when the same backup is restored again after the vault was lost or damaged. If not, the next unlock removes it. `Info.HasReplaced` says which.
- **A restore never undoes a password change silently.** When the file being replaced is under another password setting, or was read and is not a vault file so that its setting is not known, the restore is refused until the caller passes `AcceptOtherPassword`, and the result says which of the two it was.
- **A file that cannot be read is never discarded.** Codex's second review showed that the build before this one took "cannot be read" for "not a vault": with the option set it replaced a healthy newer generation, whose file was unreadable for a moment, and kept nothing. Now the restore stops there with `ErrUnreadable`, with or without the option.
- `RestoreBackup` does not open a session. It returns an `Info`. The caller then unlocks as usual and treats all `state` as hints (2.6).

**The replaced file** is the kept vault file with a short note in front of it:

```
"YIPUNDO\0" ‖ version ‖ hlen ‖ SHA-256 of the vault file that replaced it ‖ the kept vault file
```

The note answers the one question everything about this file depends on: has the vault changed since the restore? The file can be put back only over the exact vault file that restore installed. The build before this one had no note and asked instead whether the vault still equalled its backup. Codex's second review showed where that goes wrong: when the backup could not be read, the comparison failed, an ordinary unlock took that for "the vault has changed" and removed the only copy of the newer generation. With the note, the question is answered from the vault and the replaced file alone, and the backup's condition does not enter into it. The note is not secret and not authenticated; someone who can write in this folder can also delete the vault.

**Undoing a restore** is `UndoRestore`. It looks at all three files first, then requires, in this order:

1. The replaced file is one this package wrote, and the vault file inside it opens with that file's own password, which need not be the backup's.
2. The vault is still the file the note names. Otherwise the vault has changed since, there is nothing to undo, and the call returns `ErrNoUndo`.
3. The backup is byte for byte a copy of the vault as it is now. The undo replaces that file, and after a restore the backup holds the same bytes, so nothing is lost. If the backup has been damaged, exchanged or removed since, the undo would destroy the only copy, and it is refused with `ErrNoUndo`. An unlock repairs a damaged backup, and the undo can be asked for again after it. A backup that was removed, or exchanged for another generation that opens, is left as it is by an unlock, so the undo stays refused; the replaced file stays where it is until the vault is next saved. `Info.HasReplaced` does not look at the backup and is true in that state.

It then renames a synced copy of the kept file over the vault, syncs the directory, and removes `.replaced`. Afterwards the vault and the backup are exactly as they were before the restore. If the removal fails, the vault has been put back and the call returns `ErrCleanupIncomplete`; the next unlock removes the file. If the backup is then under another password setting than the vault, the next unlock replaces it, as after an interrupted password change. A vault that already is the kept file, which is what an interrupted undo leaves, is reported as `ReplacedSame` and only the removal is done.

### 2.4 API: capabilities, not bytes

No function returns a private key or an epoch key. A caller gets a handle whose methods perform the operation. Every handle, including the one given to TLS, asks the session on every use and refuses once locking has begun. Every byte slice is copied on the way in and on the way out.

```go
package ldrvault

type Role string // "admin" | "workstation"

type Expect struct {
	Role    Role
	VaultID []byte // nil only on a desk that has never recorded one
}

func Create(path string, role Role, password []byte) (*Session, error) // refuses an existing file
func Unlock(path string, want Expect, password []byte) (*Session, error)
func Inspect(path string) (Info, error)                                 // unauthenticated header and leftover files: hints
func RestoreBackup(path string, want Expect, password []byte, opt RestoreOptions) (Info, error) // want.VaultID required
func UndoRestore(path string, want Expect, password []byte) (Info, error)                       // want.VaultID required

type RestoreOptions struct{ AcceptOtherPassword bool }

type Info struct {
	Role             Role
	VaultID          []byte
	Generation       uint64
	ProfileSupported bool     // false: the file names hardening parameters this build refuses
	HasBackup        bool
	HasReplaced      bool     // UndoRestore has something to put back over the vault as it is now
	Leftovers        []string // scratch files of interrupted work; never read as a vault

	// Set by RestoreBackup and UndoRestore.
	Restored           bool
	Replaced           Replaced // "nothing", "same", "kept", "discarded"; "backup" after an undo
	ReplacedGen        uint64   // zero when there was no file or it was not a vault file
	OtherPasswordSet   bool     // the replaced file was under another password setting
	PasswordSetUnknown bool     // what was replaced was read and is not a vault file
}

func (s *Session) Info() Info
func (s *Session) Lock(ctx context.Context) error // 2.5
func (s *Session) Done() <-chan struct{}          // closed when locking begins
func (s *Session) Locked() <-chan struct{}        // closed when keys are wiped and the lock file is released
func (s *Session) ChangePassword(old, new []byte) error
func (s *Session) Update(fn func(*Tx) error) error // all or nothing; on disk before it returns nil
```

**References.** `Session`, `Tx` and `Grant` values are references to one private state each. Copying the value a pointer leads to makes no second unlocked vault, transaction or permission: the copy locks, ends and counts with the original. Their zero values refuse everything. Codex's review asked for this; the first build kept a grant's count in the copyable value.

**Transactions.** A `Tx` is valid until `fn` returns or panics; afterwards every method returns `ErrTxDone`. A handle given a `Tx` of another session returns `ErrForeignTx`. If `fn` returns an error, nothing changes in memory or on disk. If `fn` panics, the same holds: the transaction is ended, its copy of the keys is overwritten, and the panic goes on to the caller. `Update` is how "the credential, its first epoch key and the pairing state change together" is expressed: one closure, one save, one generation.

**Operator keys** (admin vault). Not a general signer. Each use is a grant obtained for an action a person has just approved:

```go
func (tx *Tx) NewOperatorKey(line []byte, alg string) (ldrcrypto.PublicKey, error)
func (tx *Tx) ImportOperatorKey(line []byte, alg string, secret []byte) (ldrcrypto.PublicKey, error) // from a file-based install
func (tx *Tx) RemoveOperatorKey(line []byte, key ldrcrypto.PublicKey) error
func (s *Session) OperatorKeys(line []byte) ([]ldrcrypto.PublicKey, error) // public keys only

type Scope struct {
	Purposes []string               // digest-only purposes allowed, each from the fixed list for operator keys; never the intent purpose
	OpTypes  []string               // record types allowed for intents
	Require  func(IntentInfo) error // optional: holds an intent to the inputs the person reviewed
	Max      int                    // signatures allowed in total; 0 is refused
}

type IntentInfo struct {
	OpType string
	Fields []byte // the canonical bytes of the intent's fields
}

func (s *Session) Approve(line []byte, key ldrcrypto.PublicKey, scope Scope) (*Grant, error)

func (g *Grant) PublicKey() ldrcrypto.PublicKey
func (g *Grant) SignRaw(msg []byte) ([]byte, error)         // ldrcrypto.Signer; digest-only purposes
func (g *Grant) SignIntentBody(body []byte) ([]byte, error) // intents
func (g *Grant) Close()
```

- **Intents go through `SignIntentBody` and nowhere else.** It decodes the canonical body and requires, before signing: the line is exactly the grant's line; the origin is the operator's; the principal is this operator key; the record type is in `OpTypes`; `Require`, if set, accepts. Then it signs exactly `ldrcrypto.IntentSigningMessage(body)`. `SignRaw` on a grant always refuses the intent purpose, so there is no way around the body check. The body is copied once on entry, and every check, `Require` and the signature use that copy, so what is signed is what was checked even if the caller changes its slice meanwhile. The other handles that check bytes before using them do the same (a grant's `SignRaw`, the member and root signers, the TLS signer, `AcceptEpochKey`, `WrapFreshEpoch`), and `OpenSealedToMe` passes on the constant label, not the caller's slice. Codex adds the dispatch in `ldrcrypto.SignIntent`: a signer that has `SignIntentBody` is called through it, a refusal is returned as it is, and there is no fallback to `SignRaw`.
- **Other purposes are digest-only.** For those a grant can hold the purpose and the count and nothing more: it cannot see a line or an action in a digest. Section 6 says so.
- A grant ends at `Close`, at its count, or when locking begins. The scope is copied when the grant is made. The count is taken after every check and before the signature is made, under the session's lock, so two callers cannot both take the last one, and a refused request uses up nothing. A signature that is still being checked when locking begins is not made and returns `ErrLocked`.
- Grants are made only in the interactive admin flow, for an action a person has just reviewed. For an action with consequences, such as admitting a machine, `Require` compares the intent's fields with the reviewed inputs.

**Host-control keys** (admin vault). One per host, never used on a line, and with no `SignRaw` at all:

```go
type HostRef [16]byte

func (tx *Tx) NewHostControl() (HostRef, ldrcrypto.PublicKey, error)
func (tx *Tx) RemoveHostControl(h HostRef) error
func (s *Session) HostControl(h HostRef) (HostControl, error)

type HostControl interface {
	PublicKey() ldrcrypto.PublicKey
	TLSCertificate() (tls.Certificate, error)
	Done() <-chan struct{} // the session's; the connection made with this key is closed when it closes
}
```

`TLSCertificate` builds the self-signed certificate inside the vault. The certificate's private key is a `crypto.Signer` that consults the session and signs one thing only: a TLS 1.3 client `CertificateVerify` for Ed25519. The signer requires all of: signer options with no hash; a message of 64 spaces, then `"TLS 1.3, client CertificateVerify"`, then one zero byte, then a transcript digest of exactly 32 or 48 bytes. Anything else is refused. That shape is behaviour of Go's TLS code, so a test pins it with a real mutual handshake and fails loudly if a Go release changes it. The same test shows the key refusing a TLS 1.2 client handshake and a TLS 1.3 server handshake.

**A handshake error does not carry the vault's error.** Go's TLS 1.3 code turns a signer's error into text (`tls: failed to sign handshake: …`), so `errors.Is(err, ErrLocked)` is false for a handshake that failed because the vault locked. Whoever dials asks the session (`Done()`), not the error.

A finished handshake outlives its signer. So the board's agent connection watches `Done()` and closes itself, and the interface reports the host channel as locked only after that connection is closed (2.5).

**Credentials** (both roles): a signing key plus an X25519 key, never separated.

```go
type CredRef struct {
	Line   []byte
	CredID [32]byte
}

func (tx *Tx) NewCredential(line []byte, sigAlg string) (CredentialInfo, error)
func (tx *Tx) RemoveCredential(ref CredRef) error // and the epoch keys it accepted
func (tx *Tx) Credential(ref CredRef) (Credential, error) // for a credential made earlier in the same transaction
func (s *Session) Credential(ref CredRef) (Credential, error)
func (s *Session) Credentials(line []byte) ([]CredentialInfo, error)

const LabelBlueCard = "yip.card.v1.blue" // the only info OpenSealedToMe accepts

type Credential interface {
	Info() CredentialInfo     // signing public key, encryption public key, cred id
	Signer() ldrcrypto.Signer // the purposes a member signs today, plus blue evidence; fixed list
	RespondJoinChallenge(expectedOp ldrcrypto.PublicKey, req ldrcrypto.JoinRequest, ch ldrcrypto.JoinChallenge) (ldrcrypto.JoinProof, error)

	// Unwraps with the X25519 key and stores the epoch key in the caller's transaction.
	AcceptEpochKey(tx *Tx, ref EpochRef, wrap []byte, ctx ldrcrypto.EpochWrapContext) error

	// Generates a fresh epoch key, wraps it once per context, forgets it, returns the wraps.
	WrapFreshEpoch(ctxs []ldrcrypto.EpochWrapContext) (wraps [][]byte, err error)

	// Epoch keys this credential has accepted. Used, never read.
	Epoch(ref EpochRef) (EpochKey, error)
	Epochs() ([]EpochInfo, error) // each ref with a 16-byte check value, never the key

	OpenSealedToMe(info, aad, sealed []byte) ([]byte, error) // refuses any info other than the blue card's
}

type EpochRef struct {
	Line       []byte
	Generation uint64 // the generation of the verified activation, not the line's generation at the time of lookup
	Epoch      uint64
}

type EpochKey interface {
	Seal(contextBytes, plaintext []byte) ([]byte, error) // ldrcrypto.SealPayload
	Open(contextBytes, pkg []byte) ([]byte, error)       // ldrcrypto.OpenPayload
}
```

- The purpose lists for operator keys, member credentials and roots are written down from the call sites and held by `TestSigningCallSitesAreClassified`. It reads every non-test Go file in the module, finds every call of `SignDomain` and `SignSessionRequest`, and fails when a call is not in its table, when a list and the table disagree, or when anything other than `SignDomain` calls a `SignRaw` method. A new signing call fails that test, not a desk.
- **Epoch keys belong to the credential that received them.** They are stored and looked up per credential, so if a vault ever holds two credentials on one line (a desk that joined again), neither sees the other's keys or history.
- **Why the generation is in the reference.** An epoch number is monotonic along one reconciled history, because recovery takes the larger of the base epoch and a signed floor. It is not unique across histories that were discarded or copied. So the reference is line, activation generation and epoch, with the generation taken from the verified activation the wrap belongs to.
- `AcceptEpochKey` first checks the reference against the context and the credential: same line, same generation, the context's new epoch equal to the reference's, and the context's recipient equal to this credential's ID and its real public encryption key. A mismatch is a refusal that is not `ErrBadWrap`. It returns `ErrBadWrap` only when the bytes it was given then fail to unwrap. `ErrLocked`, `ErrTxDone` and `ErrUncertain` are different errors. Only `ErrBadWrap` may become the client's durable bad-wrap marker, which today is set at `ldrclient/client.go:1807–1810` and nowhere on a transport error. An epoch already stored with the same key is a no-op; with a different key it is `ErrEpochConflict`, and nothing is overwritten.
- `WrapFreshEpoch` is the vault's half of `ComposeEpochActivate` (`client.go:2148`); the caller supplies every entitled reader from verified state. It requires: at least one context; all contexts equal in everything except the recipient; no recipient ID or recipient key twice; exactly one context for this credential, carrying this credential's real public encryption key and not only its ID (P9: the generator is an entitled reader). It wraps with `ldrcrypto.WrapEpochKey` and stores nothing. The wraps go into the client's outbox entry as today; the generator takes its own key back from its own committed wrap through `AcceptEpochKey`, like every other reader. So the vault never holds an epoch key the line has not committed, and there is no pending epoch state in it to recover. The one caller today already discards the returned key (`ldr_cli.go:1079`).
- **The check value** is `HKDF(epoch key, info = CBOR["yip.vault.v1.epoch-check", line, generation, epoch, credential ID], 16)`: separated by label and bound to the reference. A vault-backed client keeps references and check values in its own inventory and never a second copy of a key. A reference that is missing from the vault may be fetched again. A reference that is present with a different check value is a conflict to reconcile, never something to overwrite.

**State.**

```go
func (tx *Tx) PutState(name string, data []byte) error
func (tx *Tx) State(name string) ([]byte, bool, error) // ErrTxDone after the callback, like every Tx method
func (tx *Tx) DeleteState(name string) error
func (s *Session) ReadState(name string) ([]byte, bool, error)
```

**Errors a caller must tell apart:** `ErrExists`, `ErrInUse`, `ErrOpenFailed` (wrong password or damaged file; the two cannot be told apart), `ErrWrongRole`, `ErrWrongVault`, `ErrUnsupportedProfile`, `ErrLocked`, `ErrLocking`, `ErrTxDone`, `ErrForeignTx`, `ErrNotSaved`, `ErrUncertain`, `ErrBadWrap`, `ErrContextMismatch` (a wrap context that does not belong to the reference or the credential; never a bad wrap), `ErrEpochConflict`, `ErrScope`, `ErrNotFound`, `ErrPasswordTooShort`, `ErrBackupPresent`, `ErrBackupOtherPassword`, `ErrBackupPasswordUnknown`, `ErrNoUndo`, `ErrUnreadable` (a file could not be examined; nothing was changed, and the system's own error is in the chain), `ErrCleanupIncomplete` (the change is in place: the password did change, or the vault was put back), `ErrInvalid` (which includes a vault path with a managed file's name), and for recovery files `ErrExportIncomplete`.

The call sites this replaces, found by search at the baseline: about thirty uses of `ldrclient.LoadSigningKey(path)` in package main, `LoadCredentialKeys` and `c.credKeys.Encryption` in `ldrclient/client.go`, `UnwrapEpochKey` at `client.go:1799`, `GenerateEpochKey` and `WrapEpochKey` at `client.go:2203–2247`, `RespondJoinChallenge` at `ldr_cli.go:910`, and `SealPayload` / `OpenPayload` on epoch keys in `client.go` and `registers.go`. Each has a method above. Converting the call sites is Codex's part; file-based installs keep working because the path-based loaders stay. Nothing in this package writes a plain key to disk, including for migration: `ImportOperatorKey` reads, it does not export.

### 2.5 Lock

1. Admission closes at once. `Done()` closes, grants end, and every new operation returns `ErrLocked`. Long-running users (a Trunk, a waiting pairing) select on `Done()` and stop.
2. Operations already running finish. No timer cuts them off: wiping a key under a running signature, or releasing the lock file under a running save, would be worse than waiting.
3. When none is left, key bytes are overwritten, the lock file is released and `Locked()` closes.

`Lock(ctx)` returns nil when step 3 is done. If `ctx` ends first it returns `ErrLocking`; the lock carries on and the session still owns the file until `Locked()` closes. The board shows "Locking…" for that time and does not say "locked" early. Everything inside the package is bounded computation except the file writes of a save, which is the one thing that can make this wait.

**Connections.** A connection authenticated with a key from the vault stays authenticated after the key is gone. Whoever made one closes it when `Done()` closes: the agent connection does (2.4), and the workstation's connections are Codex's. The interface says "locked" for a channel only after its connections are closed as well.

Overwriting is best effort in Go: copies made by the runtime or by the standard library's key types are outside our reach. Section 6 says so.

### 2.6 What a vault is not atomic with

A vault `Update` and a write to the client's own store (`verified.wal`, `outbox.cbor`, `epochs.cbor`, `cursors.cbor`) are two commits. Nothing makes them one. The rules that keep that safe:

| Fact | Where the truth is | The vault's part |
| --- | --- | --- |
| Who is a member, who is an operator, which epoch is active | The verified line, replayed by the client | None |
| Which private keys this desk has | The vault | All of it |
| An operation built and perhaps sent | The client's outbox, written before sending | None. The wraps of a new epoch are in the outbox entry. |
| A committed outcome | The line and its receipt | None |
| A card issued, a request reviewed, an approval given | Vault state, **as a hint** | Checked again against the relay's slot and the line before it is used |

1. **Key first.** A key is on disk in the vault (`Update` returned nil) before its public half is sent anywhere. This is the existing key-first rule of enrollment, kept.
2. **Membership comes from the line.** A state entry that is missing, or one that came back with an old generation, never decides who is a member or whether an admission happened.
3. **A vault that is behind the line** (after a restore, or after someone put an old file back): a missing epoch key is fetched again from its committed wrap; a missing card record means that card cannot be processed (3.4); a missing credential means this desk can no longer act on that line and joins again with a new card.
4. **After `ErrUncertain`:** lock, unlock, then rule 3.
5. **The client's bad-wrap markers and its record of which epochs it holds stay in the client's store.** Where they disagree with `Epochs()`, the vault says which keys exist and the client fetches what is missing; that is a change to the check at `client.go:1275`, and it is Codex's.

### 2.7 Recovery key files

Not part of a vault, and never under the master password. Magic `YIPRKEY\0`, version 1, header `{line_id, label, nonce}`. `k = HKDF(the 15 phrase bytes, salt = line_id, info = "yip.recovery.v1")`. The sealed body is the root key in `ldr.signing-key.v1`.

```go
func NewRecoveryPair(alg string) (*RecoveryPair, error)        // two root keys, in memory only
func (p *RecoveryPair) PublicKeys() (a, b ldrcrypto.PublicKey)
func (p *RecoveryPair) Signers() (a, b ldrcrypto.Signer)        // fixed purpose list: what creating and initializing a line needs
func (p *RecoveryPair) Export(lineID []byte, pathA, pathB string) (phraseA, phraseB string, err error)
func (p *RecoveryPair) Close()                                  // overwrites both keys

func OpenRecoveryKey(file []byte, phrase string) (RecoverySigner, error) // in memory only; has a Close
```

- `Export` writes each file create-only and refuses if either path exists. It then reads both files back from disk, opens each with its phrase, and checks that what came out is the right key: the public key of file A is root A's, of file B root B's, with the line ID and label it wrote. It returns the phrases only if all of that succeeded.
- **Order during setup.** Nothing about the new line leaves the board's memory until `Export` has returned and the person has confirmed the save: no vault write, no call to the agent. The line's ID is chosen before that, so the files can carry it.
- **If setup stops before that point,** no line exists anywhere. Files from the attempt are sealed under phrases nobody was shown; the board names them and says they can be deleted. A new attempt makes new keys and new file names.
- **If setup stops after that point,** a step that needs a root again (today, initializing the line needs the first one) asks for recovery file A and its phrase. The roots are never written anywhere else to make resuming easier.
- If `Export` fails after writing one file, it returns `ErrExportIncomplete` and no phrase. That file stays, is named in the error, and is never overwritten; a retry uses new names and gets new phrases.
- The label and the line are in the authenticated header, and the line is also the salt of the key derivation. A file cannot be relabelled from A to B or moved to another line.

## 3. Cards · package `ldrcard`

### 3.1 Red card

Magic `YIPCARD\0`, version 1. Header `{card_id, color: "red", expires_ms, nonce}`. The card ID is 16 random bytes from `NewCardID`. The issuer chooses it before sealing, because the operator's record of the card (3.4) is written under that ID before the slot is opened and before a card exists.

`k = HKDF(the 15 string bytes, salt = card_id, info = "yip.card.v1.red")`. The string has 120 bits of entropy, so a search of the file is out of reach and no password hardening is used here.

Sealed body:

| Key | Value |
| --- | --- |
| `schema` | `"yip.card.red.v1"` |
| `card_id` | Same as the header |
| `ticket` | The existing `yip-pair://` ticket: line ID, relay origin with its pin, expiry, 256-bit slot secret |
| `grant` | The whole join grant as the invitation offers it: workstation name, actor limit, capabilities, reader flag. For display. |
| `issued_ms`, `expires_ms` | `expires_ms` equals the header's and the ticket's |

The first draft had the workstation name as a key of its own beside a shortened grant. The card now carries `ldrcrypto.JoinGrant` whole, so there is one thing to compare with the invitation and nothing to keep in step.

**The header before opening.** `PeekHeader` returns claims. A board may say "this card says it expired on Thursday" and must still let the person try, because nothing has verified that line yet.

**One deadline, set with the relay.** Today the wizard computes a ticket's expiry from the desk's own clock (`ldr_wizard_pair.go:494`), and the relay refuses a slot that would last more than its ceiling (`ldrrelay/pair.go:555`). With the ceiling as the default lifetime, a desk whose clock is ahead of the relay's is refused. The mechanism is Codex's (its note 9), restated here because the card depends on it:

1. Before the first slot is opened, the board asks the relay, over its authenticated operator session, what the deadline is for the chosen lifetime. The answer creates nothing on the relay.
2. The ticket and that deadline are saved in the vault (3.4) before the slot is opened.
3. The slot is opened with that absolute deadline, and the relay's bound reply must carry the same value.
4. Only then is the card sealed and shown.

A lost reply is retried with the saved bytes and the saved deadline. Nothing asks for a new deadline once a ticket is saved, so a retry days later cannot revive an expired card. This package takes the deadline it is given and refuses a card whose three copies of it (header, body, ticket) differ, at sealing and at opening.

**The package reads no clock.** It never says a card has expired. The relay's slot enforces the deadline, and a board that wants to say "expired" compares the opened card's deadline with its own clock and words it as its own reading.

A red card is therefore the existing pairing ticket inside a second lock. After opening, the joining desk runs the existing pairing exchange unchanged. The display fields are checked against the operator's encrypted invitation fetched from the slot; a difference refuses the card.

```go
func NewCardID() (CardID, error)
func SealRed(c RedCard) (file []byte, unlock string, err error) // c.CardID from NewCardID; makes the string itself
func PeekHeader(file []byte) (Header, error)                    // claims only, either colour
func OpenRed(file []byte, unlock string) (RedCard, error)
```

What `OpenRed` reports, in the order it finds out: `sealfile.ErrStringMistyped` for a string whose check symbol is wrong, before the file is looked at; `sealfile.ErrTooLarge` and `ErrNotACard` for bytes that are not a card; `ErrWrongColor` for a blue card; `ErrNotOpened` for a wrong string and for a card with any byte changed, which cannot be told apart; `ErrNotACard` and `ErrInconsistent` for a card that opened and whose contents break the rules above. The last two can only come from whoever held the string.

### 3.2 Blue card

`HPKESealBase(recipient, info, aad, plaintext)` returns its `enc` value only after it has been given the plaintext and the associated data, so `enc` cannot be inside either. The first draft had it in the header; this is the corrected layout.

```
header = CBOR{color: "blue", card_id, expires_ms, source_line_id, source_cred_id}
inner  = CBOR{schema: "yip.card.blue.v1", card_id, ticket, target_line_id,
              target_descriptor_digest, target_operator_key, grant, issued_ms, expires_ms}
sig    = SignDomain(issuer, "yip.card.blue.issue", 1, CBOR[header, inner])   // both as byte strings
plain  = CBOR{inner, issuer_key, sig}
enc, ct = HPKESealBase(recipient's X25519 key, info = "yip.card.v1.blue",
                       aad = magic ‖ version ‖ hlen ‖ header, plain)
file   = magic ‖ version ‖ hlen ‖ header ‖ enc ‖ ct          // enc is exactly 32 bytes
```

Everything in the header is known before signing. The issuer signs the header and the body together; the framed header is the associated data; `enc` travels beside the ciphertext, and HPKE's own key schedule binds it.

HPKE base mode says nothing about who sealed, which is why the body carries the signature of an operator key of the **source** line. Without it, anyone who knows a machine's public encryption key could hand it a card leading to a line of their own.

**Opening, on the joining machine, in this order.** Each step is a refusal on failure.

1. Framing and limits. The header is read as claims.
2. `source_line_id` and `source_cred_id` name a credential in this desk's vault. The seal is opened through `Credential.OpenSealedToMe`, so the X25519 key never leaves the vault.
3. The inner card ID and deadline equal the header's; the ticket is for `target_line_id` and carries the same deadline; header and body are exactly the bytes this package would write for those values.
4. The source line is synced now and verified. `issuer_key` is one of its operators now, and this desk's credential is present and not revoked there. A source line that cannot be synced gives "this card cannot be checked yet", never a pass.
5. `sig` verifies under `issuer_key`.
6. The target's invitation is fetched from the slot. Its descriptor digest, its operator's key and its grant equal the card's.

Only then does the board show what the card asks for, and the person confirms.

Steps 1 to 3 are `OpenBlue`. Step 5 and the operator half of step 4 are `VerifyIssuer`. The sync itself, this desk's own standing on the source line, and step 6 are the caller's, because they need the line and the relay, which this package does not import.

```go
type Recipient struct{ SigningKey, EncryptionKey ldrcrypto.PublicKey } // the two public keys of a credential
type OpenFunc func(info, aad, sealed []byte) ([]byte, error)           // Credential.OpenSealedToMe is one

func SealBlue(c BlueCard, to Recipient, issuer ldrcrypto.Signer) ([]byte, error)
func OpenBlue(file []byte, find func(sourceLine []byte, sourceCred [32]byte) (OpenFunc, error)) (BlueCard, error)
func (c BlueCard) VerifyIssuer(isOperatorNow func(sourceLine []byte, key ldrcrypto.PublicKey) bool) error
func (c BlueCard) Issued() IssuedBlue // what names this card in its evidence (3.3)
```

Where the built package differs from the third draft, and why:

- **`SealBlue` takes both public keys of the recipient's credential,** and refuses unless they give the credential ID the card names (`ldrcrypto.DeriveCredID`). With the encryption key alone, a card could name one credential and be sealed to another.
- **`SealBlue` verifies the signature it was given** under the signer's own public key before sealing. A signer that returns something else fails on the operator's desk, where it can be dealt with, and not later on the joining one. `issuer` is a vault grant for `yip.card.blue.issue`, good for one signature.
- **`OpenBlue` takes a lookup, not an opener.** Which credential opens the card is said by the header, so the package reads the header and asks the caller for that credential's opener. An error from the lookup, such as a locked vault or no such credential, comes back unchanged, so the board can tell "this card is for another machine" from "unlock first". A card that does not open under the credential is `ErrNotOpened`.
- **`VerifyIssuer` checks the card as it is at that moment.** The signature is a private field of `BlueCard`, and it is verified over the card's fields encoded again. So a `BlueCard` built by hand never passes, and neither does one with a field changed after opening. This is sound because `OpenBlue` has refused any card whose header or body is not byte for byte this package's encoding of its values (step 3). The callback is given the source line as well as the key, so one callback cannot answer for the wrong line.

### 3.3 Blue evidence

What the joining machine adds, and where it travels: inside the encrypted pairing request, next to the exact signed join-request bytes the target line uses today. It is not a record on any line.

```
sig       = SignDomain(source credential's signing key, "yip.card.blue.evidence", 1,
                       CBOR[card_id, source_line_id, source_cred_id, target_line_id, D])
container = "YIPREQ2\0" ‖ CBOR{schema: "yip.pair.request.v2", kind: "blue",
                               request: <signed join request bytes>,
                               evidence: {card_id, source_line_id, source_cred_id, sig}}
D         = the request digest returned by ldrcrypto.VerifyJoinRequest
```

`D` covers the fresh signing and encryption keys, the grant, the target line and its generation, so the evidence is good for that one request and no other.

**Size.** The container is the plaintext of a pairing envelope, and `PairMaterial.Seal` refuses a plaintext over `MaxPairEnvelopeBytes − 256` = 16 128 bytes (`ldrclient/pair.go:351`). `EncodeRequest` refuses at the same number, so an oversize request fails when it is built on the joining desk and not at the relay.

```go
type IssuedBlue struct { CardID CardID; SourceLineID []byte; SourceCredID [32]byte; TargetLineID []byte }
type Evidence   struct { CardID CardID; SourceLineID []byte; SourceCredID [32]byte; Sig []byte }

func SignEvidence(src ldrcrypto.Signer, card IssuedBlue, requestDigest [32]byte) (Evidence, error)
func VerifyEvidence(ev Evidence, expect IssuedBlue, requestDigest [32]byte, source Recipient) error
func EncodeRequest(signedRequest []byte, ev Evidence) ([]byte, error)
func DecodeRequest(raw []byte) (kind string, signedRequest []byte, ev *Evidence, err error) // KindPlain or KindBlue
func AcceptKind(recorded, arrived string) error                                             // the table below
```

- **`IssuedBlue` is what names a card in its evidence.** The joining desk takes it from the opened card (`BlueCard.Issued`). The operator's desk takes it from its own record (3.4), never from what arrived.
- **`VerifyEvidence` verifies a signature over the operator's record and the digest.** The fields that arrived in `ev` are compared with the record and are not what is signed over, so evidence cannot steer the check to another card. `source` is the source credential as the source line records it now; its two keys must give the credential ID in the record, and the signature must verify under its signing key.
- **`SignEvidence` checks its own signature** before returning, as `SealBlue` does. `src` is the signer of the credential the card was sealed to. A vault credential signs `yip.card.blue.evidence`; an operator key cannot be approved for it.
- **`DecodeRequest` verifies nothing.** It returns a plain request unparsed and a container's two parts unverified.

A plain request is today's request file, which is a CBOR map. `DecodeRequest` reads as plain only what begins with a byte that can begin a CBOR map; the container's first byte, `Y`, begins a byte string. A container must be byte for byte what `EncodeRequest` writes for its contents, so there is one encoding of each request.

**Which kind is accepted on which slot.** The operator's own record of the card (3.4) is the only source of a slot's kind.

| Operator's record of the slot | The request arrives as | Result |
| --- | --- | --- |
| Red | Plain | Continue as a red card |
| Red | A container | Refuse |
| Blue | A blue container | The checks below |
| Blue | Plain | Refuse. Stripped evidence cannot turn a blue card into a red one. |
| No record (never issued here, or lost when a vault went back) | Anything | Refuse. Never treated as red or as an old-style invitation. |
| Any | A container with an unknown schema or kind | Refuse |

`AcceptKind` is this table. Its last row is refused earlier, by `DecodeRequest`. Invitations made by today's wizard keep their own folder and their own flow; they have no vault record and do not pass through this table.

**Checks before a first admission**, in order, each a refusal:

1. `VerifyJoinRequest` passes; the request's line, generation and grant equal the card's.
2. The evidence names this card, this source line and this source credential.
3. The source line is synced now, the credential is present and not revoked there, and `sig` verifies under its signing key as that line records it.
4. The operator key that issued the card is still an operator of the source line, and the key about to sign the admission is an operator of the target line.
5. The card has not expired, and the relay confirms the slot is open and not withdrawn (the existing admit step).

They run again on resume and on approval after a lock, never from a remembered result.

**After the admission is on the target line**, membership stands and the job changes. The flow rebuilds the exact reviewed request and credential from saved bytes, checks they are what the line recorded, and finishes the epoch and the receipt for the readers entitled at that moment, also after the card's deadline. It never enrolls a second time. The evidence and the source standing are not judged again here: they were conditions for admitting, not for finishing. An outcome that cannot be told, such as a submission whose reply was lost, stays pending until the line answers. It is not retried on a guess and not reported as failed.

**Declining** withdraws the slot on the relay, where the withdrawal is kept until the card's deadline. So an approval record that came back with an old vault generation meets a closed slot.

**The race that remains.** The two lines are separate logs and nothing here is atomic across them. Standing on the source line is checked at approval. A machine removed from the source line a moment later keeps its new membership on the target line; removal does not follow across lines. The Team page should say so where it offers removal.

### 3.4 The operator's record of a card

One state entry per card in the admin vault, `card/<card id>`: `{kind, ticket, deadline, recipient, grant, stage}`. The kind and the ticket's secret are in the same entry, written in one `Update`, before the slot is opened. A vault without the record has no ticket either, so it cannot open the slot's envelopes and cannot mistake a card's colour.

`stage` is one of `quoted`, `opened`, `published`, `reviewed`, `approved`, `admitted`, `ready`. It says where to look next and proves nothing: the slot's state comes from the relay and membership from the line.

## 4. The agent · `relay_agent*.go` in package main

One `yip` executable, two modes that never overlap: `yip relay agent …` and the existing serving mode. The relay's listener dispatches no host-control operation, and the agent serves no relay protocol. Fable adds the `agent` and `start` cases to `RelayCLI` and owns `relay_agent*.go`. Every name in those files begins with `ria` (relay installation agent), because package main already has `AgentState` and `agentStatePath` for Yip's own seats.

**Built:** everything in this section except the two things the end of 4.3 names: starting a stopped relay through the agent, and maintenance of a relay that a service runs.

```
yip relay agent --owner yip-admin:<64 hex> --address <host:port> [--workspace <folder>] [--listen <addr>] [--relay-listen <addr>] [--maintenance]
yip relay agent --replace-owner yip-admin:<64 hex> [--workspace <folder>]
yip relay start [--workspace <folder>]
```

- `--address` is the host and port as the Switchboard will reach them. It goes into the line the agent prints. The agent listens on every interface at that port unless `--listen` says otherwise.
- `--workspace` defaults to `yip-relay` in the home folder. The agent makes it with mode 0700 if it is missing. It refuses a folder other logins can read, a folder that holds anything else, and a folder that belongs to another yip workflow. From the first start the folder carries the mark and the layout of a relay host folder as the existing commands make it, so `host.yip` and `relay/` are where those commands look for them.
- `--relay-listen` is where the relay listens when its address does not say it, for example behind a reverse proxy. It is written down once per folder, and another value is refused.
- `--maintenance` is needed beside a running relay. It allows the agent to pause that relay, after it has said what will be interrupted and a person has typed `yes` (4.3, "Maintenance of a running relay"). In a folder without a running relay it changes nothing.
- `--replace-owner` is a command of its own, with no other option than the folder (4.1).
- The agent's first line says where it writes: "home folder only" when the folder really is inside the home folder of its login, links followed, and the folder's path otherwise. It says "no root" unless it runs as root, and then says that it does not need to.

| In the workspace | What |
| --- | --- |
| `role`, `host.yip`, `relay/` | The host mark, the relay's address and pin, and the relay's own folder (TLS key and certificate, store, local admin socket), as today |
| `agent/identity` | The agent's key and its owner (4.1) |
| `agent/staged/<line id>.cbor` | Verified signed lines waiting for `finish` |
| `agent/committing` | The record of a confirmed run: the relay identity and the lines `finish` was accepted for, by line ID and descriptor digest. Written once, never changed |
| `agent/result.json` | The record of the last finished run |
| `agent/relay.log` | What the started relay writes, mode 0600 |
| `agent/relay-listen` | `--relay-listen`, if it was given |
| `agent/paused` | The mark of a relay that was paused for maintenance and is owed a start (4.3) |
| `.wizard.lock` | The folder's guard (4.2) |

### 4.1 Identities

| Key | Where | Use |
| --- | --- | --- |
| Host-control key, Ed25519, **one per host** | Admin vault | Proves the board to the agent. Shown as `yip-admin:<64 hex>`, the complete public key. Signs a TLS client handshake and nothing else (2.4). |
| Agent identity and owner | Host, one file, `<workspace>/agent/identity`, mode 0600 | The agent's own key, which proves it to the board, together with the one administrator's public key it accepts. |
| Relay TLS key | Host, where it is today | The relay's. Not the agent's. |

- The board makes the host-control key when "Install a relay" begins, before any host is known, and ties its entry to the agent's fingerprint at the first connection.
- The agent's key and its owner are written together, in one create-only file, on first start. There is no state in which one exists without the other, so a first start that failed cannot be completed by a different owner. Every later start verifies `--owner` against the file and refuses a difference. A file that other logins can read, or that is not exactly one identity, is not used.
- **Replacing the owner** is a local command on the host, `yip relay agent --replace-owner yip-admin:<64 hex>`. Nothing over the network can do it.
  - It takes the folder's guard, so it does not run beside an agent.
  - It shows the present owner and the new one, says that the agent gets a new key and that the relay, its identity and its lines are not touched, and asks at the console. Only the word `yes` goes on.
  - It then discards lines that were staged and not confirmed, writes a new agent key together with the new owner, and puts that file in the identity file's place in one rename.
  - From then on the old administrator's key is refused, and the agent's line has changed: what the old administrator knew about this agent identifies nothing any more.
  - It is refused while a confirmed run is not complete. That run is the present administrator's and is completed first.
- The agent's fingerprint is SHA-256 of its certificate's public key info, 64 hex. The agent prints `yip-ria://<address>#<fingerprint>`.

### 4.2 Transport

TLS 1.3 only, protocol name `yip-ria/1`.

- The agent presents a self-signed certificate for its identity. The board accepts it only if the fingerprint equals the pasted one.
- The board presents a self-signed certificate whose key is the host-control key. The agent requires a client certificate and accepts it only if its public key equals the owner's, byte for byte.
- **Both ends check the negotiated protocol after the handshake** and close unless it is `yip-ria/1`. Go's server completes a handshake with a client that offers no protocol name, so offering the name is not enough.
- **No resumption.** Session tickets are off on the agent and the board keeps no session cache. Every connection is a full handshake in which both certificates are checked against the same two pins.
- **One connection per request on the board's side.** `riaConn` holds no open connection between calls, so there is no state in which an old connection is reused after the vault was locked and unlocked.
- **The agent does the handshake itself,** in its own accept loop, and hands the HTTP server only connections that have passed every check above. The server is not shown that the connection is TLS: Go's HTTP server closes a TLS connection whose protocol name it has no handler for, and `yip-ria/1` is such a name.

Both private keys are proven by the handshake itself. Knowing the address, the owner's public key or the agent's line opens nothing. No certificate authority, name or date is trusted on either side.

**Bounds.** Handshake 10 s. Request head 10 s and 8 KiB (the library reads up to 4 KiB more before it refuses). Request body 30 s. A whole request, whether or not its body is read, 40 s. Reply 30 s. An idle connection is closed after 60 s. At most 4 connections at a time, counted from accept, whether or not they have proven a key; one more is closed at once, before any handshake. One program at a time writes in a workspace: the agent takes the folder's existing guard (`.wizard.lock`, the one the host commands take) without waiting and holds it for its whole life, so a second agent or `yip relay start` on the same folder refuses. A changing request that arrives while another runs is answered `busy`; reading the state stays possible.

### 4.3 Stages and operations

The stage decides what is allowed and what a restart does. It is read from what is in the workspace when the agent starts: the record of a confirmed run, then staged files, then the relay's identity record. A folder that holds staged lines or such a record and no identity record is one the agent does not start in; that needs a person to look. So does a record that cannot be read whole, or that names another relay identity than the folder's: it is never taken for "no run was confirmed".

| Stage | Meaning | Durable in the relay's own store |
| --- | --- | --- |
| `fresh` | Agent identity and owner exist, and the folder is marked as a relay host's | Nothing |
| `identity` | The relay's TLS identity exists. An agent started in a folder whose relay is installed and stopped is in this stage too, with the installed lines listed in its state. | The TLS key and certificate, kept from here on |
| `staged` | One or more verified signed lines wait in `<workspace>/agent/staged/` | Nothing new: staging is outside the store |
| `committing` | `finish` was accepted for a list of lines, which is recorded; those lines are being installed | Per line, `provision.cbor` is the commit point, as today (`ldrstore/wal.go:153`) |
| `handed-over` | Every confirmed line is installed and the relay was started. The end of a run; it is written to `agent/result.json`, and no agent reports it, because the agent has left the port by then. | Everything |

HTTP/1.1 over the connection, JSON, bodies bounded (1 MiB for a signed line, 64 KiB for `finish`, 4 KiB otherwise). The whole list:

| Request | Effect | Allowed in | Repeat |
| --- | --- | --- | --- |
| `GET /v1/state` | Agent protocol number, build stamp and revision, relay protocol, team setup profile, stage, whether a relay runs, whether the folder's relay is paused for this agent, the relay's identity, lines installed, staged and confirmed | Any | Read only |
| `POST /v1/identity` `{url, tunnel}` | Create the relay's TLS identity for that address; return its address and pin | `fresh`, `identity`, `staged` | Same answer; another address is refused |
| `POST /v1/line` (signed descriptor bytes) | Verify it, require that it names this relay's identity, stage it | `identity`, `staged` | Identical bytes are a no-op; another descriptor for the same line is refused |
| `POST /v1/finish` `{lines: [{line_id, descriptor_digest}, …]}` | Confirm exactly these lines, record them, install them; see below | `staged`, `committing` | With the same lines: installs what is not yet installed. With other lines: refused |
| `POST /v1/abort` | See below | Before `committing` | — |

There is no operation that takes a path, a command or a file name. The workspace is fixed when the agent starts. A path that is not in the table, a query string and a wrong method are refused, and the library's own answer to `OPTIONS *` is switched off, so the table is everything the agent answers.

Every answer that is not a success is an HTTP status with `{"error": <code>, "message": <text>}`. The first thirteen are **refusals**: the agent sends each of them before it has changed anything, so this request left the folder as it was. A refusal says nothing about earlier requests: one of them may already have confirmed a run, and the state reports that. The last two are not refusals.

| Status | Code | When |
| --- | --- | --- |
| 400 | `bad-request` | An identity request that is not exactly `{url, tunnel}`, or an address a relay cannot have; a body that stopped arriving |
| 400 | `invalid-line` | Not a signed creation descriptor |
| 404 · 405 | `not-found` · `method` | Outside the table |
| 409 | `stage` | The operation does not belong to the current stage |
| 409 | `other-address` | The relay already has another address |
| 409 | `other-relay` | The signed line names another relay identity than this host's |
| 409 | `line-exists` | Another descriptor is staged or installed for this line |
| 409 | `too-many` | 256 lines are staged, and one run holds no more |
| 409 | `bad-staged` | `finish`: something staged no longer verifies. `abort` discards it |
| 409 | `other-lines` | `finish`: the lines named are not exactly what the folder holds for the run, or, in `committing`, not the lines the run was confirmed for |
| 413 | `too-large` | A body over its bound |
| 503 | `busy` | Another changing operation is running |
| 500 | `internal` | The agent could not do what it was asked, and may have done part of it. Reading the state answers this when a staged file no longer verifies before `committing` |
| 500 | `incomplete` | `finish` was accepted and recorded, and could not be carried out, for example because another program holds the relay's store. The stage is `committing` |

**Lines.** A staged file is never trusted because of where it lies: every use of the staged folder (the state, `finish`, `yip relay start`) verifies each file again, and requires that it names the line its file name says and this host's relay. A line that is already installed with the same descriptor is answered as accepted and is not staged again. Installing never replaces a line. One run stages at most 256 lines; the bound on the `finish` request holds that many with the longest line ID the protocol allows, so what is staged can always be confirmed. Once a run is confirmed the set of lines is fixed, and the line operation takes one thing only: the descriptor a confirmed line was confirmed with ("A confirmed line whose staged descriptor is lost", below).

**Finish.** The first draft kept the board's connection open across the hand-over and answered on it once the relay was up. Codex pointed out that closing a listener does not settle what happens to an accepted connection, and that a lost reply has to be survivable in any case. So the work is split at the reply: installing happens while the board is still connected, and nothing is answered after the port changes hands.

1. **Confirm.** The request names every line of the run, by line ID and descriptor digest. The agent verifies everything staged once more and compares: every staged line has to be named, and every named line has to be installed, or else staged, with the descriptor that was named. A line that is installed counts as it is installed, whatever is staged beside it, because installing never replaces a line. Anything else is refused (`bad-staged`, `other-lines`) and nothing is recorded, so `abort` can still discard what is there. The board cannot confirm a line it did not mean, and the agent cannot install one the board did not name.
2. **Record.** The agent writes the relay identity and the named lines to `agent/committing`, create-only, and makes that durable. This is the point of no return. The record is never written again: a later `finish` has to name the same lines, and is refused with `other-lines` if it does not.
3. **Install.** For each line in the record: if the relay's store holds it with the recorded descriptor, it is done. Otherwise the agent reads the line's staged file, verifies it once more, requires that its digest is the recorded one, and installs it with the relay engine's existing `Provision`, as `yip relay provision` does. Staged files that are not in the record are not looked at. Then it asks the store what it holds, and closes it. **A run is complete when the store holds every recorded line with its recorded descriptor, and not before;** what each step reported does not decide it.
4. **Answer.** The answer carries the confirmed list, everything the store holds (which can be more than this run: lines of earlier runs), and either `done` or the lines that are not installed, each with its reason: the store's error, "its staged descriptor is missing", "its staged descriptor is not the one that was confirmed", "this line is already installed with another descriptor". With a line not installed the stage stays `committing`, the agent stays, and `finish` with the same lines may be sent again.
5. **Hand over.** Once the run is complete, whether or not the answer could be written: the agent closes its listener and every connection, starts the relay detached, waits until the relay's local admin socket reports every line of the store with its descriptor digest, records `handed-over` and the result in the workspace, removes the staged files, makes that removal durable, and only then removes the record of the run and exits. A crash in between leaves a record whose lines are all installed, which the next start completes; the other order could bring an abandoned stage back without its record.

If something fails between the record and the answer that is not about one line (the store cannot be opened, the disk fails), the answer is `incomplete`. It is not a refusal: the run is recorded and the stage is `committing`. If writing the record itself fails, the agent looks whether the record is on the disk. If it is not, nothing was recorded and nothing installed, and the answer is `internal`. If it is, the run has begun and the answer is `incomplete`. If something is there that cannot be read, the answer is `incomplete` as well, every later `finish` gets the same answer, nothing is installed, and the next start refuses the folder until a person has looked at it. Before opening the store to install Lines, both `finish` and `yip relay start` sync the directory that holds the confirmation record. A retry on the same boot can still read a file whose directory sync failed. If the directory still cannot be synced, the run stays pending and its Lines stay staged.

So what the agent does next never depends on whether its answer arrived.

If the relay does not come up, the agent says so and exits with an error; the record of the run and the staged files stay, and `yip relay start` on the host completes the run once the relay can start. A relay that started and did not report its lines within 30 s is left running: it may only be slow, and killing it could interrupt a start.

The two programs never listen at once and never hold the store at once; the store's own lock would refuse it in any case.

**How the board learns that the relay is up.** Only from the relay, and in two separate steps that the interface keeps apart:

1. **Relay reachable.** A fresh connection pinned to the **relay's** TLS key (`ldrrelay.ProbeOrigin`). This is all `riaAwaitRelay` establishes. While the agent still holds the port, or with another key at that address, it does not succeed.
2. **Line ready.** A line that was just installed refuses an operator session until it has been initialized and the operator key authorized. So Codex's flow first verifies the line with its bootstrap root and the trusted descriptor, initializes and authorizes, and only then proves an operator session.

Until step 1 succeeds the outcome is unknown and the board says "unknown", with the one next check to make on the host.

**If the answer to `finish` is lost, or is not one to rely on,** the board's call returns `errRIAOutcomeUnknown`, and the board does not know whether the lines were installed. It tries the relay as above, with the relay identity it got from the identity operation. If the relay does not answer, it asks the agent's state again: an agent that is still there reports its stage and, from `committing` on, the lines the run was confirmed for, and `finish` with those lines is safe to send again. If neither answers, the outcome is unknown and the next check is on the host. The board never starts a program, and the folder's guard allows one writer. After a maintenance run this order proves less: the relay answers also when the run did not complete (see "Maintenance of a running relay"), so there the relay's answer is reachability only, and the agent's state or the check of each new line decides.

**If the agent answers `incomplete`,** the board's call returns `errRIAIncomplete`. That much is known: the run is recorded and not carried out. The board asks the state, which always answers in `committing`, and sends `finish` again with the same lines once the cause is gone.

**After `finish` was accepted there is no way back.** A line that is installed stays installed; removing a line is not an agent operation. `abort` is refused from `committing` on. If the agent stops in `committing` (idle, a signal, a crash), everything stays where it is and nothing is started. Either a new agent reads the record and takes `finish` again for the same lines, or `yip relay start --workspace …` on the host completes the run. Both go by the record, in the way step 3 describes: `yip relay start` starts the relay only if the store then holds every recorded line with its recorded descriptor, and otherwise names each line that is missing and why, starts nothing and keeps the run as it is. It records the hand-over and is safe to run twice.

**A run that was confirmed, beside a relay that is running.** A folder can be left like that in three ways: a run killed in the moment between the relay reporting its lines and the record being cleared; a relay that needed more than 30 s to report and was left running; and a maintenance that stopped while it installed, after which the relay came back with what was installed by then (below). The relay holds the store, so `yip relay start` goes by what the relay itself reports on its local admin socket. If it reports every recorded line with the recorded descriptor digest, the run is recorded as finished and cleared, and the relay is not touched. If a line is missing, is reported under another digest, or is reported without a digest (a relay built before `descriptor_digest` existed), the relay and the run are left as they are and the command says which line. Completing the run needs the store. So either the relay is stopped and `yip relay start` is run again, or the agent is run with `--maintenance` and `finish` is sent again. That a line is the confirmed one and that it is in order are two findings: a line the relay reports as quarantined is named in a note of its own and does not change the first.

**Abort,** before `committing`: staged lines are discarded and the agent exits. The relay's TLS identity is kept, since it is the host's and the next run uses it again. Nothing in the relay's store has changed.

**Idle.** Fifteen minutes without a request from the owner end the agent. The time counts from the moment the agent listens, not from the start of the command. A connection that has not proven the owner's key does not count. Before `committing` the idle exit discards what is staged, as abort does. In `committing` it discards nothing and prints the `yip relay start` command to run.

**A signal** stops the agent and removes nothing. The next agent starts in the stage the folder is in. Which signals the agent takes is listed with maintenance below, where it matters most.

**After a reboot.** `yip relay start --workspace …` on the host starts the relay detached with the identity and lines it had, and waits until the relay reports each of them with its descriptor digest. It tells the relay that it was started this way (`YIP_RELAY_LAUNCH=detached`), as the agent's hand-over does; a later agent pauses only a relay that reports this. It opens no port of its own and needs no administrator. It refuses a folder without a relay identity or without an installed line. Lines that were staged and never confirmed by `finish` are left as they are and not installed, and it says so.

**Maintenance of a running relay.** Adding a line to a relay that runs, or replacing the relay with a newer build, means pausing it: one program at a time holds the store, and on a host with one permitted port the agent needs that port. An agent started in a folder whose relay runs refuses, and says so, unless it was given `--maintenance`. Then:

1. **Refuse first.** Before the relay is touched and before anybody is asked, the agent checks everything that could refuse the command. That is the address, the folder, the owner against the identity file, `--relay-listen` against what the folder has on record, the record of a confirmed run if there is one, and the relay itself. The agent pauses only a relay that it can ask to stop and can start again the way it was started:
   - **The relay says which process it is, and the system agrees.** The agent opens one connection to the relay's local admin socket, asks the system which process listens there (`SO_PEERCRED` on Linux, where a listener of another login is refused, and `LOCAL_PEERPID` on macOS), and reads the relay's status on that same connection. The status names the relay's process, how it was launched, and an instance: 32 hex digits that are new every time a relay starts. A relay whose status lacks them is from an older build and is refused. The message says that the agent pauses only a relay of the current build that the current launcher started, and to upgrade the relay through that launcher. It does not say how to stop the old one.
   - **This build's launcher started it.** `yip relay start` and the agent's hand-over start the relay detached and tell it so, with `YIP_RELAY_LAUNCH=detached` in its environment. Only such a relay reports `launch: detached`, and only such a relay takes a request to stop. A relay that runs any other way is refused, because whatever started it looks after it: a unit whose command is `yip relay serve`, launchd, a container, the foreground of a terminal.
   - **On Linux, no service holds it.** The agent reads `/proc/<pid>/cgroup` for the relay. Going up from the relay's own group, the first path component that is a `.service` or a `.scope` decides. A scope is fine: that is a login session, also one beneath a user's own manager. A service is refused by name, also when the relay is in a group of its own beneath the service. A group in the manager's tree that is neither is refused as unclear, and so is a record that cannot be read. Where the agent itself lies is not asked. A process that lies in a service's group is not thereby the one the service watches and starts again, so a relay the agent starts from inside a service would not be that service's relay either. This check catches a unit that runs `yip relay start`, whose relay does report `detached`. On macOS there is no such record, and the launch report alone decides.

   A refusal for a service is one sentence: it names the unit, says that Yip cannot preserve the service's supervision during maintenance, and says that the relay was left running. It gives no recipe, because stopping the service and going on would have the agent start the relay outside it.
2. **Say and ask.** The agent prints the relay's address, its process, every line that will be interrupted, and the exact `yip relay serve …` command the relay will be started with afterwards, by this build. Then it asks at the console. Only the word `yes` goes on. Ctrl-C at the question is a no. With no console to ask, nothing is paused. The executable is built for Linux and macOS only.
3. **Look again, mark, ask the relay to stop.** The answer may have taken a while. The agent looks once more and goes on only if the same process listens and reports the same instance. It writes `agent/paused` and makes that durable. The mark comes first because a mark beside a running relay is harmless, while a stopped relay without one would be owed a start that nobody knows of. Then the agent asks the relay to stop: `POST /admin/v1/stop` with the instance, on a new connection to the folder's socket, and only if the system names the process that was shown as the listener of that connection. Otherwise nothing is sent. **No signal is sent to a process number,** so a number that has been given to another program in the meantime cannot be hit. The relay ends as it does on SIGTERM.

   Two answers are taken at their word. The relay's own yes is HTTP 200 with a receipt that names its process and its instance. Its own no is HTTP 409: it is another instance by now, or one its launcher keeps, and it goes on serving. After a no, and when nothing was sent, the agent removes its mark and ends, and nothing was changed. **Every other answer decides nothing:** no answer at all, a 200 that is not that receipt, any other status. A relay may have accepted the request and answered badly, so such an answer is never taken for a no.

   After everything but a no, the agent waits up to 30 s until the process is gone, which it only looks at, and the socket no longer answers. Then the relay has stopped, and if its answer was not its own yes, the agent says what it got instead. **It never forces.** A relay that does not stop in time is left as it is, the command ends with an error, and the mark stays, because the relay may yet stop. After an unclear answer that error also says that it is not known whether the relay took the request. If the process is gone and a relay answers from the folder all the same, something else on the host has started one: the agent says so, removes its mark, and ends without going on. It does that only when what answers names itself as the process that listens. If something else listens there, the mark stays.

   So the mark is removed in three cases only: the relay said no, the request was not sent, or a relay is seen to run from the folder.
4. **Listen.** Only now does the agent make or read its identity, open the store, read the installed lines, and listen. The owner is compared once more at this point. Its state reports `relay_paused`. From here the operations are the ones of a first run: a new line is staged, confirmed and installed as above, and the hand-over starts the relay with everything the store then holds.
5. **Every way out that is not a hand-over starts the relay again as it was:** `abort`, the idle exit, a signal, and a start that fails after the pause, for example on a port that is taken. "As it was" means the same command, with the lines the store holds. The mark is removed when a relay reports its lines from the folder again, and not before.

   The signals that end the agent in order are Ctrl-C, a stop request (SIGTERM), Ctrl-\\ (SIGQUIT), and the hangup of a terminal that closes or an SSH session that drops (SIGHUP). Under `nohup` a hangup stays ignored, as `nohup` means it to. Output that nobody reads any more, a pipe whose reader is gone, does not end the agent either. What cannot be caught leaves the relay down with the mark: SIGKILL, a crash, a power loss. Then the next agent or `yip relay start` starts it.

A paused relay is down for as long as the agent runs: until `finish`, `abort`, a signal, or fifteen minutes without a request from the owner.

**Replacing the relay with a newer build** has no operation of its own. Running the newer build's agent with `--maintenance`, answering `yes` and cancelling it starts the relay again with that build. This holds for a relay of this build or a later one. A relay from a build before the request to stop existed is refused; it is stopped where it was started, and `yip relay start` of the newer build starts it.

**If maintenance ends while a confirmed run is not complete** (the idle exit or a signal in `committing`), the relay comes back with what is installed by then, which can be part of the run. The run is not finished and nothing says that it is: the record stays, the staged files stay, and `agent/result.json` is not written. `yip relay start` beside that relay reports the run as not complete and names the line (above). The next agent with `--maintenance` starts in `committing` and takes `finish` for the same lines. **For the board this means that a relay which answers after a maintenance run of unknown outcome says nothing about the new lines.** The relay was there before the run and comes back also when the run did not complete. Only the agent's state, or the check of each line, says whether a new line is installed.

**If the relay does not come up again,** the agent ends with an error that names the relay's log and the `yip relay start` command, and the mark stays. Whatever runs next in the folder starts the relay. An agent, with or without `--maintenance`, says that the folder's relay was paused and starts it when it ends. `yip relay start` starts it. At a hand-over the relay is started once: if it does not come up there, the agent does not try a second time, and `yip relay start` completes both the run and the start.

**`yip relay start` does not keep a paused relay down for a run it cannot complete.** With the mark, a confirmed run and a line that cannot be installed, it names the line, starts the relay with what is installed, keeps the run, and ends with an error that says the run is not complete. Without the mark it starts nothing, as before: then no relay ran before the run, and one that serves part of a run would be in the way of completing it.

**A confirmed line whose staged descriptor is lost.** Between `finish` and the installing of a line, its staged file can be lost or damaged. That needs someone writing in the folder, or a failing disk. The state then lists the line under `lines_confirmed` and neither under `lines_staged` nor as installed, and `finish` reports it as failed with the reason. The board sends the line again. In `committing` the line operation takes a body only if it is a signed line for this relay's identity whose ID and descriptor digest are those of a line in the record of the run. It then writes the staged file again with exactly those bytes, in place of whatever lay there, and `finish` for the same lines installs it. A line that is not in the record, and any other descriptor for one that is, is refused with `other-lines`. The record is not touched, so the set of confirmed lines stays as it was. Sending the same line twice changes nothing, and neither does sending the descriptor of a confirmed line that is installed already. With a record that cannot be read the answer is `incomplete`, as for `finish`. A write that fails is answered `internal`, which the board reads as an unknown outcome: it asks the state and sends the line once more.

**Not built.**

- **Starting a stopped relay through the agent.** With nothing staged, `finish` is refused, also in a folder whose lines are installed. A stopped relay is started on the host with `yip relay start`. The one exception is the mark above: an agent that finds the folder's relay paused starts it when it ends.
- **Maintenance of a relay that a service runs.** The agent starts the relay itself, detached, and that is the only way of running a relay it knows how to restore. A relay that a service manager runs is refused before anything is touched (step 1 above), so a line cannot be added to it through the agent, and it cannot be replaced with a newer build that way. What would be needed is an agent that installs lines and leaves starting the relay to the service; that is a design decision and not a repair. The operator decided on 2026-12-02 to keep relays run by a service out of scope for now: the refusal stays, and nothing is built for them.

**Compatibility.** Decided by what the other end can do, not by its build stamp:

- `riaProtocol = 1`, a constant of the agent's own. A different number is a refusal.
- The relay protocol is the existing `ldrcrypto.ProtocolVersion`. A different number is a refusal.
- `riaTeamSetupProfile = 1`, a constant that names the behaviour team setup needs from a relay on top of that wire version; an old relay speaks the same wire version without it. Profile 1 requires the relay-quoted pairing deadline (`PairDeadline`, announced on an authenticated session by the `Yip-Pair-Deadline` header) and a ceiling of 48 hours. The agent reports the profile of the relay it will start, which is the same executable. After hand-over the board checks the features themselves on its pinned connection and does not take the number on trust.
- The build stamp and the revision each side was built from are in the state, for the board to show to the person. A stamp of `ci` with no revision proves nothing about sameness, and the board then says it cannot tell, not that they match.

### 4.4 Board side

```go
// Parses yip-ria://…#…, asks the state once, and requires an agent this board can work with.
func riaDial(ctx context.Context, line string, hc ldrvault.HostControl) (*riaConn, error)
func (c *riaConn) State(ctx context.Context) (riaState, error)
func (c *riaConn) Identity(ctx context.Context, url string, tunnel bool) (wizardHost, error)
// Before Finish: stages a line. After Finish was accepted: sends a confirmed line's own descriptor again.
func (c *riaConn) Line(ctx context.Context, signedDescriptor []byte) (lineID []byte, digest [32]byte, err error)
// relay: what Identity returned. lines: every line of this run, as Line returned them.
// Done: every one of them is installed and the relay is about to start; it is not up yet.
// Not Done: Failed says which are not installed and why, and Finish may be sent again with the same lines.
func (c *riaConn) Finish(ctx context.Context, relay wizardHost, lines []riaLine) (riaHandover, error)
func riaLineOf(lineID []byte, digest [32]byte) riaLine
func (c *riaConn) Abort(ctx context.Context) error

// True for errRIAOutcomeUnknown and errRIAIncomplete: ask State before anything else.
func riaNeedsReconciling(err error) bool

// Pinned to the relay's key. nil means the relay is reachable, and nothing about any line.
func riaAwaitRelay(ctx context.Context, expect riaHandover) error
```

`riaState` is the answer to `GET /v1/state`, field for field; `lines_confirmed` is empty before `committing`, and `lines_staged` is, from `committing` on, the confirmed lines whose exact descriptor is still staged. `relay_paused` says that this agent paused the folder's relay, or found it paused, and starts it when it ends without a hand-over. `riaHandover` is `{Done, Relay wizardHost, Confirmed, Lines []riaLine, Failed []riaFailure}`; a `riaLine` is a line ID and a descriptor digest, both lower-case hex.

Every answer is compared with what was asked before it is returned: the identity with the address and the tunnel flag, and a staged line with the ID and the digest the board computes from the same bytes. The board does not send what it cannot verify itself as a signed line.

**When a confirmed line is not installed and no longer staged** (in `State`: under `lines_confirmed`, and neither under `lines_staged` nor under `lines_installed`), the board calls `Line` again with that line's signed descriptor and then `Finish` with the same lines. In `committing` the agent takes nothing else through `Line`: any other line, or another descriptor for a confirmed one, is the refusal `other-lines`.

An answer to `Finish` is compared with the relay identity and the lines the caller passed in:

- `Relay` equals the relay identity, field for field.
- `Confirmed` is exactly the lines that were asked for.
- With `Done`, no line is reported as failed, and each line asked for is in `Lines` with its digest. `Lines` may hold more: lines of earlier runs.
- Without `Done`, at least one line is reported as failed; each failure is for a line that was asked for, once; and each line asked for is either in `Lines` with its digest or reported as failed, not both and not neither.

An answer that fails any of these is not returned. The call returns `errRIAOutcomeUnknown`.

| Error | Meaning |
| --- | --- |
| `*riaError{Status, Code, Message}` | A refusal: nothing was changed. For a changing operation this is only ever one of the thirteen refusals in 4.3, with the status the table gives for it (`riaRefusals`). For `State` it is any coded answer, since reading changes nothing. |
| `errRIAIncomplete` | The agent's own word (`incomplete`) that it accepted `Finish`, recorded the run, and did not carry it out. The stage is `committing`. Ask `State`, then send `Finish` again with the same lines. |
| `errRIAOutcomeUnknown` | A changing request was sent and this side cannot tell what became of it. No answer arrived, also when the caller's context ended or the vault locked meanwhile; or an answer arrived that is not one to rely on: not readable, over 1 MiB, not consistent with what was asked, an error without a code, `internal`, a code this board does not know, or a known code with another status. The agent may have acted. Ask `State`; every operation is safe to send again, and after `Finish` the relay is tried first. |
| `errRIAWrongAgent` | The key at that address is not the one in the pasted line. |
| `errRIAIncompatible` | Another agent protocol, relay protocol or team setup profile. |
| `ldrvault.ErrLocked` | The session that holds the host-control key has begun to lock. A handshake that fails for that reason is reported as this, and a request already sent is reported as this together with `errRIAOutcomeUnknown`. |

A connection closes itself when the caller's context ends or the host-control key's session begins to lock. Codex's board calls these between its own steps (creating keys, the recovery screen, signing with `ldrcrypto.SignCreationDescriptor`, verifying and initializing each line).

## 5. Labels

Every derivation and signature has its own label; none is reused.

| Label | Kind | Use |
| --- | --- | --- |
| `yip.vault.v1.body` | HKDF info, in a CBOR array with the generation | Vault body key from the Argon2id output |
| `yip.vault.v1.epoch-check` | HKDF info | Check value of a stored epoch key |
| `yip.recovery.v1` | HKDF info | Recovery file key from its phrase |
| `yip.card.v1.red` | HKDF info | Red card key from its string |
| `yip.card.v1.blue` | HPKE info | Sealing a blue card |
| `yip.card.blue.issue` | `SignDomain` purpose | Operator's signature on a blue card |
| `yip.card.blue.evidence` | `SignDomain` purpose | Machine's signature linking a request to a blue card |
| `yip.string.check.v1` | Hash prefix | Check symbol of a generated string |

## 6. What these parts do not protect against

- **An unlocked admin vault, and G7.** No interface lets another program ask an admin session to sign. A grant holds an intent to one line, the operator's own principal, the approved record types and, where given, the reviewed inputs. For every other purpose a grant sees only a digest, so it holds the purpose and the count and cannot see a line or an action. That is not G7. A program running as the same user can read the board's memory or capture the password as it is typed, and the board itself shows the action, not the key. G7 as written needs a signer that shows the action itself. The vault is custody at rest plus a window in which a person is present.
- **Memory.** Go gives no guarantee that overwritten key bytes have no copies. Lock is best effort; a swap file or a core dump can hold keys.
- **A weak master password.** Argon2id raises the cost of each guess; it does not make a short password safe. The 12-character minimum is a floor, not a judgment.
- **Password bytes.** The same visible password typed with a different keyboard composition can be different bytes and will be refused.
- **Old copies after a password change.** A copy of the vault taken before the change opens with the old password and holds the same keys, and replacing a file does not erase its old blocks from the disk. If the old password may be known to someone else, changing it is not enough: the keys have to be replaced on their lines.
- **Rollback.** Someone who can write the vault file can put back an older generation, and `RestoreBackup` does so on request. They gain no key the owner never had. The desk may lose its newest epoch keys (fetched again), a card record (that card is dead and is issued again) or a credential made since (that desk joins again). A rolled-back record never admits anyone: 2.6 and 3.3.
- **Conversation copies.** Only keys are in a vault.
- **A red card whose file and string travel together.** Then it is one lock, and the operator's confirmation is the only check left.
- **A card's header before it is opened.** Anyone can write a header. It can make a board show a wrong date; it cannot make a card open.
- **The relay's clock.** Card expiry is enforced by the relay. A relay that lies about time can accept a late request; it still cannot admit anyone, because the operator's key signs admission.
- **Two lines at once.** A blue card's check of the source line and the admission to the target line are not one step (3.3).
- **Reaching the agent's port.** Anyone who can reach it can occupy its few connections and delay the administrator. They cannot get in.
- **The host account.** The agent trusts the account it runs under. Whoever controls that account can replace the owner record, the agent or the relay.
- **A stolen admin vault with its password.** That is the operator. Recovery keys exist to take the line back.

## 7. Settled in review, and what is still open

Settled with Codex on call 0012, turn 25 and note 12:

1. **Operator intents.** `SignIntentBody` on the grant, as in 2.4. Codex owns the dispatch in `ldrcrypto.SignIntent`, its compatibility and the test that a refusal is not bypassed; Fable owns the grant.
2. **Epoch references** stay line, activation generation and epoch, per credential (2.4).
3. **The check value** is 16 bytes, bound to the reference (2.4).
4. **The workstation's unlock path** is Codex's. The admin vault stays in the board. The package carries no password between processes.
5. **Compatibility** is the three constants in 4.3 plus a check of the features themselves.
6. **The dependency plan** is agreed, subject to Codex reviewing the exact version, checksums and licence in the change that adds it.

Changed while building the vault, each for Codex to check in cross-review:

1. **The backup is a copy, never a hard link** (2.3). A test found that a hard-linked backup and the vault were one file, so writing one rewrote the other.
2. **A damaged vault never replaces a good backup** (2.3): a save copies the current file to the backup only if it still opens.
3. **Unlock tidies.** It removes the scratch files of interrupted work and replaces a backup that does not open under the vault's password setting (2.3; the rule was by header claims in the first build and is by opening since the repair below).
4. **A restore can be undone, also across a password change** (2.3). In the first build the replaced generation became the backup; since the repair below it is kept under its own name and `UndoRestore` puts it back.
5. **`RestoreBackup` returns an `Info` and opens no session** (2.3, 2.4). A vault that would exceed its size limit is refused as `ErrNotSaved`.
6. **Generation numbers are reused after a restore** under the same master key, with fresh random nonces (2.2).
7. **A signature still being checked when locking begins is not made** and returns `ErrLocked` (2.4). A grant that is used up is forgotten by the session. Every handle signs version 1 of a purpose and no other version, and the call-site test holds the code to that.
8. **A failed TLS handshake does not carry the vault's error** through `errors.Is`; the caller asks the session (2.4).
9. **More API than the third draft listed:** `Tx.Credential`, `Session.OperatorKeys`, `Session.Credentials`, `RecoveryPair.PublicKeys`, the constant `LabelBlueCard`, and the errors `ErrContextMismatch`, `ErrCleanupIncomplete`, `ErrBackupOtherPassword`, `ErrInvalid`, `ErrPasswordTooShort`, `ErrExportIncomplete` (2.4, 2.7).
10. **Imports** `ldrstore` for its sync functions and the new `internal/sealfile` (2.1). **Unix only** for now (2.1).

Repaired after Codex's review of the first build (`4f610db`; Yip call 0012, turn 29). Each is a defect Codex found, with what was done about it:

1. **A restore could lose the backup it was restoring and then report success for another generation.** It installed the backup by the steps of a save, which first replaced the backup with the file being replaced. Now a restore never writes the backup; what it replaces is kept as `<vault>.replaced`, with its own explicit undo; a repeated call finds its work done; a damaged, empty or oversize file at the vault's name is never kept as anything; and `Create` refuses beside an earlier backup (2.3).
2. **Unlock removed a file that was not the package's,** `<vault>.tmp-notes`: anything beginning `<vault>.tmp-` counted as a leftover. Now only the two exact scratch names count, only regular files, and a vault may not be given a managed file's name (2.3).
3. **A grant's count lived in a value a caller could copy,** so a copy had a count of its own. `Session`, `Tx` and `Grant` are now references to one private state each (2.4).
4. **A panic in an `Update` callback left the transaction live and its copy of the keys in memory.** Both are dealt with on every way out, and the panic goes on to the caller. `SignIntentBody` and the other checking handles work on one private copy of the caller's bytes (2.4).
5. **The check that a file is regular came before the open, so a name swapped in between could still make the open wait.** The open is now non-blocking and the open descriptor is examined (section 1). And tidying no longer goes by what a backup's header claims about its password setting or generation: it tries to open it (2.3). A restore over a file whose password setting cannot be determined says so and needs the caller's explicit acceptance.

Repaired after Codex's second review (`2d922e2`; Yip call 0012, turn 31). Codex confirmed the five repairs above and found two more defects, both of one kind: a file that could not be read was treated as if something had been learned about it.

1. **A restore discarded a vault file it could not read.** With `AcceptOtherPassword` set, a healthy newer generation whose file was unreadable for a moment counted as "not a vault", was replaced, and was not kept. Now that is `ErrUnreadable` and nothing changes (2.3).
2. **An unlock removed the replaced file when the backup could not be read.** The comparison of vault and backup failed, and the failure counted as a difference. Now the unlock stops with `ErrUnreadable` and has changed nothing (2.3).

Both came from the same habit in the code, so the repair is a rule and not two patches. Every look at a managed file goes through one function with three possible answers, and anything else is an error (2.3). Following that rule through the package changed four more things, none of which Codex had reported:

3. **The replaced file carries a note of the vault file that replaced it** (2.3). Whether it can still be put back no longer depends on reading the backup, or on the backup being undamaged. Before, a backup damaged after a restore cost the undo at the next unlock.
4. **A restore removes nothing.** Before, a restore with nothing to keep removed an older replaced file. Someone who restored, then lost or damaged the vault, and restored again lost the newer generation that way.
5. **An undo is refused when the backup is not a copy of the vault it would replace** (2.3).
6. **A save writes the vault again when its file went missing under an open session,** and stops when it cannot read the file it is about to replace. Before, the first failed for good and reported that the vault was as it was.

The tests were blind to this kind of defect because they interrupted writes, renames, syncs and removals, and never a read. Reads are now among the operations they break (section 8).

Changed while building the cards, each for Codex to check in cross-review:

1. **The red card carries the whole join grant.** There is no separate key for the workstation name (3.1).
2. **The issuer chooses the card ID** with `NewCardID` and passes it in, for both colours, so the operator's record can be written under it before a card exists (3.1, 3.4).
3. **`SealBlue` takes both public keys of the recipient's credential** and refuses unless they give the credential ID the card names. It also verifies the issuer's signature before sealing (3.2).
4. **`OpenBlue` takes a lookup** from the header's line and credential to an opener, and passes the lookup's own errors on (3.2).
5. **`VerifyIssuer` verifies over the card's fields as they are,** and its callback is given the source line as well as the key (3.2).
6. **`SignEvidence` takes an `IssuedBlue`; `VerifyEvidence` takes both keys of the source credential** and verifies over the operator's record (3.3).
7. **`AcceptKind` is the kind table as a function** (3.3).
8. **`DecodeRequest` reads as plain only what can begin a CBOR map,** and reads a container only in the one encoding `EncodeRequest` writes (3.3).
9. **Imports.** `ldrcard` imports `ldrclient` for the ticket parser and `ldrrelay` for the envelope limit, so neither of those can import `ldrcard`. It does not import `ldrvault`; a vault's handles fit its `ldrcrypto.Signer` and `OpenFunc` parameters. Its tests import `ldrvault`.

Changed while building the agent, each for Codex to check in cross-review:

1. **Names.** Everything is `ria…`: `riaDial`, `riaConn`, `riaState`, `riaHandover`, `riaAwaitRelay`. Package main already has `AgentState` for Yip's own seats (section 4).
2. **The command line** has `--address` (what the board dials, and what the printed line carries), `--listen` and `--relay-listen`. `yip relay start` is its own case in `RelayCLI` (section 4).
3. **The workspace is a relay host folder as the existing commands make it,** with the agent's files under `agent/`. The agent marks it at its first start and refuses a folder that holds anything else or belongs to another workflow (section 4).
4. **The lock is the folder's existing guard,** `.wizard.lock`, taken without waiting. `yip relay start` takes it too (4.2).
5. **The agent does the TLS handshake itself** and does not show the HTTP server that the connection is TLS. Go's HTTP server closes a TLS connection whose protocol name it has no handler for (4.2).
6. **The board makes one connection per request** (4.2).
7. **More bounds than the third draft named:** 8 KiB for a request head, 40 s for a whole request whether or not its body is read. The library's own answer to `OPTIONS *` is off (4.2, 4.3).
8. **Staged files are verified again at every use,** and once more before the run is recorded, so a staged file that went bad refuses `finish` while `abort` can still discard it (4.3).
9. **A line that is already installed is answered and not staged again;** another descriptor for it is refused (4.3).
10. **An agent that stops in `committing` starts nothing, unless it had paused a relay.** The third draft had it start the relay with the lines installed so far. That is done for a relay that ran before the agent and was paused by it, and for no other (4.3, "Maintenance of a running relay").
11. **A signal removes nothing; the idle exit before `committing` discards what is staged** (4.3).
12. **A relay that does not come up** ends the agent with an error and keeps the run; one that started and did not report in time is left running (4.3).
13. **`riaAwaitRelay` is `ldrrelay.ProbeOrigin` in a loop** (4.3).
14. **Errors of the board side** are named in 4.4. An answer that did not arrive is `errRIAOutcomeUnknown`, also when the caller gave up or the vault locked.
15. **The first line the agent prints is true of the folder it was given.** The signed-off screen shows "home folder only"; with `--workspace` outside the home folder the agent prints the folder instead (section 4).
16. **Not built:** starting a stopped relay through the agent, and maintenance of a relay that a service runs. The list at the end of 4.3 gives the reason for each. Staging a confirmed line again was on this list and is built since Codex's review of maintenance (below).

Changed while building maintenance and the replacing of the owner, each for Codex to check in cross-review:

1. **Which process is the relay** is asked from the system: the one that listens on the folder's local admin socket. There is no file with a process number in it that could go stale. Since Codex's review the relay's own word is compared with it, on one connection (below).
2. **The agent asks the relay to stop and never forces it.** It waits 30 s for the process to be gone and the socket to be quiet, and otherwise leaves everything as it is. As built first, asking meant SIGTERM to the process number. Since Codex's review it is a request on the relay's own socket (below).
3. **The process is looked at twice,** before the question and after the answer, and only the one that was shown is asked to stop.
4. **A mark, `agent/paused`,** says that a relay is owed a start. It is written before the relay is asked to stop and removed when a relay reports its lines from the folder. The agent's own promise to start the relay again does not survive a killed agent; the mark does, and the next agent and `yip relay start` act on it.
5. **What can refuse the command is checked before the question.** The owner is compared before the pause, without writing, and once more after it. In a relay folder that never had an agent, the agent's identity is made only after the answer.
6. **An interrupted maintenance brings the relay back with part of a run,** and the run stays open (item 10 of the list above).
7. **`yip relay start` starts a paused relay also when a confirmed run cannot be completed,** and says that the run is not complete. Without the mark it starts nothing in that case, as before.
8. **The idle time counts from the moment the agent listens.** Before, it counted from the start of the command, which made no difference while nothing could take long before listening.
9. **Ctrl-C at the question is a no.** The question is asked on a separate goroutine, and an answer that comes after Ctrl-C is not acted on.
10. **The state has `relay_paused`.**
11. **`--relay-listen` is compared with the folder's record before the pause,** in the agent's own words. It was left to the create-only write to refuse.
12. **Replacing the owner gives the agent a new key,** discards staged lines, and is refused while a confirmed run is not complete (4.1).
13. **Replacing the relay with a newer build** is maintenance that is cancelled; it has no operation of its own (4.3).

Repaired after Codex's review of the agent (Yip call 0012, turn 35). Codex ran the built agent on a disposable Ubuntu machine through install and hand-over, and found three defects. Each was first reproduced as a failing test against the first agent commit.

1. **A run could be reported complete with a confirmed line missing.** `finish` recorded only that it had been accepted: the file `agent/committing` held one word. Going on after a stop installed whatever staged files were still there. Codex's case: two lines, the second fails to install, the agent stops, the second line's staged file goes missing; `yip relay start` then reported success with one line and cleared the run. The repair:
   - **`finish` names its lines.** The request carries every line of the run by ID and descriptor digest, and the agent refuses a list that is not exactly what the folder holds, before it records anything. Codex asked that the list be written down at `finish` and that the board compare the answer afterwards. Sending the list in the request does both and adds a refusal at the one moment when a mismatch can still be undone: a line that is installed cannot be removed, so finding out afterwards that the agent installed something else would be too late.
   - **The record is the list.** `agent/committing` holds the relay identity and the confirmed lines. It is written once and never changed. One that cannot be read is an error and never "no run".
   - **Every way of going on is held to the record:** `finish` again, the next agent, and `yip relay start` each satisfy every recorded line from the store or from the exact staged descriptor, and otherwise keep the run pending and say which line and why. The run is complete when the store holds every recorded line with its recorded descriptor, whatever each install step reported. Staged files that are not in the record are not installed.
   - **The board compares the answer** with the relay identity and the lines it passed in (4.4). `Finish` therefore takes both, which changes its signature.
   - **Clearing a run** removes the staged files, makes that durable, and only then removes the record.
   - **A record beside a running relay** is reconciled through the relay's admin socket, by line ID and the `descriptor_digest` Codex added there (`a7b2687`), without stopping the relay. This removes the rough edge the first agent commit listed.
2. **A failure after `finish` was accepted was reported as a refusal.** With the relay's store held by another program, the agent answered `internal`, and the board returned that as `*riaError`, "refused, nothing was done", while the state already said `committing`. The repair: such a failure is answered `incomplete`. On the board a refusal is one of a fixed list of answers, each of which the agent sends before it has changed anything; `incomplete` is `errRIAIncomplete`; and for every changing operation, no answer, an answer that cannot be read, is too large or contradicts what was asked, an error without a code, `internal`, an unknown code and a known code with another status are all `errRIAOutcomeUnknown`. A test holds the board's list to the agent's own source: every refusal the agent sends is in the list with its status, and the list names nothing else. A staged file that no longer verifies now refuses `finish` with `bad-staged` (409), since nothing has changed at that point; it was `internal`.
3. **Start-up removed files that were not the agent's.** It removed every regular file whose name began `identity.tmp-`. It now removes only names of the form it writes itself: that prefix and exactly sixteen lower-case hex digits.

4. **A retry could install lines while the record of the run was not durable.** Codex found this while checking the repair (turn 37) and repaired it itself (`1d9961a`). When writing the record failed at the sync of its folder, the file was there and the agent answered `incomplete`, which is right. But a second `finish`, or `yip relay start`, then read the record and installed lines although the folder still could not be synced, so a power cut could have left installed lines without the record of their run. Both now sync the agent's folder before they open the store, and keep the run pending while that fails. My test of a save that fails at the sync made the sync fail once and succeed afterwards, so it could not see this. I ran Codex's test against my repair without its fix, and it fails there.

Why the first commit's tests missed the first three, although 129 of 138 break checks were noticed. For the first: every test that stopped an agent in `committing` left the folder exactly as the agent had left it, so "what is staged" and "what was confirmed" were always the same set, and a test could not tell them apart. For the second: every `finish` in the tests ran with the store free, and the one test of a failing install made a single line fail, which is a different path from the store failing as a whole. For the third: the test planted one scratch file with a correct name and checked that it was gone; it planted nothing that should have stayed. A break check removes a check that exists. None of these was a check that existed.

One change of behaviour beyond the three: a run stages at most 256 lines (`too-many`), so that what is staged always fits one `finish` request.

A folder left by the first agent commit in `committing` holds the one-word file. This build refuses it as an unreadable record. That commit was never released; outside its own tests it ran only on Codex's disposable test machine.

Repaired after Codex's review of maintenance (Yip call 0012, turns 39 and 41). Codex ran the real executable on Ubuntu in CI, with disposable folders on loopback, and found two defects. It also answered three questions of mine, two of which changed the code.

1. **A relay that a service runs lost its service.** A systemd unit of the same login, with `Restart=on-failure`, owned the relay's process. After maintenance and abort the line worked, in a process the agent had started, and the unit reported no main process. The team would have lost its service manager without being told. Codex accepted a refusal before the pause for this release. The repair is step 1 of maintenance in 4.3: the relay must report that this build's launcher started it, and on Linux its control group must not be a service's. My first version let a relay through when the agent lay in the very same group; Codex had that removed (see the recheck below). The refusal gives no recipe that would move the relay out of its unit. Codex asked for three things the first sketch of this did not have, and each is in: a service's unit need not be the last path component, a login scope can lie beneath a user's manager, and the launch report is a hint and not proof.
2. **A terminal that closed left the relay down.** Codex closed the agent's real terminal after the state said `relay_paused`. The agent died from SIGHUP, the relay stayed down, and the mark remained; `yip relay start` restored it. The command took only Ctrl-C and SIGTERM. It now also takes SIGHUP, unless it was ignored at the start as under `nohup`, and SIGQUIT, and it ignores SIGPIPE. The last two I found while reproducing the first: Ctrl-\\ printed a dump and ended the agent, and with its output going to a pipe whose reader was gone, the agent's next line of output ended it before it could start the relay.
3. **None of this had a test, and that is why it was not found here.** My tests ended the agent from inside, by cancelling it. The command's own list of signals was never run. The tests of section 8 that start the agent as a process of its own are new with this repair.
4. **No signal to a process number** (Codex's answer to my first question). The first version looked at the process twice and then sent it SIGTERM. Between the second look and the signal the number could have been given to another program. Now the relay is asked on its own socket, with the instance it reported, and only on a connection whose other end the system names as that process. Codex built the relay's side (`f127d82`): the status reports the process, the launch and an instance, and `POST /admin/v1/stop` is accepted only for the instance that is running and only by a relay that was launched detached.
5. **A confirmed line can be sent again** (Codex's answer to my third question). In `committing` the line operation takes a confirmed line's own descriptor and nothing else (4.3). Before, a confirmed line whose staged file was lost could be neither completed nor abandoned through the agent.
6. **Kept as built** (Codex's answer to my second question): after an interrupted maintenance the relay comes back with what is installed, the record of the run stays, and the board checks every line of a run before it calls the run complete.
7. **A relay that something starts again** is now said in those words when the agent can see it: the process it stopped is gone and a relay answers from the folder. Before, the agent waited 30 s and reported that the relay did not stop. This does not prove that no supervisor exists; a supervisor that waits before it starts the relay again is not seen.
8. **A listener on the folder's socket that does not answer as a relay** now refuses the command, with or without `--maintenance`. Before, the folder was treated as free and the agent failed later, at the store.

Repaired after Codex's recheck of that repair (Yip call 0012, turn 43 and note 28). Codex ran the built executable on Ubuntu x86-64 and arm64 again, from a scope of its own, and closed the two defects above. It held the merge for two more things.

1. **A relay that had stopped was left without its mark** (found by Codex). A stand-in took the request to stop, answered HTTP 200 with half a receipt, and then shut down as asked. The agent read the bad receipt as a no, said "the relay was not paused, and nothing was changed", and removed `agent/paused`. The socket was down and nothing in the folder said that a relay was owed a start. My code treated every 200 that was not the relay's own receipt, and every status other than 200, as a refusal. Now only a 409 is a refusal, and every other answer decides nothing (step 3 in 4.3): the process and the socket are watched, a relay that stops has stopped, and one that stays keeps its mark with an error that says the outcome is not known.
2. **A test of mine had pinned that defect.** The same day I had added a test that required six wrong 200 answers to be "a no at once". It passed, and it was wrong: I had asked what the agent should conclude from the answer, and not what the relay might have done before it answered. That test now requires the opposite, and a new one runs Codex's case through the whole agent, with stand-ins that answer badly and then stop, and that answer badly and stay.
3. **The exception for an agent in the same control group is gone** (Codex's decision). I had let a relay in a service's group through when the agent lay in the very same group, so that the tests would run on a CI runner, whose processes all lie in the runner's service. Codex's reason against it: membership of a group does not say which process the service watches, so a relay the agent starts there is not the service's relay. The agent no longer reads its own record. The tests no longer depend on where they run: they read no control-group record unless a test plants one, and two tests on CI read the system's own.
4. **Two messages.** The refusal for a service is one sentence that names the unit. The refusal for a relay of an older build no longer says to stop it where it was started and start it again; it says to upgrade through the current launcher.
5. **"Started again" is said only of a relay.** The mark was removed whenever the stopped process was gone and anything at all answered on the folder's socket. Now what answers must name itself as the process that listens. I found this while making the change above; nothing had shown it.

Release archives include the upstream LICENSE and PATENTS files shared by the pinned `golang.org/x/crypto` and `golang.org/x/sys` modules in `third_party/golang/`. The copies in the macOS ARM64 archive were checked against both modules.

**Dependency review and remaining work**

- **The dependency.** `go.mod` requires `golang.org/x/crypto v0.59.0` and, indirectly, `golang.org/x/sys v0.50.0`; `go.sum` holds their four checksums. It is the only outside module the main module depends on. Until the toolchain upgrade below it was held at v0.55.0, the newest release that built with Go 1.25. Only `argon2` is imported, which brings `blake2b` and, on amd64, `golang.org/x/sys/cpu`. Between the two versions those packages gained an implementation for loong64, and `x/sys/cpu` more feature flags and ports; the amd64 and the generic code of `argon2` and `blake2b` did not change. BSD-3-Clause, no vendor tree. The public vulnerability database lists no advisory against v0.59.0. It lists three against v0.55.0, all in packages not imported here (`openpgp`, and two in `ssh`). Codex checked the four checksums against the checksum database, the source changes in the imported packages and the bundled licence and patent files against both modules, and agreed to the move (Yip call 0012, turn 47).
- **The Go toolchain.** Both modules declare `go 1.27.4`. The operator decided on 2026-12-02 to upgrade to the latest release, and 1.27.4 was the newest on Go's download page that day. Before, the repository declared Go 1.25, which upstream no longer supports.
  - **What the line does.** CI installs exactly the version in the `go` line. With `go 1.25.0` it had been building with the first release of that line. A later patch release reaches CI only when the line is changed again; nothing does that by itself.
  - **Building with an older Go.** A Go older than 1.27.4 builds the tree only if it may fetch the newer toolchain by itself. That is Go's own default (`GOTOOLCHAIN=auto`). Where it is set to `local`, the build stops with a message that names the version it needs. `scripts/release.py` and the `Makefile` use whatever `go` they find.
  - **Why it matters.** Go's vulnerability checker (`govulncheck` v1.10.0) reports 32 known vulnerabilities in the standard library code of a `yip` built with Go 1.25.3, most of them in `net/http`, `crypto/tls` and `crypto/x509`. For a `yip` built with 1.27.4 it reports none.
  - **What changes for a person.** Binaries built with Go 1.27 need macOS 13 or later. Nothing else that a person would notice.
  - **What changes in the code's behaviour.** Section 8 has the comparison. In short: JSON is written with the same bytes as before, except for text that is not valid UTF-8, and is read with the same result.
- **Latency on small hardware.** The Argon2id profile took 72 to 75 ms on an Apple M2. It has not been measured on the smallest machine a desk may be.
- **Windows.** The vault refuses to open there until it has a lock that is exclusive on that system.

## 8. Tests, all with stand-ins

**Written, for the vault and the shared framing** (`ldrvault/*_test.go`, `internal/sealfile/sealfile_test.go`; run with `go test -race ./ldrvault ./internal/sealfile`):

- **Vault file.** Round trip with the real Argon2id profile; wrong password; wrong role; wrong vault ID; every byte of the file altered in turn; truncation; oversize and foreign files; header rules (generation zero, unknown role, wrong lengths) under a good seal; a profile not on the list refused without work; two derivations at once; a body that breaks the vault's own rules under a good seal (an operator or host-control key in a workstation vault, an epoch key without its credential); a change that would exceed the size limit.
- **Vault saving.** Many saves in a row, checking the vault and backup generations after each; a save interrupted at each of its four steps, then reopened; creation over an existing file, with hard links and without; creation interrupted; creation beside an earlier vault's backup; a second opener; the backup never used unasked; the backup and the vault never one file; a damaged vault not replacing the backup; after a password change no managed file opens with the old password, also when the change was interrupted and completed at the next unlock; file modes; nothing created for a path that holds no vault.
- **Restore and undo.** Six starting points: a healthy newer generation, a damaged file, an empty file, a file over the size limit, no file, and a generation under a newer password. For each, the restore is broken at every one of its file operations in turn, reads included, once by a reported failure and once by stopping dead, so that no tidying runs. After each break: the backup is byte for byte what it was, the vault's name holds a whole file, a file worth keeping is at one of its two names, and the same call made again restores the generation that was asked for and keeps what an undisturbed restore keeps. A break at a read must be reported as `ErrUnreadable` and must have changed nothing. The exact case from Codex's first review, as its own test. What each starting point reports and whether it needs the option. A second restore finding its work done. The order of a restore's renames and folder syncs. Undo: there and back, with wrong role, vault ID and password; broken at every file operation both ways; refused after a save, after a save that could not remove the kept file, and after a password change; across a password change and back. Restore with a wrong role, a wrong vault ID and a missing backup.
- **Files that cannot be read.** With real permissions taken away, not a stand-in: the two cases from Codex's second review, each with the retry after the permissions are back (the restore then keeps generation 3; the unlock then leaves the replaced file, and the undo brings generation 3 back). The same for an unlock beside an unreadable replaced file and with an unreadable vault, a restore with an unreadable backup, an undo with each of its three files unreadable in turn, and a save over a vault it cannot read. After each refusal every file beside the vault is byte for byte what it was. These tests skip themselves when run as root or on a system where a mode of 000 does not stop the owner. A creation beside a neighbour that cannot be examined, by a stand-in.
- **Unlock broken at every file operation,** reads included, both ways, from four starting points: after a restore; after a restore with the backup damaged since; with a replaced file the vault has moved on from; and with a backup that does not open plus scratch files. The vault never changes, a replaced file that can still be put back is never removed, an unlock that could not read a file has changed nothing, and a clean unlock afterwards leaves what an undisturbed one leaves.
- **The replaced file and its note.** Restoring again after the vault was lost, and after it was damaged, keeps the undo. A backup damaged after the restore: the undo is refused until an unlock has repaired the backup, then works. A backup exchanged for another generation: refused. A vault exchanged for the kept file. Seven things at the replaced file's name that are not a replaced file, among them a vault file with no note, notes of the wrong length and a file over the size limit: never used, never offered, removed at unlock. A note for another vault file: not used, not offered by a later restore, removed at unlock. A session stops offering the undo once it has saved or changed the password, also when the file could not be removed. A backup over the size limit replaced at unlock. A save after the vault's file went missing.
- **A random walk** over saves, password changes, restores, undos and unlocks, each perhaps interrupted at a random file operation, reads included: 40 seeded sequences of 40 steps in the normal run. After every step the vault, the backup and the replaced file are whole files that open with the password of their own setting; a restore never changes the backup; an undo puts back what the last restore replaced or nothing; as long as the vault has not changed since a restore, the file that restore replaced is still there; after a clean unlock a replaced file is there exactly when an undo is owed; a completed password change leaves no managed file under the old setting. The test fails if the sequences did not reach the cases it is there for, for example a restore across a password change, an undo interrupted after it put the vault back, or a restore, an undo and an unlock that could not read a file.
- **Names and leftovers.** Eleven files and a folder with names close to a scratch file's survive unlock, a password change, saves, a restore and an undo, while the two real scratch names are removed. Eleven vault names that are managed names, in either case, refused by all four entry points without creating anything; five names that only look similar accepted, each vault keeping to its own files.
- **Tidying.** A damaged backup replaced at unlock; a good one left alone; a backup under the old password whose header was rewritten to claim the vault's salt replaced all the same. (Unlock broken at every operation is listed above.)
- **Operator keys.** A grant past its count, with a purpose off its list, with a record type off its list, for another line, with another principal (operator, root, credential), with an origin that is not the operator's, with fields `Require` rejects (eleven refused intent bodies in all), with eighteen signing messages that are malformed or not granted, and the intent purpose through `SignRaw`; the scope copied; eight callers racing for the last signatures, fifty rounds; `Close`; a removed key; keys across lock and unlock, Ed25519 and P-256, generated and imported.
- **Host-control keys.** A real TLS 1.3 mutual handshake over an in-memory connection, each end pinning the other's key; a server pinning another key; a TLS 1.2 handshake refused; the key refused as a server; sixteen malformed messages and seven kinds of signing options refused; after removal; after lock.
- **Credentials and epoch keys.** Every member purpose signed and verified, others refused; a member's intent through the existing `ldrcrypto.SignIntent`; the whole join ceremony against the existing library, across a lock and an unlock; two credentials on one line, each blind to the other's epoch keys; an outside reader with library keys opening what the vault sealed and the reverse; ten context mismatches, none reported as a bad wrap; seven kinds of bad wrap; a failed transaction storing nothing; the same key accepted three times; a second, different key for a stored epoch; the same epoch number under another generation; locking that begins inside a transaction reported as `ErrLocked`; nineteen refusals of `WrapFreshEpoch`; `OpenSealedToMe` refusing every label but the blue card's, including a real epoch wrap with its real context.
- **References.** A copied `Grant` drawing on the same count, also from eight goroutines at once, closed through the copy, and ended by `Lock`; a copied `Tx` ending with its transaction; a copied `Session` locking with the original and releasing the lock file once; the zero value of each refusing every method.
- **Sessions.** All twelve `Tx` methods after the callback; a `Tx` of another session; one `Tx` from eight goroutines; a failing callback leaving no trace; a callback that panics (the panic reaches the caller unchanged, the transaction is dead, its three secret buffers are overwritten, nothing changed on disk, and the session still saves and locks); a `Require` that panics; an intent whose bytes the caller rewrites while the grant is deciding, signed as checked; state copied in and out; state names that could reach a key; twenty operations on every kind of handle after `Lock`, and ten secret buffers checked to be overwritten; `Lock` with a save in flight and with a signature being checked, checking that admission closes at once, that the lock file stays held and that nothing says "locked" early; signing from eight goroutines while a lock begins, under the race detector; a session after an uncertain save.
- **Recovery files.** Export and read back, Ed25519 and P-256; every root purpose signed, others refused; a file with the other file's phrase; all 775 single-symbol mistypings of a phrase; every byte of a file altered; truncation; a recovery file as a vault and a vault as a recovery file; export over an existing path, either one; one path for both files; an export that stops after the first file; a header rewritten to another line or label; a key derived for another line under an honest header.
- **Signing call sites.** `TestSigningCallSitesAreClassified`, described in 2.4.
- **Strings and framing.** Fixed vectors computed independently for encoding and decoding, every tolerated mistyping, the check symbol, limits before allocation.

**Break checks on the vault.** I removed or weakened one check at a time in a throwaway copy and ran the two packages' tests. After the second repair: 219 changes, across every file, 218 of which made a test fail. 36 of them are new and aimed at the second repair, among them counting a file that could not be read as absent, or as not a vault, in each place that looks at one; taking any note on a replaced file as good; putting back the old rule that a restore removes an older replaced file; and undoing without looking at the backup. Two of the 219 were not noticed at first, and each got a test: the change that lets an undo, asked for where nothing was ever replaced, leave a lock file behind, and the change that lets an undo go ahead beside a missing backup. The one change no test notices is removing the refusal of a second credential with the same ID, which cannot be reached, because a credential's ID is derived from two freshly generated keys.

The same method gave 132 of 134 before Codex's first review, which found five defects, and 181 of 182 before its second, which found two. None of those checks pointed at any of the seven. Break checks show that the tests notice a missing check, not that the checks are the right ones.

Four of the repair's changes have no test that could notice their removal, and so no break check: the private copy of the caller's bytes in the digest signers, in `AcceptEpochKey` and in `WrapFreshEpoch`, and the constant label in `OpenSealedToMe`. Each closes a gap that only a second goroutine changing the bytes at the right moment could use, and a test of that would be a race by design. `SignIntentBody` has a callback between check and signature, so its copy is tested.

**Not yet covered.** Power loss is simulated by failing one file operation at a time or stopping at it, not by cutting power to a disk; what a file system does with renames it has not yet written down is not simulated. I have run every test by hand on macOS only. The repository's CI runs `go test -race ./...` on Ubuntu x86-64 and arm64 for every push: the first repair (`2d922e2`) passed there, and so did the commit that holds the second repair and the cards (`3c811d6`). The tests with real permissions depend on a mode of 000 stopping the file's owner and skip themselves as root. A failing disk is represented by a permission error and by an injected error, never by a real I/O error. The Argon2id profile has been timed on one machine. Nothing here runs on Windows or on a file system without `flock`.

**Written, for the cards** (`ldrcard/*_test.go`; run with `go test -race ./ldrcard`):

- **Red card.** Round trip. The string of another card, a wrong string, and a mistyped one, which is reported before the file is looked at. Every byte of the file changed in turn. Eleven contents `SealRed` refuses, each for its own reason, among them a ticket with another deadline than the card's. Twelve cards built by hand that open and are refused all the same: header, body and ticket disagreeing on the card ID or the deadline, an unknown schema, a key too many or missing in the body and in the grant.
- **Blue card.** Round trip. A desk without the credential, another machine's key, a lookup that returns nothing, and an opener's own error passed on unchanged. Every byte of the file changed in turn, the `enc` value included, and a card cut off after `enc`. An issuer that is not an operator of the source line, an operator of another line, no view of the source line, a card built by hand. Five signatures that do not verify: by someone other than the named operator, for another purpose, over the body alone, and with another card ID or source line in the header. Eighteen cards built by hand that open and are refused, among them a ticket for another line than the card names and an encryption key in the place of a signing key. Fifteen fields changed after opening, each failing `VerifyIssuer`. Eighteen inputs `SealBlue` refuses, among them the signing key of one machine with the encryption key of another. A signer that signs with another key than it names, and one that refuses. The caller's slices changed during a call, without effect.
- **Either colour.** A card of one colour does not open as the other. `PeekHeader` on eight malformed headers, among them one of each colour with a key too many, and on a file that is only a header.
- **Evidence.** Accepted for its own request and card. Refused for another request, another card, another source line, another target line, another source machine, keys that are not the credential's, and with either key alone exchanged. Each field of the evidence altered. Evidence signed by another machine, and a signature made for another purpose. Incomplete inputs to signing and to verifying.
- **Request container.** Round trip, and a plain request returned as it is. A container of exactly 16 128 bytes accepted and one byte more refused, when building and when reading; the same two sizes given to the existing `PairMaterial.Seal`, so the two limits cannot drift apart unnoticed. Twenty-six inputs `DecodeRequest` refuses, among them a newer schema, an unknown kind, the kind of a plain request, a key too many, a byte after the container. Every bit of the container's first byte and every byte of it changed in turn: never read as a plain request and never as the container it was.
- **The kind table,** every row of 3.3.
- **With real vaults.** The operator's key in an admin vault and the machine's credential in a workstation vault. A grant for one signature issues one card and no second; a grant for another purpose issues none; a member's key issues none; an operator key cannot be approved for evidence. The desk opens the card through `OpenSealedToMe`; another desk's vault answers with its own "not found"; a locked vault is reported as locked and not as a bad card.
- **With a real join request.** A join request for the target line signed by a fresh vault credential, saved as `ldrclient.SaveJoinRequest` writes it: read as a plain request, taken by a red slot and refused by a blue one. The same bytes with evidence, through the slot's real pairing envelope and back, loaded with `ldrclient.LoadJoinRequest` on the other side: both desks compute the same digest and the evidence verifies. The same evidence beside another request of the same desk is refused, and so is evidence signed by the new credential in place of the source one.

**Break checks on the cards.** The same method: 80 changes, 76 of which made a test fail. Three were not noticed at first, and each got a test: accepting a deadline out of range in `SealRed` (the test took either of two errors and now names the one it expects), reading a grant with a key too many, and reading a header with a key too many. The four that no test notices are checks doubled by another check, so removing one changes no result: the length limit on a ticket (the ticket parser has the same limit); the schema name in a blue card's body and in a request container (the comparison with this package's own encoding refuses those as well, with the same error); and the length limit on an evidence signature (a signature of any other length does not verify). They stay, because each refuses earlier and in plainer words than the check behind it. The integration review also exercised a P-256 operator and a P-256 workstation credential through card opening, issuer verification, the request container and evidence verification. It aligned red-card opening with the issuer’s reserved-zero ID rule and moved size checks ahead of copies on the card and request input paths.

**Not covered for the cards.** The package is not yet called by a board, so nothing here shows that a board calls it in the right order; that is for the integration tests with Codex's side. The checks that need a line or a relay (this desk's own standing on the source line, the comparison with the invitation in the slot, the relay's deadline) are the caller's and are not in this package. Like the vault's, I ran the tests by hand on macOS only, and CI ran them on Ubuntu x86-64 and arm64 as well (`3c811d6`).

**Written, for the agent** (`relay_agent*_test.go` in package main; run with `go test -race -run TestRIA .`). Everything runs in temporary folders on loopback, with an admin vault made for the test whose host-control key signs the handshakes. The relay in these tests is a real relay process: the test binary started as `yip relay serve` through a test hook.

- **What a person pastes.** The owner's key and the agent's line: whole, cut short, too long, shortened with an ellipsis, with another prefix or scheme, without a scheme, without a port, with a port that is text, with a path, with a user part.
- **The identity file.** Made once, mode 0600; a later start with another owner refused and the file unchanged; the same owner again gives the same fingerprint; a file others can read, an empty one, another version, bad keys and a file with a byte after it are not used; a first start stopped before the file had its name leaves nothing a different owner would have to respect, and its scratch file is removed. Start-up removes two scratch files of the agent's own form and leaves eight names that only begin the same way: text after the prefix, nothing after it, fifteen, seventeen and eighteen digits, capitals, a letter that is not hex, a suffix, and a folder with a scratch file's name.
- **Who gets in.** The owner's key, and after it: another key, no key, the owner's key without the protocol name, with another protocol name, over TLS 1.2, and plain HTTP, none of which gets an answer. A client that keeps sessions is given a full handshake three times in a row. The board refuses an agent with another fingerprint. The same with the key in a real admin vault: another administrator's vault, a wrong fingerprint, nobody listening, and a locked vault, which is reported as locked.
- **The list of operations.** Nineteen paths outside the table with two methods each, every wrong method on every operation, `HEAD` on each, and `OPTIONS *`: all refused, nothing in the folder changed, the agent still running.
- **Stages.** Each operation in each stage it does not belong to, refused with `stage`, with the folder unchanged. While one changing operation runs, the other four are answered `busy`, do nothing, and the state can still be read.
- **Identity operation.** Eleven malformed or unusable requests, leaving nothing. The pin equals SHA-256 of the public key info of the certificate on disk; the key file is mode 0600; the record equals the answer; the store is untouched. The same address again, also after a restart; another address; a tunnel identity.
- **Line operation.** Six bodies that are not a signed line, among them one with a single bit changed; a line signed for another pin and for another address; the staged file is the bytes that were sent; the same bytes again; another descriptor for the same line; two lines; a restart; an installed line sent again, and another descriptor for it. A staged file put there by hand for another relay, one that names another line, and one that no longer verifies each stop the state (`internal`) and refuse `finish` (`bad-staged`) before the run is recorded, and abort still discards them. With 256 files staged, one more line is refused (`too-many`), a line that is already staged is still answered, and a line is accepted again once there is room.
- **Bounds.** A body at its bound is read and one byte over is refused, for both bounds, and a body sent in pieces; a head of 64 KiB. A connection that sends nothing, half a request line, half a body, or announces a body that never comes is closed, each case with the other time limits set so high that only the one under test can act. An idle connection. Four silent connections hold the agent; a fifth is closed at once, the owner does not get in, the four are closed when their handshake time is over, and the owner then gets in twelve times in a row; four connections of the owner's count as well.
- **The folder.** A second agent and `yip relay start` beside a running agent; a missing folder made private; a folder others can read; a folder with something else in it; another workflow's folder; a file. What the first line says for a folder in the home folder, outside it, and behind a link that leads out of it. The command line: missing and extra arguments, `--replace-owner` beside other options, with a shortened key and in a folder without an agent, a shortened owner, five unusable addresses, and the default folder under a stand-in home.
- **Ending without a hand-over.** The idle exit while the owner keeps asking (it does not come), while someone without the key keeps connecting (it comes), before `committing` (staged lines discarded, identity kept) and in `committing` (everything kept, the command to run printed). A stop. Abort with lines staged, with nothing staged and in a fresh folder. A folder with staged lines and no relay identity.
- **Hand-over.** Identity, two lines, `finish`, and the relay answering on the port the agent had, with its own key, reporting both lines; the record; nothing left staged; one relay process, in a process group of its own; the agent gone from the port; a wait for a relay with another key at that address does not succeed; a relay that misses a line does not count as reporting its lines. A relay asked for a line under another descriptor than it serves does not count either. Then on the host: an agent refused beside the running relay, `yip relay start` with nothing to do, the relay stopped as by a reboot and started again, twice, and an agent in the installed folder. Then a second run in that folder: an installed line named again with its descriptor is accepted, with another descriptor refused, and the record of the second run lists what it confirmed apart from everything the relay holds.
- **`finish` in trouble.** Its answer never read; the board giving up while a line is being installed (its call says "unknown", the wait says "not up", the agent goes on and hands over); a line that fails twice and then installs; an agent stopped while installing, completed once by `yip relay start` and once by the next agent on the same port; `yip relay start` while a line still fails; a relay that exits at once, one that never reports and is left running, and no relay command at all; another descriptor staged by hand over an installed line, which changes nothing; and a run recorded for another descriptor than the one a line is installed with, which fails for that line and leaves the installed line as it is.
- **Confirming a run.** Sixteen requests that are not a list of lines (no body, no line, another key, bytes after the value, a line twice, digests and line IDs that are cut short, half a byte too long, in capitals, not hex, a line ID of 15 and of 65 bytes), each refused with nothing changed. As many lines as a run holds, with the longest line ID, fit the request's bound; one line more is refused; a body at the bound and one byte over. Three lists that are not what the folder holds (a staged line left out, a line that is not there, another descriptor for a staged line), each refused with the line and the reason named and nothing recorded. The right list in the wrong order: accepted, and the record on disk is the relay identity and the lines, sorted, mode 0600. In `committing`, three other lists refused and the same list accepted, with the record byte for byte as it was.
- **Going on after a stop** (Codex's first finding). An agent accepts `finish` for two lines, installs the first and stops. Then the second line's staged file is, in turn: gone, another descriptor for the same line, the descriptor of another line, a descriptor for another relay, not a descriptor, over a line's size bound. In each case `yip relay start` names the line and the reason, starts nothing and keeps the run; the store still holds one line; the next agent's state still answers and lists what was confirmed; its `finish` reports the line as not installed, twice, and the agent stays; with the confirmed descriptor back, the same `finish` completes. A staged file nobody confirmed is not installed by going on. An install step that reports success and installs nothing does not complete the run.
- **A `finish` that was accepted and not carried out** (Codex's second finding). The relay's store is held by another program: the board's call returns `errRIAIncomplete`, twice, and neither a refusal nor "unknown"; the state says `committing` with the confirmed lines; abort is refused; nothing is started; once the store is free the same `finish` completes. Writing the record fails in three ways: nothing was written (the answer is not "incomplete", the stage is still `staged`, and `finish` then works), it was written and could not be made durable (`incomplete`, `committing`, and the next `finish` goes on without writing it again), and something unreadable was left (`incomplete` every time, nothing installed, nothing removed).
- **The record of a run.** Ten things that are not one, among them the word the first agent commit wrote, another version, another key, bytes after it, no line, a line twice, no relay identity; a record over its bound; and a record for another relay identity than the folder's. With each, an agent does not start, `yip relay start` refuses, and nothing is changed or started. The record padded to exactly its bound is read.
- **Clearing a run** (the order Codex asked for). When the staged folder is synced, no staged file is left and the record is still there; when the agent's folder is synced, the record is gone. A staged folder that cannot be synced leaves the record in place.
- **A confirmed run beside a running relay,** against a stand-in on the folder's admin socket: a relay that serves no line, one of two, a line under another descriptor, a line without a digest, and only other lines, each of which changes nothing and names the line; then every confirmed line and one of an earlier run, with one line quarantined: the run is recorded as finished with what was confirmed and what the relay holds, the quarantine is said in a note of its own, and nothing is started. The same against the real relay process: a record naming a line the relay lacks, one naming another descriptor, and the right one.
- **Where the relay listens:** what `--relay-listen` said, also for a later `yip relay start`; another value refused; without one, the port of the relay's address.
- **The console.** Eleven answers; only `yes` is taken, with or without blanks and a line end around it.
- **Maintenance: asking first.** Beside a real relay process with two lines. Without `--maintenance` the agent refuses and names the option. With it and no console, with the answer no, and with Ctrl-C at the question (followed by a late yes), nothing is paused. What the person is shown: the address, the process, both lines, and the command the relay will be started with, also when the folder has another listen address on record. Four commands the agent would refuse are refused before the question: another administrator, another `--relay-listen` than the folder's, a record of a run that cannot be read, an address the line cannot carry. The command itself, with the answer read from a stand-in for the terminal. After each of these the relay is the same process, serves the same lines, and the agent's folder holds the same files.
- **Maintenance: the whole run.** The relay is paused, its process is gone, the mark is there, and the agent listens on the port the relay had. The state says `identity`, paused, not running, with the installed line. The identity operation returns the relay's identity as it was. A line is staged and confirmed; the relay comes back as another process with both lines; the record of the run lists what was confirmed apart from what the relay holds; the mark and the staged file are gone; the relay's TLS key is unchanged; two relay processes were started in all.
- **Maintenance: ways out.** Abort, the idle exit, a signal, a listen address that cannot be written down, and a port that is taken each bring the relay back as another process with the line it had, and say so. The idle case has a person who takes longer to answer than the agent may be idle. After a signal the staged line is still there, the next maintenance starts in `staged` and completes it. A relay folder that never had an agent: answered no, no agent folder is made; answered yes, the agent's folder is private and the agent serves the administrator who started it.
- **Maintenance: stopped while installing.** One of two new lines fails to install and the agent goes idle. The relay comes back with the old line and the one new line that is installed, and the agent does not say it has finished. The record and both staged files stay, and the last finished run on record is still the first. `yip relay start` beside that relay reports the run as not complete and names the line. The next maintenance starts in `committing` with the confirmed lines listed, refuses abort, and completes the run.
- **A paused relay that does not come back.** The relay command ends at once after an abort: the agent ends with an error that names the log and the command to run, the mark stays, and it does not say the relay runs. Then, in turn: an agent without `--maintenance` says the relay was paused, reports it in its state, and starts it when it is stopped; `yip relay start` starts it. A mark put beside a running relay is removed by `yip relay start`. At a hand-over the relay command is run once, not twice, and `yip relay start` completes the run and the start.
- **`yip relay start` with a paused relay and a run it cannot complete:** it names the line, starts the relay with what is installed, keeps the record and the staged files, and its error says the run is not complete. With the line repaired and the relay stopped, it completes the run.
- **A stopped relay with something else in its place.** The stand-in ends as asked, and what answers from the folder afterwards does not name itself as a relay of this build does. The agent does not say that a relay was started again, does not go on, and keeps the mark.
- **A relay that is not forced.** Stand-ins in processes of their own on the folder's admin socket, which answer as a relay of this build does. None of them handles a signal, so one that were sent a stop signal would end, and each test that finds its stand-in running shows that none was sent. One says yes to the request to stop and goes on serving: the agent gives up after its bound, the stand-in is alive and answering, and the mark is there. One stops answering and stays: the agent does not go on beside it. One ends once another stand-in answers in its place: the agent says that something starts the relay again, removes its mark, and does not go on. A socket that names the test process itself, and a relay folder without a record of the relay's address: nobody is asked and nothing is marked. With `--maintenance` and no relay, nobody is asked either.
- **A relay the agent could not start again the same way** is not paused, and nobody is asked. Stand-ins: one that answers as a build before the request to stop existed, one that reports it was not launched by this build, one that reports another process than the listener. The real relay, started by its own command as a service or a person would start it: refused, still serving, and a request to stop sent to it directly is answered 409. The refusal of an older build gives no way of stopping the relay. A listener on the socket that is no relay refuses the command with and without `--maintenance`, in three kinds: one that closes every connection, one that answers 200 with something that is no status, and one that answers 500 with a body that could be read as a status. Each condition also by itself, on the decision alone: a listener the system names as no process, as process 1, or as the agent itself; a relay that names no process; an instance that is missing, too short, too long, in capitals, or not hexadecimal; a relay that names another process than the listener; and a launch report that is missing or says anything but `detached`.
- **The request to stop.** A stand-in that answers the request with a no, and one that reports another instance every time it is asked: asked once, nothing paused, no mark, still serving. One that ends on the request without answering: the agent goes on, and brings the folder's real relay back when it is stopped. A request meant for one process is not sent when the system names another as the listener, which a listener that counts its requests shows; the same listener counts connections, and each call makes one, so the question to the system and the request share it. What an answer means, on the stop alone and against a listener that stays whatever it answers: seven answers of 200 that are not the relay's own receipt (not JSON, half a receipt, without `ok`, `ok` false, from another process, for another instance, without an instance) and four other statuses (500, 400, 404, 202) are neither a yes nor a no, are waited out, and end in an error that says the outcome is not known and what was answered; a 409 is a no at once; the relay's own yes from a process that stays is a relay that did not stop, with nothing in doubt.
- **An unclear answer, through the whole agent** (Codex's finding in its recheck). Stand-ins that answer the request with HTTP 200 and half a receipt, or with HTTP 500. When the stand-in then ends: the agent says what it got and that the relay has stopped, reports `relay_paused`, the mark is there, and the folder's relay comes back when the agent is stopped. When the stand-in stays: the agent does not go on, says neither that the relay was paused nor that it was not, says that the outcome is not known, asks once, and the mark is there. On the code before this repair the same test fails with the message Codex saw.
- **Who looks after a process,** from fourteen control-group records: a login session, a system service, a service with groups of its own beneath it, a user's own service, a scope beneath a user's manager, a scheduler's service, a slice with nothing nearer, a container with and without a group of its own, no record, hierarchies of controllers with none of a service manager, and two records with several hierarchies. What a record leads to is tested on every system, with records put in the place of the system's: for a service, for a group beneath a service, for a slice with nothing nearer and for a record that cannot be read, the agent refuses in the words of step 1, names the process, asks nobody, writes no mark, gives no recipe and leaves the relay answering; for a login session and for a container's own group it pauses the relay and brings the folder's relay back. In none of them does the agent read its own record, which the test fails on.
- **The real service case** (Linux, and only on a CI runner, because it makes a systemd unit with `sudo`): the folder's relay as the main process of a transient unit of the same login with `Restart=on-failure`, once as its own command and once reporting that this build's launcher started it. In both the agent refuses in the words of step 1, nobody is asked, no mark is written, and afterwards the unit's main process is still the process that answers from the folder. CI runs the tests without `-v`, where a test that skips looks like one that passes, so a separate run on both Ubuntu systems printed each test's result: this test ran and passed on both, with the relay in `/system.slice/yip-test-….service` and the test, as the agent, in the runner's own `/system.slice/hosted-compute-agent.service`.
- **The real scope case** (Linux, CI only, as above): the folder's relay started in a transient scope of the same login, as one started from a login session lies in a scope. With the system's own record read, the agent pauses it and brings the folder's relay back. The test run lies in the runner's service, which is not asked. A run with each test's result printed (run 46790796952, both Ubuntu systems) shows that this test and the service case ran and passed, with the relay in `/system.slice/yip-test-….scope` here and in `/system.slice/yip-test-….service` there.
- **The agent as a process of its own, ended from outside.** `yip relay agent … --maintenance` beside a real relay, with yes at its console, and then: Ctrl-C, SIGTERM, SIGHUP and Ctrl-\\, each of which ends it with status 0 and brings the relay back; its output closed and then SIGTERM, likewise; under `nohup`, where a hangup changes nothing and SIGTERM then ends it in order; and on a real terminal made with Python's `pty`, where it reads its yes from the terminal and the terminal is then closed. Before the repair the relay stayed down in four of these.
- **A confirmed line sent again.** Two lines confirmed, the first installed, the agent stopped, and the second line's staged file in turn gone, another descriptor for the same line, the descriptor of another line, not a descriptor, over the size bound. Through the next agent: a line the run did not confirm, another descriptor for a confirmed line and a line for another relay are refused and leave the file, the record and the state as they were; the confirmed descriptor is taken twice and the file is those bytes, mode 0600; the descriptor of the installed line is taken and changes nothing; `finish` completes the run. A write that fails is an unknown outcome, the file is then missing, and sending the line once more repairs it. A descriptor that is there already is not written again, which a write that is counted shows. Nothing is written for a confirmed line that is installed, also when its staged file is gone. With the whole staged folder gone, the folder is made anew, private, and the run completes. With a record that cannot be read the answer is `incomplete`.
- **What a started relay is given.** A command without an environment of its own gets the launcher's, and one with its own keeps it; both get the report that this launcher started the relay. The installed executable's command is of the first kind.
- **Only the relay that was shown.** While the person decides, the relay is stopped by the test; and, in a second test, another process takes its socket. In both the agent stops nothing, writes no mark, and says the process it showed is no longer the folder's relay; the other process is still alive.
- **The owner, compared again.** The identity file is exchanged for another administrator's while the person decides. The agent does not serve, and the relay it paused comes back.
- **Replacing the owner.** Refused beside a running agent, for the same owner, a shortened key, a missing folder, a folder without an agent, and during a confirmed run, each without asking. With no console and with the answer no, the identity file and the staged line are as they were. What it says. Confirmed through the command and a stand-in for the terminal: the identity file is another, mode 0600, for the new owner; the staged line is gone; the relay's identity record and TLS key are unchanged; the old administrator is refused at the command and at the port; the agent has another fingerprint; the new administrator gets in. Answered `y`, nothing happens.
- **The board's checks,** against a stand-in that holds an agent's key and answers what it is told: another protocol number; no protocol name; TLS 1.2; an identity answer with another address, another tunnel flag, an unusable pin; a line answer with another ID and with another digest; an unconfirmed abort. For `Finish`: four answers that are in order, among them one with a line of an earlier run and one with a line that failed because it is installed under another descriptor; twenty that are not (another relay pin, address or tunnel flag, no relay identity, a confirmed list that is short, long, different, empty or doubled, `done` with a line missing, under another descriptor or failed, a line listed twice, not `done` with nothing failed or everything installed, a failure for a line not asked for or reported twice, a line both installed and failed, a line that is neither), each of which is an unknown outcome and not a refusal; what the board sends; and six calls that send nothing. What counts as a refusal: each of the thirteen with its status; `incomplete`; and nine answers to a changing request that are unknown outcomes (an error without a code, `internal`, an unknown code, a refusal's code with another status, `incomplete` with a refusal's status, not JSON, over 1 MiB, an unconfirmed abort). For the state: a coded error is a refusal, and an unreadable answer is an error and not an unknown outcome. No answer; the caller giving up; the vault locking while it waits for an answer, and while a handshake is still under way.
- **The board's list of refusals against the agent's source.** Every answer the agent's code sends with a code is read from `relay_agent.go`: each refusal is in the board's list with the same status, `internal` and `incomplete` are not in it, and the list names nothing the agent does not send.

**Break checks on the agent.** The same method, with the agent's tests. Before Codex's review: 138 changes across the four files, 129 of which made a test fail. After the repair: 232 changes, 223 of which made a test fail. 96 of the 232 are new and aimed at the repair, and all 96 are noticed. Among them: confirming a staged line that was not named, a line that is not there, or another descriptor; installing from a staged descriptor that is not the confirmed one, or from a staged file nobody confirmed; not asking the store what it holds after installing; taking an unreadable record for no run; removing the record before the staged folder is synced; counting a relay that reports another digest, or none, as serving the run; answering a failure after acceptance as `internal`; taking any coded answer for a refusal; and each of the board's comparisons of an answer to `Finish`. The nine that no test notices are the same nine as before the repair.

For maintenance and the replacing of the owner: 57 new changes, aimed at the code that was added, and 56 of them make a test fail. Among them: taking any answer that begins with `y`, or Ctrl-C, for a yes; going on with nobody to ask; pausing without `--maintenance`; killing the relay instead of asking it; going on beside a relay that did not stop, or whose process is still there; not looking at the process again after the answer, or accepting another one; writing the mark after the stop, or not at all; leaving the mark beside a relay that was started; starting no relay on the way out, or a second one after a hand-over; comparing the owner only after the pause, or not again after it; and, for the owner, replacing it without the answer, during a confirmed run, beside an agent, or with the staged lines kept. The one that no test notices is counting a relay as stopped when its process is gone while its socket still answers, which is the case of a relay that something starts again by itself (see "Not covered for maintenance"). Four earlier changes were rewritten because the lines they change had moved, and one was dropped because a new one makes the same change. That makes 288 changes in the list. A full pass over all of them on the commit that added maintenance (`539f547`): 276 make a test fail, eleven do not, and one made the tests hang until their time limit. Nine of the eleven are the nine named below, and the tenth is the one just named. The eleventh was ignoring a failed write of `--relay-listen`: the new comparison before the pause refuses another address first, so the only thing left for that write to report was a disk that fails, which had no test. It has one now, in which the write fails after the pause and the relay comes back. The hang was a test of mine that called the owner's command beside a running agent without a bound, so a guard that waits instead of refusing stopped the tests instead of failing one; that call has a bound now. Both changes are noticed on the commit after `539f547`. **So: 288 changes, 278 of which make a test fail, and ten that no test notices.**

**For the repair after Codex's review of maintenance and after its recheck.** The list was rewritten for the changed code and now has 369 changes. 109 of them touch what this repair changed: the signals, how a relay is started, which relay may be paused, who looks after it, the look at the folder's socket, the request to stop and what is done with its answer, and a confirmed line sent again. A pass over those 109 on the commit Codex accepted (`7b0221a`): 105 made a test fail, three did not, and one of mine did not compile. The three:

- **A pasted line without `#`,** one of the nine doubled checks from before maintenance (below).
- **A status of the relay that cannot be read, taken as a status.** The test of a listener that is no relay only closed its connections, so nothing ever answered with a body. The listener now also answers 200 with something that is no status, and 500 with a body that could be read as one. The change that did not compile was the neighbouring check, of the status code; rewritten, it is noticed by the second of these.
- **The staged folder not made** when a confirmed line is sent again. The tests removed the line's file and never the folder. One now removes the folder.

With those tests added (`4ed15c0`), the changes for the look and for a line sent again were run once more, fourteen in all, and each makes a test fail. **So of the 109 changes that touch the repair, 108 make a test fail, and the one that does not is the doubled check known from before.**

The other 260 changes are in code this repair did not touch. A pass over them on `b1831ff`, which has the same code and tests as `4ed15c0`: 252 make a test fail and eight do not. The eight are eight of the nine from before maintenance that are named below; the ninth of those is the pasted line without `#`, counted among the 109. **So: 369 changes, 360 of which make a test fail, and nine that no test notices, the same nine as before maintenance.** The tenth of the earlier count, a relay counted as stopped while its socket still answers, makes a test fail now. The 360 are put together from three runs and not one: 105 of the 109 on `7b0221a`, the fourteen for the look and for a line sent again on `4ed15c0`, and the 260 on `b1831ff`. Between those commits only tests and this note changed.

An earlier pass over the repair, before Codex's recheck, was stopped after 55 changes when the recheck arrived. It had shown one more doubled check, the comparison of the process in the look after the yes: another process reports another instance, so the comparison of the instance refused it all the same. A test now puts a process on the socket that reports the instance of the relay that was shown, and with it that change makes a test fail.

Writing the changes for the repair showed conditions without a test of their own, and each got one: every condition that makes a relay one the agent may pause, taken alone; what a control-group record leads to, on every system; the environment a started relay gets; one connection per look; and a confirmed line whose descriptor is there already or whose line is installed. One of those new tests was itself wrong, as section 7 says: it required that a wrong answer to the request to stop be taken for a no.

Writing them showed four things in the new code without a test, and each got one before that count: that the owner is compared again after the pause (the identity file is exchanged while the person decides), that the agent waits for the relay's process and not only for its socket (a stand-in that stops answering and stays), that another process on the socket after the answer is not asked to stop, and that the command shown before the question carries the folder's own listen address. Three of my changes did not compile at first and were rewritten.

Writing the new changes showed three checks in the repair that were doubled by another check in the same place, and I removed the double instead of keeping an untestable line: a hex decoding error beside a comparison that already fails for the same input (twice), and reading the record of a run in two places at start. It also showed that the refusals of a wrong list were tested by their code only, so that two of the three reasons could be swapped unnoticed; the tests now name the line and the reason. Reading the repair once more, apart from the break checks, found one case the first version of it got wrong: a descriptor placed by hand in the staged folder for a line that is installed under another descriptor could be confirmed, and that run could then never complete. An installed line now counts as it is installed, and a test plants that file.

Before Codex's review, the first pass showed four holes in the tests themselves, and each was closed before that count. Two refusals on the command line were tested in a way that would have started a real agent and hung if the refusal ever failed; they now run under a bound and on loopback. The board's wait for the relay had no bound of its own in the tests. Nothing tested what "the relay reports its lines" requires. And nothing tested a vault that locks while a handshake is under way.

Of the nine changes from before maintenance that no test notices, eight are a check doubled by another, so removing one changes no result:

- a pasted line without `#` (the fingerprint's length check refuses it as well), and an identity file that could not be given its name (the read that follows fails);
- on the agent: the protocol name in the accept loop (the handshake's own verification refuses first), TLS 1.2 allowed by the configuration alone (two later checks refuse it), a resumed session in the shared check (no tickets are handed out), and a client certificate asked for instead of required (a connection without one is refused by the next check);
- on the board: the second look at the transport after the handshake (the first is inside the handshake), and TLS 1.2 with both of the board's own checks removed, because the vault's host-control key signs only a TLS 1.3 client handshake.

They stay, because each refuses earlier or in plainer words than the check behind it. The ninth is the time limit on writing a reply, which has no test.

As with the vault, this shows that the tests notice a missing check, not that the checks are the right ones. The vault's counts were as good before each of Codex's two reviews, and the agent's 129 of 138 stood when Codex found the three defects that section 7 lists: each was a check that did not exist, which this method cannot see.

**Not covered for the agent.** Everything is on loopback: no second machine, no firewall, no real network. The tunnel form is tested for the identity operation only; no hand-over to a relay behind a reverse proxy has run, and no wait through one. The relay is started through a test hook, so the default, which starts the installed executable, has not run. That the started relay is in a process group of its own is tested. Since the repair of maintenance the agent also runs as a process of its own in the tests, is sent real signals, and has a real terminal closed under it, and the relay it then starts is found running afterwards; the tests of a first run still stop the agent through its context. A killed agent is represented by a stopped one and by a line that fails to install, not by a process killed in the middle of a write. The order in which a run is cleared is tested by watching the calls that sync the two folders, not by cutting power between them. A disk that fails while the record of a run is written is a test hook that fails at that point, in four ways. A running relay that serves only part of a confirmed run, another descriptor, or no digest is a stand-in on the folder's admin socket; the real relay process is used for a missing line, another descriptor and the good case. The reply deadline has no test, because it needs a peer that sends a request and never reads. The line printed for a person running as root is not tested. No board calls this yet.

**Logout on a host with systemd can end the relay.** The relay is started in a session of its own, away from the terminal. On Linux with systemd it still lies in the control group of the login session it was started from. `systemd-logind` ends every process of that group at logout when its setting `KillUserProcesses` is yes; when it is no, they are left. I found this by reading, while writing the control-group check, and then tried it with the real executable on a CI runner: Ubuntu 24.04 with systemd 255, x86-64 and arm64 (throwaway branch `claude/probe-logout`, run 46789140687). The steps: a relay folder with one line, `yip relay start` in an SSH session on loopback, logout, then a look at the folder's socket.

- **As that system is set up,** with the setting at no: the relay answered after the logout, from `/user.slice/user-1001.slice/session-2.scope`.
- **With `KillUserProcesses=yes`** and the same steps: nothing answered after the logout.

systemd's own default has been yes since version 230, and distributions commonly ship no. I have checked this one system and no other. Nothing in the agent or in `yip relay start` reads the setting or warns about it, and no test in the repository logs out of a session. On a host where it is yes, the team's line goes down when the person who started the relay logs out, and stays down until `yip relay start` is run again. The setting can be read with `busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager KillUserProcesses`. A relay that a service runs would not depend on it; that is the decision named at the end of 4.3.

**On Linux.** I have no Linux machine and run every test on macOS. The repository's CI runs `go test -race ./...` on Ubuntu x86-64 and arm64 and on macOS for every push. The first agent commit (`54d6397`) passed there on both Ubuntu systems and on Intel macOS; its Apple-silicon job was cancelled before it ran a step. The repair (`7172def`) passed on all four. I did not look at those runs when I wrote, in earlier versions of this note and to Codex, that nothing of mine had run on Linux; that was wrong, and the tests had run there. The commit that added maintenance (`539f547`) passed on all four as well. Its test follow-up (`7feef45`) is marked failed: on Ubuntu x86-64 a PBX publication script, which no commit of mine touches, got `connection refused` from a helper it had just started, and the other three jobs were cancelled. The script started an edge proxy and did not wait for it. A run that makes the proxy start three seconds late fails at the same line with the same error, and a copy of the script that waits passes; without that delay the script did not fail in 190 runs on each Ubuntu system, so how often it happens by itself is not known. Codex changed the script to wait (`54dedfc`). Of the repair after Codex's review of maintenance, the hangup commit (`2972db3`) passed on both Ubuntu systems and on Intel macOS, and its Apple-silicon job was cancelled before it ran a step, which marks that run failed as well. The commit that completes the repair (`43e1db9`) passed on all four, and so did the repair after Codex's recheck (`4cc3624`, tested with the note's commit `7b0221a`) and the tests added after it (`4ed15c0`, tested with `b1831ff`). Codex also ran the repair's build by hand on Ubuntu x86-64 (turn 37): detached, in a disposable home, through the store being held and released and a staged descriptor removed and restored across a restart.

**Not covered for maintenance.**

- **Linux by hand.** On Linux everything above has run in CI only, on Ubuntu x86-64 and arm64. Codex ran maintenance there with the real executable (turn 39) and found the two defects that section 7 lists. Nobody has sat at a Linux terminal and done a maintenance run.
- **Service managers other than systemd.** The control-group check reads systemd's record. On a Linux host with another supervisor, and on macOS under launchd, only the relay's report of how it was launched decides. A supervisor that sets `YIP_RELAY_LAUNCH=detached` for a relay it runs itself would not be noticed on those systems.
- **Refused although nothing looks after it.** A relay started by a scheduled job lies in the scheduler's service, and one started from a shell that itself runs as a service, such as a terminal multiplexer kept as a user unit, lies in that service. The agent refuses both as a service's relay, wherever it is started from. The way out is the person's own: stop that relay and start it from a login session with `yip relay start`. The message does not say so.
- **A scope beneath a service that is no user manager.** The nearest unit decides, so a relay in a group named like a scope beneath some service counts as in a scope. systemd makes such groups only beneath a user's manager; a service that names its own groups that way would be read wrongly.
- **A suspended agent.** Ctrl-Z stops the agent where it is. A paused relay stays down for as long as the agent is suspended, and the idle limit can end the agent only once it is continued. Nothing tests this.
- **A supervisor that waits** before it starts the relay again is not seen: the agent sees the socket quiet, goes on, and meets the new relay later, at the store or at the port.
- **A relay that cannot answer.** One that is hung and does not take the request to stop is reported as not having stopped, after 30 s. The agent does nothing more, and nothing tests a real relay in that state.
- **A listener under another login** is refused on Linux; that refusal has no test on either system.
- **A relay whose process has ended and was not collected by its parent** counts as not gone.
- **Desks during the pause.** The pause has not been tried with desks connected, so "they reconnect by themselves" rests on the PBX's own reconnect loop and its tests.
- **Power.** Power loss between the mark and the stop, or between the start and the removal of the mark, is not simulated. The mark's removal is not synced, so after a power cut a mark can be back beside a relay that the next start brings up anyway.
- **What cannot be caught:** SIGKILL and a crash of the agent leave the relay down with the mark until the next agent or `yip relay start`. That is by design and has no test with a killed process.

**The Go upgrade** (section 7). Nothing in the agent, the vault or the cards changed for it. What was checked:

- **The whole suite under Go 1.27.4,** with the race detector: on macOS arm64 by hand, and in CI on all four systems. First on a throwaway branch with only the two `go` lines changed (`4580053`, run 46828134274), then with the two outside modules moved as well (`5d92342`, run 46830325865), then on the commits themselves (`9d87197`, `6db662f` and `7e93386`, run 46833957411). Every one of them passed on all four, and each job installed Go 1.27.4. In the last run the main package took 294 s and 350 s on the two Ubuntu systems, 421 s on Apple silicon and 440 s on Intel macOS.
- **Both release notes, read against the tree.** What they change and where it meets this code:
  - `encoding/json` runs on a new implementation (1.27); the comparison is below.
  - The `rand` argument of ECDSA and ECDH key generation and of ECDSA signing is ignored (1.26). Everything here passes `rand.Reader`, except one test that passes zeros to get a P-384 key; it gets a random key now and still passes.
  - `url.Parse` rejects a host with stray colons (1.26). No test changed its result.
  - TLS offers the hybrid post-quantum key exchanges by default (1.26). The settings that 1.27 removed (`tls10server`, `tlsrsakex`, `tls3des`) are set nowhere.
  - `compress/flate` writes different bytes (1.27). The trunk archive's digest covers file contents and not the zip.
  - Go 1.27 needs macOS 13 or later.
- **JSON, old against new.** One program, run under Go 1.25.3 and under 1.27.4 with the same random inputs:
  - *Writing text that is valid UTF-8:* the same bytes in all 160,000 comparisons (`Marshal`, an `Encoder` with and without HTML escaping, `MarshalIndent`).
  - *Writing text that is not valid UTF-8:* different bytes. Go 1.25 writes the six characters `\ufffd` for a bad byte, and Go 1.27 writes the replacement character itself. In all 74,642 comparisons that differed, that was the only difference.
  - *Reading:* 120,000 documents, half of them damaged at random. The same outcome in every case (accepted, an error, the end of input, an unexpected end), for the first `Decode` and for a second that checks for trailing data. 87,211 were accepted by both versions, with the same values.
  - *After a failed read,* the half-filled value differed for 1,872 of the 60,000 damaged documents. That matters only to code that uses a value after an error.
- **Where the JSON difference could matter:** where two builds each write the same text that never came out of a JSON reader, and compare digests or signatures of the result.
  - *The vault, the cards and the agent:* no such place. The cards do not sign JSON, and the vault signs TLS handshakes only.
  - *Codex's packages,* read by Codex for this (turn 47), as a reading of the code and not as a test of every path: what is signed on the wire is deterministic CBOR; JSON message bodies travel as bytes, and the receiver checks the bytes that were sent; PBX request fingerprints come from fields that were decoded. The reference model in `ldrcore` hashes JSON.
  - *The exception is the local Trunk review.* Its hash covers file names and local paths as they are on disk. Attachments get clean names, but a file put into the folders by hand with a name that is not valid UTF-8 would change the hash of a review that is outstanding across the upgrade. Such a review is rejected as stale and can be taken again. A finished archive is found by its stored digest. I did not try to make such a file.

**Not covered for the upgrade.**

- **A team with builds of both versions.** No test runs a Go 1.25 build against a Go 1.27 build. What speaks for it: every test that pins bytes passes under both.
- **A host that builds with its distribution's Go.** Not tried. If that Go is older than 1.27.4 and may not fetch a newer toolchain, the build stops.
- **macOS 12 and older.** Not tried; Go 1.27 does not support them.
- **Speed and size.** The password hash's latency and the size of the binaries were not measured again.
- **My first three checks for this were empty.** The JSON comparison first failed to compile under both versions and so found no difference; the first vulnerability query was malformed and found nothing for any version; and the first round-trip comparison decoded nothing successfully on either side. Each was caught by looking at what the check had run on, and the numbers above are from the corrected runs.

**CI's time limit.** `go test` stops a package after ten minutes unless told otherwise, and the main package had come close to that on one runner.

- **What happened.** The pull-request run of `7b0221a` on Codex's draft PR failed on Intel macOS: the main package timed out at 600 s, with the running test one second old (run 46794141953). The push run of the same commit took 418 s there and passed.
- **How long the main package takes** in full CI runs: 405 to 600 s on Intel macOS, 420 to 480 s on Apple silicon, 285 to 357 s on the two Ubuntu systems. Before the host agent it took about 140 to 170 s on Ubuntu; the agent's tests, which start real processes and wait for them, are about half of it now.
- **Why it varies on that runner.** The machine is up to twice as slow in some runs. The other packages slow down with it: `ldrclient` took 63 s in the 405 s run and 92 s in the 573 s run. The main package alone, three times with per-test timings (`claude/probe-timing`, run 46828962553): 422 s, 437 s and 626 s. In the slow run the 59 tests of a second or more took between 1.0 and 2.8 times as long as in the fastest (median 1.4), across everybody's tests, and no test waited out a bound.
- **What was done.** CI gives the root tests thirty minutes since `7e93386` (`go test -race -timeout 30m ./...`). The waits inside the tests and the race detector are as they were.
- **Not done:** the agent's tests are no faster. Running them side by side would need a look at what they share first.

**Planned:** a board that calls all of this.
