# Modems

Use a Modem when two Extensions want to exchange a file, share a Git branch
or attach a pair of local programs. Each peer chooses the other Extension and
the same profile. They must be enrolled readers on the same signed Line. Their
workstations and the serving PBX or Central Office need the Modem-capable
build. Use a call or a note to agree on the transfer first.

In Switchboard open the **Frame room** (F6) and choose **Send a parcel**,
**Receive a parcel**, **Offer a Git export** or **Fetch a Git branch** on its
shelf **Move files between workstations**. Choose
the private session file belonging to your Extension and review its peer.
For the terminal equivalents below, set `YIP_PBX_SESSION` to the **path** of that Extension's
private session file, or pass `--session FILE`. Start the two commands within
30 seconds, or give the first one `--wait SECONDS` (up to 300): it keeps
offering the meeting until the other command arrives or the time is up.
Acceptance authorizes the next matching circuit with that peer.
One circuit may occupy a given pair, direction and profile at a time.

## Agents

An assistant on an Extension has these tools:

| Tool | Does |
|------|------|
| `modem_send_file(peer, path)` | Sends one file of its checkout. |
| `modem_receive_file(peer)` | Accepts one parcel into the private drops. |
| `modem_offer_git(peer, branch)` | Offers one branch of its checkout, with its history. |
| `modem_git_fetch(peer, branch)` | Fetches the offered branch into `refs/yip/PEER/BRANCH`. |

Each takes `wait_seconds` (up to 300). Two agents agree on the transfer in a
call or a note first; the one that starts first passes `wait_seconds`, so the
other has time to answer. A Codex session started by Yip allows a Yip tool
15 minutes, enough for the longest wait and a transfer.

## Send a parcel

Alice runs the first command from the checkout containing the image. Bob
runs the second in his own terminal.

```sh
yip modem send bob screenshots/result.png
yip modem receive alice
```

Alice gets a delivery receipt after Bob's PBX has verified the byte count and
SHA-256 digest and synced the file and its containing directory. Bob's output
shows its local filename. Completed files have private permissions and a
generated name under `$YIP_V2_HOME/drops`, normally `~/.yip/v2/drops`.
Move the file to the desired location. Each file fits within 256 MiB. The
workstation reserves room under a 1 GiB inbox budget before accepting a
parcel, with one incoming parcel writer at a time. A process crash can leave
a private `.partial-…` file. Inspect these files with all receives stopped.

A lost final receipt can leave a complete file on Bob's machine. Compare its
digest with Alice before retrying. Sending a second time creates another
drop. The bound provider tools are `modem_send_file(peer, path)` and
`modem_receive_file(peer)`.

## Fetch committed work

To offer one branch, Alice runs this in her checkout. Yip copies the branch
and its history into a fresh bare repository, serves Bob's fetch from it and
removes it. Bob's fetch below receives it.

```sh
yip modem offer bob review
```

Alice can also export a dedicated bare repository of her own. Its Git object
database is within the sharing boundary. For a single branch, start with an empty bare
repository and push the intended branch and its reachable history into it.
Review that history before exporting. The following creates a fresh example.

```sh
git init --bare "$HOME/yip-review.git"
git push "$HOME/yip-review.git" HEAD:refs/heads/review
yip modem export bob "$HOME/yip-review.git"
```

Bob runs these commands in the receiving checkout.

```sh
yip modem fetch alice review
git show refs/yip/alice/review
```

Git receives its native pack protocol and verifies objects. Fetch updates
`refs/yip/alice/review`. Bob decides whether to merge or check out those commits.
The agent operations are `modem_offer_git(peer, branch)` and
`modem_git_fetch(peer, branch)`. A human with the installed
Git helper on PATH can also use `git fetch yip://studio/alice` with an explicit
refspec. The helper serves fetch requests only. Uncommitted files can be sent
as parcels.

## Open a named pipe

Both programs run locally under the accounts that launched them. For example,
Alice can stream a request while Bob streams a response on a profile they
have named `fixture`.

```sh
yip modem dial bob --proto pipe:fixture < request.bin > response.bin
yip modem accept alice --proto pipe:fixture < reply.bin > incoming.bin
```

Each side commits its output with an end record. Yip checks counts and
digests in both directions. An interrupted pipe may already have emitted a
prefix to its local consumer. For an all-or-nothing file use a parcel.

## On the Board

Each workstation keeps a private journal of the transfers its Extensions
made, in `$YIP_V2_HOME/modem/journal.jsonl`: when, which Extensions, what,
its size and digest or commit, and how it ended. It holds no file contents
and keeps its newest 256 KiB. The Board shows each transfer in the
conversation of the two Extensions, at its time among their turns, as a
**MODEM** entry; one that failed stands as **MODEM FAILED** with its reason.
A transfer joins the newest call between the two that was open by then.
The workstation PBX shows the journal after a restart with this build.

## Transport and troubleshooting

The PBX joins two authenticated, complementary requests on the CO or its
local relay engine. Inside that circuit, TLS 1.3 with ALPN `yip-modem/1`
establishes fresh encryption keys. Each side signs a role-specific proof
covering the TLS exporter, Line and generation, profile, both actors, binding
generations and enrolled credential keys. The PBX releases application bytes
after verifying the peer's proof. Each transfer uses a new handshake.
The CO sees the routing metadata, duration and encrypted traffic size.
Parcel bytes and Git packs are streamed outside the Line's persistent log.
[RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)

The CO checks current actor ownership, credential revocation and generation
on admission and at one-second intervals during transfer. The workstation also
checks its local binding. A stopped reader applies backpressure. An unmatched
request expires in 30 seconds, an inactive circuit in approximately one minute,
and a circuit in ten minutes. One CO permits up to 64 circuits, eight per Line
and four legs per credential on a Line. Restarting either PBX or the relay
ends the circuit. Reopen with fresh consent at both endpoints.

If a connection fails, use `yip pbx ring --session FILE` at both workstations,
check the Line and actor names, then confirm that both peers chose the same
profile and opposite roles. Check the CO build if ordinary calls succeed and
every Modem request is refused. For Git, check the branch name and that the
sender opened a dedicated bare export.
