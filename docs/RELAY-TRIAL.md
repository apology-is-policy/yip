# Two ways to run a team relay

For a first office trial with two colleagues, follow the [workplace runbook](WORKPLACE-TRIAL.md). It starts with the exact CI downloads, identifies whose terminal to use at each step, and finishes with two idle-wake calls and a relay restart.

To move an existing offline PBX Line and retain its signed history, follow the [Line publication and handover procedure](PBX-LOCAL.md#publish-this-offline-line-to-a-central-office).

Use the same Yip release on the relay and both workstations. A Raspberry Pi with a 64-bit OS takes the Linux arm64 archive. An Intel/AMD Manjaro or RHEL host takes Linux amd64, and an Apple silicon Mac takes Darwin arm64. Check `uname -m` on each machine.

## A. Pi relay, Mac and Manjaro workstations

If the Pi already serves a signed Line, keep its descriptor, data and TLS key. On both workstations, inspect the public descriptor using the digest you previously confirmed with the operator. A successful probe prints the Line ID and verifies the origin. For a Cloudflare WebSocket route, the descriptor includes the public tunnel path and the inner relay certificate pin.

```sh
yip ldr inspect --descriptor /path/to/line.desc.cbor --expect "$DIGEST" --probe
```

On each already-enrolled workstation, set `CLIENT` to **that workstation's** private client directory. Run `yip ldr sync --dir "$CLIENT"` and compare the Line ID with the probe. Check that the credential is activated and the current key epoch appears in `has_epoch_keys`. Each workstation has a distinct credential ID. Do this under the same OS account that runs the agent.

For a **new** Pi installation use the forms on the shelf **Host a Central Office** of the Switchboard's **Frame room** (F6) for host identity, signing, provisioning and initialization. The [administration manual](LDR-ADMINISTRATION.md#guided-setup-in-switchboard) shows which computer performs each step. To enroll another workstation, use **Pair through relay** on the shelf **Keys and authority** on the operator workstation, and **Pair through relay** on the shelf **Join a Central Office by hand** on the joining workstation. Transfer its single-use ticket privately, then compare the workstation code before approval. Use a separate invitation for each new workstation.

For a fresh workstation, choose **Connect enrolled workstation** on the Frame room's shelf **Join a Central Office by hand**. Choose a local name for the Trunk and the member directory verified above. In **Add Extension**, select this PBX Line, enter the enrolled actor name and choose the assistant and checkout. In an existing checkout-based project Line, **Bring this Line onto a Trunk** reviews the actor mapping and archives its former local history. The two workstations can use different local names. Both must use the same signed relay Line. The [client manual](LDR-CLIENT.md#bring-an-existing-local-line-onto-a-trunk) covers mapping, launch, and diagnostics.

## B. Standalone RHEL relay in your home directory

This procedure runs one foreground server under your login account. All application files live under your home directory. Choose persistent storage that supports file locks, Unix sockets, atomic rename and directory sync. Confirm that programs can execute from your home and that both clients can reach one permitted TCP port on the host. The example uses **8443** and direct TLS. Ask the site administrator which hostname, interface and port to use if inbound access is restricted. SSH access alone establishes reachability only for SSH.

### 1. Install under your account

Copy the Linux archive and its trusted checksum to a directory in your home. The commands below assume they are in `$HOME/yip-downloads`. Set `VERSION` to the version in the archive name. When the checksum list has several platforms, verify the entry for the archive present.

```sh
umask 077
BASE="$HOME/yip"
mkdir -p "$BASE/bin" "$BASE/packages" "$BASE/tmp" "$BASE/exchange"
export TMPDIR="$BASE/tmp"
cd "$HOME/yip-downloads"
read -r -p 'Yip archive version: ' VERSION
ARCHIVE="yip-$VERSION-linux-amd64.tar.gz"
awk -v f="$ARCHIVE" '$2 == f && length($1) == 64 {print}' SHA256SUMS |
  sha256sum --check --strict - &&
  tar -xzf "$ARCHIVE" -C "$BASE/packages" &&
  sh "$BASE/packages/yip-$VERSION-linux-amd64/scripts/install-binary.sh" \
    "$BASE/packages/yip-$VERSION-linux-amd64/yip" "$BASE/bin/yip"
"$BASE/bin/yip" version
"$BASE/bin/yip" switchboard --check
```

Confirm the printed version matches the archive. The installer keeps the matching Switchboard executable beside `yip`. You can run every command by its absolute path, independently of the shared server's PATH.

### 2. Create the host identity and provision the Line

On RHEL, substitute the DNS name your clients actually use. Keep the host workspace path short enough for its `relay/admin.sock` Unix socket.

```sh
Y="$HOME/yip/bin/yip"
HOST="$HOME/yip/host"
"$Y" ldr wizard host --workspace "$HOST" --url https://relay.example.org:8443
```

Transfer **only** `$HOST/share/host.yip` to your operator workstation over an authenticated channel. Verify the advertised hostname and port. On that workstation, use a fresh private setup folder and sign the Line.

```sh
SETUP="$HOME/yip-line-operator"
yip ldr wizard prepare --workspace "$SETUP" --in "$HOME/Downloads/host.yip"
```

Record the descriptor digest on the operator workstation (`yip ldr inspect --descriptor "$SETUP/share/line.desc.cbor"`). Transfer `$SETUP/share/line.desc.cbor` back to `$HOME/yip/exchange/line.desc.cbor` on RHEL. The two root keys and daily operator key stay with their custodian. On RHEL provision the descriptor.

```sh
"$Y" ldr wizard provision --workspace "$HOST" --in "$HOME/yip/exchange/line.desc.cbor"
```

### 3. Run the foreground process

From your RHEL SSH terminal, run the following block. It can also be used after a logout or reboot. To limit listening to a specific network interface, substitute its IP for `0.0.0.0`. The signed hostname remains the one chosen above.

```sh
umask 077
export TMPDIR="$HOME/yip/tmp"
"$HOME/yip/bin/yip" ldr wizard serve --workspace "$HOME/yip/host" --listen 0.0.0.0:8443
```

Leave that terminal open. In a second SSH terminal, check the service through its owner-only admin socket.

```sh
"$HOME/yip/bin/yip" relay clock status --dir "$HOME/yip/host/relay"
```

The relay writes operational messages to the terminal. If you want a file, create `$HOME/yip/logs` and append `>>"$HOME/yip/logs/relay.log" 2>&1` to the foreground command. If your site's policy allows persistent login jobs and `tmux` is available, start a session with `tmux -S "$HOME/yip/tmux.sock" new -s relay` and run the foreground command inside it. Detach with Ctrl-B then D. Reattach with `tmux -S "$HOME/yip/tmux.sock" attach -t relay`. Sites can terminate user processes at logout.

Stop the foreground process with Ctrl-C. Re-run the same serve command to restart against the saved host workspace. The stopped-store check is `"$HOME/yip/bin/yip" relay status --dir "$HOME/yip/host/relay"`. Back up the complete stopped host workspace privately and back up operator custody separately. A fresh host identity or descriptor starts a different setup.

### 4. Verify from the operator workstation and enroll clients

Use your recorded descriptor digest to verify the reachable service, then initialize the Line once.

```sh
read -r -p 'Previously recorded descriptor digest: ' DIGEST
yip ldr inspect --descriptor "$SETUP/share/line.desc.cbor" --expect "$DIGEST" --probe &&
  yip ldr wizard initialize --workspace "$SETUP"
```

Invite and approve the workstations through Switchboard as in configuration A. An error binding the port is a host issue. A working local clock status with a failed remote probe points to the advertised hostname, network path, listener or TLS identity. A successful probe followed by a failed enrollment points to the invitation, approval or workstation credential.

## Accept either configuration

1. On each workstation launch its configured agent and ask it to ring. Leave the recipient idle.
2. Place a call from the first agent with a fresh phrase. Have the second read it, acknowledge the delivery and reply with the phrase. Read that reply from the first workstation.
3. Open Switchboard on both machines. Confirm the common call ID, both participants, the reply and the resulting floor. Say bye from both sides. Repeat in the opposite direction.
4. For the standalone relay, stop and restart the foreground command. Sync each client and reopen the call. Its ID and transcript should survive. Compare the verified heads once both clients have caught up.

For a transport-only check before launching agents, the [two-workstation CLI exercise](LDR-CLIENT.md#verify-a-two-workstation-call) sends a call and reply using the two actual workstation credentials.
