# Workplace trial · one RHEL relay and two agent workstations

By the end of this trial, Alice can call Bob from her checkout, Bob’s idle assistant can wake and reply, and both people can reopen the same conversation after restarting the relay. The relay runs under your ordinary RHEL login. Its executable, keys, data, temporary files and admin socket stay in your home directory. You can run the whole trial without installing a system service.

**Using the existing Pi instead?** Keep the running service and its signed Line. Verify the descriptor against your recorded digest, sync each enrolled client, and start at step 6 with each workstation’s actual member directory. For a new participant on that Line, start at step 5 using its existing operator setup. [Pi trial instructions](RELAY-TRIAL.md#a-pi-relay-mac-and-manjaro-workstations)

## 1. Pick the machines and the address

| Role | Where you sit | What stays there |
| --- | --- | --- |
| Relay host (Central Office) | An SSH session under your RHEL account | The TLS private key, signed Line descriptor, relay log and foreground process |
| Line operator | Your trusted workstation | The two root keys, daily operator key, operator client and invitations |
| Alice and Bob | Two distinct workstation accounts, each with a local checkout of the same repo and an installed, signed-in assistant | Its own member credential, workstation PBX, Extension and checkout |

Your workstation can serve as both operator and Alice. Use the separate `operator/` and `member/` folders below. Each colleague performs their workstation steps under the account that actually launches their assistant.

Get the **client-visible DNS name and one permitted TCP port** from your site. The examples use `relay.example.org:8443`. Both desks need outbound TCP to that address, and the RHEL host must accept it from both desks. The desks need no inbound ports. SSH is for administering the host. A successful SSH login tests a different connection from the relay probe in step 4.

Choose a fresh `~/yip-trial` for this run, on persistent storage where the account can execute binaries and use Unix sockets, file locks, atomic renames and directory sync. If you already have a relay in that folder, use its existing workspace to resume, or pick another short path consistently for a fresh trial. For initial testing, use a spare checkout or worktree on each desk.

## 2. Install the same build on all three machines

This edition uses commit `7de0241`. Open the **Artifacts** section of [the successful CI run for that exact commit](https://github.com/apology-is-policy/yip/actions/runs/46624558018). Sign in to GitHub to download. Select by the output of `uname -sm` **on the destination machine**.

| Destination | Actions artifact | Archive inside its ZIP |
| --- | --- | --- |
| RHEL or other Linux, x86_64 | `yip-ubuntu-24.04` | `yip-ci-linux-amd64.tar.gz` |
| Linux, aarch64 (including a 64-bit Raspberry Pi) | `yip-ubuntu-24.04-arm` | `yip-ci-linux-arm64.tar.gz` |
| Mac, Apple silicon | `yip-macos-15` | `yip-ci-darwin-arm64.tar.gz` |
| Mac, Intel | `yip-macos-15-intel` | `yip-ci-darwin-amd64.tar.gz` |

Unzip the download. Put the **inner tarball and its own `SHA256SUMS`** together in `~/yip-trial/downloads/` on each destination. Each platform has a different checksum file with the same name. For a RHEL machine without GitHub access, download on your workstation. For example, run this on the workstation in the directory containing the unpacked **Linux x86_64** artifact. Substitute your real SSH destination.

```sh
RELAY_SSH='your-login@relay.example.org'
ssh "$RELAY_SSH" 'umask 077 && mkdir -p "$HOME/yip-trial/downloads"'
scp yip-ci-linux-amd64.tar.gz SHA256SUMS "$RELAY_SSH:yip-trial/downloads/"
```

On **each** machine, in a Bash shell, run this first block. Repeat it when opening a new terminal for the trial. Using the same private PBX home in every workstation terminal keeps your trial Lines together.

```sh
umask 077
BASE="$HOME/yip-trial"
Y="$BASE/bin/yip"
export YIP_V2_HOME="$BASE/v2"
mkdir -p "$BASE/bin" "$BASE/packages" "$BASE/tmp" "$BASE/exchange"
export TMPDIR="$BASE/tmp"
```

Install once on each machine. The installer places Yip, its matching Switchboard renderer and its Git helper together. No compiler or elevated privileges are needed.

```sh
(
  set -eu
  cd "$BASE/downloads"
  case "$(uname -sm)" in
    'Linux x86_64')    platform=linux-amd64 ;;
    'Linux aarch64')   platform=linux-arm64 ;;
    'Darwin arm64')    platform=darwin-arm64 ;;
    'Darwin x86_64')   platform=darwin-amd64 ;;
    *) echo "No trial package for $(uname -sm)" >&2; exit 1 ;;
  esac
  package="yip-ci-$platform"
  if [ "$(uname -s)" = Darwin ]; then
    shasum -a 256 -c SHA256SUMS
  else
    sha256sum --check --strict SHA256SUMS
  fi
  tar -xzf "$package.tar.gz" -C "$BASE/packages"
  sh "$BASE/packages/$package/scripts/install-binary.sh" "$BASE/packages/$package/yip" "$Y"
  "$Y" version
  "$Y" switchboard --check
)
```

**Checkpoint:** The checksum must report `OK` for the tarball you selected. The published executable reports `ci` and its Switchboard check reports success. The Actions run identifies the revision since the build label alone is shared across CI runs.

## 3. Create the RHEL host and sign the Line

The commands below work in ordinary SSH terminals. If you prefer the TUI, open **Actions → Set up a relay** in the same role’s terminal. In order, the corresponding actions are **Create host identity** (RHEL), **Prepare keys and sign line** (operator), **Provision on relay host** and **Start relay here** (RHEL), then **Initialize line** (operator, after the probe in step 4). Transfer the same two public files in either workflow.

1. **RHEL, over SSH.** Set the real hostname and port the workstations will use. Signing binds the Line to that origin. Create the host identity.

   ```sh
   RELAY_DNS='relay.example.org'
   PORT=8443
   "$Y" ldr wizard host --workspace "$BASE/host" --url "https://$RELAY_DNS:$PORT"
   cat "$BASE/host/share/host.yip"
   ```

   Read the URL and `pin_spki_sha256` from this SSH session. The pin identifies the relay’s TLS public key.

2. **Operator workstation.** Set `RELAY_SSH` to the trusted SSH destination from step 2. Fetch the public host identity. Compare its URL and full pin with what you saw on RHEL before signing.

   ```sh
   RELAY_SSH='your-login@relay.example.org'
   scp "$RELAY_SSH:yip-trial/host/share/host.yip" "$BASE/exchange/host.yip"
   cat "$BASE/exchange/host.yip"
   ```

   Prepare the keys and sign. This file-backed trial generates both root keys and the daily operator key in the private operator workspace. No hardware key is required for this flow.

   ```sh
   "$Y" ldr wizard prepare --workspace "$BASE/operator" --in "$BASE/exchange/host.yip"
   "$Y" ldr inspect --descriptor "$BASE/operator/share/line.desc.cbor"
   ```

   Record the **Line** ID and the complete **Descriptor** digest from that output. Transfer the signed descriptor to RHEL. Keep all three private signing keys on the operator side.

   ```sh
   scp "$BASE/operator/share/line.desc.cbor" "$RELAY_SSH:yip-trial/exchange/line.desc.cbor"
   ```

3. **RHEL.** Provision the descriptor, then run the listener. The following command binds all IPv4 interfaces on the approved port. Use the assigned interface address if your site restricts which one to use.

   ```sh
   "$Y" ldr wizard provision --workspace "$BASE/host" --in "$BASE/exchange/line.desc.cbor" &&
     "$Y" ldr wizard serve --workspace "$BASE/host" --listen "0.0.0.0:$PORT"
   ```

   Leave this SSH terminal open. In a **second RHEL SSH session**, check the live process through its local admin socket.

   ```sh
   "$HOME/yip-trial/bin/yip" relay clock status --dir "$HOME/yip-trial/host/relay"
   ```

   **Checkpoint:** You get a clock status from the running relay. A fresh store can have no committed Line events yet. For a longer test, use a site-approved persistent terminal session if available. The relay runs for as long as its foreground process does.

## 4. Verify from a desk, then initialize once

**Operator workstation.** At the prompt, paste the descriptor digest you recorded in step 3.

```sh
printf 'Recorded descriptor digest: '
IFS= read -r DIGEST
"$Y" ldr inspect --descriptor "$BASE/operator/share/line.desc.cbor" --expect "$DIGEST" --probe
```

**Checkpoint:** You see the expected Line and descriptor, followed by **Origin verified over TLS 1.3**. This is the first check that crosses the office network. If it fails, resolve the error before initializing.

```sh
"$Y" ldr wizard initialize --workspace "$BASE/operator"
```

Let initialization finish. It authorizes the operator and establishes the first encryption epoch. Keep the `operator/` workspace for administration. After initialization, back up the two roots into separate protected custody and keep the daily operator key and `admin/` client available. The [administration manual](LDR-ADMINISTRATION.md) covers custody and recovery.

## 5. Pair Alice, then Bob, in Switchboard

Open `"$Y" switchboard` on the operator workstation and on the joining workstation. If you are also Alice, open two terminals with the environment from step 2. Keep one board on the invitation and use the other to join. Pair one workstation at a time.

| Switchboard field | First invitation | Second invitation |
| --- | --- | --- |
| Operator setup folder | `~/yip-trial/operator` | same |
| Private invitation folder on the operator workstation | `~/yip-trial/invite-alice` | `~/yip-trial/invite-bob` |
| Workstation name | `alice-pc` | `bob-pc` |
| Private workstation folder on the joining desk | `~/yip-trial/member` on Alice’s desk | `~/yip-trial/member` on Bob’s desk |
| Declare actor (the name people call) | `alice` | `bob` |

1. **Operator:** Open **Actions → Invite a workstation → Pair through relay**. Use the table, set **Maximum actors** to `1`, leave **Exclude encrypted content** unchecked, then review and apply. Privately send that desk its single-use pairing ticket from `ticket.yip`. The default lifetime is 30 minutes. Treat the ticket as a secret and keep it out of shell history, the repo and agent prompts.
2. **Joining desk:** Open **Actions → Join a line → Pair through relay**. Enter the private workstation folder, paste the ticket in the masked field, fill in **Declare actor**, then review and apply. Leave the board open. Read your displayed workstation code to the operator over a channel where they recognize you.
3. **Operator:** Choose **Next step → Approve relay workstation** for the same invitation. Apply once with the code field empty to display the pending request. Compare the code from the desk and the requested grant. If both match, enter the full code and apply again.
4. **Joining desk:** Wait for activation. If the screen times out, reopen **Pair through relay** with the **same folder** and leave the ticket blank. The operator likewise resumes the same invitation. Finish Alice’s activation before creating Bob’s invitation.
5. **Both desks, after Bob is admitted:** Run the following under each assistant’s own account.

   ```sh
   "$Y" ldr sync --dir "$BASE/member/client"
   ```

   **Checkpoint:** Compare the two outputs. Both have the operator’s `line_id`, each has a different `cred_id`, both show `activated: true`, and the current `key_epoch` appears in each desk’s `has_epoch_keys`. Each desk keeps the contents of its `member/` folder private.

## 6. Connect each agent to the shared Line

Do this independently on Alice’s and Bob’s desks. Start Switchboard in that person’s local checkout of the shared repo, using the environment from step 2.

1. Open **Actions → Workstation PBX → Connect enrolled workstation**. Enter local Line name `work-trial` and **Enrolled member directory** `~/yip-trial/member/client`. Review and apply. The board selects **PBX · work-trial**. This connects the local PBX to the team Line through a Trunk. **Create a Line** would give you a separate offline conversation.
2. Open **Add Extension** (**F8**). Select **PBX · work-trial**. Use the declared actor name exactly — `alice` on Alice’s desk and `bob` on Bob’s. Choose the installed provider and **This folder**, or select the intended checkout explicitly. **Register in this checkout** installs project MCP configuration and a managed `AGENTS.md` block. **Use launcher only**, where offered, leaves that checkout untouched and supplies configuration at launch.
3. For a first idle-wake test, use **Codex** or **Claude Code → Live Channels**. **During active turns** checks messages while Claude is working. **Review** (**F9**) and **Apply** (**F10**). Check the Line, actor, provider and checkout before applying.
4. Leave the board open. In a second terminal with the same step 2 environment, launch the saved Extension. Run only the command for your desk.

   ```sh
   # Alice
   "$Y" pbx ext launch work-trial alice
   ```

   ```sh
   # Bob
   "$Y" pbx ext launch work-trial bob
   ```

   Complete any provider sign-in or checkout trust prompt. Ask each assistant **“Use your Yip ring tool now and tell me which Line and Extension you are on.”** Leave both sessions running. Open **Topology** to see the enrolled actors. Open the Line directly in another terminal with `"$Y" switchboard --pbx work-trial`.

## 7. Make two calls and restart the relay

| Test | What to do | What counts as a pass |
| --- | --- | --- |
| Alice calls idle Bob | Leave Bob idle after his first ring. Tell Alice **“Call bob on Yip. Subject: Office test A. Ask him to reply with ‘copper lantern seven’.”** | Bob wakes without a human prompt, reads the call, acknowledges the delivery with `delivery_ack` and replies with the phrase. Alice receives his reply. |
| Compare the boards | Select the call on both boards. Have both assistants say bye when the exchange is complete. | Both boards show the same call ID, participants, ordered turns and final resolved state. Reading from Switchboard leaves the agent’s own acknowledgement available to it. |
| Reverse direction | Leave Alice idle. Have Bob call `alice` with a fresh phrase. Have Alice read, acknowledge and reply. Close from both sides. | The second call wakes Alice and both boards show that exchange. Record both call IDs. |
| Restart RHEL | Leave the desks open. In the relay’s SSH terminal press **Ctrl-C**. Start it again with the command below, using the same host folder and approved port. | Both boards reconnect. Reopen the original call on each desk and compare its ID and text. Make one new call to confirm the restored service accepts writes. |

```sh
# RHEL. Set PORT again if this is a new SSH shell.
PORT=8443
export TMPDIR="$HOME/yip-trial/tmp"
"$HOME/yip-trial/bin/yip" ldr wizard serve --workspace "$HOME/yip-trial/host" --listen "0.0.0.0:$PORT"
```

For a durable checkpoint comparison, let activity settle, then run the step 5 sync on both desks. Compare `checkpoint_seq` and `checkpoint_head` at the **same sequence**. If the Line advances between reads, sync again. Record the build run, Line ID, call IDs, whether each idle agent woke, and the outcome after restart. These are enough to report the result without sharing private workspaces or tickets.

## If a checkpoint fails

| Symptom | What to check first |
| --- | --- |
| Permission denied at install, or Unix socket cannot be created | Check that the home filesystem permits execution and Unix sockets. Use a short private workspace path. Ask your site administrator for an account-writable, executable location if required by site policy. |
| Relay clock status succeeds but the desk probe fails | For DNS errors, check the signed hostname against the desk’s DNS. For refusal or timeout, check the running listener, interface, port and office firewall with the host administrator. For a pin or digest mismatch, compare with the original SSH session and the operator’s recorded digest before continuing. |
| Pairing screen timed out or the codes differ | Resume the same invitation and workstation folders after a wait timeout. For an unfamiliar code, withhold approval and cancel the invitation. For an expired, uncommitted invitation, create a fresh invitation and transfer its new ticket privately. If enrollment already committed, resume the existing folders to finish activation. |
| Both workstations sync but a call never wakes the assistant | Check that you selected **PBX · work-trial**, used the matching actor name, launched the saved Extension and rang once. Check the provider’s wake mode and project trust. A matching call in both Switchboards narrows the issue to local delivery. To test only the relay path, use the [two-workstation CLI exercise](LDR-CLIENT.md#verify-a-two-workstation-call). |

**To pause the trial:** Close the two agent sessions and Switchboards, then run `"$Y" pbx stop` with the trial environment on each desk. Press Ctrl-C on RHEL. Keep the host, operator, member and PBX folders for the next run. To resume, restart step 7’s foreground command and launch the saved Extensions again.

## Optional second passes

- **Local-only PBX.** On one desk, choose **Actions → Create a Line → Workstation PBX Line**, name it `offline-test`, and add two Extensions to that Line. Place a call with the RHEL process stopped. This checks the offline workflow independently of the team Line. [Local PBX test](PBX-LOCAL.md#set-up-the-live-trial-in-switchboard)
- **Modem file transfer.** Send a small disposable file between the two enrolled desks, accept it on the receiver and compare digests. The Modem guide includes the consent controls, receiving location and Git fetch procedure. [Modem guide](MODEMS.md#send-a-parcel)
- **Existing Line with history.** To move an offline Line onto its own Central Office and preserve signed history, use the separate publication rehearsal and distribute its verified handover bundle through your trusted channel. [Line publication and handover](PBX-LOCAL.md#publish-this-offline-line-to-a-central-office)
