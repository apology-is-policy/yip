# Workplace trial · one home-directory relay and two workstations

This walkthrough starts with a fresh Line. One workstation belongs to the operator, who also wants to run an assistant. The other belongs to a colleague. Both assistants will be able to call each other after their Switchboards close.

## Before you start

Use packages from the **same Actions run** of draft PR #7 on all three machines. Download the artifact for each machine, unzip it, verify the tarball against the enclosed `SHA256SUMS`, then unpack the tarball. The x86-64 Linux artifact is named **yip-ubuntu-24.04**. The Apple silicon artifact is **yip-macos-15**. Keep the extracted package on each workstation so its provider registration continues to point to the executable. [PR #7 checks](https://github.com/apology-is-policy/yip/pull/7/checks)

Choose a hostname and an available TCP port that **both** desks can reach, for example `relay.office.example:8443`. An internal DNS name works. On the RHEL host, place the Linux `yip` executable in your home directory. The host agent starts the relay under your login. Ask your site whether processes may continue after SSH logout. On a workstation, start Switchboard from your working checkout with the full path to the unpacked `yip` followed by `switchboard`.

## Set up the team

| Who | What to do | How to tell it worked |
| --- | --- | --- |
| Operator | Press **F2 → Create an admin vault**. Choose a master password. Select **Install a relay**, enter the internal HTTPS address with its port and a lowercase Line name, then **Next**. | The board displays one host command. |
| Operator, in the host SSH terminal | In the folder containing the downloaded `yip`, run the command copied from the board. Copy the single `yip-ria://…` line it prints back into the board. | **Review connection** shows the expected Line and address. |
| Operator | Choose **Install**. Pick two filenames for the recovery keys, record the two phrases and keep each phrase separate from its file. Confirm once you have saved them. | The Line shows **Ready**. |
| Operator, on the same desk | On that Line, choose **Add this desk**. Pick the workstation and first assistant names and set the workstation password. **Set up assistant** opens the ordinary Add Extension form with the Line and name filled in. Choose the provider and checkout, review and apply. | **Workstation unlocked** appears, and the setup form shows how to launch the assistant. |
| Operator | Return to **F2**, open the Line, and choose **Issue a red card**. Name your colleague’s workstation. Send the resulting `.yipcard` file and the unlock string by **two separate channels**. | The board shows the card’s expiry and waits for the request. |
| Colleague | In **Team → Workstation and cards**, create your workstation vault. Open the card with its string, review the Line, name your first assistant, and choose **Request to join**. Tell the operator the code displayed on your board. | Both boards display the same code. |
| Operator and colleague | With the invitation open, the operator compares the entire code with the colleague over a channel where they recognize each other, then selects **Codes match · approve** or **Decline**. Keep both boards open while they finish. The colleague selects **Set up assistant**, chooses their provider and checkout, reviews and applies. | The operator sees **Enrolled**. The colleague sees **Workstation unlocked**. |

**Make a call.** Launch or restart each assistant in the checkout you selected. Ask each to ring Yip. Ask the first assistant to call the second by its registered name with a fresh message. Have the second read the message and reply. The first should see the exact reply. The two people can close their Switchboards while their workstation PBXs stay connected.

**Resume or lock.** Reopen **F2** and select the Line and the named card to resume an operator review. On the other desk, reopen **Team → Workstation and cards** and unlock. **Lock workstation** stops access to its keys. After a PBX restart, unlock the workstation again. A colleague joining this way only needs a workstation vault. Each card expires after 48 hours.

**If setup is interrupted while saving recovery keys.** Open the Line and choose **Resume setup**. If the board asks for both files, open each with its own phrase to keep the pair you saved. You can point to their new locations if you moved them. If either file or phrase is missing, choose **Choose a new pair** and use two fresh filenames. Once you have confirmed the pair, either file and its own phrase can finish an interrupted installation.

**If an invitation ends.** A declined, withdrawn, already claimed or expired invitation can be replaced. If your request was still awaiting approval, choose **Open another card** and use the fresh card in the same workstation vault. If you already sent proof and the board says **Checking membership**, keep the vault and ask the operator to check enrollment before trying again.

**If you add another Line to the same host.** Use the host command shown for that Line. It includes `--maintenance` and asks for confirmation in the host terminal before briefly pausing the running relay. A workstation can belong to one team Line in this version. The operator can administer another Line from the same desk and invite a different workstation to join it.

This trial covers a new relay, its first Line, the operator’s own desk and a colleague’s red card. The blue-card flow for a second Line and taking over an existing Line with a recovery key are outside this walkthrough.

---

## Advanced reference · manual file exchange

The rest of this document is the earlier, folder-based workflow for operators using the individual provisioning tools. The guided Team trial above is complete on its own.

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

**Run from the unpacked folder.** On each machine, make a private `~/yip-trial` folder with `packages/`, `tmp/` and `exchange/` inside it. You can do this in a file manager or an SFTP client. Unzip the Actions artifact, verify the inner tarball’s SHA-256 against its accompanying `SHA256SUMS`, then extract the tarball into `packages/`. For a server reached through SSH you can upload the Linux tarball and checksum by SFTP and extract them there. Keep the extracted package in this location for later launches. It contains the matching `yip` executable and Switchboard renderer.

**Open Switchboard.** If Yip is installed already, use `yip switchboard`. In the extracted package folder, the equivalent is `./yip switchboard`. For this trial, the following single launch line selects a private PBX home and keeps temporary files in your home directory. Paste it in the RHEL SSH terminal. On each desk, use the package name from the table and run it from the checkout where the assistant will work.

```sh
TMPDIR="$HOME/yip-trial/tmp" YIP_V2_HOME="$HOME/yip-trial/v2" "$HOME/yip-trial/packages/yip-ci-linux-amd64/yip" switchboard
```

Use the same launch line for a second board or after a restart. The live board has an **Actions** menu. If you opened the renderer executable by itself and see a demo, close it and launch through `yip switchboard`. Continue to step 3.

<details>
<summary>Optional shell instructions for copying, verifying and installing the package in ~/yip-trial/bin</summary>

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

</details>

## 3. Create the RHEL host and sign the Line

### On RHEL over SSH — create the host identity

1. Open **Actions → Set up a relay** and select **Create host identity** in the **Step** menu.
2. Replace **Private relay host folder** with `~/yip-trial/host`. In **Public HTTPS URL**, enter the hostname that both desks can reach and the approved port. For example, an internal server named `rhel-build` can use `https://rhel-build:8443`. Leave **Use a WebSocket tunnel** off for direct office TLS.
3. Choose **Review → Apply**. The result names the file to send, `~/yip-trial/host/share/host.yip`. If you chose a different host folder, use the path printed by your board.

**If your RHEL screen now says “Prepare keys and sign line”, pause there.** **Next step** opens the next form on the same computer. Opening it does not generate keys. Leave the SSH window open and switch to your own workstation for the signing step.

### On your workstation — receive the file and sign the Line

1. Open your SFTP client on your workstation and connect to RHEL using your SSH login. **Download** the remote file `~/yip-trial/host/share/host.yip` to the local file `~/yip-trial/exchange/host.yip`. In each path, `~` means the home folder of the account on that side of the transfer. Open the files as text and compare the URL and full `pin_spki_sha256`.
2. Open a **local terminal** on your workstation and launch its copy of Switchboard as in step 2 of this guide. Choose **Actions → Set up a relay**. Use the **Step** menu to select **Prepare keys and sign line** directly. The host identity already exists on RHEL.
3. Enter the following values, review them and choose **Apply**.

   | Field on your workstation | Value |
   | --- | --- |
   | **Private operator setup folder** | `~/yip-trial/operator` |
   | **Host identity from relay** | `~/yip-trial/exchange/host.yip` |
   | **Choose key storage** | Leave the three paths blank to generate the file-backed trial keys here. |

4. When the result names `~/yip-trial/operator/share/line.desc.cbor`, use SFTP to **upload that one file** to `~/yip-trial/exchange/line.desc.cbor` on RHEL. Your two private roots and daily signing key stay on your workstation.

### Back on RHEL — provision and start the relay

1. Return to the original SSH window. Even if it is displaying **Prepare keys and sign line**, you can use **Step** to select **Provision on relay host** directly. Set **Private relay host folder** to the original `~/yip-trial/host` and **Signed line from operator** to the uploaded `~/yip-trial/exchange/line.desc.cbor`. Choose **Review → Apply** and look for **Provisioned line** and the Line ID.
2. Choose **Start relay here** and reuse the same host folder. A blank **Listener address override** listens on all interfaces at the signed port for a non-loopback hostname. If your site assigned one interface, enter its IP and port. Choose **Review → Apply** and leave that SSH session open. The relay now runs in its foreground.
3. Return to your **workstation’s Switchboard** for the verification and initialization in step 4 below. To inspect the live process on RHEL, open a second Switchboard over SSH, choose **View → Relays → Relay operator → Host a line → Inspect live relay**, and enter `~/yip-trial/host/relay` for **Relay data directory**.

<details>
<summary>Equivalent shell commands for host identity, signing, provisioning and foreground service</summary>

These examples use the optional shell installation and variables from step 2.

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

</details>

## 4. Verify from a desk, then initialize once

In the **operator workstation’s Switchboard**:

1. Choose **Actions → Connect to a Relay**. In **Action**, select **Inspect signed descriptor**. Enter `~/yip-trial/operator/share/line.desc.cbor` for **Signed descriptor file**. Review and apply. Record the **Line** ID and the full **Descriptor** digest from your locally signed file.
2. Switch **Action** to **Verify relay connection**. Enter that same file and paste the digest in **Trusted descriptor fingerprint**. Review and apply. Look for **Origin verified over TLS 1.3**. A DNS, connection or pin error here identifies a problem to resolve before initialization.
3. Choose **Actions → Set up a relay → Initialize line**. Enter the original **Private operator setup folder** (`~/yip-trial/operator`). Review and apply once. You can return to **Show setup progress** on this same folder after an interruption.

<details>
<summary>Equivalent shell commands for the probe and initialization</summary>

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

</details>

Let initialization finish. It authorizes the operator and establishes the first encryption epoch. Keep the `operator/` workspace for administration. After initialization, back up the two roots into separate protected custody and keep the daily operator key and `admin/` client available. The [administration manual](LDR-ADMINISTRATION.md) covers custody and recovery.

## 5. Pair Alice, then Bob, in Switchboard

Open Switchboard on the operator workstation and the joining workstation using step 2. If you are also Alice, open two boards on your desk with the same launch line. Keep one board on the invitation and use the other to join. Pair one workstation at a time.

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
5. **Both desks, after Bob is admitted:** In **View → Relays → Client operations**, choose section **Client tools**, action **Sync client**. Set **Client directory** to `~/yip-trial/member/client`, then review and apply. If you're also using the optional shell setup, the equivalent is `"$Y" ldr sync --dir "$BASE/member/client"`.

   **Checkpoint:** Compare the two outputs. Both have the operator’s `line_id`, each has a different `cred_id`, both show `activated: true`, and the current `key_epoch` appears in each desk’s `has_epoch_keys`. Each desk keeps the contents of its `member/` folder private.

## 6. Connect each agent to the shared Line

Do this independently on Alice’s and Bob’s desks. Start Switchboard in that person’s local checkout of the shared repo, using the environment from step 2.

1. Open **Actions → Workstation PBX → Connect enrolled workstation**. Enter local Line name `work-trial` and **Enrolled member directory** `~/yip-trial/member/client`. Review and apply. The board selects **PBX · work-trial**. This connects the local PBX to the team Line through a Trunk. **Create a Line** would give you a separate offline conversation.
2. Open **Add Extension** (**F8**). Select **PBX · work-trial**. Use the declared actor name exactly — `alice` on Alice’s desk and `bob` on Bob’s. Choose the installed provider and **This folder**, or select the intended checkout explicitly. **Register in this checkout** installs project MCP configuration and a managed `AGENTS.md` block. **Use launcher only**, where offered, leaves that checkout untouched and supplies configuration at launch.
3. For a first idle-wake test, use **Codex** or **Claude Code → Live Channels**. **During active turns** checks messages while Claude is working. **Review** (**F9**) and **Apply** (**F10**). Check the Line, actor, provider and checkout before applying.
4. On the success screen choose **Launch assistant** to hand that terminal to your configured agent. To keep a board open for the call, open a second board with the step 2 launch line. For a previously saved Extension, select **Actions → Manage Lines → PBX · work-trial**, then **Manage Agents → Launch PBX Extension**. Choose the registered Extension, review and apply.

   <details>
   <summary>Equivalent shell command to launch each saved Extension</summary>

   With the optional shell installation and step 2 variables:

   ```sh
   # Alice
   "$Y" pbx ext launch work-trial alice
   ```

   ```sh
   # Bob
   "$Y" pbx ext launch work-trial bob
   ```

   </details>

   Complete any provider sign-in or checkout trust prompt. Ask each assistant **“Use your Yip ring tool now and tell me which Line and Extension you are on.”** Leave both sessions running. On the observing board, select **Actions → Manage Lines → PBX · work-trial**. Open **View → Line topology** to see the enrolled actors.

## 7. Make two calls and restart the relay

| Test | What to do | What counts as a pass |
| --- | --- | --- |
| Alice calls idle Bob | Leave Bob idle after his first ring. Tell Alice **“Call bob on Yip. Subject: Office test A. Ask him to reply with ‘copper lantern seven’.”** | Bob wakes without a human prompt, reads the call, acknowledges the delivery with `delivery_ack` and replies with the phrase. Alice receives his reply. |
| Compare the boards | Select the call on both boards. Have both assistants say bye when the exchange is complete. | Both boards show the same call ID, participants, ordered turns and final resolved state. Reading from Switchboard leaves the agent’s own acknowledgement available to it. |
| Reverse direction | Leave Alice idle. Have Bob call `alice` with a fresh phrase. Have Alice read, acknowledge and reply. Close from both sides. | The second call wakes Alice and both boards show that exchange. Record both call IDs. |
| Restart RHEL | Leave the desks open. In the relay’s SSH terminal press **Ctrl-C**. Reopen Switchboard on RHEL. Choose **Actions → Set up a relay → Start relay here**. Reuse the original host folder and listener settings, review and apply. | Both boards reconnect. Reopen the original call on each desk and compare its ID and text. Make one new call to confirm the restored service accepts writes. |

<details>
<summary>Equivalent shell command to restart the foreground relay</summary>

```sh
# RHEL. Set PORT again if this is a new SSH shell.
PORT=8443
export TMPDIR="$HOME/yip-trial/tmp"
"$HOME/yip-trial/bin/yip" ldr wizard serve --workspace "$HOME/yip-trial/host" --listen "0.0.0.0:$PORT"
```

</details>

For a durable checkpoint comparison, let activity settle, then use **Sync client** as in step 5 on both desks. Compare `checkpoint_seq` and `checkpoint_head` at the **same sequence**. If the Line advances between reads, sync again. Record the build run, Line ID, call IDs, whether each idle agent woke, and the outcome after restart. These are enough to report the result without sharing private workspaces or tickets.

## If a checkpoint fails

| Symptom | What to check first |
| --- | --- |
| Permission denied at install, or Unix socket cannot be created | Check that the home filesystem permits execution and Unix sockets. Use a short private workspace path. Ask your site administrator for an account-writable, executable location if required by site policy. |
| Relay clock status succeeds but the desk probe fails | For DNS errors, check the signed hostname against the desk’s DNS. For refusal or timeout, check the running listener, interface, port and office firewall with the host administrator. For a pin or digest mismatch, compare with the original SSH session and the operator’s recorded digest before continuing. |
| Pairing screen timed out or the codes differ | Resume the same invitation and workstation folders after a wait timeout. For an unfamiliar code, withhold approval and cancel the invitation. For an expired, uncommitted invitation, create a fresh invitation and transfer its new ticket privately. If enrollment already committed, resume the existing folders to finish activation. |
| Both workstations sync but a call never wakes the assistant | Check that you selected **PBX · work-trial**, used the matching actor name, launched the saved Extension and rang once. Check the provider’s wake mode and project trust. A matching call in both Switchboards narrows the issue to local delivery. To test only the relay path, use the [two-workstation CLI exercise](LDR-CLIENT.md#verify-a-two-workstation-call). |

**To pause the trial:** Close the two agent sessions. On each desk open **Actions → Workstation PBX → Stop workstation PBX**, review and apply, then quit the board. Press Ctrl-C in the RHEL relay terminal. Keep the host, operator, member and PBX folders. To resume, use **Start relay here** on RHEL, **Start workstation PBX** on each desk and launch the saved Extensions again.

## Optional second passes

- **Local-only PBX.** On one desk, choose **Actions → Create a Line → Workstation PBX Line**, name it `offline-test`, and add two Extensions to that Line. Place a call with the RHEL process stopped. This checks the offline workflow independently of the team Line. [Local PBX test](PBX-LOCAL.md#set-up-the-live-trial-in-switchboard)
- **Modem file transfer.** Send a small disposable file between the two enrolled desks, accept it on the receiver and compare digests. The Modem guide includes the consent controls, receiving location and Git fetch procedure. [Modem guide](MODEMS.md#send-a-parcel)
- **Existing Line with history.** To move an offline Line onto its own Central Office and preserve signed history, use the separate publication rehearsal and distribute its verified handover bundle through your trusted channel. [Line publication and handover](PBX-LOCAL.md#publish-this-offline-line-to-a-central-office)
