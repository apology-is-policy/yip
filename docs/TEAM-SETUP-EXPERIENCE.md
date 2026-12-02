# Team setup · the experience we propose

**Status: signed off by the operator on 2026-12-01 as the design to build. As of 2026-12-02 the parts beneath the screens are built and reviewed: the vault file, the card formats and the agent on the host ([technical note](TEAM-SETUP-TECHNICAL.md)). No screen of this design works yet.** Admin mode, the Team page, cards in the board, requests and approval, Add this desk and Add an assistant are still to build, and are Codex's part. Pairing through the relay exists today in the command line and the current forms. The guided pairing of the first version exists only as Codex's local prototype of that earlier flow. This version replaces the one at commit `6de2aea` after the operator's review on 2026-12-01. It follows the operator's own outline: an installation agent on the host instead of SSH from the board, an admin mode, an encrypted vault, and invitation cards. Written by Fable; Codex reviewed the draft on Yip call 0012 and agreed to present it as a joint proposal. The operator's answers to the five open choices are recorded under "Choices, as decided". Today's flow is the one in [the workplace trial guide](WORKPLACE-TRIAL.md).

The screens below are sketches of content and order. They are not exact renderings of Switchboard.

## The idea

Three places, and each holds only what it needs.

| Place | What it holds | What it can do |
| --- | --- | --- |
| The relay host | The relay and its TLS key | Carry and order what members send. It holds no key that can admit, remove or change anything. |
| Your laptop, in the **admin vault** | The key that signs who is on a line, and the key that controls the host agent | Everything that changes a team. Only while you have unlocked it. |
| Each desk, in its **workstation vault** | That desk's own membership keys | Take part in the lines it was admitted to. |

Two things exist only for a while. The **installation agent** runs on the host while you do host work, and is gone afterwards. A **card** is a one-time, expiring permission to ask to join, carried as one file.

## Decided

By you:
- The board does not reach the host over SSH. You log in, copy one file over and start the agent yourself.
- Secrets live in an encrypted vault file under a master password.
- Invitations are cards, one file each. A red card brings a new machine onto a named line and is opened with a string sent another way. A blue card invites a machine that is already on one of your lines to another; it is sealed to that machine's key and needs no string.
- You confirm every request before it is admitted, with two buttons, after comparing the code for a red card.
- A colleague can use a card while your laptop is closed. Joining completes when you next unlock admin mode, provided that is before the card expires. A card lives up to 2 days.
- Recovery keys are saved as two files, each sealed with its own phrase.

By us, where you left it to us:
- The agent is told your admin public key when you start it, and accepts nobody else. No secret travels in either direction (reasons under "What replaces each check").

## Today and proposed, counted

| Stage | Today | Proposed |
| --- | --- | --- |
| Relay on the RHEL host | 7 form submissions on two machines, 2 file transfers by SFTP, a 64-character pin compared by eye, a 64-character digest recorded and pasted | Copy one file to the host. 1 form with 2 fields, one command pasted on the host, one line pasted back. |
| Your own desk joins | You open two boards and pair with yourself | 1 form with 2 suggested fields |
| A colleague's desk | Operator: 1 form with 5 fields, send a ticket, open Approve twice, retype a 24-character code. Colleague: 1 form with 3 fields, read the code aloud. Both: find the client folder and Sync | Operator: 1 field, send a file and a string by two routes, confirm once. Colleague: choose the file, enter the string, name the assistant |
| Each assistant | 2 forms; names and folders typed again | 1 prefilled form |
| Folders a person has to choose or remember | 5 kinds | none |
| New in the proposed flow | | A master password on each desk; two recovery files to save when a line is created |

## Scene 1 · Admin mode

**Team → Administration → Unlock.** The first time, creating the vault is an explicit step.

```
Admin mode
  No admin vault on this desk.
  [Create an admin vault]               for a new operator
  [Recover a line with a recovery key]  if the vault you had is lost
```

```
Create an admin vault
  Master password      ••••••••••••
  Again                ••••••••••••
  This password cannot be reset. If it is lost, the vault cannot be opened again;
  a recovery key lets a new vault take over each line.
                                                              [Create]
```

Afterwards it asks for the password and nothing else.

- The board shows **Admin unlocked** for as long as it is, with **Lock** always in reach.
- It locks by itself after 10 minutes without a key press from you, and when the board is closed. Activity on the line does not keep it open.
- After a lock, an approval you had on screen is checked again against the exact request before anything is signed, and a change that was in flight is looked up before it is retried.
- The password is typed into a masked field. It never appears in a command line, a log or a form's history. The same holds for card strings and recovery phrases.

A vault that should be there and is not is never replaced silently. The board says so and offers **Locate it** or **Recover a line with a recovery key**. Creating a fresh one would make this desk a different operator.

## Scene 2 · Install a relay

**Before you start:** you have copied the agent file for the host's platform to the RHEL host yourself, and checked it against its published checksum. The file is both the agent and the relay, so nothing else is downloaded or uploaded later.

In admin mode, **Install a relay**.

```
Install a relay
  Address for desks    https://rhel-build:8443     the name and port your desks will use
  First line           work-trial                  a name for the team
                                                              [Next]
```

The board gives you the command to start the agent. It contains your complete admin public key, which is not a secret. The command name and the agent's output below are illustrations; no such program exists yet. Long values are shortened here for print, and **Copy** always takes the full value.

```
Start the agent on the host
  Log in to rhel-build and run, in the folder where you put the file:

    ./yip-ria --owner yip-admin:9f3c51d2…a07e --address rhel-build:8443     [Copy]

  It will print one line beginning yip-ria://  Paste it here.

  Line from the agent   yip-ria://rhel-build:8443#b41e77a0…3c96
                                                              [Review]
```

On the host, the agent says what it is and what it will accept. Its line carries the address it can be reached at and the full fingerprint of its key.

```
$ ./yip-ria --owner yip-admin:9f3c51d2…a07e --address rhel-build:8443
Yip relay installation agent · build 2026-12-01 · home folder only, no root
Accepting one administrator: yip-admin:9f3c51d2…a07e
Paste this line into your Switchboard:

  yip-ria://rhel-build:8443#b41e77a0…3c96

Waiting. This agent exits when the installation finishes, or after 15 minutes idle.
```

Review, then it runs. It stops once, for the recovery keys.

```
Review · Install a relay
  On rhel-build, through the agent you started, inside your home folder only
    1  Create the relay's identity. Its TLS key is made there and stays there.
    5  Accept the signed line.
    6  Start the relay on port 8443. The agent then exits.
  On this desk
    2  Create the line's signing key in the admin vault, and two recovery keys.
    3  Save the two recovery keys to files you choose. You will be asked.
    4  Sign the line.
    7  Check that this desk can reach the relay.
    8  Initialize the line.
  No private key leaves either machine.
                                                      [Back]   [Install]
```

The recovery keys are saved at the moment the line is created, before anything relies on them.

```
Save the recovery keys
  Two recovery keys were created for work-trial. Either one lets a new admin vault
  take over this line if this laptop or its master password is lost. They are never
  kept under the master password: losing the vault is exactly when you need them.

  First key    save to   /Volumes/…/work-trial-recovery-1.yipkey     [Choose…]
               phrase    K7QF2-M9XTD-4HWPA-R6C8N-JZ3VE                shown once
  Second key   save to   …                                            [Choose…]
               phrase    …

  Each file opens only with its own phrase. Keep each file apart from its phrase,
  and the two keys apart from each other.
                                                              [Save and continue]
```

The board writes both files, reads them back to be sure they were saved, and only then goes on. The vault keeps a note that they exist and where you said you put them, never the keys. If you are interrupted before the files are saved, nothing has used those keys yet and **Resume** makes new ones. If you are interrupted later, before the line is initialized, **Resume** asks for the first file and its phrase to finish.

```
Install a relay · work-trial
  ✓ Connected to the agent; its key matches the line you pasted
  ✓ Agent and this board are the same build
  ✓ Relay identity created on the host
  ✓ Line keys created on this desk
  ✓ Recovery keys saved to two files and read back
  ✓ Line signed and accepted by the host
  ▸ Starting the relay; the agent is closing…
  · Check that this desk can reach the relay
  · Initialize the line
```

The agent offers a fixed list of operations: create the identity, accept a signed line, start, stop, report status. It cannot run a command or write a file of your choosing. If a step fails, the board says what was seen on each side and one next check, and **Resume** continues from that step.

Four details that are not visible on the screens:
- Both sides prove they hold their private key before anything else is said. Knowing the address, your public key or the agent's line gets nobody in.
- The agent remembers its administrator on the host. Starting it later for a different administrator is refused unless you deliberately reset that on the host itself.
- The agent has its own identity. It is not the relay's TLS identity, and your host-control key is not the key that signs who is on a line. After the relay starts, the board checks it against the relay's own identity, created in step 1.
- The agent gives up the port before the relay takes it. The two never listen at once, and never write the relay's store at once.

```
Relay ready · line work-trial ready
  The relay runs under your login on rhel-build. The agent has exited.
  [Add this desk]   [Issue a card]   [Create another line]
```

## Scene 3 · Add this desk

Your laptop is also a workstation. It joins as an ordinary member with its own keys, in its own **workstation vault**, so that day-to-day use never needs admin mode.

```
Add this desk
  Workstation name     alice-pc         suggested from this computer's name
  Assistant name       alice            the name others will call
  Workstation vault    create, with a password of its own
                                                              [Add]
```

No card and no code: both ends are you. Admin mode has to be unlocked, since your key signs the admission.

## Scene 4 · A red card: a colleague's new machine

**You**, in admin mode, **Issue a card**.

```
Issue a card
  For                  (•) a new machine        red card
                       ( ) a machine already on one of your lines   blue card
  Line                 work-trial
  Workstation name     bob-pc
  Valid for            2 days                  the longest allowed; choose less if you like
                                                              [Create card]
```

```
Red card for bob-pc · work-trial · expires Thu 3 Dec 14:02 · usable once
  File      ~/Downloads/bob-pc.yipcard                       send this to Bob
  String    R4T7W-2KQ9M-XH3PD-8VNC5-J6FZA                    send this another way

  The file is useless without the string, and the string without the file.
  Do not send both by the same route.
                                          [Cancel this card]   [Done]
```

The string is made by the board and is long, because anyone who gets hold of the file can try strings on their own machine with no limit. It is written in groups so that it can be read from a photo and typed.

**Bob**, in **Team setup → Open a card…**. A file chooser opens in his Downloads folder; arrow keys and Enter pick the file, and a path can be typed or pasted instead.

```
Open a card
  Card file            ~/Downloads/bob-pc.yipcard
  String               •••••-•••••-•••••-•••••-•••••
                                                              [Open]
```

A card is data. Opening it means reading it; nothing in it is ever run. His board shows where the card leads before he commits to anything, and creates his workstation vault if he has none.

```
Red card · join a line
  Relay                rhel-build:8443
  Line                 7c1e…a90b
  You may add          1 assistant · reads from now on
  Assistant name       bob                    the name others will call
  Expires              Thu 3 Dec 14:02
  Workstation vault    create, with your own password
  Details ▸            name this line on this desk: rhel-build
                                                              [Request to join]
```

A card carries the relay's address and the line's ID, and no name that could be trusted. So the name under Details is a suggestion Bob can change, and it stays on his desk.

His machine makes its own keys and lodges the request at the relay. This works whether or not your laptop is open, but the request only waits until the card expires.

```
Request saved · waiting for your operator · until Thu 3 Dec 14:02
  Code   4f2a1c-9be077-13d5a0-c48e02
  Your operator will check this code with you.
  Leave this workstation unlocked: it has one more question to answer after the
  operator approves. If it was locked or shut down, open this board again to go on.
```

**You**, the next time admin mode is unlocked. The request is waiting on the Team page.

```
bob-pc asks to join work-trial                         red card issued Tue 14:02
  Code     4f2a1c-9be077-13d5a0-c48e02
  Grants   1 assistant · reads from now on
  Check the code with Bob in a way that lets you recognize him.
                                      [Decline]   [Codes match · approve]
```

After your approval the two machines finish between themselves through the relay: yours asks Bob's a question only his new keys can answer, his answers, and your key then signs the admission and hands his machine the keys for conversations from now on. Bob's board ends on **Connected**, and **Add an assistant** opens with "bob" filled in.

Each machine has to be unlocked for its part, though not at the same moment. Everything up to the admission being recorded has to happen before the card expires; handing over the keys can finish afterwards. The Team page always says whose turn it is:

| The card shows | Meaning |
| --- | --- |
| not used yet | Nobody has opened it |
| asks to join · waiting for you | Bob has lodged his request |
| approved · waiting for bob-pc's answer | His machine has not answered yet. From here you cannot tell whether it is locked, off or out of reach |
| answered · waiting for you to unlock | Your key has to sign |
| admitted · handing over keys | Membership is recorded; nothing can expire any more |
| connected | Done |

What a red card contains: the relay's address and identity, the line, what is granted, and a one-time permission to lodge one request before the expiry. The relay enforces the expiry and the single use. A card contains no conversation key and nothing that outlives it.

## Scene 5 · A blue card: a machine you already admitted

For a machine that is on one of your lines and should join another. You pick it from the list; nothing is typed.

```
Issue a card
  For                  (•) a machine already on one of your lines   blue card
  Machine              bob-pc  (on work-trial)
  Invite it to         lab-notes
                                                              [Create card]
```

A blue card is a file like a red card, but it is sealed to that machine's own key, so only that machine can open it. There is no string to send. Bob opens it with **Open a card…**; his machine makes separate keys for the new line and lodges a request. That request is signed with the key you already admitted and names this card, the new keys, the target line and the grant, so it proves which machine is asking and for exactly what. When you approve, the board checks again that the machine is still a member in good standing on the line it came from.

You see and approve that exact request with the same two buttons as for a red card. There is no code to read out: the signature does that job.

## Scene 6 · Add an assistant, and the first call

Unchanged from the first version.

```
Add an assistant · work-trial
  Name        bob                      from joining; not asked again
  Assistant   Codex                    preselected when only one is installed
  Works in    this folder              /path/to/checkout
                                                   [Review]   then   [Launch assistant]
```

Setup has succeeded when one call and its reply are visible on both desks.

## Scene 7 · Day to day

- **A workstation is unlocked once per session.** While it is locked it is offline, and its board says "Workstation locked · unlock to reconnect". Calls made to it meanwhile are kept on the line; the desk does not ring or acknowledge them until it is unlocked and has caught up.
- Closing Switchboard does not lock a running workstation, so assistants can still be called. **Lock workstation** does, and forgets the keys.
- Unlocking a workstation never unlocks admin mode. On your laptop they are two vaults, and closing the board always locks the admin one.
- The Team page shows where each thing stands.

```
Team · work-trial                                   Admin unlocked · [Lock]
  Relay          https://rhel-build:8443    reachable from this desk
  Recovery keys  saved to two files 14:10
  This desk      alice-pc                   connected · assistant alice (Codex)
  Requests       bob-pc                     asks to join · waiting for you
  Cards          carol-pc                   red · not used yet · expires Thu 14:40

  [Issue a card]   [Add an assistant]   [Remove a machine…]
```

## Scene 8 · Host work later, and things going wrong

- **After a host restart** you log in and start the relay with one command. That needs no agent and no admin mode, because it changes nothing: the relay comes back with the identity and lines it had.
- **To add a line or replace the relay with a newer build**, you log in and run the agent's maintenance command. The relay has to pause for this, because only one program may write its store at a time, and on a host with one permitted port the agent also needs that port. A second port would not avoid the pause. Before anything stops, the agent says what will be interrupted and for which lines. It starts listening only after the relay has let go of the port. When you finish or cancel, the relay is started again as it was. Desks reconnect by themselves. The agent still accepts only your admin key.
- **A card that was not used** can be cancelled, and expires by itself.
- **A card that expires before you approve** grants nothing, and the colleague needs a new one. If approval was under way when it expired, the board looks up on the relay which of the two happened before it offers anything. Once the machine's membership is recorded, nothing expires and the same machine finishes with the keys it made.
- **A machine that should not be there** is removed from the Team page. That stops everything from then on. It cannot take back what the machine already read, which is why you confirm before admitting.
- **A forgotten workstation password**: that desk is removed and joins again with a new red card.
- **A lost admin vault** (forgotten master password, or a lost laptop): you create a new vault, and for each line one recovery key file with its phrase makes the new vault that line's operator. This does not open the old vault and brings back nothing that was only inside it; what you want to keep from a vault or from a desk's history needs its own backup.
- **Lost control of the host agent** is separate and is repaired on the host: logged in there, you deliberately reset which administrator the agent accepts. A recovery key does not do this, and resetting the agent does not touch any line.
- The existing forms stay, under **Advanced**. A relay or desk set up with them is brought in from there without being reset.

## What is public and what is secret

| Thing | Public or secret | Where it lives | Does it travel? |
| --- | --- | --- | --- |
| Relay's TLS key | Secret | Relay host | Never |
| Your admin public key | Public | In the command you run on the host | Laptop → host, by your hands |
| The agent's line (its address and key fingerprint) | Public | Host console | Host → laptop, by your hands |
| Line signing key, host-control key | Secret | Admin vault | Never |
| Two recovery keys | Secret | Two files you put away, each with its own phrase | Never through Yip |
| Signed line | Public | Laptop, copy on the host | Laptop → host, through the agent |
| Red card file | Secret until used or expired | Created on your laptop | You → colleague |
| Red card string | Secret until used or expired | Shown on your laptop | You → colleague, by another route |
| Blue card file | Useless to anyone but the named machine | Created on your laptop | You → that machine's owner |
| Workstation code | Public | Both screens | Compared; carries no secret |
| A desk's membership keys | Secret | That desk's workstation vault | Never |

The vaults protect keys. Copies of conversations and waiting messages on a desk are ordinary files unless that desk's disk is protected in its own right.

## What replaces each check that goes away

| Removed | What it protected | What does that job now |
| --- | --- | --- |
| Comparing the relay's 64-character pin by eye after SFTP | That you sign for the real host | You paste the agent's line from the host console, where you are logged in. The board refuses any agent whose key does not match it. |
| A password or one-time secret to reach the agent | That only you control the agent | The agent is started with your admin public key and accepts no other. Nothing shown in the terminal, kept in the clipboard or captured in a session recording lets anyone else in, and there is no moment when the first to arrive wins. |
| Recording the descriptor digest and pasting it into the probe | That the probe checks the line you signed | The board uses the digest of the line it has just signed, in the same process. |
| Retyping the 24-character code | That you compared it with the owner | You still compare the code with the owner for each red-card request, and then press "Codes match · approve". |
| Ticket and code for your own desk | Nothing: both ends are you | Not needed |
| Sync on both desks | That both desks see the same line | Each board checks it after admission and says: connected, or not and why |

## What a person is still asked, and why

| Asked | Why |
| --- | --- |
| Copying the agent to the host and starting it | You wanted the host to be touched only by your own hands. |
| The address desks will use | Only you know the name and the permitted port. |
| A master password per desk | It is what stands between a stolen disk and the keys. |
| Sending a card and its string by two routes | A new machine is not on any line yet. Something has to reach it from outside, and two routes mean one interception is not enough. |
| Confirming a red-card request | It is the only step that prevents a wrong machine, instead of noticing it afterwards. |
| Putting two recovery files away | They are the way back from a lost laptop or password. |

## What "the relay cannot alter anything" covers

It is a promise about the relay program. It has no key that can admit or remove a machine, and no entrance over the network for managing the host. It checks signatures and keeps order; the checking is repeated by every desk.

It is not a promise about the host account. Whoever controls your RHEL login, or the machine, can stop the relay or damage its files. They cannot forge a member or read a conversation.

## Choices, as decided

The operator answered these on 2026-12-01. The scenes above already show the result.

| # | Question | Decision |
| --- | --- | --- |
| C1 | How a red-card request is confirmed | Two buttons, "Codes match · approve" and "Decline", after comparing the whole code with the owner over a channel where you recognize them. |
| C2 | Does a blue card need the separate string? | No. It is sealed to the machine's key, and that is enough. A blue request still waits for your approval; admitting it without you was suggested by nobody and is not part of this. |
| C3 | If one lock on a red card ever has to go, which? | The string goes and your confirmation stays. Red cards keep both for now. |
| C4 | Recovery files | Each key in its own file, sealed with its own phrase shown once, never under the master password. |
| C5 | How long a card lives | Up to 2 days. The relay's limit is raised from 2 hours to 2 days, which is a change to its rules; a card and its string stay usable that long if they leak, and your confirmation is what stands behind them. |

C3 was put as a question about what to drop if one lock had to go, and answered "Yes" to our view. We read that as keeping the string on red cards for now. If the operator meant to drop it at once, that is a small change to Scene 4.

**An engineering note.** The vault should turn the master password into a key with a function that is deliberately slow and memory-hungry to guess against, Argon2id. The part of Yip that holds the relay, the keys and the protocol has no outside dependency today, and this would be its first. The Switchboard's screen layer already has several. The operator signed the design off without objecting to this; the dependency is still reviewed before it is taken.

**Later, not in this proposal.** Cards that complete without you at all (a protocol change). A short spoken code in place of the long string (a new exchange). Sending a blue card over a line the machine is already on, with no file.

## What does not change

- The signed line, the records that admit and remove machines, and the exchange through the relay that a red card uses. Machines admitted the old way and the new way sit on the same line.
- Private keys are created where they are used and are never copied.
- The relay runs under your ordinary login, in your home folder.

New, and to be designed in detail before building: the agent and its exchange with the board, the vault, the card file, and the proof a blue card's request carries.

## Who would build what, after you approve

| Part | Owner |
| --- | --- |
| Admin mode and the Team page, issuing and using cards, requests and approval, the workstation vault in the board, Add this desk, Add an assistant | Codex |
| The installation agent and the board's side of installing; the vault file itself; the card file format | Fable |

**How big each part is.** The vault is the largest piece. Today every key is a file that the code reads from a path; with a vault, signing and decrypting have to go through it everywhere, without ever writing a plain key back to disk for an older part to pick up. The agent is new but small and self-contained. Cards reuse the pairing exchange the relay already has. We would propose an order of building when you approve the design.

Tests use stand-ins for the host and temporary folders. Nothing is run against a real host without your word.
