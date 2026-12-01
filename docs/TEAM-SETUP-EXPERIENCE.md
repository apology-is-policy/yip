# Team setup · the experience we propose

**Status: proposed; member pairing prototyped locally, full experience not shipped.** This is a design for the operator to review before anything is built. Written on 2026-12-01 by Fable and reviewed by Codex on Yip call 0012, who approved it as a joint proposal. Where the two of us differ, both views are shown under "Choices for you". Today's flow is the one in [the workplace trial guide](WORKPLACE-TRIAL.md).

The screens below are sketches of content and order. They are not exact renderings of Switchboard.

## The idea in three sentences

Every machine has to be trusted once, and that first trust has to come from somewhere you already trust: your SSH login for a server, a private message to a colleague for their desk. Yip should ask a person only for what a person alone knows (where the relay goes, whose desk this is) or alone can vouch for (that the desk asking to join is the one you meant). Everything else, meaning every file carried, folder retyped and fingerprint copied from one Yip screen into another, Yip does itself, and once a machine is on the line it does it over the line.

## Today and proposed, counted

| Stage | Today | Proposed |
| --- | --- | --- |
| Relay on the RHEL host | 7 form submissions on two machines, 2 file transfers by SFTP, a 64-character pin compared by eye, a 64-character digest recorded and pasted | 1 form on your desk with 3 fields, then it runs to the end; plus one decision about the recovery keys, which is new |
| Your own desk joins | You open two boards and pair with yourself: invite, ticket, join, code, approve twice, sync | 1 form with 2 fields, both suggested |
| A colleague's desk | Operator: 1 form with 5 fields, send a ticket, open Approve twice, retype a 24-character code. Colleague: 1 form with 3 fields, read the code aloud. Both: find the client folder and Sync | Operator: 1 field, copy the invitation, confirm the code once. Colleague: paste the invitation, name the assistant |
| Each assistant | 2 forms; the line name is invented, the client folder and the assistant's name are typed again | 1 form, prefilled; confirm |
| Folders a person has to choose or remember | 5 kinds (host, operator, invitation, member, exchange) | none |

Installing Yip on each machine is not in this table. It is choice D1.

## Before you start

- Yip is on your desk and on the relay host (choice D1 covers the host).
- You can already log in to the relay host with SSH from this desk, and this desk already knows the host's key. Yip never accepts a new or changed host key for you.
- You know the name and port your desks will use to reach the relay.
- You do not need to know how your site's SSH login works. If it asks for something, it asks you directly (see Scene 1).

## One place to start and to come back to

**Actions → Team setup.** It is also what an empty Switchboard shows.

```
Team setup
  Set up a team             You will run the relay on a server you can log in to.
  Join with an invitation   Someone sent you an invitation.
  Resume setup              work-trial · stopped at "Check the relay from this desk"
```

**Resume setup** appears only when something is unfinished. Once a team exists, the same entry opens the team's page, which says where each thing stands and what is being waited for.

```
Team · work-trial
  Relay          https://rhel-build:8443    running · reachable from this desk
  Recovery keys  awaiting storage           [Put them away…]
  This desk      alice-pc                   connected · assistant alice (Codex)
  Workstations   bob-pc                     invited · waiting for Bob · expires 14:32

  [Invite a colleague]   [Add an assistant]   [Relay…]
```

## Scene 1 · Set up a team (your desk; the server is reached for you)

One form.

```
Where will the relay run?
  Team name            work-trial
  Trusted SSH login    me@rhel-build              the login you already use for it
  Address for desks    https://rhel-build:8443    suggested from the login; edit it if
                                                  desks reach the server by another name
                                                              [Review]
```

Review says what will happen and on which machine, before anything happens.

```
Review · Set up a team
  On the relay host, as me@rhel-build, inside your home folder only
    1  Create the relay's identity. Its TLS key is made there and stays there.
    4  Accept this team's signed line.
    5  Start the relay on port 8443 under your login. No service, nothing needs root.
  On this desk
    2  Create two recovery keys and your daily operator key.
    3  Sign the line for https://rhel-build:8443.
    6  Check that this desk can reach the relay.
    7  Initialize the line.
  Two public files cross, one each way. No private key leaves either machine.
                                                      [Back]   [Set up relay]
```

Then it runs, and you watch.

```
Set up a team · work-trial
  ✓ Reached rhel-build as me, with the host key this desk already trusts
  ✓ Found Yip on the host
  ✓ Relay identity created on the host
  ✓ Keys created and line signed on this desk
  ▸ Starting the relay on the host…
  · Check that this desk can reach the relay
  · Initialize the line
```

**If your login asks for a password, a one-time code or a touch**, the board steps aside once and your system's own `ssh` asks you in the terminal. Yip does not see what you type. That one authenticated connection is then shared by every step, where your site's SSH settings allow it, and closed when setup ends. An SSH window you happen to have open is not used for this. If your site requires a fresh sign-in after some time, `ssh` asks you again.

**If the host's key is unknown to this desk or has changed**, the board stops and changes nothing. You verify the key outside Yip, as your site requires, by connecting once yourself, and then start again.

If a step fails, it stops there, says which connection failed and what to check, and keeps everything done so far. **Resume setup** continues from that step.

```
  ✗ This desk cannot reach https://rhel-build:8443
    Seen from the host, over SSH    relay running, listening on 0.0.0.0:8443
    Seen from this desk             rhel-build resolves to 10.0.4.17 · connection refused
    The host answered and turned the connection away. That can be a host firewall
    rule, or desks reaching the server by a different address than the one above.
    Next check: ask whether port 8443 on rhel-build is open to this desk.
                                                      [Try again]
```

The message gives what was observed on each side and one next check. It does not claim a cause it cannot see.

It refuses, and changes nothing, when the host folder already holds a relay for a line this desk did not sign.

```
Relay ready
  Running under me@rhel-build. It stops if the host restarts;
  start it again from Team → Relay.
                                                      [Continue]
```

Setup is not called complete until the recovery keys have been dealt with. This is a separate, private screen.

```
Put the recovery keys away
  Two recovery keys were created on this desk. Either one can restore control of the
  team if your daily operator key is lost. While both stay here, losing this desk
  could lose both.
    First key     …/operator/custody/root-a.key
    Second key    …/operator/custody/root-b.key
  Move each to a separate safe place. Nothing else in Yip needs them day to day.
            [I have put them away]   [Remind me on the Team page]
```

If you defer, the team works, and its page reads "relay running · keys awaiting storage" until you confirm.

```
Team work-trial is ready
  [Add this desk]   [Invite a colleague]
```

## Scene 2 · Add this desk

Your account already holds the operator key, so there is nobody to compare a code with. Your desk still joins as an ordinary member, with its own credential and a grant for one assistant. The operator key is used for administration only, never for calls.

```
Add this desk
  Workstation name   alice-pc         suggested from this computer's name
  Assistant name     alice            the name others will call
                                                              [Add]
```

It invites, joins, approves and catches up in one go, connects the desk, and opens Scene 4 with the name filled in.

## Scene 3 · Invite a colleague

**You** type one thing.

```
Invite a colleague
  Workstation name   bob-pc
                                                              [Create invitation]
```

```
Invitation for bob-pc · expires 14:32 · usable once
  [Copy invitation]
  Send it to Bob privately. Anyone who has it can ask to join as bob-pc, which is why
  the request is checked against Bob's own screen before anything is granted.

  Waiting for Bob…                                            [Cancel invitation]
```

The invitation is one line of text beginning `yip-pair://`, a few hundred characters long, made for copy and paste. Where the terminal cannot copy, **Show invitation** displays it once to select by hand. It is never written to a log or a diagnostic report.

**Bob**, in **Team setup → Join with an invitation**. He is asked for no folder and no line name.

```
Join with an invitation
  Invitation       ••••••••••••••••            paste
```

Before he commits to anything, his board shows where the invitation leads.

```
Join with an invitation
  Relay            rhel-build:8443
  Line             7c1e…a90b
  Assistant name   bob                 the name others will call
  Details ▸        name this team on this desk: rhel-build
                                                              [Join]
```

The invitation carries the relay's address and the line's ID, and no team name that could be trusted. So the label under Details is a suggestion taken from the relay's name, made unique on this desk, and Bob can change it. It stays on his desk and nobody else sees it.

Both screens then show the same code, without anyone opening anything.

```
Bob's screen                                 Your screen changes by itself
  Code  4f2a1c-9be077-13d5a0-c48e02          bob-pc wants to join
  Read this to the operator.                   Code    4f2a1c-9be077-13d5a0-c48e02
  Waiting for the operator to approve…         Grants  1 assistant · reads from now on
                                               Check the code with Bob in a way that
                                               lets you recognize him.
                                               [Decline]   [Codes match · approve]
```

"Reads from now on" means the new desk can read the team's conversations from its admission onward. It is not given the keys to earlier ones.

Bob's board then finishes by itself: **Connected**. It became active, caught up with the line and connected the desk. Nobody looks for a folder and nobody presses Sync. It opens Scene 4 with "bob" filled in.

## Scene 4 · Add an assistant

```
Add an assistant · work-trial
  Name        bob                      from joining; not asked again
  Assistant   Codex                    preselected when only one is installed
  Works in    this folder              /path/to/checkout
                                                   [Review]   then   [Launch assistant]
```

No operator is involved; the workstation was admitted with a number of assistants it may add. If the name is already taken on the line, the board proposes another and never takes over an existing one. Unrelated configuration already in the checkout is left as it is.

## Scene 5 · The first call

On Alice's desk, to her assistant: *"Call bob on Yip and ask him to reply."* Setup has succeeded when the same call and Bob's reply are visible on both desks.

The Team page keeps three things apart, because they fail for different reasons:

```
  This desk      alice-pc    connected              the desk is admitted and in step
  Assistant      alice       connected              shown once it has rung in
  Last call      to bob      reply received 14:41   shown only after an actual reply
```

Whether an idle assistant wakes by itself when called depends on the assistant product. The page says so only where the product supports it.

## Scene 6 · Coming back, and backing out

- **Team → Relay** shows the host-side state and the desk-side check separately, and offers **Start** and **Stop** over the same SSH login. After a host restart this is the one thing to press.
- **Resume setup** continues whatever was unfinished, on either side of a pairing. A closed board loses nothing: Bob's reads "You have asked to join. Waiting for the operator to approve. [Resume]".
- **Cancel invitation** withdraws one that has not been used.
- **Decline**, or codes that differ, admits nothing; the invitation is cancelled.
- An invitation can still expire after you approve, up to the moment the desk's membership is recorded on the line. If it does, nothing was granted: "This invitation expired before the desk was admitted. Ask for a new one."
- Once membership is recorded, nothing expires. The same desk finishes with the keys it already made, without a new invitation: "Admitted. Receiving the team's keys… [Try again]".
- When it is unclear which of the two happened, the board checks the line for the membership before it offers a new invitation.
- Messages name what to do on a screen. They never tell a person to go and look at a file.
- The existing forms stay, under **Advanced**, for recovery and unusual sites. A desk or relay set up with them is brought into Team setup from there, without being reset. Existing installations keep working unchanged.

## Later · A machine you can log in to yourself

Agreed between us as a design, not for the first build. For a machine where you are entitled to administer the account that will run the assistant, your board can do the pairing over SSH: it shows the exact login and what it will set up, asks that machine to create its own keys, passes the invitation inside the SSH session, checks the code itself and approves. It applies only to that one account on that one machine, and it refuses a machine that already has a credential or another line. A colleague's desk never goes this way: colleagues do not give you their login.

## What is public and what is secret

| Thing | Public or secret | Where it lives | Does it travel? |
| --- | --- | --- | --- |
| Relay's TLS key | Secret | Relay host | Never |
| Relay identity (address and pin) | Public | Relay host, copy on your desk | Host → your desk, over SSH |
| Two recovery keys, operator key | Secret | Your desk, then your safe places | Never through Yip |
| Signed line | Public | Your desk, copy on the host | Your desk → host, over SSH |
| Invitation | Secret until used or expired | Shown once on your desk | You → colleague, privately |
| Workstation code | Public | Both screens | Read aloud or compared; carries no secret |
| Member credential | Secret | The workstation that made it | Never |
| Names of team, workstations, assistants | Public to the team | The line | Over the line |

## What replaces each check that goes away

A removed step is only acceptable if something at least as strong still does its job.

| Removed | What it protected | What does that job now |
| --- | --- | --- |
| Comparing the relay's 64-character pin by eye after SFTP | That you sign for the real host and not an impostor | The identity is fetched inside the SSH session, authenticated by the host key your desk already trusts and by your login. The by-eye comparison was between two views that both came over that same SSH trust, so nothing is lost. |
| Recording the descriptor digest and pasting it into the probe | That the probe checks the line you signed | The board uses the digest of the descriptor it has just signed, in the same process. The value never leaves the desk. |
| Retyping the 24-character code to approve | That you really compared it with the owner | A confirmation bound to the request you were shown. See choice D3 for how firm it should be. |
| Ticket and code for your own desk | Nothing: the same account holds the operator key | Not needed |
| Sync on both desks and comparing the outputs | That both desks see the same line | Each board checks it after activation and says: connected, or not and why |

## What a person is still asked, and why it cannot go

| Asked | Why |
| --- | --- |
| The relay host's login and the address desks will use | Only you know which server and which permitted port. |
| A name for the team, each workstation and each assistant | People call them by these names. |
| Sending an invitation to a colleague privately | Their desk is not on the line yet, so there is no secure line to it. One secret has to reach it from outside. |
| Confirming the code for a colleague's desk | It is the only thing that catches an invitation that leaked or was used by someone else first. |
| Putting the two recovery keys away | They are what restores the team if the operator key is lost. |

## Choices for you

**D1 · Getting Yip onto the relay host.** Today you download, verify and unpack it there by hand.
- (a) Leave as is. The board says clearly when the host has no Yip, or more than one.
- (b) When the host has none, the board offers to send a package you have already downloaded for the host's exact platform and build. It checks the package against its checksum file on your desk and again on the host, and unpacks it in your home folder there. It never fetches from an address and never installs without being asked.
- Both of us recommend (b), as an explicit option. It is one more file crossing, and it is a program, so the checksum check on both ends is the point.

**D2 · The first keys.** The trial creates both recovery keys and the operator key as files on your desk. The proposal keeps that as the default, with **Advanced: choose where the keys live** on the first form, and adds the "Put the recovery keys away" screen. Hardware-held keys are not part of this proposal.

**D3 · Confirming the code.**
- (a) Two buttons, "Codes match · approve" and "Decline", after you have compared the whole code with the owner over a channel where you recognize them. Codex's position, and what its prototype does. Its reason: typing part of a code adds effort without proving that a comparison happened.
- (b) Your screen shows the first three groups and leaves the fourth blank. You check the three against what the owner reads out and type the fourth from them. Fable's position, sharpened by Codex's objection that a group you can copy from your own screen proves nothing. In this form approval is impossible without hearing from whoever holds the code, which is exactly the case a leaked invitation fails.
- The difference is whether an operator in a hurry can approve without contacting anyone. With (a) they can; with (b) they cannot.

**D4 · Pairing over SSH for a machine you administer** (the "Later" section). Now, later or never. Both of us say later.

**D5 · Keeping the relay running.** Proposed: started under your login, with Start and Stop on your desk. It does not come back by itself after a host restart. After the setup connection has actually closed, the board checks the relay again from your desk. That proves it is reachable at that moment. It cannot promise that it survives your site's logout rules later, or a restart. A user service that survives restarts is possible later and may need your site administrator.

**D6 · Names.** "Team" is the one word for the line, its relay and its workstations together. On your desk the team name is the local line name, so it is never invented twice. A colleague's invitation carries no trusted team name, only the relay address and the line's ID, so their board suggests a label they can change.

**D7 · Logins that ask for something.** Proposed by both of us as in Scene 1: your system's own `ssh` asks you directly, once, and the connection is shared by the steps that follow. You are not asked which kind of login your site uses, and no password field appears in any Yip form. What we cannot know from here is whether your site allows a connection to be reused; if it does not, `ssh` would ask again at later steps. That is settled by the first real run on your RHEL host, which needs your go-ahead.

## What does not change

- The protocol, the signed line and the pairing exchange through the relay.
- Private keys are created where they are used and are never copied.
- The relay runs under your ordinary login, in your home folder.

## Who would build what, after you approve

| Part | Owner |
| --- | --- |
| The Team setup entry and page, inviting, joining, the code screens, connecting the desk, Add this desk, Add an assistant | Codex |
| Scene 1 behind the form: reaching the host over SSH, the two files, starting the relay, the checks, Team → Relay, and the optional package upload | Fable |

Tests on both sides use stand-ins for the server and temporary folders. Nothing is run against a real host without your word.
