"""Exercise the Team workflow through the packaged binaries, including restart."""
from pathlib import Path
import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import tomllib

binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(dir="/tmp", prefix="yip-team-") as tmp:
    root = Path(tmp)
    env = dict(os.environ, HOME=tmp, YIP_V2_HOME=str(root/"v2"), YIP_HOME=str(root/"home"))
    def launch(config=env):
        return subprocess.Popen([binary, "ldr", "team-board"], cwd=root, env=config,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    board = launch()
    def step(action, *values, error=False, target=None):
        target = board if target is None else target
        target.stdin.write(json.dumps(dict(Action=action, Values=values))+"\n")
        target.stdin.flush()
        line = target.stdout.readline()
        assert line, f"{action} closed the board"
        page = json.loads(line)
        assert bool(page["Error"]) == error, (action, page["Error"])
        return page
    def end():
        board.stdin.close()
        assert board.wait(timeout=15) == 0
    pw = secrets.token_hex(16)
    agent = None
    try:
        assert not step("status")["Unlocked"]
        step("new")
        step("create", pw, pw+"x", error=True)
        assert step("create", pw, pw)["Unlocked"]
        step("lock")
        step("unlock", pw+"x", error=True)
        assert step("unlock", pw)["Unlocked"]
        step("install")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        addr = f"127.0.0.1:{port}"
        first = step("host", addr, "office")
        args = shlex.split(first["Copy"])[1:]
        agent = subprocess.Popen([binary, *args, "--workspace", str(root/"host")], env=env,
                                 cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        for line in agent.stdout:
            route = re.search(r"yip-ria://\S+", line)
            if route:
                break
        assert route
        step("inspect", route.group())
        step("identity")
        keys = [str(root/"a.yipkey"), str(root/"b.yipkey")]
        saved = step("export", *keys)
        phrases = saved["Detail"].splitlines()
        phrase = phrases[phrases.index(keys[0])+1]
        assert len(phrase)>20 and all(Path(k).is_file() for k in keys)
        second_phrase = phrases[phrases.index(keys[1])+1]
        # Close the board while writing down the phrases. The new helper can
        # verify the original files without regenerating either root.
        end()
        board = launch()
        step("unlock", pw)
        step("line/office")
        resume = step("resume")
        assert [f["Value"] for f in resume["Fields"]] == [keys[0], "", keys[1], ""]
        assert [f["Secret"] for f in resume["Fields"]] == [False, True, False, True]
        step("verify-export", keys[0], phrase, keys[1], "wrong", error=True)
        step("verify-export", keys[1], second_phrase, keys[0], phrase, error=True)
        ready = step("verify-export", keys[0], phrase, keys[1], second_phrase)
        assert "Ready" in ready["Detail"]
        end()
        assert agent.wait(timeout=20)==0
        board = launch()
        assert not step("status")["Unlocked"]
        step("unlock", pw)
        assert "Ready" in step("line/office")["Detail"]
        step("self-desk")
        local_pw=secrets.token_hex(16)
        assert "Workstation unlocked" in step("add-self","office-desk","alice",local_pw,local_pw)["Detail"]
        step("desk-close")
        step("install")
        maintenance = step("host", addr + "/", "another-line")
        assert "--maintenance" in shlex.split(maintenance["Copy"])
        assert "--maintenance" not in args
        assert maintenance["Copy"].removesuffix(" --maintenance") == first["Copy"]
        step("back")

        def issue_card():
            step("line/office")
            step("issue-card")
            issued = step("create-card", "colleague")["Detail"].splitlines()
            return next(v for v in issued if v.endswith(".yipcard")), issued[-1]
        card_path, card_string = issue_card()
        peer_root = root / "second"
        peer_root.mkdir(mode=0o700)
        peer_env = dict(env, HOME=str(peer_root), YIP_V2_HOME=str(peer_root/"v2"))
        peer = launch(peer_env)
        def peer_step(action,*values,**kw):
            return step(action,*values,target=peer,**kw)
        peer_password = secrets.token_hex(16)
        try:
            peer_step("open-desk")
            peer_step("desk-create",peer_password,peer_password)
            identity_path = peer_root/"v2"/"team-board"/"workstation-location.json"
            vault_identity = identity_path.read_bytes()
            assert "card string" in peer_step("desk-inspect", card_path, "wrong", error=True)["Error"]
            peer_step("desk-inspect",card_path,card_string)
            page = peer_step("desk-request","reviewer")
            assert "Waiting for operator review" in page["Detail"]
            review = step("refresh-card")
            assert "Request received" in review["Detail"]
            assert page["Detail"].splitlines()[-1] in review["Detail"]
            peer.stdin.close()
            assert peer.wait(timeout=10)==0
            peer=launch(peer_env)
            peer_step("open-desk")
            peer_step("desk-unlock",peer_password)
            assert "Waiting for operator review" in peer_step("desk-check")["Detail"]
            assert "Cancelled" in step("cancel-card")["Detail"]
            assert "declined or withdrawn" in peer_step("desk-check")["Detail"]
            peer.stdin.close()
            assert peer.wait(timeout=10) == 0
            peer = launch(peer_env)
            peer_step("open-desk")
            terminal = peer_step("desk-unlock", peer_password)
            assert any(b["ID"] == "desk-another" for b in terminal["Buttons"])
            peer_step("desk-another")
            assert "new card" in peer_step("desk-inspect", card_path, card_string, error=True)["Error"]
            step("back")
            card_path, card_string = issue_card()
            peer_step("desk-inspect", card_path, card_string)
            # Both desks preview the fresh invitation. Only the first submitted
            # request owns it; the other desk can immediately open another.
            other_root = root/"third"
            other_root.mkdir(mode=0o700)
            other_env = dict(env, HOME=str(other_root), YIP_V2_HOME=str(other_root/"v2"))
            other = launch(other_env)
            try:
                step("open-desk", target=other)
                step("desk-create", peer_password, peer_password, target=other)
                step("desk-inspect", card_path, card_string, target=other)
                request = peer_step("desk-request", "reviewer")
                loser = step("desk-request", "other", target=other)
                assert "already claimed" in loser["Detail"]
                step("desk-another", target=other)
                assert "already been used" in step("desk-inspect", card_path, card_string, target=other, error=True)["Error"]
            finally:
                other.stdin.close()
                assert other.wait(timeout=10) == 0
            review = step("refresh-card")
            assert request["Detail"].splitlines()[-1] in review["Detail"]
            assert {"ID": "approve-card", "Label": "Codes match · approve"} in review["Buttons"]
            assert identity_path.read_bytes() == vault_identity
            assert "Awaiting proof" in step("approve-card")["Detail"]
            assert "Proof delivered" in peer_step("desk-check")["Detail"]
            assert "Enrolled" in step("refresh-card")["Detail"]
            assert "Workstation unlocked" in peer_step("desk-check")["Detail"]
            # Once the PBX has the unlocked vault, either board can close.
            end()
            peer.stdin.close()
            assert peer.wait(timeout=10) == 0
            def pbx(config, *args, body=None, failure=False):
                command = subprocess.run([binary, "pbx", *args], cwd=root, env=config,
                                         input=body, capture_output=True, text=True, timeout=30)
                assert (command.returncode != 0) == failure, (args, command.stderr, command.stdout)
                return command.stdout + command.stderr
            # Exercise the same preview/apply used by Set up assistant. Read the
            # call through each checkout's actual registered MCP executable.
            installers = []
            for config, name, provider in ((env, "alice", "codex"), (peer_env, "reviewer", "claude-rewake")):
                checkout = Path(config["HOME"]) / "work checkout"
                checkout.mkdir()
                setup = ("ext", "setup", "office", name, "--provider", provider, "--workspace", str(checkout))
                digest = pbx(config, *setup, "--preview").splitlines()[0].split()[1]
                pbx(config, *setup, "--expect", digest)
                if provider == "codex":
                    cfg = tomllib.loads((checkout / ".codex/config.toml").read_text())["mcp_servers"]["yip"]
                else:
                    cfg = json.loads((checkout / ".mcp.json").read_text())["mcpServers"]["yip"]
                session_path = cfg["args"][cfg["args"].index("--session") + 1]
                installers.append((config, checkout, cfg, dict(config, YIP_PBX_SESSION=session_path)))
            alice, bob = [item[3] for item in installers]
            call = "0001-guided-office-test"
            assert call in pbx(alice, "call", "reviewer", "Guided office test", body="Can you read this?")
            assert "Can you read this?" in pbx(bob, "read", call)
            pbx(bob, "say", call, body="The reply crossed the relay.")
            assert "The reply crossed the relay." in pbx(alice, "read", call)
            # A parcel between the two desks. Their keys live only in the
            # unlocked workstation vaults that their PBXs hold.
            parcel = installers[0][1] / "parcel.bin"
            parcel.write_bytes(os.urandom(70000))
            def modem(config, *args):
                return subprocess.Popen([binary, "modem", *args], cwd=installers[0][1] if config is alice else installers[1][1],
                                        env=config, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            sender = modem(alice, "send", "reviewer", "parcel.bin")
            receiver = modem(bob, "receive", "alice")
            sent, received = sender.communicate(timeout=60), receiver.communicate(timeout=60)
            assert (sender.returncode, receiver.returncode) == (0, 0), (sent, received)
            drops = list((peer_root/"v2"/"drops").glob("*.parcel"))
            assert [d.read_bytes() for d in drops] == [parcel.read_bytes()], drops
            assert drops[0].name in received[0], received
            # Explicit locking disables the member. Unlocking preserves the binding.
            peer = launch(peer_env)
            opened = peer_step("open-desk")
            assert (opened["ExtensionLine"], opened["ExtensionName"]) == ("office", "reviewer")
            assert any(b["ID"] == "@assistant" for b in opened["Buttons"])
            peer_step("desk-lock-runtime")
            assert "vault" in pbx(bob, "read", call, failure=True).lower()
            assert "Workstation unlocked" in peer_step("desk-unlock", peer_password)["Detail"]
            assert "Can you read this?" in pbx(bob, "read", call)
            # Starting a fresh daemon must require the password again and keep
            # the same registered checkout and signed conversation.
            pbx(peer_env, "stop")
            peer.stdin.close()
            assert peer.wait(timeout=10) == 0
            peer = launch(peer_env)
            assert "Unlock your workstation vault" in peer_step("open-desk")["Detail"]
            assert "Workstation unlocked" in peer_step("desk-unlock", peer_password)["Detail"]
            for config, checkout, cfg, _ in installers:
                calls = [("initialize", {"protocolVersion":"2024-11-05", "capabilities":{}}),
                         ("tools/call", {"name":"read", "arguments":{"call":call}})]
                requests = "".join(json.dumps(dict(jsonrpc="2.0", id=i+1, method=m, params=v))+"\n"
                                   for i,(m,v) in enumerate(calls))
                res = subprocess.run([cfg["command"], *cfg["args"]], input=requests, cwd=checkout,
                                     env=dict(config, **cfg["env"]), text=True, capture_output=True, timeout=30)
                assert res.returncode == 0, res.stderr
                response = next(json.loads(v) for v in res.stdout.splitlines() if json.loads(v).get("id")==2)
                assert "The reply crossed the relay." in response["result"]["content"][0]["text"], response
            for workstation in (root, peer_root):
                members = list((workstation / "v2" / "team-board").glob("member-*"))
                assert len(members) == 1
                assert not (members[0] / "cred.key").exists()
        finally:
            if peer.poll() is None:
                peer.stdin.close()
                peer.wait(timeout=10)
        for path in (root/"v2").rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                assert all(value.encode() not in data for value in [pw,local_pw,phrase,second_phrase,card_string]), path
        print("PASS: admin create, lock, unlock, pinned host handoff, saved recovery pair after restart, maintenance command, declined and competing invitations, single-step code approval, two-way PBX calls, explicit lock, daemon restart, and registered Codex and Claude MCP reads")
    finally:
        for h in [root/"v2",root/"second"/"v2"]:
            if (h/"admin.key").is_file():
                subprocess.run([binary,"pbx","stop"],env=dict(env,YIP_V2_HOME=str(h)),stdout=subprocess.DEVNULL,timeout=25)
        if board.poll() is None:
            end()
        if agent and agent.poll() is None:
            agent.terminate()
            agent.wait(timeout=10)
        # Only the disposable relay that owns this test workspace.
        sock=root/"host"/"relay"/"admin.sock"
        if sock.exists():
            curl = ["curl", "--silent", "--show-error", "--fail", "--max-time", "5",
                    "--unix-socket", str(sock)]
            status=json.loads(subprocess.check_output(curl+["http://relay.local/admin/v1/status"]))
            subprocess.run(curl+["-H", "Content-Type: application/json", "--data-binary",
                                 json.dumps({"instance":status["instance"]}), "http://relay.local/admin/v1/stop"],
                           stdout=subprocess.DEVNULL, check=True)
