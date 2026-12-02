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

binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(dir="/tmp", prefix="yip-team-") as tmp:
    root = Path(tmp)
    env = dict(os.environ, HOME=tmp, YIP_V2_HOME=str(root/"v2"), YIP_HOME=str(root/"home"))
    def launch():
        return subprocess.Popen([binary, "ldr", "team-board"], cwd=root, env=env,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    board = launch()
    def step(action, *values, error=False):
        board.stdin.write(json.dumps(dict(Action=action, Values=values))+"\n")
        board.stdin.flush()
        line = board.stdout.readline()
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
        # The host holds no line until both phrases are acknowledged.
        ready = step("confirm")
        assert "Ready" in ready["Detail"]
        end()
        assert agent.wait(timeout=20)==0
        board = launch()
        assert not step("status")["Unlocked"]
        step("unlock", pw)
        assert "Ready" in step("line/office")["Detail"]
        for path in (root/"v2").rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                assert pw.encode() not in data and phrase.encode() not in data, path
        print("PASS: admin create, lock, unlock, pinned host handoff, recovery files, Line initialization, restart")
    finally:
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
