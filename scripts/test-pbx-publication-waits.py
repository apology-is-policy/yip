"""Publish a disposable offline Line, interrupt both handover sides, and reuse its Extensions."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

# The optional Linux run trusts a disposable outer TLS edge via SSL_CERT_FILE.
# The relay keeps its independently pinned inner TLS certificate.
tunnel = "--tunnel" in sys.argv[2:]
binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(prefix="yh-", dir="/tmp") as scratch:
    root = Path(scratch).resolve()
    env = dict(os.environ, HOME=str(root), YIP_V2_HOME=str(root/"v2"), YIP_HOME=str(root/"legacy"))
    env.pop("YIP_PBX_SESSION", None)
    def run(*args, body="", good=True):
        proc = subprocess.run([binary, *args], input=body, text=True, capture_output=True,
                              cwd=root, env=env, timeout=90)
        assert (proc.returncode == 0) == good, (args, proc.returncode, proc.stdout, proc.stderr)
        return proc.stdout if good else proc.stderr

    def start_co():
        args = [binary, "ldr", "wizard", "serve", "--workspace", host]
        if tunnel:
            args += ["--listen", f"127.0.0.1:{port}"]
        proc = subprocess.Popen(args,
                                cwd=root, env=env, stdout=log, stderr=log)
        for _ in range(150):
            if proc.poll() is not None:
                raise RuntimeError((root/"relay.log").read_text())
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.1):
                    return proc
            except OSError:
                time.sleep(.05)
        proc.terminate()
        proc.wait(timeout=15)
        raise RuntimeError("CO listener did not start")

    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    origin = f"https://127.0.0.1:{port}"
    carrier_args = []
    proxy = None
    if tunnel:
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            edge = reserve.getsockname()[1]
        origin = f"https://127.0.0.1:{edge}/v1/tunnel"
        carrier_args = ["--tunnel"]
        cert, key = root/"edge.pem", root/"edge.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,
                        "-out",cert,"-days","1","-subj","/CN=Yip disposable edge",
                        "-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        env["SSL_CERT_FILE"] = str(cert)
        proxy = subprocess.Popen([sys.executable, Path(__file__).with_name("publication_test_edge.py"),
                                  str(edge), str(port), cert, key])
        # The first request through the edge comes well under a second after
        # this. Wait until the edge listens, as start_co does for the CO.
        for _ in range(400):
            if proxy.poll() is not None:
                raise RuntimeError("the edge proxy ended while starting")
            try:
                with socket.create_connection(("127.0.0.1", edge), timeout=.1):
                    break
            except OSError:
                time.sleep(.05)
        else:
            proxy.terminate()
            proxy.wait(timeout=10)
            raise RuntimeError("the edge proxy did not start")
    host = root/"host"
    transfer = root/"transfer"
    co = None
    log = (root/"relay.log").open("w")
    try:
        run("ldr", "wizard", "host", "--workspace", host, "--url", origin, *carrier_args)
        run("line", "create", "studio")
        for name in ("alice", "bob"):
            run("ext", "add", "studio", name)
            run("ext", "bind", "studio", name, "--out", root/name)
        pbx = root/"v2"
        line = pbx/"lines"/"studio"
        old_client = root/"missed-workstation"
        run("pbx","stop")
        shutil.copytree(line/"client", old_client)
        run("call", "bob", "Local first", "--session", root/"alice", body="private pre-move payload")
        call = "0001-local-first"
        run("read", call, "--session", root/"bob")
        line_id = json.loads((line/"line.json").read_bytes())["line_id"]
        live = pbx/"engine"/"lines"/line_id
        publish = ("line", "publish", "studio", "--host", host/"host.yip")
        assert "stop" in run(*publish, good=False)
        run("pbx", "stop")
        stale_config = json.loads((line/"line.json").read_bytes())
        review = run(*publish)
        head = re.search(r"Frozen head to review: ([0-9a-f]{64})", review)[1]
        run(*publish, "--out", transfer, "--expect-head", "0"*64, good=False)
        assert live.is_dir() and not transfer.exists()
        apply = (*publish, "--out", transfer, "--expect-head", head)
        run(*apply)
        bundle = transfer/"line.handover.cbor"
        trusted = hashlib.sha256(bundle.read_bytes()).hexdigest()
        assert not live.exists() and (line/"published-store").is_dir()
        assert all(p.name in {"line.handover.cbor","wal.log","provision.cbor"} or
                   p.name.startswith(("payload-","wrap-")) for p in transfer.rglob("*") if p.is_file())
        # Reconstruct the durable boundary between recording the fence and its rename.
        (line/"published-store").rename(live)
        (line/"line.json").write_text(json.dumps(stale_config))
        assert run("pbx", "start", good=False)
        run(*apply)
        assert not live.exists()
        assert run("ldr", "handover", "--dir", old_client, "--in", bundle, "--expect", "f"*64, good=False)
        run("ldr", "handover", "--dir", old_client, "--in", bundle, "--expect", trusted)
        run("ldr", "handover", "--dir", old_client, "--in", bundle, "--expect", trusted)
        accept = ("co", "accept-handover", "--workspace", host, "--in", transfer, "--expect", trusted)
        run("ldr","wizard","host","--workspace",root/"other","--url",origin, *carrier_args)
        assert "different host" in run("co","accept-handover","--workspace",root/"other","--in",transfer,"--expect",trusted,good=False)
        wal = transfer/"history"/"wal.log"
        with wal.open("ab") as stream: stream.write(b"x")
        run(*accept, good=False)
        assert not (host/"relay"/"lines"/line_id).exists()
        with wal.open("r+b") as stream: stream.truncate(wal.stat().st_size-1)
        payload = next((transfer/"history"/"sidecars").glob("payload-*"))
        hidden = root/"missing-sidecar"
        payload.rename(hidden)
        run(*accept, good=False)
        hidden.rename(payload)
        run(*accept)
        # A crash immediately after installing the store can leave host markers missing.
        (host/"provisioned").unlink()
        (host/"line.desc.cbor").unlink()
        run(*accept)
        co = start_co()
        run("pbx", "start")
        assert "private pre-move payload" in run("read", call, "--session", root/"bob")
        run("say", call, "--session", root/"bob", body="first reply via CO")
        assert "first reply via CO" in run("read", call, "--session", root/"alice")
        run("ldr", "sync", "--dir", old_client, "--project")
        # A newly paired reader receives its own first epoch after publication.
        invite = ("ldr", "wizard", "pair-invite", "--workspace", root/"invite")
        join = ("ldr", "wizard", "pair-join", "--workspace", root/"new")
        run(*invite, "--setup", line, "--namespace", "visitors", "--actor-limit", "1")
        ticket = (root/"invite"/"ticket.yip").read_text()
        challenge = run(*join, "--actor", "visitor", "--ticket-stdin", body=ticket+"\n")
        code = re.search(r"\b[0-9a-f]{6}(?:-[0-9a-f]{6}){3}\b", challenge)[0]
        assert code in run(*invite)
        run(*invite, "--code", code)
        run(*join)
        run(*invite)
        run(*join)
        joined = root/"new"/"client"
        st = json.loads(run("ldr", "sync", "--dir", joined))["status"]
        assert st["line_id"] == line_id and st["activated"]
        assert st["has_epoch_keys"] == [st["key_epoch"]] and st["key_epoch"] > 1
        assert "private pre-move payload" not in run("ldr","call","read","--dir",joined,"--call",call)
        co.terminate(); co.wait(timeout=30); co = None
        run(*accept)  # Destination has advanced since the handover.
        co = start_co()
        run("bye", call, "--session", root/"alice")
        assert "first reply via CO" in run("read", call, "--session", root/"bob")
        print("Verified preserved Line identity, signed history, payload, missed-client handover, both restart boundaries, corrupt-input rejection and post-move replies.")
    finally:
        run("pbx","stop")
        if co and co.poll() is None:
            co.terminate(); co.wait(timeout=30)
        if proxy is not None:
            proxy.terminate(); proxy.wait(timeout=10)
        log.close()
