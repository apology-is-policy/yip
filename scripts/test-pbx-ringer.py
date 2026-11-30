#!/usr/bin/env python3
"""Two packaged provider launches, real stdio MCP and isolated provider transports."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import tempfile
import threading
import time

binary = Path(sys.argv[1]).resolve()
thread_id = "aabbccdd-1234-5678-9876-543210fedcba"

# Provider stand-ins read the same launch arguments as the interactive programs.
# The Codex queue recipient is a local file. No model or live chat is contacted.
provider = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if args[:1] == ['queue']:
    assert args[1] == '--thread' and args[3] == '--message'
    with open(os.environ['TRIAL_QUEUE'], 'a') as output:
        print(json.dumps([args[2], args[4]]), file=output)
    sys.exit(0)
assert os.path.samefile(os.getcwd(), os.environ['TRIAL_CHECKOUT'])
if Path(sys.argv[0]).name == 'codex':
    assert args[::2] == ['-c', '-c', '-c']
    config = dict(s.split('=', 1) for s in args[1::2])
    cmd = json.loads(config['mcp_servers.yip.command'])
    argv = json.loads(config['mcp_servers.yip.args'])
    env = {'YIP_V2_HOME': json.loads(config['mcp_servers.yip.env.YIP_V2_HOME'])}
else:
    assert args[0] == '--mcp-config'
    assert args[2:] in ([], ['--dangerously-load-development-channels', 'server:yip'])
    config = json.loads(args[1])['mcpServers']['yip']
    cmd, argv, env = config['command'], config['args'], config['env']
os.execve(cmd, [cmd, *argv], dict(os.environ, **env))
"""


class Peer:
    def __init__(self, stack, name, mode, root, env):
        self.mode = mode
        self.inbox = queue.Queue()
        self.notices = []
        self.number = 0
        self.proc = subprocess.Popen(
            [binary, 'pbx', 'launch', mode, '--session', root/name, '--workspace', env['TRIAL_CHECKOUT']],
            cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        stack.callback(self.close)
        def collect():
            for line in self.proc.stdout:
                self.inbox.put(json.loads(line))
            self.inbox.put(None)
        threading.Thread(target=collect, daemon=True).start()
        reply = self.request('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {}})
        assert name in reply['instructions']
        self.send('notifications/initialized', {})
        names = {t['name'] for t in self.request('tools/list', {})['tools']}
        assert 'ring' in names and 'bind' not in names and 'hold' not in names
        if mode == 'claude-channels':
            probe = self.notice('channel_ack')
            self.tool('channel_ack', id=probe)
        self.tool('ring')

    def close(self):
        if self.proc.stdin.closed:
            return
        self.proc.stdin.close()
        if self.proc.wait(timeout=15) != 0:
            raise RuntimeError('PBX Ringer exited with an error')

    def send(self, method, params, with_id=False):
        frame = dict(jsonrpc='2.0', method=method, params=params)
        if with_id:
            self.number += 1
            frame['id'] = self.number
        self.proc.stdin.write(json.dumps(frame) + '\n')
        self.proc.stdin.flush()

    def receive(self):
        msg = self.inbox.get(timeout=25)
        if msg is None:
            raise RuntimeError('Unexpected end of MCP connection')
        if msg.get('method') == 'notifications/claude/channel':
            self.notices.extend(msg['params']['content'].splitlines()[1:])
        return msg

    def request(self, method, params):
        self.send(method, params, True)
        while True:
            msg = self.receive()
            if msg.get('id') == self.number:
                return msg['result']

    def notice(self, contains):
        while True:
            for i, msg in enumerate(self.notices):
                if contains in msg:
                    return self.notices.pop(i).split()[0]
            self.receive()

    def tool(self, name, *, fail=False, **args):
        params = {'name': name, 'arguments': args}
        if self.mode == 'codex':
            params['_meta'] = {'threadId': thread_id}
        out = self.request('tools/call', params)
        text = out['content'][0]['text']
        assert bool(out.get('isError')) == fail, (name, text)
        return text


def queued_notice(path, contains):
    end = time.monotonic() + 20
    while time.monotonic() < end:
        if path.exists():
            for record in path.read_text().splitlines():
                dest, body = json.loads(record)
                assert dest == thread_id
                for line in body.splitlines()[1:]:
                    if contains in line:
                        return line.split()[0]
        time.sleep(.1)
    raise RuntimeError('No queued notification for ' + contains)


with tempfile.TemporaryDirectory(prefix='yip-ring-', dir='/tmp') as tmp, ExitStack() as stack:
    root = Path(tmp)
    programs = root/'bin'
    programs.mkdir()
    for program in ('codex', 'claude'):
        path = programs/program
        path.write_text(provider)
        path.chmod(0o700)
    checkout = root/'project with spaces'
    checkout.mkdir()
    spool = root/'queue'
    env = dict(os.environ, HOME=tmp, YIP_V2_HOME=str(root/'v2'),
               YIP_HOME=str(root/'legacy'), YIP_ROOT=str(root/'old-line'),
               TRIAL_QUEUE=str(spool), TRIAL_CHECKOUT=str(checkout),
               PATH=str(programs) + os.pathsep + os.environ['PATH'])
    env.pop('YIP_PBX_SESSION', None)

    def run(*args, body=''):
        p = subprocess.run([binary, 'pbx', *args], env=env, cwd=root, input=body,
                           text=True, capture_output=True, timeout=45)
        assert p.returncode == 0, (args, p.stderr)
        return p.stdout.strip()

    # Keep a process handle to precisely the disposable daemon we crash.
    daemon = subprocess.Popen([binary, 'pbx', 'serve'], env=env, cwd=root)
    def stop_trial():
        if daemon.poll() is None:
            daemon.terminate()
            daemon.wait(timeout=15)
        run('stop')  # also stop any daemon started by a recovering Ringer
    stack.callback(stop_trial)
    deadline = time.monotonic() + 15
    while run('status') == 'PBX stopped':
        assert daemon.poll() is None and time.monotonic() < deadline, 'PBX startup'
        time.sleep(.05)
    run('line', 'create', 'studio')
    for name in ('alice', 'bob'):
        run('ext', 'add', 'studio', name)
        run('ext', 'bind', 'studio', name, '--out', root/name)

    alice = Peer(stack, 'alice', 'codex', root, env)
    bob = Peer(stack, 'bob', 'claude-channels', root, env)
    alice.tool('hold', fail=True, resource='mac')
    write_id = secrets.token_hex(16)
    args = dict(peer='bob', subject='Local agents', body='Amber glass', request_id=write_id)
    opened = alice.tool('call', **args)
    cid = opened.split()[1]
    event = bob.notice('PBX CALL_OPEN ' + cid)
    assert 'Amber glass' in bob.tool('read', call=cid)
    assert event in bob.tool('deliveries')
    assert 'outside' in alice.tool('delivery_ack', id=event, fail=True)
    bob.tool('delivery_ack', id=event)
    assert event not in bob.tool('deliveries')

    daemon.kill()
    daemon.wait(timeout=15)
    time.sleep(2.5)  # Both attached dispatchers encounter an unavailable PBX.
    assert run('status') == 'PBX stopped'
    assert opened == alice.tool('call', **args)
    bob.tool('say', call=cid, body='Amber glass received')
    reply = queued_notice(spool, 'PBX CALL_TURN ' + cid)
    transcript = alice.tool('read', call=cid)
    assert transcript.count('Amber glass') == 2 and 'Amber glass received' in transcript
    alice.tool('delivery_ack', id=reply)
    assert alice.tool('result', request_id=write_id) == opened
    alice.close()
    alice = Peer(stack, 'alice', 'codex', root, env)
    assert reply not in alice.tool('deliveries')
    alice.tool('delivery_ack', id=reply)
    alice.tool('bye', call=cid)
    bob.tool('bye', call=cid)
    assert 'Status: resolved' in alice.tool('read', call=cid)
    run('ext', 'unbind', 'studio', 'bob')
    assert 'stale' in bob.tool('ring', fail=True)
    run('ext', 'bind', 'studio', 'bob', '--out', root/'replacement')
    assert 'stale' in bob.tool('read', call=cid, fail=True)
    assert 'Status: resolved' in run('read', cid, '--session', root/'replacement')
    alice.close()
    plain = Peer(stack, 'alice', 'claude', root, env)
    assert 'Amber glass received' in plain.tool('read', call=cid)
    assert not (root/'legacy').exists() and not (root/'old-line').exists()
    print('PASS: Codex queue and Claude Channels, addressed receipts, idle wake, restart, retry, replacement and state isolation.')
