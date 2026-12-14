#!/usr/bin/env python3
"""Two packaged provider launches, real stdio MCP and isolated provider transports."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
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
assert Path(os.environ['YIP_PBX_SESSION']).is_file()
if Path(sys.argv[0]).name == 'codex':
    assert args[::2] == ['-c'] * 5
    config = dict(s.split('=', 1) for s in args[1::2])
    assert json.loads(config['mcp_servers.yip.default_tools_approval_mode']) == 'approve'
    assert json.loads(config['mcp_servers.yip.tool_timeout_sec']) == 900
    cmd = json.loads(config['mcp_servers.yip.command'])
    argv = json.loads(config['mcp_servers.yip.args'])
    env = {'YIP_V2_HOME': json.loads(config['mcp_servers.yip.env.YIP_V2_HOME'])}
else:
    assert args[0] == '--mcp-config'
    assert args[2] == '--allowedTools'
    tools = args[3].split(',')
    expected = {'ring', 'read', 'call', 'say', 'bye', 'result', 'deliveries', 'delivery_ack', 'note', 'busy', 'presence',
                'roadmap_post', 'roadmap_at', 'roadmap_clear', 'roadmaps', 'broadcasts', 'broadcast_read', 'broadcast_reply', 'resources', 'hold', 'release', 'renew', 'cancel_request', 'queue_history', 'dispute', 'measure', 'attach', 'inbox', 'wait', 'call_status', 'modem_send_file', 'modem_receive_file', 'modem_offer_git', 'modem_git_fetch'}
    if '--dangerously-load-development-channels' in args:
        expected.add('channel_ack')
    assert set(tools) == {'mcp__yip__' + name for name in expected}
    assert args[4:] in ([], ['--dangerously-load-development-channels', 'server:yip'])
    config = json.loads(args[1])['mcpServers']['yip']
    cmd, argv, env = config['command'], config['args'], config['env']
os.execve(cmd, [cmd, *argv], dict(os.environ, **env))
"""


class Peer:
    def __init__(self, stack, name, mode, root, env, *, managed=False):
        self.mode = mode
        self.inbox = queue.Queue()
        self.notices = []
        self.number = 0
        launch = (['ext', 'launch', 'studio', name] if managed else
                  ['launch', mode, '--session', root/name, '--workspace', env['TRIAL_CHECKOUT']])
        self.proc = subprocess.Popen(
            [binary, 'pbx', *launch],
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
        assert 'ring' in names and 'bind' not in names and 'hold' in names and 'bay_recover' not in names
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

    def receive(self, timeout=25):
        msg = self.inbox.get(timeout=timeout)
        if msg is None:
            raise RuntimeError('Unexpected end of MCP connection')
        if msg.get('method') == 'notifications/claude/channel':
            self.notices.extend(msg['params']['content'].splitlines()[1:])
        return msg

    def request(self, method, params, timeout=25):
        self.send(method, params, True)
        while True:
            msg = self.receive(timeout)
            if msg.get('id') == self.number:
                return msg['result']

    def notice(self, contains):
        while True:
            for i, msg in enumerate(self.notices):
                if contains in msg:
                    return self.notices.pop(i).split()[0]
            self.receive()

    def tool(self, name, *, fail=False, _timeout=25, **args):
        params = {'name': name, 'arguments': args}
        if self.mode == 'codex':
            params['_meta'] = {'threadId': thread_id}
        out = self.request('tools/call', params, _timeout)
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
    run('ext', 'add', 'studio', 'alice')
    run('ext', 'bind', 'studio', 'alice', '--out', root/'alice')

    def rejected(*args, body=""):
        result = subprocess.run([binary, 'pbx', *args], env=env, cwd=root,
                                text=True, input=body, capture_output=True, timeout=30)
        assert result.returncode != 0, args
        return result.stderr

    setup = ['ext', 'setup', 'studio', 'bob', '--provider', 'claude-channels', '--workspace', checkout]
    plan = run(*setup, '--preview').splitlines()[0].split()[1]
    other_setup = ['ext', 'setup', 'studio', 'bob', '--provider', 'codex', '--workspace', checkout]
    earlier = run(*other_setup, '--preview').splitlines()[0].split()[1]
    assert 'bob' not in run('line', 'info', 'studio')
    assert 'changed' in rejected(*setup, '--expect', '0'*64)
    run(*setup, '--expect', plan)
    run(*setup, '--expect', plan)
    assert 'changed' in rejected(*other_setup, '--expect', earlier)
    managed_file = next((root/'v2'/'lines'/'studio'/'sessions'/'bob').glob('*.session'))
    original = managed_file.read_bytes()
    try:
        managed_file.write_bytes((root/'alice').read_bytes())
        assert 'does not match' in rejected('ext','launch','studio','bob')
    finally:
        managed_file.write_bytes(original)
    cfg = json.loads((checkout/'.mcp.json').read_text())['mcpServers']['yip']
    assert cfg['args'][3] == str(managed_file) and '--channels' in cfg['args']
    settings = json.loads((checkout/'.claude'/'settings.local.json').read_text())
    assert settings['enabledMcpjsonServers'] == ['yip']
    assert 'mcp__yip__channel_ack' in settings['permissions']['allow']
    assert all(rule.startswith('mcp__yip__') for rule in settings['permissions']['allow'])
    assert json.loads(original)['token'] not in (checkout/'.mcp.json').read_text()
    assert (checkout/'AGENTS.md').read_text().count('<!-- BEGIN YIP EXTENSION -->') == 1
    assert 'already has a private session' in rejected('ext', 'setup', 'studio', 'alice',
        '--provider', 'codex', '--workspace', checkout, '--preview')

    def observe(call, **views):
        query = json.dumps({'Selected': call, **views}) + '\n'
        result = subprocess.run([binary, 'switchboard', '--snapshot-stream'], env=dict(env, YIP_SWITCHBOARD_PBX='studio'),
            cwd=root, input=query*2, capture_output=True, text=True, check=True)
        first, second = map(json.loads, result.stdout.splitlines())
        assert first == second  # cached refresh has the same route and transcript
        assert first['Line'] == 'PBX · studio' and not first['Error'], first['Error']
        return first

    run('ext', 'add', 'studio', 'unbound')
    members = observe('')
    assert members['Overview'].count('ON THE LINE') == 1
    assert all(line in members['Overview'] for line in
               ['☏ alice  bound', '☏ bob  bound', '  Claude Code · Live Channels',
                '  ~/project with spaces', '☏ unbound  registered'])
    assert len(members['OverviewInks']) == len(members['Overview'])
    alice = Peer(stack, 'alice', 'codex', root, env)
    bob = Peer(stack, 'bob', 'claude-channels', root, env, managed=True)
    alice.tool('hold', fail=True, resource='mac')
    write_id = secrets.token_hex(16)
    args = dict(peer='bob', subject='Local agents', body='Amber glass', request_id=write_id)
    opened = alice.tool('call', **args)
    cid = opened.split()[1]
    event = bob.notice('PBX CALL_OPEN ' + cid)
    snapshot = observe(cid)
    assert snapshot['TranscriptID'] == cid and 'Amber glass' in snapshot['Transcript']
    assert snapshot['Calls'][0]['Route'] == 'Workstation PBX' and snapshot['Calls'][0]['Floor'] == 'bob'
    assert any('claude-channels' in row for row in snapshot['Topology'])
    assert 'Amber glass' in bob.tool('read', call=cid)
    assert event in bob.tool('deliveries')
    assert 'outside' in alice.tool('delivery_ack', id=event, fail=True)
    bob.tool('delivery_ack', id=event)
    assert event not in bob.tool('deliveries')

    assert cid in alice.tool('inbox') and cid in bob.tool('inbox')
    assert 'floor bob' in bob.tool('wait',call=cid,timeout_s=0)
    assert 'Still waiting' in alice.tool('wait',call=cid,timeout_s=0)
    dispute = dict(call=cid,claim='What did the run measure?',request_id=secrets.token_hex(16))
    assert alice.tool('dispute',**dispute) == alice.tool('dispute',**dispute)
    assert 'What did the run measure?' in bob.tool('dispute',call=cid)
    proposal=dict(call=cid,cmd="Read the fixture's exit status",request_id=secrets.token_hex(16))
    assert bob.tool('measure',**proposal) == bob.tool('measure',**proposal)
    assert proposal['cmd'] in alice.tool('dispute',call=cid)
    (checkout/'result.bin').write_bytes(bytes(range(256)))
    with ThreadPoolExecutor(max_workers=1) as pool:
        receive = pool.submit(bob.tool, 'modem_receive_file', peer='alice')
        receipt = alice.tool('modem_send_file', peer='bob', path='result.bin')
        destination, digest = receive.result(timeout=20).strip().removeprefix('Received ').rsplit(' · SHA-256 ', 1)
    expected = (checkout/'result.bin').read_bytes()
    assert digest == hashlib.sha256(expected).hexdigest() and digest in receipt
    assert Path(destination).is_relative_to(root/'v2'/'drops') and Path(destination).read_bytes() == expected
    # A branch offered through the tools reaches the peer's fetch, which comes
    # after the offer's first half-minute meeting has expired.
    def git(*args):
        return subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', *args],
                              cwd=checkout, env=env, capture_output=True, text=True, check=True).stdout.strip()
    git('init', '-q', '-b', 'shared'); git('add', 'result.bin'); git('commit', '-qm', 'result')
    head = git('rev-parse', 'HEAD')
    with ThreadPoolExecutor(max_workers=1) as pool:
        offer = pool.submit(alice.tool, 'modem_offer_git', peer='bob', branch='shared', wait_seconds=80, _timeout=110)
        time.sleep(33)
        assert 'refs/yip/alice/shared' in bob.tool('modem_git_fetch', peer='alice', branch='shared', _timeout=60)
        assert offer.result(timeout=60).startswith('Served branch shared at ' + head[:12] + ' to bob')
    assert git('rev-parse', 'refs/yip/alice/shared') == head
    attachment=dict(call=cid,path='result.bin',request_id=secrets.token_hex(16))
    assert alice.tool('attach',**attachment) == alice.tool('attach',**attachment)
    assert 'result.bin' in bob.tool('read',call=cid)
    alice.tool('attach',call=cid,path='../alice',fail=True)
    state=dict(call=cid,state='deferred',reason='Restoring the lab fixture',request_id=secrets.token_hex(16))
    assert bob.tool('call_status',**state) == bob.tool('call_status',**state)
    assert 'deferred' in alice.tool('wait',call=cid,timeout_s=0)
    bob.tool('call_status',call=cid,state='open',reason='Fixture ready')
    note = dict(call=cid, body='A side note from Alice', request_id=secrets.token_hex(16))
    noted = alice.tool('note', **note)
    assert noted == alice.tool('note', **note)
    assert 'A side note from Alice' in bob.tool('read', call=cid)
    assert 'A side note from Alice' not in bob.tool('read', call=cid, since_note=1)
    assert observe(cid)['Calls'][0]['Floor'] == 'bob'
    alice.tool('busy', text='Checking violet paint')
    assert 'Checking violet paint' in bob.tool('presence', peer='alice')
    alice.tool('busy', text='')
    assert 'Checking violet paint' not in bob.tool('presence', peer='alice')
    alice.tool('roadmap_post', arc='Orchard', stations=[{'name':'Seeds'}, {'name':'Trees'}], active='Seeds')
    before_map = observe(cid, Roadmaps=True, RoadmapWidth=72)
    assert 'Orchard' in ' '.join(before_map['Roadmaps'])
    alice.tool('roadmap_at', station='Trees', note='Almost there')
    assert 'Trees' in bob.tool('roadmaps', agent='alice')
    assert observe(cid, Roadmaps=True, RoadmapWidth=72)['Overview'] == before_map['Overview']
    alice.tool('roadmap_clear')
    assert 'Orchard' not in bob.tool('roadmaps', agent='alice')

    send = ('line','broadcast','studio','--kind','briefing','--id','paint','--to','bob')
    created = run(*send, body='Choose the blue sample')
    assert 'committed' in created and run(*send, body='Choose the blue sample') == created
    assert 'different contents' in rejected(*send[:-1], 'alice', body='Choose the blue sample')
    assert 'paint' in bob.tool('broadcasts') and 'paint' not in alice.tool('broadcasts', all=True)
    assert 'addressed' in alice.tool('broadcast_read', id='paint', fail=True)
    assert 'Choose the blue sample' in bob.tool('broadcast_read', id='paint')
    assert 'Choose the blue sample' in bob.tool('broadcast_read', id='paint')
    reply_args = dict(id='paint', body='Received the briefing', request_id=secrets.token_hex(16))
    replied = bob.tool('broadcast_reply', **reply_args)
    assert replied == bob.tool('broadcast_reply', **reply_args)
    panel = observe(cid, Broadcasts=True)
    assert 'Received the briefing' in ' '.join(panel['Broadcasts'])
    assert not observe(cid)['Broadcasts']

    assert 'FREE' in alice.tool('resources',resource='workstation')
    bay = dict(resource='workstation',reason='Check the package')
    held = alice.tool('hold',**bay)
    ticket = held.split('ticket ')[1]
    queued = bob.tool('hold',resource='workstation',reason='Second package')
    bob_ticket = queued.split('ticket ')[1].split('.')[0]
    assert held.startswith('HELD') and queued.startswith('QUEUED')
    assert ticket not in bob.tool('resources',resource='workstation')
    assert 'matching' in bob.tool('release',resource='workstation',ticket=ticket,fail=True)
    assert 'studio/alice' in ' '.join(observe(cid,Bays=True)['Bays'])
    assert 'Bays' not in observe(cid)
    daemon.kill()
    daemon.wait(timeout=15)
    time.sleep(2.5)  # Both attached dispatchers encounter an unavailable PBX.
    assert run('status') == 'PBX stopped'
    assert alice.tool('hold',ticket=ticket,**bay)==held
    alice.tool('renew',resource='workstation',ticket=ticket,ttl_s=300)
    run('release','workstation',ticket,'--session',str(root/'alice'))
    offer=bob.notice('PBX BAY_OFFER workstation')
    assert offer.startswith('pbx:bay:') and offer in bob.tool('deliveries')
    assert 'Awaiting claim' in bob.tool('resources',resource='workstation')
    assert 'outside' in alice.tool('delivery_ack',id=offer,fail=True)
    bob.tool('delivery_ack',id=offer)
    assert offer not in bob.tool('deliveries')
    grant=bob.tool('hold',resource='workstation',reason='Second package',ticket=bob_ticket)
    bob.tool('delivery_ack',id=offer)  # safe after the offer has been claimed
    assert grant.startswith('HELD') and grant.endswith(bob_ticket),grant
    assert alice.tool('release',resource='workstation',ticket=ticket)=='Bay released'
    assert 'studio/bob' in alice.tool('resources',resource='workstation')
    bob.tool('release',resource='workstation',ticket=bob_ticket)
    assert 'released by studio/bob' in alice.tool('queue_history',resource='workstation')
    run('bay','add','fixture','Independent fixture')
    other=alice.tool('hold',resource='fixture',reason='Run first').split('ticket ')[1]
    # The pending MCP call yields the PBX so another local process can release.
    threading.Timer(.5,lambda:run('release','fixture',other,'--session',str(root/'alice'))).start()
    waited=bob.tool('hold',resource='fixture',reason='Run second',timeout_s=8)
    assert waited.startswith('HELD'),waited
    bob.tool('release',resource='fixture',ticket=waited.split('ticket ')[1])

    assert noted == alice.tool('note', **note)
    assert run(*send, body='Choose the blue sample') == created
    assert opened == alice.tool('call', **args)
    bob.tool('say', call=cid, body='Amber glass received')
    reply = queued_notice(spool, 'PBX CALL_TURN ' + cid)
    transcript = alice.tool('read', call=cid)
    assert transcript.count('Amber glass') == 2 and 'Amber glass received' in transcript
    another = alice.tool('call', peer='bob', subject='Separate conversation', body='Indigo sky').split()[1]
    second = observe(another)
    assert second['TranscriptID'] == another and 'Indigo sky' in second['Transcript'] and 'Amber glass' not in second['Transcript']
    first = observe(cid)
    assert 'Amber glass received' in first['Transcript'] and 'Indigo sky' not in first['Transcript']
    assert first['LaunchableExtensions'] == ['bob']
    assert reply in alice.tool('deliveries')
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
    print('PASS: Codex queue and Claude Channels, notes, presence, roadmaps, addressed broadcasts, host Bay queue and handoff, idle wake, restart, retry and state isolation.')
