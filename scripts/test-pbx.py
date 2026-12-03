"""Exercise a built PBX binary with an isolated account, state and working directory."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('binary', type=Path)
binary = parser.parse_args().binary.resolve()

# /tmp leaves room for both socket names on Darwin.
with tempfile.TemporaryDirectory(prefix='yip-pbx-', dir='/tmp') as tmp:
    root = Path(tmp)
    state = root / 'v2'
    env = dict(os.environ, HOME=tmp, YIP_HOME=str(root/'legacy'),
               YIP_ROOT=str(root/'old-line'), YIP_V2_HOME=str(state))
    env.pop('YIP_PBX_SESSION', None)

    def command(*args, body='', check=True):
        return subprocess.run([binary, 'pbx', *args], input=body, capture_output=True,
                              text=True, env=env, cwd=root, timeout=120, check=check)

    def run(*args, body=''):
        return command(*args, body=body).stdout.strip()

    try:
        assert run('status') == 'PBX stopped' and not state.exists()
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(run, 'start') for _ in range(8)]
            pids = {re.search(r'pid (\d+)', f.result()).group(1) for f in futures}
        assert len(pids) == 1, pids
        assert command('serve', check=False).returncode != 0
        print('Eight cold starts chose one writer. A second foreground writer was refused.')

        def short(*args):
            return subprocess.run([binary, *args], capture_output=True, text=True,
                                  env=env, cwd=root, timeout=120, check=True).stdout
        assert 'Relay' in short('co', 'help')
        short('line', 'create', 'studio')
        assert 'studio' in short('line', 'list')
        for ext in ('alice', 'bob'):
            short('ext', 'add', 'studio', ext)
            run('ext', 'bind', 'studio', ext, '--out', str(root/ext))
        alice = ('--session', str(root/'alice'))
        bob = ('--session', str(root/'bob'))
        call = '0001-offline-test'
        message = 'The offline PBX rehearsal reached Alice and Bob.'
        request = secrets.token_hex(16)
        first = run('call', 'bob', 'Offline test', '--request-id', request, *alice, body=message)
        assert call in first and call in run('ring', *bob)
        run('say', call, *bob, body='Reply from Bob.')
        assert 'Reply from Bob.' in short('read', call, *alice)
        inherited = dict(env,YIP_PBX_SESSION=str(root/'bob'))
        observed = subprocess.run([binary,'read',call],capture_output=True,text=True,
                                  env=inherited,cwd=root,check=True,timeout=30)
        assert 'Reply from Bob.' in observed.stdout
        invalid = subprocess.run([binary,'ring','--session',str(root/'missing')],capture_output=True,
                                 env=env,cwd=root,timeout=30)
        assert invalid.returncode != 0 and not (root/'old-line').exists()
        assert run('stop') == 'PBX stopped'
        assert run('status') == 'PBX stopped'
        # read auto-starts a fresh service at the normal CLI entry point.
        transcript = run('read', call, *alice)
        assert transcript.count(message) == 1 and 'Reply from Bob.' in transcript
        assert 'floor: alice' in transcript
        assert run('result', request, *alice) == first
        assert run('call', 'bob', 'Offline test', '--request-id', request, *alice, body=message) == first
        run('bye', call, *alice)
        assert 'alice has said bye' in run('ring', *bob)
        run('bye', call, *bob)
        assert 'Status: resolved' in run('read', call, *alice)
        # Verify bounded pages through the same CLI used by a real Extension.
        run('call', 'alice', 'Return call', *bob, body='page turn 1')
        reverse = '0002-return-call'
        for number in range(2, 18):
            who = alice if number % 2 == 0 else bob
            run('say', reverse, *who, body=f'page turn {number}')
        page = run('read', reverse, *bob)
        assert 'page turn 16' in page and 'page turn 17' not in page and '--since 16' in page
        last = run('read', reverse, '--since', '16', *bob)
        assert 'page turn 16' not in last and 'page turn 17' in last
        assert not (root/'legacy').exists() and not (root/'old-line').exists()
        print('Calls, replies, floor, bilateral closure and receipts survived a daemon restart.')
        info = short('line', 'info', 'studio')
        line_id = re.search(r'Local Line studio · ([0-9a-f]+)', info).group(1)
        seq, head = re.search(r'Checkpoint (\d+) · ([0-9a-f]{64})', info).groups()
        run('stop')
        backup = root/'offline-copy'
        shutil.copytree(state/'engine'/'lines', backup/'lines')
        args = ('line', 'check-backup', line_id, '--store', str(backup), '--expect-head')
        assert f'sequence {seq}' in short(*args, head)
        assert command(*args, '0'*64, check=False).returncode != 0
        wal = backup/'lines'/line_id/'wal.log'
        with wal.open('ab') as f:
            f.write(b'x')
        torn = wal.stat().st_size
        assert command(*args, head, check=False).returncode != 0
        assert wal.stat().st_size == torn and run('status') == 'PBX stopped'
        with wal.open('r+b') as f:
            f.truncate(torn-1)
        next((wal.parent/'sidecars').glob('payload-*')).unlink()
        assert command(*args, head, check=False).returncode != 0
        print('Cold log replay matched the trusted head and rejected a torn copy and a missing payload.')

    finally:
        run('stop')
