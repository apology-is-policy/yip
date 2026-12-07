#!/usr/bin/env python3
"""Photograph the Switchboard's windows from a temporary classic line.

usage: capture.py REPO YIP_BINARY OUT_DIR WIDTH HEIGHT
Everything lives in a temporary root that is removed afterwards.
"""
import fcntl
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

repo, binary, out = sys.argv[1], str(Path(sys.argv[2]).resolve()), Path(sys.argv[3]).resolve()
W, H = int(sys.argv[4]), int(sys.argv[5])
sys.path.insert(0, repo + '/scripts')
from terminal_screen import terminal_rows  # noqa: E402

out.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix='yip-ux-', dir='/tmp') as tmp:
    root = Path(tmp)
    env = dict(os.environ, HOME=str(root), YIP_ROOT=str(root / 'line'), YIP_HOME=str(root / 'home'),
               YIP_V2_HOME=str(root / 'v2'), YIP_LINE='harbour', TERM='xterm-256color')
    for k in ('NO_COLOR', 'YIP_SWITCHBOARD_PBX', 'YIP_PBX_SESSION', 'TMUX'):
        env.pop(k, None)

    def cli(*args, body=None, ok=True):
        p = subprocess.run([binary, *args], input=body, text=True, env=env, cwd=root, capture_output=True)
        if ok and p.returncode != 0:
            raise SystemExit(f'{args}: {p.stdout}{p.stderr}')
        return p.stdout

    cli('init', '--as', 'mira')
    cli('call', '--as', 'mira', 'otto', 'Scheduler change needs a second pair of eyes',
        body='I moved the wakeup path. Can you read the diff before I run the long suite?')
    cli('call', '--as', 'mira', 'juno', 'Release notes wording', body='Two sentences I am unsure about.')
    (root / 'line/members.json').write_text(json.dumps(dict(
        line='harbour', members={str(root / 'a'): 'mira', str(root / 'b'): 'otto', str(root / 'c'): 'juno'})))
    cli('broadcast', 'regroup', '--to', 'mira,otto', '--by', 'operator', body='Regroup before the release cut.')
    stations = [
        ('Reproduce the stall on the small machine', 'done'),
        ('Trace the wakeup path end to end', 'done'),
        ('Model the queue handoff', 'done'),
        ('Fix the lost wakeup', ''),
        ('Review with otto', ''),
        ('Long suite on the build machine', ''),
        ('Write the case study', ''),
        ('Merge and tag', ''),
    ]
    arc = dict(arc='Scheduler stall, from report to release',
               description='Find and fix the stall the long suite shows one run in forty.',
               active='Fix the lost wakeup', note='Second variant of the fix is compiling',
               stations=[dict(name=n, description=n + ', with its evidence recorded.', **({'state': s} if s else {}))
                         for n, s in stations] + [dict(name='Check the timer wheel', detour='Trace the wakeup path end to end',
                                                       description='A side road taken while tracing.')])
    cli('api', 'roadmap_post', json.dumps(arc), '--as', 'mira', ok=False)
    arc2 = dict(arc='Release 0.9 documentation', description='Bring the manuals in line with the release.',
                active='Operator manual', stations=[dict(name=n, description=n) for n in
                                                    ['Inventory', 'Operator manual', 'Quick start', 'Screens', 'Proofread']])
    cli('api', 'roadmap_post', json.dumps(arc2), '--as', 'otto', ok=False)
    cli('hold', 'mac', 'kernel suite, 9 boots', '--as', 'mira', '--now', ok=False)

    master, slave = os.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', H, W, 0, 0))

    def setup():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    child = subprocess.Popen([binary, 'switchboard', '--by', 'operator'], stdin=slave, stdout=slave, stderr=slave,
                             env=env, cwd=root, preexec_fn=setup)
    output = bytearray()

    def drain(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            ready, _, _ = select.select([master], [], [], min(.05, max(0, end - time.monotonic())))
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                output.extend(chunk)

    def rows():
        return terminal_rows(output, W, H)

    def on_screen(label):
        return any(label in r for r in rows())

    def wait_for(label, timeout=8):
        end = time.monotonic() + timeout
        while not on_screen(label):
            if child.poll() is not None or time.monotonic() > end:
                return False
            drain(.05)
        return True

    def shot(name):
        drain(.5)
        (out / (name + '.txt')).write_text('\n'.join(r.rstrip() for r in rows()) + '\n')
        (out / (name + '.ansi')).write_bytes(bytes(output))

    def click(label, row_offset=0, nth=0):
        if not wait_for(label):
            return False
        hits = [(y, r) for y, r in enumerate(rows()) if label in r]
        y, r = hits[min(nth, len(hits) - 1)]
        x = r.index(label) + len(label) // 2 + 1
        for suffix in ('M', 'm'):
            os.write(master, f'\x1b[<0;{x};{y + 1 + row_offset}{suffix}'.encode())
            drain(.15)
        return True

    def key(seq, pause=.4):
        os.write(master, seq)
        drain(pause)

    log = []
    try:
        if not wait_for('Calls', 15):
            raise SystemExit('the board did not open: ' + repr(bytes(output[-600:])))
        drain(1.5)
        shot('00-main')
        for menu in ['Switchboard', 'Team', 'Actions', 'View']:
            if click(menu):
                shot('01-menu-' + menu.lower())
                key(b'\x1b')
        fkeys = [('F1', b'\x1bOP', 'Help'), ('F3', b'\x1bOR', 'Line topology'), ('F4', b'\x1bOS', 'Relays'),
                 ('F5', b'\x1b[15~', 'Broadcasts'), ('F6', b'\x1b[17~', 'Roadmaps'), ('F7', b'\x1b[18~', 'Configuration'),
                 ('F2', b'\x1bOQ', 'Team administration'), ('F8', b'\x1b[19~', 'Add Extension')]
        for name, seq, title in fkeys:
            key(seq, .8)
            opened = on_screen(title)
            shot('10-' + title.lower().replace(' ', '-'))
            key(seq)
            still = on_screen(title)
            if still:
                key(b'\x1b')
                still = on_screen(title)
            log.append(f'{name} {title}: opened={opened} closed={not still}')
        actions = ['Create a Line', 'Manage Lines', 'Manage Agents', 'Connect to a Relay', 'Relay client',
                   'Relay operator', 'Compose broadcast', 'Set up a relay', 'Invite a workstation', 'Join a line',
                   'Extension settings', 'Bring this Line onto a Trunk', 'Workstation PBX']
        for title in actions:
            if not click('Actions'):
                log.append('no Actions menu for ' + title)
                continue
            drain(.3)
            if not on_screen(title):
                log.append(f'{title}: not in the Actions menu')
                key(b'\x1b')
                continue
            click(title)
            drain(.6)
            shot('20-' + title.lower().replace(' ', '-'))
            log.append(f'{title}: captured')
        shot('30-everything-open')
    finally:
        (out / 'log.txt').write_text('\n'.join(log) + '\n')
        try:
            os.write(master, b'\x1b\x1b\x1bq')
            drain(.5)
        except OSError:
            pass
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
        os.close(master)
        os.close(slave)
print('\n'.join(log))
