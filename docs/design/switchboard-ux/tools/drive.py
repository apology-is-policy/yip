#!/usr/bin/env python3
"""Drive a development Switchboard on a temporary classic line and print screens.

usage: drive.py REPO YIP_BINARY OUT_DIR WIDTH HEIGHT STEP...
steps: shot:NAME  key:F4|esc|up|down|left|right|enter|tab|<chars>  click:LABEL[:ROWOFFSET[:NTH]]
       clickfast:LABEL  clickxy:X:Y  wait:LABEL  sleep:SECONDS  size:W:H  type:TEXT  move:X:Y
A shot is written as text, as the raw terminal bytes and as an SVG picture with its colours.
DRIVE_STILL=1 runs the board with reduced motion; DRIVE_QUIET=1 does not print the screens.
Everything lives in a temporary root that is removed afterwards.
"""
import fcntl
import json
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

repo, binary, out = sys.argv[1], str(Path(sys.argv[2]).resolve()), Path(sys.argv[3]).resolve()
W, H = int(sys.argv[4]), int(sys.argv[5])
steps = sys.argv[6:]
sys.path.insert(0, repo + '/scripts')
from terminal_screen import terminal_rows  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
import screen_svg  # noqa: E402

KEYS = {'F1': b'\x1bOP', 'F2': b'\x1bOQ', 'F3': b'\x1bOR', 'F4': b'\x1bOS', 'F5': b'\x1b[15~', 'F6': b'\x1b[17~',
        'F7': b'\x1b[18~', 'F8': b'\x1b[19~', 'F9': b'\x1b[20~', 'F10': b'\x1b[21~', 'esc': b'\x1b', 'up': b'\x1b[A',
        'down': b'\x1b[B', 'right': b'\x1b[C', 'left': b'\x1b[D', 'enter': b'\r', 'tab': b'\t'}

out.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix='yip-ux-', dir='/tmp') as tmp:
    root = Path(tmp)
    env = dict(os.environ, HOME=str(root), YIP_ROOT=str(root / 'line'), YIP_HOME=str(root / 'home'),
               YIP_V2_HOME=str(root / 'v2'), YIP_LINE='harbour', TERM='xterm-256color', COLORTERM='truecolor')
    for k in ('NO_COLOR', 'YIP_SWITCHBOARD_PBX', 'YIP_PBX_SESSION', 'TMUX', 'YIP_REDUCED_MOTION'):
        env.pop(k, None)
    if os.environ.get('DRIVE_STILL'):
        env['YIP_REDUCED_MOTION'] = '1'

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
    print(cli('api', 'roadmap_post', json.dumps(arc), '--as', 'mira', ok=False).strip())
    arc2 = dict(arc='Release 0.9 documentation', description='Bring the manuals in line with the release.',
                active='Operator manual', stations=[dict(name=n, description=n) for n in
                                                    ['Inventory', 'Operator manual', 'Quick start', 'Screens', 'Proofread']])
    print(cli('api', 'roadmap_post', json.dumps(arc2), '--as', 'otto', ok=False).strip())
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

    def click_at(x, y):
        for suffix in ('M', 'm'):
            os.write(master, f'\x1b[<0;{x};{y}{suffix}'.encode())
            drain(.15)

    try:
        if not wait_for('Calls', 15):
            raise SystemExit('the board did not open: ' + repr(bytes(output[-800:])))
        drain(1.5)
        for step in steps:
            op, _, arg = step.partition(':')
            if op == 'shot':
                drain(.4)
                text = '\n'.join(r.rstrip() for r in rows()) + '\n'
                (out / (arg + '.txt')).write_text(text)
                (out / (arg + '.ansi')).write_bytes(bytes(output))
                (out / (arg + '.size')).write_text(f'{W} {H}')
                (out / (arg + '.svg')).write_text(screen_svg.svg(screen_svg.cells(bytes(output), W, H), square=True))
                print(f'--- {arg} ({W}x{H})')
                if not os.environ.get('DRIVE_QUIET'):
                    print(text, end='')
            elif op == 'key':
                os.write(master, KEYS.get(arg, arg.encode()))
                drain(.35)
            elif op == 'type':
                os.write(master, arg.encode())
                drain(.3)
            elif op == 'click':
                parts = arg.split(':')
                label = parts[0]
                off = int(parts[1]) if len(parts) > 1 else 0
                nth = int(parts[2]) if len(parts) > 2 else 0
                if not wait_for(label):
                    print(f'!! {label!r} is not on screen')
                    continue
                hits = [(y, r) for y, r in enumerate(rows()) if label in r]
                y, r = hits[min(nth, len(hits) - 1)]
                click_at(r.index(label) + len(label) // 2 + 1, y + 1 + off)
            elif op == 'clickfast':
                # Press and release in one write, as a script does.
                if not wait_for(arg):
                    print(f'!! {arg!r} is not on screen')
                    continue
                y, r = next((y, r) for y, r in enumerate(rows()) if arg in r)
                pos = f'\x1b[<0;{r.index(arg) + 2};{y + 1}'
                os.write(master, (pos + 'M' + pos + 'm').encode())
            elif op == 'clickxy':
                x, y = arg.split(':')
                click_at(int(x), int(y))
            elif op == 'move':
                x, y = arg.split(':')
                os.write(master, f'\x1b[<35;{x};{y}M'.encode())
                drain(.3)
            elif op == 'wait':
                if not wait_for(arg):
                    print(f'!! waited for {arg!r} in vain')
            elif op == 'sleep':
                drain(float(arg))
            elif op == 'size':
                w, h = arg.split(':')
                W, H = int(w), int(h)
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', H, W, 0, 0))
                os.kill(child.pid, signal.SIGWINCH)
                drain(.6)
            else:
                print('!! unknown step', step)
    finally:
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
        # A form may have started the fixture's own PBX. It must not outlive the fixture.
        if (root / 'v2').exists():
            cli('pbx', 'stop', ok=False)
