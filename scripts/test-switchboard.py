import base64
from contextlib import ExitStack
import fcntl
import json
import os
import re
from pathlib import Path
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

from terminal_screen import terminal_rows


binary = str(Path(sys.argv[1]).resolve())
evidence = Path(sys.argv[2]).resolve()
evidence.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix='yip-pty-', dir='/tmp') as tmp, ExitStack() as cleanup:
    root = Path(tmp)
    env = dict(os.environ, HOME=str(root), YIP_ROOT=str(root/'line'), YIP_HOME=str(root/'home'),
               YIP_V2_HOME=str(root/'v2'), YIP_LINE='isolated-ui-fixture', TERM='xterm-256color')
    env.pop('NO_COLOR', None)
    env.pop('YIP_SWITCHBOARD_PBX', None)
    programs = root/'test-programs'
    programs.mkdir()
    env['PATH'] = str(programs) + os.pathsep + env['PATH']
    def cli(*args, body=None):
        return subprocess.run([binary, *args], input=body, text=True, env=env,
                              cwd=root, check=True, capture_output=True).stdout
    cli('init', '--as', 'fixture-a')
    cli('call', '--as', 'fixture-a', 'fixture-b', 'PTY fixture', body='A synthetic conversation for terminal verification.')
    cli('call', '--as', 'fixture-a', 'fixture-c', 'Second call', body='A second selectable conversation.')
    before_turns = list((root/'line/calls').glob('*/turns/*.md'))
    results = []
    for mode in ['quit', 'signal', 'native', 'native-signal']:
        master, slave = os.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 44, 160, 0, 0))
        saved = termios.tcgetattr(slave)
        def setup():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        report=root/(mode+'-terminal.json')
        pidfile=root/(mode+'-pid')
        launcher = """import fcntl,json,subprocess,sys,termios
+from pathlib import Path
+before=termios.tcgetattr(0)
+p=subprocess.Popen([sys.argv[1],'switchboard','--reference','--by','test-operator'])
+Path(sys.argv[3]).write_text(str(p.pid))
+rc=p.wait()
+# Darwin resolves its transient PENDIN flag on the next input-queue query.
+# This observes the queue without consuming any of the caller's keystrokes.
+if sys.platform == 'darwin': fcntl.ioctl(0,termios.FIONREAD,bytes(4))
+Path(sys.argv[2]).write_text(json.dumps(dict(rc=rc,restored=before==termios.tcgetattr(0))))
+sys.exit(rc)
+""".replace('\n+','\n')
        if mode.startswith('native'):
            launcher = launcher.replace(",'--reference'", "")
        child = subprocess.Popen([sys.executable,'-c',launcher,binary,str(report),str(pidfile)],
                                 stdin=slave, stdout=slave, stderr=slave, env=env,
                                 cwd=root, preexec_fn=setup)
        output = bytearray()
        def drain(seconds):
            end = time.monotonic()+seconds
            while time.monotonic() < end:
                ready, _, _ = select.select([master], [], [], min(.05, max(0, end-time.monotonic())))
                if ready:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
        def wait_for(condition, description, timeout=10):
            deadline = time.monotonic() + timeout
            while not condition():
                if child.poll() is not None or time.monotonic() >= deadline:
                    (evidence/(mode+'-failure.txt')).write_text('\n'.join(terminal_rows(output,160,44)))
                    raise AssertionError(f"{mode}: waiting for {description}; last output {output[-1500:]!r}")
                drain(.05)
        try:
            # The reference board is titled SWITCHBOARD; the native one opens on its Board tab.
            wait_for(lambda: b'BOARD' in output.upper(), 'Switchboard to open')
            if not mode.startswith('native'):
                assert b'\x1b[?1000h' in output and b'\x1b[?1006h' in output
            def screen():
                rows = {}
                for row, line in re.findall(rb'\x1b\[(\d+);1H(.*?)\x1b\[K', bytes(output), re.S):
                    rows[int(row)] = re.sub(rb'\x1b\[[0-9;]*m', b'', line).decode()
                return rows
            if mode == 'quit':
                wait_for(lambda: 'floor: fixture-c' in ''.join(screen().values()), 'both conversations to load')
                expected = screen()[12][:27].strip()
                # SGR click on the second conversation, delivered in fragments.
                for fragment in [b'\x1b[', b'<0;', b'4;11', b'M']:
                    os.write(master, fragment)
                    drain(.015)
                wait_for(lambda: screen().get(4, '').strip() == expected, f'selected title {expected!r}')
                os.write(master, b'r')
                for byte in 'UI fixture café界'.encode():
                    os.write(master, bytes([byte]))
                    drain(.015)
                # Mouse input during a prompt must neither cancel it nor type
                # its escape payload into the human decision.
                os.write(master, b'\x1b[<0;4;8M\x1b[<65;150;10M')
                drain(.1)
                os.write(master, b'\r')
                wait_for(lambda: any((root/'line/calls').glob('*/notes/*.md')), 'ratification note')
                notes = list((root/'line/calls').glob('*/notes/*.md'))
                assert len(notes)==1 and 'UI fixture café界' in notes[0].read_text()
                os.write(master, b'rdiscard this\x1b')
                wait_for(lambda: 'ratify as' not in screen()[43], 'ratification prompt to close')
                for fragment in [b'\x1b', b'[', b'A']:
                    os.write(master, fragment)
                    drain(.03)
                # A new broadcast joins the same rail and opens a colored transcript.
                (root/'line/members.json').write_text(json.dumps(dict(line='isolated-ui-fixture', members={str(root/'a'):'fixture-a', str(root/'b'):'fixture-b'})))
                cli('broadcast','regroup','--to','fixture-a,fixture-b','--by','test-operator',body='Regroup for the next milestone.')
                broadcast = json.loads(next((root/'line/broadcasts').glob('*.json')).read_text())
                cli('api','broadcast_reply',json.dumps(dict(id=broadcast['id'],body='The checkpoint is complete.')),'--as','fixture-b')
                wait_for(lambda: any('BROADCAST / regroup' in line[:27] for line in screen().values()),
                         'new broadcast in the call list')
                rows=screen()
                row=next(row for row,text in rows.items() if 'BROADCAST / regroup' in text[:27])
                os.write(master, ('\x1b[<0;4;%dM'%row).encode())
                drain(.2)
                os.write(master,b'g')
                wait_for(lambda: 'The checkpoint is complete.' in '\n'.join(screen().values()), 'broadcast reply')
                current='\n'.join(screen().values())
                assert 'RECIPIENTS' in current and 'REPLY' in current and 'The checkpoint is complete.' in current, current
                assert b'\x1b[38;5;183m' in output and b'\x1b[38;5;117m' in output
                (evidence/'broadcast-frame.txt').write_text(current)
                # Grouped view and narrow conversation list retain broadcasts.
                os.write(master,b'4')
                wait_for(lambda: 'BROADCASTS / b' in '\n'.join(screen().values()), 'grouped broadcast view')
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH',24,80,0,0))
                os.kill(int(pidfile.read_text()),signal.SIGWINCH)
                drain(.3)
                os.write(master,b'2jj1q')
            elif mode == 'native':
                # F3 is the Exchange and F4 the Roadmaps room; F2 leads back
                # to the Board.
                for key,label,back in [(b'\x1bOR','╡Exchange · ',b'\x1bOQ'),(b'\x1bOS','╡Station ╞',b'\x1bOQ')]:
                    os.write(master,key)
                    def window_open():
                        return any(label in row for row in terminal_rows(output, 160, 44))
                    wait_for(window_open, f'{label} to open')
                    os.write(master,back)
                    wait_for(lambda: not window_open(), f'{label} to close')
                # F7 is the key of the Pair room. This Line is no pair's, so
                # it opens nothing, and no window of the earlier design.
                os.write(master, b'\x1b[18~')
                drain(.6)
                rows = terminal_rows(output, 160, 44)
                assert not any('Configuration' in row for row in rows) and any('╡Transcript ╞' in row for row in rows), '\n'.join(rows)
                def click_label(label, row_offset=0):
                    # A menu or a list is drawn a frame or two after the click
                    # that opens it, later still on a busy machine.
                    wait_for(lambda: any(label in row for row in terminal_rows(output, 160, 44)), f'{label!r} on screen')
                    rows = terminal_rows(output, 160, 44)
                    y, row = next((y, row) for y, row in enumerate(rows) if label in row)
                    x = row.index(label) + len(label) // 2 + 1
                    for suffix in ('M', 'm'):
                        os.write(master, f'\x1b[<0;{x};{y+1+row_offset}{suffix}'.encode())
                        drain(.12)

                # Install from the real terminal using only the keyboard. F9
                # must stop at Review even if another F9 arrives there.
                def extension_text(label):
                    return any(label in row for row in terminal_rows(output, 160, 44))

                def to_board():
                    for _ in range(6):
                        if extension_text('╡Calls ╞') and not extension_text('every command'):
                            return
                        os.write(master, b'\x1b')
                        drain(.25)
                    wait_for(lambda: extension_text('╡Calls ╞') and not extension_text('every command'), 'the Board')

                def open_form(words, title, shown):
                    # Every single command is a form of the Frame room, found
                    # by words of its name, its command or what it does.
                    to_board()
                    os.write(master, b'\x1b[17~')
                    wait_for(lambda: extension_text('Frame room · every command'), 'the Frame room')
                    os.write(master, b'/')
                    drain(.2)
                    os.write(master, words.encode())
                    wait_for(lambda: extension_text(title) and not extension_text('▸ Lines and Extensions'), f'{title} found')
                    # The row in the list, not the title of a form of that name that is open.
                    rows = terminal_rows(output, 160, 44)
                    y, row = next((y, row) for y, row in enumerate(rows) if title in row and f'╡{title} ╞' not in row)
                    x = row.index(title) + len(title) // 2 + 1
                    for suffix in ('M', 'm'):
                        os.write(master, f'\x1b[<0;{x};{y+1}{suffix}'.encode())
                        drain(.12)
                    wait_for(lambda: extension_text(f'╡{title} ╞') and extension_text(shown), f'the form {title}')

                # F3 is the Exchange: the Extensions of the Line as jacks in
                # the cabinet of their workstation, its open calls as cords,
                # the Lines kept here. The arrow keys lead from the jacks to
                # the cords, and Enter opens a cord on the Board.
                # The card of an Extension lists the files in its folder that
                # carry something of Yip's, and what Git makes of them. The
                # folder here holds one such file, hidden by an ignore rule,
                # and one file of a name Yip uses that carries nothing of it.
                folder = root/'a'
                folder.mkdir()
                subprocess.run(['git', 'init', '-q'], cwd=folder, env=env, check=True)
                (folder/'.mcp.json').write_text(json.dumps(dict(mcpServers=dict(yip=dict(command=binary)))))
                (folder/'AGENTS.md').write_text('# Notes of the project\n')
                (folder/'.git/info/exclude').write_text('/.mcp.json\n')
                os.write(master, b'\x1bOR')
                wait_for(lambda: extension_text('╡Exchange · isolated-ui-fixture ╞') and extension_text('─ this workstation ─'), 'the Exchange')
                for label in ['fixture-a', 'CORDS', 'fixture-a ⇄ fixture-b', 'PTY fixture', 'LINES ON THIS WORKSTATION', '▸ isolated-ui-fixture',
                              'project Line · this workstation only', '╡Extension ╞', 'one assistant\'s seat on a Line']:
                    assert extension_text(label), label
                wait_for(lambda: extension_text('WHAT YIP KEEPS IN ITS FOLDER') and extension_text('It is hidden from Git.'), 'the folder of the first Extension')
                assert extension_text('.mcp.json') and extension_text('its connection to Yip') and not extension_text('AGENTS.md')
                (evidence/'exchange-room.txt').write_text('\n'.join(terminal_rows(output, 160, 44)))
                shutil.rmtree(folder)
                # F1 opens the phrase book beside the room, with what the room
                # is and its words first. The arrow keys then choose a word and
                # leave the room alone. Esc closes the book and leads nowhere.
                os.write(master, b'\x1bOP')
                wait_for(lambda: extension_text('╡Phrase book ╞') and extension_text('WORDS USED HERE') and extension_text('▸ Line'), 'the phrase book')
                assert extension_text('The Line on the board as an exchange') and extension_text('Esc Close') and extension_text('╡Extension ╞')
                os.write(master, b'\x1b[B')
                wait_for(lambda: extension_text('▸ Extension'), 'the second word of the phrase book')
                assert not extension_text('╡Cord ╞')
                (evidence/'phrase-book.txt').write_text('\n'.join(terminal_rows(output, 160, 44)))
                os.write(master, b'\x1b')
                wait_for(lambda: not extension_text('╡Phrase book ╞') and extension_text('╡Exchange · isolated-ui-fixture ╞'), 'the phrase book closed')
                for _ in range(8):
                    if extension_text('╡Cord ╞'):
                        break
                    os.write(master, b'\x1b[B')
                    drain(.25)
                wait_for(lambda: extension_text('╡Cord ╞') and extension_text('Open on the Board'), 'a cord reached with the arrow keys')
                os.write(master, b'\r')
                wait_for(lambda: extension_text('╡Transcript ╞') and not extension_text('╡Exchange · '), 'the cord opened on the Board')

                # F6 is the Frame room. Find a form, read the command line it
                # would run, run one that only reads, and come back with Esc.
                os.write(master, b'\x1b[17~')
                wait_for(lambda: extension_text('Frame room · every command'), 'the Frame room')
                assert extension_text('▸ Lines and Extensions') and extension_text('▸ Health and repair')
                os.write(master, b'/')
                drain(.2)
                os.write(master, b'validate conf')
                wait_for(lambda: extension_text('Validate configuration') and not extension_text('▸ Lines and Extensions'), 'the form found')
                os.write(master, b'\x1b[B')  # the down arrow leaves Find for the first form found
                wait_for(lambda: extension_text('yip config validate <Configuration file>'), 'the command line with its missing value')
                os.write(master, b'\r')  # Enter leads into the form's first field
                drain(.3)
                os.write(master, b'~/no rules.json')
                wait_for(lambda: extension_text("yip config validate ~/'no rules.json'"), 'the typed value in the command line')
                (evidence/'frame-room.txt').write_text('\n'.join(terminal_rows(output, 160, 44)))
                click_label('Copy command')
                wait_for(lambda: extension_text('Copied ✓'), 'the copy to be confirmed')
                copied = re.findall(rb'\x1b\]52;[^;]*;([A-Za-z0-9+/=]+)', bytes(output))
                assert copied and base64.b64decode(copied[-1]).decode() == "yip config validate ~/'no rules.json'", copied[-1:]
                os.write(master, b'\x1b')  # from the form back to the list
                drain(.3)
                os.write(master, b'/')
                drain(.2)
                os.write(master, b'inspect resource')
                wait_for(lambda: extension_text('Inspect resource configuration'), 'the second form found')
                os.write(master, b'\x1b[B')
                wait_for(lambda: extension_text('yip config show') and extension_text('Run ▸  F10'), 'a form that only reads')
                os.write(master, b'\x1b[21~')  # F10 runs it without a review
                wait_for(lambda: extension_text('"resources"'), 'the result of a real command', timeout=20)
                assert not extension_text('nothing has run yet')
                os.write(master, b'\x1b')  # from the list back to the Board
                wait_for(lambda: extension_text('╡Calls ╞') and not extension_text('every command'), 'the Board again')

                # r is a note as operator in the selected call: typed, read
                # once more with F9, added with F10, then in the transcript.
                # The board was started with a name, so the note carries it.
                # A broadcast is a row among the calls and takes no note.
                note_files = lambda: set((root/'line/calls').glob('*/notes/*.md'))
                earlier_notes = note_files()
                click_label('Regroup for the next')
                wait_for(lambda: extension_text('Broadcast · regroup · ') and not extension_text('r Note as operator'), 'no note key on a broadcast')
                os.write(master, b'r')
                drain(.4)
                assert not extension_text('╡Note as operator ╞')
                click_label('PTY fixture')
                wait_for(lambda: extension_text('r Note as operator') and extension_text('Local call · open'), 'the note key on a call')
                os.write(master, b'r')
                wait_for(lambda: extension_text('╡Note as operator ╞') and extension_text('What will happen'), 'the note dialog')
                wait_for(lambda: extension_text('marked as from test-operator'), 'the name the note will carry')
                wait_for(lambda: extension_text('r Note as operator'), 'the key on the key bar')
                drain(.3)
                os.write(master, 'Hold the suite, café界.'.encode())
                # A field draws a wide character in one cell, so the screen
                # is asked for the text before it; the recorded note has all.
                wait_for(lambda: extension_text('Hold the suite, café'), 'the typed note')
                os.write(master, b'\x1b[20~')  # F9
                wait_for(lambda: extension_text('Read it once more') and extension_text('Apply ▸  F10'), 'the note read once more')
                assert note_files() == earlier_notes
                (evidence/'note-as-operator.txt').write_text('\n'.join(terminal_rows(output, 160, 44)))
                # Esc keeps a note that was read and not added: it waits in
                # the row under the room, and F12 opens it where it was left.
                os.write(master, b'\x1b')
                wait_for(lambda: not extension_text('╡Note as operator ╞') and extension_text('F12 Jobs') and extension_text('reviewed · to add'),
                         'the note among the jobs')
                assert note_files() == earlier_notes
                (evidence/'jobs-row.txt').write_text('\n'.join(terminal_rows(output, 160, 44)))
                os.write(master, b'\x1b[24~')  # F12
                wait_for(lambda: extension_text('╡Note as operator ╞') and extension_text('Read it once more') and not extension_text('F12 Jobs'),
                         'the note opened again by F12')
                os.write(master, b'\x1b[21~')  # F10
                wait_for(lambda: len(note_files() - earlier_notes) == 1, 'the note recorded', timeout=20)
                added = (note_files() - earlier_notes).pop().read_text()
                assert 'from: test-operator' in added and 'kind: human' in added and 'Hold the suite, café界.' in added, added
                wait_for(lambda: extension_text('added to'), 'the result of the note')
                os.write(master, b'\x1b')  # Esc closes the dialog
                wait_for(lambda: not extension_text('╡Note as operator ╞') and extension_text('test-operator · HUMAN'), 'the note in the transcript')
                # b opens a broadcast, which says what it will do.
                os.write(master, b'b')
                wait_for(lambda: extension_text('╡Compose broadcast ╞') and extension_text('one briefing to the Extensions you name'), 'the broadcast dialog')
                os.write(master, b'\x1b')
                wait_for(lambda: not extension_text('╡Compose broadcast ╞'), 'the broadcast dialog to close')

                # F5 is the Team room: the stages of the team, the workstations
                # of the Line, and the page its private helper sends.
                os.write(master,b'\x1b[15~')
                wait_for(lambda: extension_text('Create an admin vault'), 'fresh Team page')
                for label in ['╡Team · isolated-ui-fixture ╞', '┌─ This workstation ─', '┌─ Trunk ─', '┌─ Central Office ─', '╡Workstations of this Line ╞',
                              '╡Team administration ╞']:
                    assert extension_text(label), label
                (evidence/'team-room.txt').write_text('\n'.join(terminal_rows(output, 160, 44)))
                click_label('Create an admin vault')
                wait_for(lambda: extension_text('Repeat master password'), 'masked admin creation form')
                click_label('Master password')
                os.write(master,b'board-test-password')
                drain(.2)
                click_label('Repeat master password')
                os.write(master,b'board-test-password')
                drain(.2)
                assert not extension_text('board-test-password')
                click_label('Create vault')
                wait_for(lambda: extension_text('Install a relay'), 'unlocked Team page')
                click_label('Lock admin')
                wait_for(lambda: extension_text('Unlock this desk'), 'locked Team page')
                os.write(master,b'\x1b')  # Esc leads from the room back to the Board
                wait_for(lambda: not extension_text('╡Team administration ╞') and extension_text('╡Transcript ╞'), 'the Board after the Team room')

                os.write(master, b'\x1b[19~')  # F8 opens Add Extension
                wait_for(lambda: extension_text('Name others will call'), 'extension name field')
                drain(.2)  # focus is applied on the next ImGui frame
                os.write(master, b'pty-extension')
                wait_for(lambda: extension_text('pty-extension'), 'typed extension name')
                os.write(master, b'\x1b[20~')
                wait_for(lambda: extension_text('Where will this assistant work?'), 'extension workspace')
                os.write(master, b'\x1b[20~')
                wait_for(lambda: extension_text('Apply ▸  F10'), 'reviewed extension install')
                os.write(master, b'\x1b[20~')
                drain(.2)
                assert extension_text('Apply ▸  F10') and not (root/'.mcp.json').exists()
                os.write(master, b'\x1b[21~')
                wait_for(lambda: extension_text('Installed: pty-extension'), 'installed extension')
                assert (root/'.claude'/'settings.local.json').is_file()
                assert json.loads((root/'.mcp.json').read_text())['mcpServers']['yip']['args'] == [
                    'serve', '--as', 'pty-extension', '--line', 'isolated-ui-fixture']
                os.write(master, b'\x1b[19~')
                wait_for(lambda: not extension_text('Add another Extension'), 'extension wizard to close')

                assert (root/'AGENTS.md').is_file() and (root/'CLAUDE.local.md').is_file()
                registration = (root/'.mcp.json').read_bytes()
                # Extension settings is a job of the Frame room, as it is a
                # button on the card of the Extension in the Exchange.
                open_form('extension settings', 'Extension settings', 'Open the job')
                click_label('Open the job')
                wait_for(lambda: extension_text('Registered extension'), 'registered extension selector')
                if not extension_text('Inspect saved settings'):
                    click_label('Choose an extension')
                    drain(.2)
                    click_label('pty-extension')
                wait_for(lambda: extension_text('Inspect saved settings'), 'registered extension controls')
                click_label('Inspect saved settings')
                wait_for(lambda: extension_text('Project instructions: local'), 'saved local mode')
                click_label('Project instructions')
                wait_for(lambda: extension_text('Copy instructions myself'), 'instruction choices')
                click_label('Copy instructions myself')
                os.write(master,b'\x1b[20~')  # F9 reviews the focused settings window
                wait_for(lambda: extension_text('Apply settings'), 'settings preview')
                assert (root/'AGENTS.md').is_file()
                os.write(master,b'\x1b[20~')
                drain(.2)
                assert extension_text('Apply settings') and (root/'AGENTS.md').exists()
                os.write(master,b'\x1b[21~')  # F10 applies the reviewed settings
                wait_for(lambda: extension_text('Saved workspace settings.'), 'saved settings')
                assert not (root/'AGENTS.md').exists() and not (root/'CLAUDE.local.md').exists()
                assert (root/'.mcp.json').read_bytes() == registration
                (evidence/'extension-settings.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                os.write(master,b'\x1b')
                drain(.3)

                # The forms of the relay, the Trunk and the PBX stand in the
                # Frame room; the menus lead to the rooms.
                for words, title, field in [('host identity', 'Create host identity', 'Public HTTPS URL'),
                                            ('pair-invite', 'Pair through relay', 'Workstation name'),
                                            ('pair-join', 'Pair through relay', 'Pairing ticket from operator'),
                                            ('onto a trunk', 'Bring this Line onto a Trunk', 'Enrolled client directory'),
                                            ('create offline', 'Create offline Line', 'PBX Line')]:
                    if title == 'Bring this Line onto a Trunk':
                        open_form(words, title, 'Open the job')
                        click_label('Open the job')
                    else:
                        open_form(words, title, field)
                    wait_for(lambda: extension_text(field), f'{title} first step')
                    (evidence/(words.replace(' ', '-')+'.txt')).write_text(
                        '\n'.join(terminal_rows(output,160,44)))
                    if title == 'Create offline Line':
                        cleanup.callback(cli, 'pbx', 'stop')
                        click_label(field)
                        os.write(master, b'fixture-pbx')
                        wait_for(lambda: extension_text('fixture-pbx'), 'offline Line name')
                        os.write(master, b'\x1b[20~')  # F9
                        wait_for(lambda: extension_text('Apply ▸  F10'), 'offline Line review')
                        assert not (root/'v2'/'lines'/'fixture-pbx').exists()
                        os.write(master, b'\x1b[21~')  # F10
                        # The board takes the Line it made.
                        wait_for(lambda: extension_text('Line fixture-pbx ▾') and extension_text('ready ·'), 'created offline Line', timeout=90)
                        assert 'fixture-pbx' in cli('pbx', 'line', 'list')
                        to_board()
                        # Use the ordinary F8 wizard on the selected PBX Line.
                        os.write(master, b'\x1b[19~')
                        wait_for(lambda: extension_text('Name others will call'), 'PBX wizard name')
                        drain(.2)
                        os.write(master, b'deskA')
                        warn = 'Use lowercase. Try "deska".'
                        wait_for(lambda: extension_text(warn), 'live PBX name warning before F9')
                        rows = terminal_rows(output, 160, 44)
                        name_row = next(i for i, row in enumerate(rows) if 'Name others will call' in row)
                        # The field is on its label's row; the warning stands above the field.
                        assert warn in rows[name_row - 1] and 'deskA' in rows[name_row]
                        assert rows[name_row - 1].index(warn) == rows[name_row].index('[ deskA')
                        (evidence/'pbx-name-warning.txt').write_text('\n'.join(rows))
                        os.write(master, b'\x1b[20~')
                        drain(.2)
                        assert extension_text('Assistant and line') and not extension_text('Where will this assistant work?')
                        assert 'desk' not in cli('pbx', 'line', 'info', 'fixture-pbx')
                        os.write(master, b'\x1bOF')  # End clears the selection before Backspace.
                        drain(.15)
                        os.write(master, b'\x7f')
                        wait_for(lambda: not extension_text(warn) and not extension_text('deskA'), 'live correction')
                        assert 'Name others will call' in terminal_rows(output, 160, 44)[name_row]
                        os.write(master, b'\x1b[20~')
                        wait_for(lambda: extension_text('Where will this assistant work?'), 'PBX workspace')
                        # Set up a linked checkout from the main checkout and keep the selected runtime.
                        subprocess.run(['git', 'init', '-q'], cwd=root, env=env, check=True)
                        subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=test@example.invalid',
                                        'commit', '--allow-empty', '-qm', 'base'], cwd=root, env=env, check=True)
                        click_label('Where will this assistant work?')
                        click_label('New worktree')
                        wait_for(lambda: extension_text('New worktree path'), 'new worktree field')
                        click_label('New worktree path')
                        os.write(master, b'desk-wt')
                        click_label('Wakeup')
                        click_label('Live Channels')
                        os.write(master, b'\x1b[20~')
                        wait_for(lambda: extension_text('Create worktree ▸  F10'), 'review worktree creation')
                        worktree = root/'desk-wt'
                        assert not worktree.exists()
                        admin = root/'v2'/'admin.key'
                        offline = root/'offline-admin'
                        # The extra Trunk rehearsal also covers a transient post-creation review failure.
                        if len(sys.argv) > 3:
                            admin.rename(offline)
                        try:
                            os.write(master, b'\x1b[21~')
                            if offline.exists():
                                wait_for(lambda: extension_text('Retry Extension review') and extension_text('admin.key'),
                                         'resume after review failure')
                                assert (worktree/'.git').is_file()
                                assert not extension_text('Where will this assistant work?')
                        finally:
                            if offline.exists():
                                offline.rename(admin)
                        if len(sys.argv) > 3:
                            os.write(master, b'\x1b[20~')
                        wait_for(lambda: extension_text('Apply ▸  F10') and extension_text('Worktree created:'), 'Extension review in new checkout')
                        assert extension_text('claude-channels') and extension_text('desk-wt')
                        assert not extension_text('Where will this assistant work?')
                        (evidence/'worktree-extension-review.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                        assert 'desk' not in cli('pbx', 'line', 'info', 'fixture-pbx')
                        os.write(master, b'\x1b[21~')
                        wait_for(lambda: extension_text('Installed: desk on') and extension_text('Launch assistant'), 'managed Extension ready')
                        assert (root/'.mcp.json').read_bytes() == registration
                        assert '--channels' in json.loads((worktree/'.mcp.json').read_text())['mcpServers']['yip']['args']
                        assert 'delivery_ack' in (worktree/'AGENTS.md').read_text()
                        cli('pbx', 'ext', 'add', 'fixture-pbx', 'caller')
                        cli('pbx', 'ext', 'bind', 'fixture-pbx', 'caller', '--out', str(root/'caller'))
                        cli('pbx', 'call', 'desk', 'Morning check', '--session', str(root/'caller'),
                            body='The copper bell rang twice.')
                        for _ in range(12):
                            os.write(master, b'\x1b')
                            drain(.14)
                        wait_for(lambda: extension_text('The copper bell rang twice.'), 'PBX main transcript')
                        assert extension_text('Morning check') and extension_text('caller')
                        right = '\n'.join(row[122:] for row in terminal_rows(output,160,44))
                        for detail in ('ON THE LINE', 'caller  bound', 'desk  bound', 'Live Channels', 'desk-wt'):
                            assert detail in right, (detail, right)
                        # The overview names each Bay, its holder and its lease, above the roster.
                        def overview():
                            return '\n'.join(row[122:] for row in terminal_rows(output,160,44))
                        wait_for(lambda: 'WORKSTATION BAYS' in overview() and 'workstation  FREE' in overview(), 'Bays in the overview')
                        assert overview().index('WORKSTATION BAYS') < overview().index('ON THE LINE'), overview()
                        lease=cli('pbx','hold','workstation','Warm the receiver','--session',str(root/'caller'))
                        wait_for(lambda: all(part in overview() for part in ('workstation  HELD · caller', ' left', 'Warm the receiver')), 'Bay holder in the overview')
                        (evidence/'pbx-overview-bays.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                        cli('pbx','release','workstation',lease.strip().split('ticket ')[1],'--session',str(root/'caller'))
                        wait_for(lambda: 'workstation  FREE' in overview() and 'HELD' not in overview(), 'Bay release in the overview')
                        (evidence/'pbx-transcript.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                        # The full list of Bays is a form of the Frame room that only reads.
                        lease=cli('pbx','hold','workstation','Check the receiver','--session',str(root/'caller'))
                        ticket=lease.strip().split('ticket ')[1]
                        open_form('list bays', 'List Bays', 'yip pbx bay list')
                        os.write(master, b'\x1b[21~')  # F10 runs it
                        wait_for(lambda: extension_text('shared build capacity') and extension_text('HELD by fixture-pbx/caller'), 'the Bays listed', timeout=20)
                        (evidence/'pbx-bays.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                        cli('pbx','release','workstation',ticket,'--session',str(root/'caller'))
                        open_form('add a bay', 'Add a Bay', 'Description')
                        click_label('Bay name')
                        os.write(master,b'camera')
                        wait_for(lambda: extension_text('camera'), 'entered Bay name')
                        click_label('Description')
                        os.write(master,b'Camera fixture')
                        wait_for(lambda: extension_text('Camera fixture'), 'entered Bay description')
                        os.write(master, b'\x1b[20~')  # F9
                        wait_for(lambda: extension_text('Apply ▸  F10'), 'review Bay creation')
                        assert 'camera' not in cli('pbx','bay','list')
                        os.write(master, b'\x1b[21~')  # F10
                        wait_for(lambda: extension_text('Bay ready: camera'), 'Bay creation result')
                        assert 'Camera fixture' in cli('pbx','bay','list','camera')
                        to_board()
                        cli('pbx','roadmap','post','--session',str(root/'caller'),
                            body=json.dumps({'arc':'Copper relay trial','stations':[{'name':'First call'}],'active':'First call'}))
                        # The dock under the Transcript shows the arc, and F4 opens it as lanes.
                        wait_for(lambda: extension_text('Where everyone is') and extension_text('1/1'), 'PBX roadmap in the dock')
                        os.write(master, b'\x1bOS')  # F4, Roadmaps
                        wait_for(lambda: extension_text('Copper relay trial') and extension_text('station 1 of 1 · caller is here'), 'PBX roadmap on screen')
                        cli('pbx','roadmap','at','First call','--note','Copper signal clear','--session',str(root/'caller'))
                        wait_for(lambda: extension_text('Copper signal clear'), 'open roadmap updates without a turn')
                        (evidence/'pbx-roadmaps.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                        os.write(master, b'\x1bOQ')  # F2, back to the Board
                        wait_for(lambda: extension_text('Line status'), 'the Board after Roadmaps')
                        cli('pbx','line','broadcast','fixture-pbx','--kind','briefing','--id','bell','--to','desk',
                            body='Please check the copper receiver.')
                        # Line status shows the Line's broadcasts when asked, and b writes one.
                        click_label('Overview')
                        wait_for(lambda: extension_text('Topology') and extension_text('Broadcasts'), 'the choices of Line status')
                        click_label('Broadcasts')
                        wait_for(lambda: extension_text('Please check the copper'), 'PBX broadcast in Line status')
                        (evidence/'pbx-broadcasts.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                        click_label('Broadcasts')
                        wait_for(lambda: extension_text('Health'), 'the choices of Line status again')
                        click_label('Overview')
                        wait_for(lambda: extension_text('WORKSTATION BAYS'), 'the overview again')
                        os.write(master, b'b')
                        wait_for(lambda: extension_text('Broadcast ID') and extension_text('fixture-pbx'), 'PBX operator compose')
                        (evidence/'pbx-compose.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                        for _ in range(3):
                            os.write(master, b'\x1b')
                            drain(.15)
                        # The Line at the right end of the menu bar changes the Line on the board.
                        # It names a Line of the PBX without "PBX · "; its list does not.
                        click_label('fixture-pbx ▾')
                        wait_for(lambda: extension_text('Workstation PBX Lines') and extension_text('Project Lines'), 'line picker')
                        click_label('  isolated-ui-fixture')
                        wait_for(lambda: extension_text('Line isolated-ui-fixture ▾') and extension_text('PTY fixture'), 'return to local Line')
                        click_label('Line')
                        wait_for(lambda: extension_text('Create a Line'), 'create menu')
                        click_label('Create a Line')
                        wait_for(lambda: extension_text('Workstation PBX Line') and extension_text('Line name'), 'default new Line route')
                        click_label('Line name')
                        os.write(master,b'isolated-ui-fixture')
                        click_label('Review')
                        wait_for(lambda: extension_text('Apply'), 'review namesake')
                        click_label('Apply')
                        wait_for(lambda: extension_text('Local Line isolated-ui-fixture'), 'created PBX namesake', timeout=90)
                        assert 'isolated-ui-fixture' in cli('pbx','line','list').splitlines()
                        for _ in range(8):
                            os.write(master, b'\x1b')
                            drain(.14)
                        wait_for(lambda: extension_text('PBX · isolated-ui-fixture') and extension_text('No calls on this line'), 'namesake isolation')
                        click_label('isolated-ui-fixture ▾')
                        wait_for(lambda: extension_text('  PBX · fixture-pbx'), 'return to PBX selection')
                        click_label('  PBX · fixture-pbx')
                        wait_for(lambda: extension_text('Line fixture-pbx ▾') and extension_text('The copper bell'), 'original PBX Line')
                        open_form('onto a trunk', 'Bring this Line onto a Trunk', 'Open the job')
                        click_label('Open the job')
                        wait_for(lambda: extension_text('Enrolled client directory'), 'native PBX Trunk form')
                        click_label('Status')
                        wait_for(lambda: extension_text('Local routing · fixture-pbx'), 'native PBX Trunk status')
                        (evidence/'pbx-trunk-status.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                        os.write(master,b'\x1b')
                        drain(.3)

                        open_form('launch pbx extension', 'Launch PBX Extension', 'Registered Extension')
                        assert extension_text('desk')
                        # This provider records just the handoff path and exits.
                        # The PTY wrapper below also checks terminal restoration.
                        provider = programs/'claude'
                        provider.write_text("""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
cfg=json.loads(sys.argv[2])['mcpServers']['yip']
session=Path(cfg['args'][cfg['args'].index('--session')+1])
assert sys.argv[1]=='--mcp-config' and json.loads(session.read_text())['extension']=='desk'
assert sys.argv[3]=='--allowedTools'
settings=json.loads(Path('.claude/settings.local.json').read_text())
assert settings['enabledMcpjsonServers']==['yip']
assert set(sys.argv[4].split(','))==set(settings['permissions']['allow'])
assert sys.argv[5:]==['--dangerously-load-development-channels','server:yip']
Path(os.environ['HOME'],'launched').write_text(os.getcwd())
""")
                        provider.chmod(0o700)
                        os.write(master, b'\x1b[20~')  # F9
                        wait_for(lambda: extension_text('Apply ▸  F10'), 'saved launch review')
                        os.write(master, b'\x1b[21~')  # F10
                        wait_for(lambda: (root/'launched').exists(), 'provider handoff')
                        assert os.path.samefile((root/'launched').read_text(),worktree)
                    if title == 'Bring this Line onto a Trunk':
                        click_label('Status')
                        wait_for(lambda: extension_text('Local routing'), 'Trunk status before cutover')
                        if len(sys.argv) > 3:
                            # The Go fixture owns this enrolled, disposable loopback client.
                            click_label(field)
                            os.write(master, os.fsencode(sys.argv[3]))
                            drain(.3)
                            os.write(master, b'\x1b[20~')
                            wait_for(lambda: extension_text('Connect Line ▸  F10'), 'verified Trunk plan')
                            assert not (root/'line/ldr.json').exists()
                            (evidence/'trunk-review.txt').write_text('\n'.join(terminal_rows(output,160,44)))
                            os.write(master, b'\x1b[21~')
                            wait_for(lambda: (root/'line/ldr.json').is_file(), 'complete routing manifest')
                            wait_for(lambda: extension_text('Routing generation 1'), 'Trunk commit result')
                            manifest = json.loads((root/'line/ldr.json').read_text())
                            assert manifest['actors']['pty-extension'] == 'pty-extension'
                            archived_id = next((root/'line/calls').glob('*/notes/*.md')).parents[1].name
                            assert 'UI fixture café界' in cli('trunk','archive','--call',archived_id)
                            cli('ldr','detach')
                    if words == 'pair-join':
                        click_label(field)
                        os.write(master, b'yip-pair://secret-check')
                        drain(.2)
                        rendered = '\n'.join(terminal_rows(output,160,44))
                        assert 'secret-check' not in rendered, rendered
                        os.write(master, b'\x1b[20~')  # F9
                        wait_for(lambda: any('[redacted]' in row for row in terminal_rows(output,160,44)),
                                 'redacted pairing ticket review')
                        assert 'secret-check' not in '\n'.join(terminal_rows(output,160,44))
                    if title == 'Create host identity':
                        click_label(field)
                        os.write(master, b'https://localhost:8443')
                        wait_for(lambda: any('localhost:8443' in row for row in terminal_rows(output,160,44)),
                                 'host URL to appear')
                        os.write(master, b'\x1b[20~')  # F9
                        wait_for(lambda: extension_text('Apply ▸  F10'), 'host identity review')
                        os.write(master, b'\x1b[21~')  # F10
                        bundle = root/'.yip-ldr/relay-host/share/host.yip'
                        wait_for(bundle.exists, 'host identity bundle')
                        assert json.loads(bundle.read_text())['url'] == 'https://localhost:8443'
            else:
                os.kill(int(pidfile.read_text()),signal.SIGTERM)
            drain(.5)
            rc=child.wait(timeout=5)
            assert rc==0, rc
            assert json.loads(report.read_text())['restored'], 'terminal mode not restored'
            if not mode.startswith('native'):
                assert b'\x1b[?1006l' in output and b'\x1b[?1000l' in output
            assert b'\x1b[?1049l' in output and b'\x1b[?25h' in output
            assert len(list((root/'line/calls').glob('*/turns/*.md')))==len(before_turns)
            (evidence/f'pty-{mode}.ansi').write_bytes(output)
            results.append(dict(exit=mode, rc=rc, terminal_restored=True, bytes=len(output)))
        finally:
            if child.poll() is None:
                if pidfile.exists():
                    try: os.kill(int(pidfile.read_text()),signal.SIGTERM)
                    except ProcessLookupError: pass
                drain(.6)
                child.wait(timeout=5)
            os.close(master)
            os.close(slave)
    (evidence/'pty-passed.json').write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps(results))
