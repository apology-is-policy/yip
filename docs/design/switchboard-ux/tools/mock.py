#!/usr/bin/env python3
"""Draw the Switchboard mock-ups as exact character grids.

usage: mock.py OUT_DIR
Writes NAME.txt (plain text) and NAME.json (rows of [text, fg, bg, bold] runs).
Every character used is one cell wide in a terminal.
"""
import json
import sys
from pathlib import Path

FG, DIM, BLUE, YEL, GRN, RED, PUR = '#d5dde8', '#7d8ca3', '#99d5fb', '#ffff97', '#75fb4c', '#ea3323', '#c9a8ff'
BG, BAR, SEL, FLD, SHADOW, DOT = '#0a0f17', '#1a2430', '#20344d', '#162233', '#04070b', '#5f5f84'


class Canvas:
    def __init__(self, w, h):
        self.w, self.h = w, h
        self.c = [[[' ', FG, BG, False] for _ in range(w)] for _ in range(h)]

    def put(self, x, y, text, fg=FG, bg=None, bold=False):
        for i, ch in enumerate(text):
            xx = x + i
            if 0 <= xx < self.w and 0 <= y < self.h:
                cell = self.c[y][xx]
                cell[0], cell[1], cell[3] = ch, fg, bold
                if bg is not None:
                    cell[2] = bg
        return x + len(text)

    def segs(self, x, y, *parts, bg=None):
        """parts: plain strings or (text, fg[, bold[, bg]]) tuples."""
        for p in parts:
            if isinstance(p, str):
                x = self.put(x, y, p, FG, bg)
            else:
                text, fg = p[0], p[1]
                bold = p[2] if len(p) > 2 else False
                pbg = p[3] if len(p) > 3 else bg
                x = self.put(x, y, text, fg, pbg, bold)
        return x

    def rsegs(self, x_end, y, *parts, bg=None):
        n = sum(len(p) if isinstance(p, str) else len(p[0]) for p in parts)
        return self.segs(x_end - n + 1, y, *parts, bg=bg)

    def fill(self, x, y, w, h, bg):
        for yy in range(y, y + h):
            for xx in range(x, x + w):
                if 0 <= xx < self.w and 0 <= yy < self.h:
                    self.c[yy][xx][2] = bg

    def clear(self, x, y, w, h, bg=BG):
        for yy in range(y, y + h):
            self.put(x, yy, ' ' * w, FG, bg)

    def hline(self, x, y, w, ch='─', fg=DIM):
        self.put(x, y, ch * w, fg)

    def vline(self, x, y, h, ch='│', fg=DIM):
        for yy in range(y, y + h):
            self.put(x, yy, ch, fg)

    def frame(self, x, y, w, h, title, dot=False, active=False):
        """The Korre window frame, as the board draws it today."""
        self.clear(x, y, w, h)
        self.put(x, y, '╔═╡', BLUE)
        self.put(x + 3, y, '█', RED)
        self.put(x + 4, y, '╞══╡', BLUE)
        end = self.put(x + 8, y, title + ' ', YEL if active else FG, None, active)
        self.put(end, y, '╞' + '═' * (x + w - 1 - end - 1), BLUE)
        if dot:
            self.put(x + w - 4, y, '╡', BLUE)
            self.put(x + w - 3, y, '●', DOT)
            self.put(x + w - 2, y, '╞', BLUE)
        self.put(x + w - 1, y, '╗', BLUE)
        for yy in range(y + 1, y + h - 1):
            self.put(x, yy, '║', BLUE)
            self.put(x + w - 1, yy, '║', BLUE)
        self.put(x, y + h - 1, '╚' + '═' * (w - 2) + '╝', BLUE)

    def box(self, x, y, w, h, title='', fg=DIM, title_fg=YEL):
        self.put(x, y, '┌' + '─' * (w - 2) + '┐', fg)
        for yy in range(y + 1, y + h - 1):
            self.put(x, yy, '│', fg)
            self.put(x + w - 1, yy, '│', fg)
        self.put(x, y + h - 1, '└' + '─' * (w - 2) + '┘', fg)
        if title:
            self.put(x + 2, y, ' ' + title + ' ', title_fg)

    def button(self, x, y, label, primary=False, off=False):
        text = '[ ' + label + ' ]'
        if off:
            return self.put(x, y, text, DIM, FLD)
        if primary:
            return self.put(x, y, text, BG, BLUE, True)
        return self.put(x, y, text, FG, BAR)

    def buttons_right(self, x_end, y, *specs):
        """specs: (label, kind) with kind '', 'primary' or 'off'; drawn right-aligned, two cells apart."""
        total = sum(len(lbl) + 4 for lbl, _ in specs) + 2 * (len(specs) - 1)
        x = x_end - total + 1
        for lbl, kind in specs:
            x = self.button(x, y, lbl, kind == 'primary', kind == 'off') + 2

    def field(self, x, y, width, value='', placeholder=''):
        shown = value if value else placeholder
        text = (shown + '_' * width)[:width]
        self.put(x, y, '[ ', DIM)
        self.put(x + 2, y, text, FG if value else DIM, FLD)
        self.put(x + 2 + len(shown[:width]), y, '_' * max(0, width - len(shown)), DIM, FLD)
        self.put(x + 2 + width, y, ' ]', DIM)
        return x + width + 4

    def combo(self, x, y, width, value):
        self.put(x, y, '[ ', DIM)
        self.put(x + 2, y, (value + ' ' * width)[:width - 2], FG, FLD)
        self.put(x + width, y, '▾', BLUE, FLD)
        self.put(x + width + 1, y, ' ]', DIM)
        return x + width + 3

    def text(self):
        return '\n'.join(''.join(cell[0] for cell in row).rstrip() for row in self.c) + '\n'

    def runs(self):
        rows = []
        for row in self.c:
            out, cur = [], None
            for ch, fg, bg, bold in row:
                if cur and cur[1:] == [fg, bg, bold]:
                    cur[0] += ch
                else:
                    cur = [ch, fg, bg, bold]
                    out.append(cur)
            rows.append(out)
        return rows


ROOMS = ['Board', 'Exchange', 'Roadmaps', 'Team', 'Frame room']
JOBS = [('①', 'Invite spare-laptop', 'red card sent · waiting for its request'),
        ('②', 'Add Extension otto', 'installed · start the assistant')]


def chrome(c, room, hint, keys, trunk=True, jobs=JOBS):
    w, h = c.w, c.h
    c.fill(0, 0, w, 1, BAR)
    x = c.put(1, 0, ' ☏ Yip ', YEL, BAR, True)
    for m in ['Line', 'Extension', 'Call', 'Team', 'View', 'Help']:
        x = c.put(x + 2, 0, m, FG, BAR)
    lamp = ('⇅ Trunk studio-co ✓', GRN) if trunk else ('⇅ no Trunk', DIM)
    c.rsegs(w - 2, 0, ('Line ', DIM), ('harbour ▾', FG, True), '    ', ('● PBX', GRN), '    ', lamp, bg=BAR)
    x = 1
    for i, r in enumerate(ROOMS):
        label = ' %d %s ' % (i + 1, r)
        if r == room:
            x = c.put(x, 1, label, BG, BLUE, True)
        else:
            x = c.put(x, 1, label, BLUE)
        x += 1
    if jobs:
        x = c.put(1, h - 3, ' JOBS ', BG, YEL, True) + 1
        for n, name, state in jobs:
            x = c.segs(x, h - 3, (n + ' ', YEL), (name, FG), (' · ' + state, DIM)) + 4
    head, _, tail = hint.partition(' — ')
    c.segs(1, h - 2, ('▪ ', DIM), (head, YEL), (' — ' + tail if tail else '', DIM))
    c.fill(0, h - 1, w, 1, BAR)
    x = 1
    for k, label in keys:
        if k == '|':
            x = c.put(x, h - 1, '│ ', DIM, BAR)
            continue
        x = c.segs(x, h - 1, (k, YEL, True), (' ' + label, FG), bg=BAR) + 2


NAV = [('F1', 'Help'), ('F2', 'Board'), ('F3', 'Exchange'), ('F4', 'Roadmaps'), ('F5', 'Team'), ('F6', 'Frame room'), ('|', '')]


def calls_pane(c, x=1, y=2, w=35, h=39):
    c.frame(x, y, w, h, 'Calls')
    ix = x + 2
    c.put(ix, y + 2, '3 conversations')
    c.hline(ix, y + 3, w - 5)
    c.fill(ix, y + 4, w - 4, 4, SEL)
    c.put(ix, y + 4, '› Scheduler change needs a sec', YEL, SEL, True)
    c.segs(ix, y + 5, ('│ ', DIM), ('mira ⇄ otto', BLUE), bg=SEL)
    c.segs(ix, y + 6, ('│ ', DIM), ('open', GRN), (' · Floor: otto', FG), bg=SEL)
    c.segs(ix, y + 7, ('│ Local call', DIM), bg=SEL)
    c.put(ix, y + 8, '☏ Release notes wording', FG)
    c.segs(ix, y + 9, ('│ ', DIM), ('mira ⇄ juno', BLUE))
    c.segs(ix, y + 10, ('│ ', DIM), ('open', GRN), ' · Floor: juno')
    c.segs(ix, y + 11, ('│ By Trunk', DIM))
    c.put(ix, y + 12, '☏ Regroup before the release c', FG)
    c.segs(ix, y + 13, ('│ ', DIM), ('operator → 2 recipients', BLUE))
    c.segs(ix, y + 14, ('│ 0/2 read · 0 replied', DIM))
    c.segs(ix, y + 15, ('│ Broadcast · regroup', DIM))


def transcript_pane(c, x=37, y=2, w=86, h=31):
    c.frame(x, y, w, h, 'Transcript')
    ix = x + 2
    c.put(ix, y + 2, 'Scheduler change needs a second pair of eyes', FG, None, True)
    c.put(ix, y + 3, 'mira ⇄ otto', BLUE)
    c.segs(ix, y + 4, ('Local call · ', DIM), ('open', GRN), (' · Floor: otto', FG))
    c.segs(ix, y + 5, ('■', GRN), ' Follow')
    c.hline(ix, y + 6, w - 5)
    c.segs(ix, y + 7, ('mira', BLUE, True), (' · TURN #1 · 22:49', DIM))
    c.put(ix, y + 8, 'I moved the wakeup path. Can you read the diff before I run the long suite?')


def status_pane(c, x=124, y=2, w=35, h=39):
    c.frame(x, y, w, h, 'Line status')
    ix = x + 2
    c.put(ix, y + 2, 'harbour', YEL, None, True)
    c.combo(ix, y + 3, 26, 'Overview')
    c.hline(ix, y + 4, w - 5)
    c.segs(ix, y + 5, ('BAYS', BLUE, True), ('  shared machines', DIM))
    c.segs(ix, y + 7, ('◆ MAC  HELD · mira', YEL))
    c.put(ix, y + 8, '  2.0h remaining', FG)
    c.segs(ix, y + 9, ('  ━━━━━━━━━', YEL), ('━━━━━━━━━━━━━━━━━━', DIM))
    c.put(ix, y + 10, '  kernel suite, 9 boots', DIM)
    c.segs(ix, y + 12, ('◆ PI  AVAILABLE', GRN))
    c.segs(ix, y + 14, ('ON THE LINE', BLUE, True), ('  Extensions', DIM))
    c.segs(ix, y + 16, ('○ juno', FG), ('  quiet · lab-mac', DIM))
    c.segs(ix, y + 18, ('● mira', GRN), ('  recent contact', DIM))
    c.segs(ix, y + 19, ('  ◉ ', YEL), ('Fix the lost wakeup · 4/8', FG))
    c.segs(ix, y + 21, ('● otto', GRN), ('  recent contact', DIM))
    c.segs(ix, y + 22, ('  ◉ ', YEL), ('Operator manual · 2/5', FG))
    c.segs(ix, y + 24, ('TRUNK', BLUE, True), ('  link to the team', DIM))
    c.segs(ix, y + 26, ('⇅ studio-co', GRN), ('  connected', FG))
    c.put(ix, y + 27, '  checked 12 s ago · entry 412', DIM)
    c.put(ix, y + 28, '  3 workstations · 5 Extensions', DIM)
    c.put(ix, y + 30, 'disk: 13.1 GiB free', DIM)


def scene_board():
    c = Canvas(160, 44)
    chrome(c, 'Board', 'Floor — whose turn it is to speak in a call. The other side waits, and the lamp beside a name shows who holds it.',
           NAV + [('Enter', 'Open'), ('r', 'Note as operator'), ('b', 'Broadcast'), ('/', 'Find'), ('q', 'Quit')])
    calls_pane(c)
    transcript_pane(c)
    c.frame(37, 33, 86, 8, 'Where everyone is')
    c.segs(39, 35, ('mira  ', BLUE, True), ('●━━●━━●━━', GRN), ('◉', YEL), ('┄┄○┄┄○┄┄○┄┄○', DIM), ('  4/8  ', FG),
           ('Fix the lost wakeup', YEL), (' · the fix is compiling', DIM))
    c.segs(39, 36, ('otto  ', BLUE, True), ('●━━━━', GRN), ('◉', YEL), ('┄┄┄┄○┄┄┄┄○┄┄┄┄○', DIM), ('   2/5  ', FG),
           ('Operator manual', YEL))
    c.segs(39, 37, ('juno  ', BLUE, True), ('no arc posted', DIM))
    c.rsegs(120, 38, ('F4 opens Roadmaps', DIM))
    status_pane(c)
    return c


def scene_exchange():
    c = Canvas(160, 44)
    chrome(c, 'Exchange', 'Trunk — the cable from this workstation\'s PBX to your team\'s Central Office. Calls to other workstations travel over it.',
           NAV + [('Enter', 'Open'), ('F8', 'Add Extension'), ('n', 'New Line'), ('t', 'Connect to a team'), ('q', 'Quit')])
    c.frame(1, 2, 110, 39, 'Exchange · harbour', active=True)
    c.segs(4, 4, ('CENTRAL OFFICE', YEL, True), ('  studio-co.example.net', FG))
    c.rsegs(107, 4, ('✓ checked 12 s ago · entry 412', GRN))
    c.put(4, 5, 'the team\'s shared exchange, a server one of you hosts · every entry it relays is signed and checked here', DIM)
    c.segs(4, 7, ('TRUNK ', YEL, True))
    c.put(10, 7, '═' * 98, BLUE)
    for cx in (35, 57, 98):
        c.put(cx, 7, '╤', BLUE)
        c.put(cx, 8, '│', BLUE)
    # the three workstations
    c.box(5, 9, 34, 9, 'atlas · this workstation', fg=BLUE)
    c.put(35, 9, '┴', BLUE)
    c.segs(7, 10, ('PBX up', GRN), (' · 2 Extensions', DIM))
    c.fill(7, 12, 14, 3, SEL)
    c.segs(8, 12, ('◉ mira ', GRN, True), ('①②', YEL), bg=SEL)
    c.put(8, 13, '  Claude Code', DIM, SEL)
    c.put(8, 14, '  Channels ✓', DIM, SEL)
    c.segs(24, 12, ('◉ otto ', GRN, True), ('①', YEL))
    c.put(24, 13, '  Codex', DIM)
    c.put(24, 14, '  queue ✓', DIM)
    c.box(42, 9, 32, 9, 'lab-mac', fg=BLUE)
    c.put(57, 9, '┴', BLUE)
    c.put(44, 10, 'seen 2 min ago', DIM)
    c.segs(45, 12, ('● juno ', GRN, True), ('②', YEL))
    c.put(45, 13, '  Claude Code', DIM)
    c.put(45, 14, '  Channels ✓', DIM)
    c.segs(60, 12, ('○ kai', FG))
    c.put(60, 13, '  Codex', DIM)
    c.put(60, 14, '  asleep', DIM)
    c.box(77, 9, 29, 9, 'rhel-build', fg=BLUE)
    c.put(98, 9, '┴', BLUE)
    c.put(79, 10, 'offline since Friday', YEL)
    c.segs(80, 12, ('○ bolt', DIM))
    c.put(80, 13, '  Codex', DIM)
    c.put(80, 14, '  out of reach', DIM)
    # cords
    c.segs(4, 19, ('CORDS', YEL, True), ('  a cord is an open call between two Extensions · ◀ marks who has the floor', DIM))
    for x, head in ((8, 'BETWEEN'), (27, 'SUBJECT'), (76, 'FLOOR'), (88, 'TURNS'), (95, 'LAST'), (102, 'ROUTE')):
        c.put(x, 20, head, DIM)
    cords = [('①', 'mira ⇄ otto', 'Scheduler change needs a second pair of eyes', ('otto ◀', GRN), '1', '2 min', 'local'),
             ('②', 'mira ⇄ juno', 'Release notes wording', ('juno ◀', GRN), '1', '2 min', 'Trunk'),
             ('◎', 'operator → 2', 'Regroup before the release cut', ('0/2 read', YEL), '', '1 min', 'local')]
    for i, (mark, who, subject, floor, turns, last, route) in enumerate(cords):
        y = 21 + i
        c.put(4, y, mark, YEL)
        c.put(8, y, who, BLUE)
        c.put(27, y, subject)
        c.put(76, y, floor[0], floor[1])
        c.put(88, y, turns)
        c.put(95, y, last)
        c.put(102, y, route, DIM)
    c.hline(4, 25, 104)
    c.segs(4, 26, ('LINES ON THIS WORKSTATION', YEL, True), ('  a Line is a shared space for one project', DIM))
    c.fill(4, 28, 104, 1, SEL)
    c.segs(4, 28, ('▸ harbour', FG, True), '       team Line · Trunk to studio-co        5 Extensions on 3 workstations     2 open calls', bg=SEL)
    c.segs(4, 29, '  scratch', ('       local Line · this workstation only    2 Extensions                       no open calls', DIM))
    c.segs(4, 30, '  harbour-pair', ('  local Line · made by yip pair         claude and codex                   tmux session up', DIM))
    c.hline(4, 32, 104)
    c.segs(4, 33, ('LAMPS  ', DIM), ('◉', GRN), (' in a session now   ', DIM), ('●', GRN), (' recent contact   ', DIM), ('○', FG),
           (' quiet   ', DIM), ('①②', YEL), (' cords plugged into this jack', DIM))
    c.hline(4, 37, 104)
    x = c.button(4, 38, '+ Add Extension  F8')
    x = c.button(x + 2, 38, '+ New Line')
    c.button(x + 2, 38, 'Connect a Line to a team…')
    # the selected thing
    c.frame(112, 2, 47, 39, 'mira')
    c.segs(114, 4, ('◉ mira', GRN, True))
    c.rsegs(156, 4, ('Extension', DIM))
    c.put(114, 5, 'one assistant\'s seat on a Line', DIM)
    c.hline(114, 6, 43)
    rows = [('Assistant', 'Claude Code'), ('Workstation', 'atlas (this one)'), ('Folder', '~/work/harbour-mira'),
            ('Branch', 'mira/scheduler'), ('Woken by', 'Channels · answered 3 s ago'), ('Last contact', '16 s ago')]
    for i, (k, v) in enumerate(rows):
        c.segs(114, 7 + i, (k, DIM))
        c.put(128, 7 + i, v)
    c.put(114, 14, 'NOW', BLUE, None, True)
    c.segs(114, 15, ('◉ ', YEL), ('Fix the lost wakeup', FG))
    c.put(114, 16, '  Scheduler stall · station 4 of 8', DIM)
    c.put(114, 17, '  second variant of the fix is compiling', DIM)
    c.put(114, 19, 'HOLDS', BLUE, None, True)
    c.segs(114, 20, ('◆ mac', YEL), (' · 2.0 h left · kernel suite', FG))
    c.put(114, 22, 'CORDS', BLUE, None, True)
    c.segs(114, 23, ('① ', YEL), 'with otto', (' · floor otto', DIM))
    c.segs(114, 24, ('② ', YEL), 'with juno', (' · floor juno', DIM))
    c.put(114, 26, 'WHAT YIP KEEPS IN ITS FOLDER', BLUE, None, True)
    c.put(114, 27, '.mcp.json · .claude/settings.local.json', DIM)
    c.put(114, 28, 'CLAUDE.local.md  (its instructions)', DIM)
    c.put(114, 29, 'all three are hidden from Git', DIM)
    c.hline(114, 37, 43)
    x = c.button(114, 38, 'Launch')
    x = c.button(x + 2, 38, 'Settings…')
    c.button(x + 2, 38, 'Remove…')
    return c


def scene_roadmaps():
    c = Canvas(160, 44)
    chrome(c, 'Roadmaps', 'Arc — the road an assistant posted for its work. Stations are its stops; the marker ◉ is where it says it is now.',
           NAV + [('↑↓', 'Station'), ('n p', 'Extension'), ('Enter', 'Pin'), ('c', 'Open its call'), ('q', 'Quit')])
    c.frame(1, 2, 158, 9, 'Departures')
    cols = dict(ext=5, arc=17, now=63, dots=96, count=116, upd=126, wait=138)
    for k, head in (('ext', 'EXTENSION'), ('arc', 'ARC'), ('now', 'NOW AT'), ('dots', 'PROGRESS'), ('upd', 'UPDATED'), ('wait', 'WAITING ON')):
        c.put(cols[k], 4, head, DIM)
    deps = [('mira', 'Scheduler stall, from report to release', 'Fix the lost wakeup', 3, 4, '4 of 8', ('16 s ago', FG), ('—', DIM), True),
            ('otto', 'Release 0.9 documentation', 'Operator manual', 1, 3, '2 of 5', ('16 s ago', FG), ('its turn in call ①', YEL), False),
            ('juno', None, None, 0, 0, '', ('', FG), ('', DIM), False),
            ('kai', 'Importer rewrite', 'Benchmarks', 4, 1, '5 of 6', ('3 h ago', YEL), ('asleep', DIM), False)]
    for i, (ext, arc, now, done, todo, count, upd, wait, cur) in enumerate(deps):
        y = 5 + i
        bg = SEL if cur else None
        if cur:
            c.fill(3, y, 154, 1, SEL)
            c.put(3, y, '▸', YEL, SEL)
        c.put(cols['ext'], y, ext, BLUE, bg, True)
        if arc is None:
            c.put(cols['arc'], y, 'no arc posted', DIM, bg)
            continue
        c.put(cols['arc'], y, arc, FG, bg)
        c.put(cols['now'], y, now, YEL, bg)
        x = c.put(cols['dots'], y, '●━' * done, GRN, bg)
        x = c.put(x, y, '◉', YEL, bg)
        c.put(x, y, '┄○' * todo, DIM, bg)
        c.put(cols['count'], y, count, FG, bg)
        c.put(cols['upd'], y, upd[0], upd[1], bg)
        c.put(cols['wait'], y, wait[0], wait[1], bg)
    # the itinerary
    c.frame(1, 11, 104, 30, 'mira · Scheduler stall, from report to release', active=True)
    c.put(4, 13, 'Find and fix the stall the long suite shows one run in forty.', DIM)
    line = [('●', GRN, 'Reproduce the stall on the small machine', 'done'), ('●', GRN, 'Trace the wakeup path end to end', 'done')]
    y = 15
    for dot, col, name, state in line:
        c.segs(5, y, (dot, col), '  ' + name)
        c.rsegs(98, y, (state, DIM))
        c.put(5, y + 1, '┃', GRN)
        y += 2
    c.segs(5, y - 1, ('┣━━', PUR), ('⊘ Check the timer wheel', PUR))
    c.rsegs(98, y - 1, ('detour · done', DIM))
    c.put(5, y, '┃', GRN)
    c.segs(5, y + 1, ('●', GRN), '  Model the queue handoff')
    c.rsegs(98, y + 1, ('done', DIM))
    c.put(5, y + 2, '┃', GRN)
    y += 3
    c.fill(3, y, 97, 2, SEL)
    c.segs(5, y, ('◉', YEL, True), ('  Fix the lost wakeup', YEL, True), bg=SEL)
    c.rsegs(98, y, ('◀ NOW · said 16 s ago', YEL), bg=SEL)
    c.segs(5, y + 1, ('┆', DIM), '     second variant of the fix is compiling', bg=SEL)
    c.put(5, y + 2, '┆', DIM)
    y += 3
    for name in ['Review with otto', 'Long suite on the build machine', 'Write the case study', 'Merge and tag']:
        c.segs(5, y, ('○', FG), ('  ' + name, FG))
        if name != 'Merge and tag':
            c.put(5, y + 1, '┆', DIM)
        y += 2
    c.hline(4, 36, 96)
    c.put(4, 37, '8 stations · 3 done · 1 detour · posted 2 h ago', DIM)
    c.put(102, 13, '▲', BLUE)
    for yy in range(14, 38):
        c.put(102, yy, '█' if yy < 34 else '░', BLUE if yy < 34 else DIM)
    c.put(102, 38, '▼', BLUE)
    # the station
    c.frame(106, 11, 53, 30, 'Station')
    c.segs(108, 13, ('◉ Fix the lost wakeup', YEL, True))
    c.put(108, 14, 'station 4 of 8 · mira is here', DIM)
    c.put(108, 16, 'WHAT IT IS', BLUE, None, True)
    c.put(108, 17, 'Fix the lost wakeup, with its evidence recorded.')
    c.put(108, 19, 'RIGHT NOW', BLUE, None, True)
    c.put(108, 20, 'Second variant of the fix is compiling')
    c.put(108, 21, 'said 16 s ago · here for 42 min', DIM)
    c.put(108, 23, 'AROUND IT', BLUE, None, True)
    c.segs(108, 24, ('before  ', DIM), 'Model the queue handoff', (' · done', DIM))
    c.segs(108, 25, ('after   ', DIM), 'Review with otto')
    c.put(108, 27, 'ALSO HAPPENING', BLUE, None, True)
    c.segs(108, 28, ('① ', YEL), 'call with otto', (' · floor otto', DIM))
    c.segs(108, 29, ('② ', YEL), 'call with juno', (' · floor juno', DIM))
    c.segs(108, 30, ('◆ ', YEL), 'holds mac', (' · 2.0 h left', DIM))
    c.hline(108, 37, 49)
    x = c.button(108, 38, 'Open call ①')
    c.button(x + 2, 38, 'Copy text')
    return c


def scene_job():
    c = Canvas(160, 44)
    chrome(c, 'Team', 'Workstation code — a short code computed from the request this computer just signed. Reading it aloud proves the request is yours.',
           NAV + [('Esc', 'Park this job'), ('F1', 'Explain this step'), ('q', 'Quit')],
           trunk=False, jobs=[('①', 'Join a team Line', 'step 2 of 5 · waiting for approval')])
    c.frame(1, 2, 158, 39, 'Job · Join your team\'s Line', active=True)
    c.put(4, 4, 'JOIN A TEAM LINE', YEL, None, True)
    c.put(4, 5, 'about 3 minutes, with one person', DIM)
    c.put(4, 6, 'to call', DIM)
    steps = [('✓', '1  Open the red card', 'the file and its string', GRN, False),
             ('▸', '2  Read out the code', 'so they know it is you', YEL, True),
             ('○', '3  Wait for approval', 'they press Approve', FG, False),
             ('○', '4  Choose who joins', 'your Extensions on this Line', FG, False),
             ('○', '5  Done', 'the Line is on your Board', FG, False)]
    y = 8
    for mark, name, sub, col, cur in steps:
        if cur:
            c.fill(3, y, 34, 2, SEL)
        c.segs(4, y, (mark + ' ', col, cur), (name, col if cur else FG, cur), bg=SEL if cur else None)
        c.put(4, y + 1, '     ' + sub, DIM, SEL if cur else None)
        y += 3
    c.box(4, 30, 32, 6, 'You can leave', fg=DIM)
    c.put(6, 31, 'Esc parks this job. It waits', DIM)
    c.put(6, 32, 'in the JOBS strip and picks', DIM)
    c.put(6, 33, 'up where you left it, even', DIM)
    c.put(6, 34, 'after a restart.', DIM)
    c.vline(38, 4, 35)
    c.segs(41, 4, ('Step 2 of 5 · Read out the code', FG, True))
    c.rsegs(155, 4, ('✓', GRN), ('━━', GRN), ('②', YEL, True), ('┄┄③┄┄④┄┄⑤', DIM))
    c.put(41, 6, 'Call the person who invited you, or stand next to them, and read this code aloud, group by group.')
    c.put(41, 7, 'Their Switchboard shows the code your request arrived with. If the two are the same, they approve.')
    c.box(41, 9, 82, 7, 'this workstation\'s code', fg=BLUE)
    groups = ['4 f 9 a 2 c', 'd 0 7 1 e 8', '3 b 6 6 a 0', '9 c 2 d 5 f']
    x = 46
    for i, g in enumerate(groups):
        c.fill(x - 2, 11, 15, 2, FLD)
        c.put(x, 11, g, YEL, FLD, True)
        c.put(x + 3, 12, ['one', 'two', 'three', 'four'][i], DIM, FLD)
        x += 19
    c.put(43, 14, 'If they read a different code back to you, stop and press Cancel the request.', DIM)
    c.put(41, 17, 'WHY', BLUE, None, True)
    c.put(41, 18, 'The red card reached you by chat or mail, where someone else might have read it. The code is computed from the')
    c.put(41, 19, 'request this computer just signed with its new keys, so a match proves the request they see is the one you sent.')
    c.put(41, 21, 'RIGHT NOW', BLUE, None, True)
    c.segs(41, 22, ('⠋ ', YEL), ('Request delivered to studio-co.example.net', FG), (' · waiting for approval · the card is valid until Wednesday', DIM))
    c.box(41, 24, 114, 6, 'What happens next', fg=DIM)
    c.put(43, 25, '• after approval this workstation downloads the Line\'s history and checks every entry against the team\'s keys')
    c.put(43, 26, '• then you choose which of your Extensions join (step 4); nothing joins by itself')
    c.put(43, 27, '• nothing is written into your repositories')
    c.put(43, 28, '• your private keys stay in ~/.yip-ldr/workstation and never leave this computer', DIM)
    c.segs(41, 32, ('▸ Details for the curious', BLUE), ('   key fingerprints · the signed request · where the files are', DIM))
    c.hline(40, 37, 117)
    c.button(41, 38, 'Cancel the request…')
    c.buttons_right(155, 38, ('Back', ''), ('Park this job  Esc', ''), ('Next ▸', 'off'))
    return c


def scene_dialog():
    c = Canvas(96, 30)
    c.fill(4, 2, 90, 27, SHADOW)
    c.frame(2, 1, 90, 27, 'Add an Extension to harbour', dot=True, active=True)
    c.segs(5, 3, ('Step 1 of 3 · Who is joining', FG, True))
    c.rsegs(88, 3, ('①', YEL, True), ('┄┄②┄┄③', DIM))
    c.put(5, 4, 'An Extension is one assistant\'s seat on this Line. The others reach it by its name.', DIM)
    c.put(5, 6, 'Assistant')
    c.segs(24, 6, ('(•)', YEL), ' Claude Code   ', ('( )', DIM), ' Codex   ', ('( )', DIM), ' Antigravity')
    c.put(5, 8, 'Name on the Line')
    x = c.field(24, 8, 24, 'mira')
    c.put(x + 1, 8, 'what the others dial · a-z 0-9 -', DIM)
    c.put(5, 10, 'Works in')
    c.segs(24, 10, ('(•)', YEL), ' a new worktree of this repository')
    c.segs(24, 11, ('( )', DIM), ' this folder   ', ('( )', DIM), ' another folder')
    c.put(5, 13, 'Folder')
    x = c.field(24, 13, 40, '~/work/harbour-mira')
    c.button(x + 1, 13, 'Browse…')
    c.box(5, 15, 84, 6, 'What will happen', fg=DIM)
    c.put(7, 16, '• a worktree at ~/work/harbour-mira on a new branch mira/work')
    c.put(7, 17, '• three settings files for Claude Code in that folder, hidden from Git')
    c.put(7, 18, '• nothing changes in the files your repository tracks')
    c.put(7, 19, '  Review shows every file before anything is written.', DIM)
    c.segs(5, 22, ('▸ More options', BLUE), ('   instructions file · Git visibility · Codex profile', DIM))
    c.hline(5, 24, 84)
    c.put(5, 25, 'F1 What is an Extension?', DIM)
    c.buttons_right(88, 25, ('Cancel', ''), ('Back', 'off'), ('Next ▸  F9', 'primary'))
    return c


def scene_widgets():
    c = Canvas(132, 26)
    c.put(2, 1, 'TODAY', YEL, None, True)
    c.put(46, 1, 'PROPOSED', YEL, None, True)
    c.put(90, 1, 'WHY', YEL, None, True)
    c.hline(2, 2, 128)
    rows = [
        ('Choice', lambda y: c.put(4, y, 'Claude Code                    v'),
         lambda y: c.combo(46, y, 30, 'Claude Code'), 'a framed field and a real arrow'),
        ('Choice of step', lambda y: c.put(4, y, 'Pair through relay      vStep'),
         lambda y: c.segs(46, y, ('✓', GRN), ('━━', GRN), ('②', YEL, True), ('┄┄③┄┄④', DIM), '  Read out the code'), 'steps are shown, not hidden in a list'),
        ('Text field', lambda y: c.put(4, y, 'Line name', FG) and c.put(4, y + 1, '(nothing visible)', DIM),
         lambda y: c.put(46, y, 'Line name') and c.field(58, y, 22, '', 'harbour'), 'the field shows where to type and how much'),
        ('Check box', lambda y: c.put(4, y, 'Use a WebSocket tunnel'),
         lambda y: c.segs(46, y, ('[x]', YEL), ' Use a WebSocket tunnel'), 'on and off are visible without colour'),
        ('Hidden part', lambda y: c.put(4, y, '>  Read local history'),
         lambda y: c.segs(46, y, ('▸ More options', BLUE), ('  3 fields', DIM)), 'says what it hides'),
        ('Buttons', lambda y: c.put(4, y, 'Status Review Trunk (F9)'),
         lambda y: c.button(46, y, 'Cancel') and c.button(58, y, 'Review ▸  F9', True), 'they look like buttons; one is the default'),
        ('Links to other windows', lambda y: c.put(4, y, 'Manage Lines Manage Agents Relays'),
         lambda y: c.put(46, y, '(none: the room already shows them)', DIM), 'a button row holds actions only'),
        ('Scroll bar', lambda y: c.put(4, y, '(none; a long list is cut off)', DIM),
         lambda y: c.segs(46, y, ('▲', BLUE), ('███', BLUE), ('░░░░░░', DIM), ('▼', BLUE), ('  drawn sideways here', DIM)), 'shows there is more, and how much'),
        ('Menu', lambda y: c.put(4, y, 'flat list of 11 window names'),
         lambda y: c.put(46, y, 'framed, grouped, keys at the right'), 'grouped by the thing you act on'),
        ('Explanation', lambda y: c.put(4, y, '?  opens a help window of prose'),
         lambda y: c.segs(46, y, ('▪ ', DIM), ('Trunk', YEL), (' — the cable to the team', DIM)), 'one line, where the eye already is'),
    ]
    y = 4
    for name, old, new, why in rows:
        c.put(2, y - 1, name, BLUE)
        old(y)
        new(y)
        c.put(90, y, why, DIM)
        y += 2 if name != 'Text field' else 3
    return c


def scene_team():
    c = Canvas(160, 44)
    chrome(c, 'Team', 'Central Office — the team\'s shared exchange: a small server one of you hosts. It relays calls between workstations and cannot read them.',
           NAV + [('j', 'Open a red card'), ('i', 'Invite'), ('u', 'Unlock vault'), ('q', 'Quit')])
    c.frame(1, 2, 158, 11, 'This workstation on a team Line', active=True)
    tc = (5, 20, 49, 66, 112, 133)
    for x, head in zip(tc, ('TEAM LINE', 'CENTRAL OFFICE', 'THIS WORKSTATION', 'STATE', 'YOUR EXTENSIONS', 'YOUR PART')):
        c.put(x, 4, head, DIM)
    c.fill(3, 5, 154, 1, SEL)
    c.put(3, 5, '▸', YEL, SEL)
    for x, (text, fg, bold) in zip(tc, (('harbour', FG, True), ('studio-co.example.net', FG, False), ('atlas', FG, False),
                                        ('✓ connected · checked 12 s ago · entry 412', GRN, False), ('mira, otto', FG, False), ('operator', YEL, False))):
        c.put(x, 5, text, fg, SEL, bold)
    c.put(3, 7, '  A team Line is a Line that several workstations share through a Central Office. A local Line stays on one computer.', DIM)
    c.put(3, 8, '  Today a workstation can be on one team Line at a time.', DIM)
    c.hline(3, 10, 154)
    x = c.button(4, 11, 'Open a red card…  j')
    x = c.button(x + 2, 11, 'Pause')
    c.button(x + 2, 11, 'Leave…')
    c.frame(1, 14, 97, 27, 'Workstations on harbour')
    c.put(3, 16, '  WORKSTATION     OWNER     EXTENSIONS       LAST SEEN      MEMBERSHIP', DIM)
    c.segs(3, 17, '  atlas           you       mira, otto       now            ', ('✓ this workstation', GRN))
    c.fill(3, 18, 93, 1, SEL)
    c.segs(3, 18, ('▸ ', YEL), ('lab-mac', FG, True), '         Dana      juno, kai        2 min ago      ', ('✓ checked by you on 3 Dec', GRN), bg=SEL)
    c.segs(3, 19, '  rhel-build      Dana      bolt             Friday         ', ('✓ checked by you on 28 Nov', GRN))
    c.segs(3, 20, '  spare-laptop    ', ('—         —                never          ', DIM), ('◌ red card sent · valid until Wed', YEL))
    c.put(3, 22, '  A red card is an invitation: a file and a short string, sent to a colleague by two different routes.', DIM)
    c.box(4, 24, 91, 8, 'lab-mac', fg=DIM)
    c.segs(6, 25, ('Owner         ', DIM), 'Dana')
    c.segs(6, 26, ('Joined        ', DIM), '3 Dec, approved by you after comparing the workstation code')
    c.segs(6, 27, ('May bring     ', DIM), 'up to 4 Extensions · sees message content')
    c.segs(6, 28, ('Extensions    ', DIM), ('● juno', GRN), '  Claude Code     ', ('○ kai', FG), '  Codex')
    c.segs(6, 29, ('Key           ', DIM), '4f9a 2cd0 71e8 …', ('  F1 explains what to compare', DIM))
    c.hline(3, 38, 93)
    x = c.button(4, 39, 'Invite with a red card…  i', True)
    x = c.button(x + 2, 39, 'Mute here')
    c.button(x + 2, 39, 'Remove from Line…')
    c.frame(99, 14, 60, 27, 'Central Office · studio-co')
    c.segs(101, 16, ('✓ serving', GRN), (' since 2 Dec · clock in step', FG))
    c.segs(101, 17, ('Hosted by     ', DIM), 'you, on studio-co.example.net')
    c.segs(101, 18, ('Carries       ', DIM), '1 team Line · 4 workstations')
    c.segs(101, 19, ('Can read      ', DIM), 'nothing: content is sealed for members')
    c.put(101, 21, 'ADMIN VAULT', BLUE, None, True)
    c.segs(101, 22, ('▣ locked', YEL), (' · unlock to invite, remove or repair', DIM))
    c.segs(101, 23, ('Recovery      ', DIM), ('✓', GRN), ' 2 of 2 files, stored apart')
    c.put(101, 24, 'locks by itself after ten minutes', DIM)
    c.put(101, 26, 'THE PIECES', BLUE, None, True)
    c.segs(101, 27, ('mira ', GRN), ('─┐', DIM), ' ' * 38, ('┌─', DIM), (' juno', GRN))
    c.segs(101, 28, ('otto ', GRN), ('─┴─', DIM), ' PBX ', ('══', BLUE), ' Trunk ', ('══', BLUE), (' CO ', YEL, True), ('══', BLUE), ' Trunk ', ('══', BLUE), ' PBX ', ('─┘', DIM))
    c.put(109, 29, 'atlas', DIM)
    c.put(122, 29, 'studio-co', DIM)
    c.put(139, 29, 'lab-mac', DIM)
    c.put(101, 32, 'Every single step is also in the Frame room', DIM)
    c.put(101, 33, '(F6), for repair and unusual setups.', DIM)
    c.hline(101, 38, 56)
    x = c.button(101, 39, 'Unlock vault…  u')
    x = c.button(x + 2, 39, 'Host another…')
    return c


def scene_frame_room():
    c = Canvas(160, 44)
    chrome(c, 'Frame room', 'Frame room — where every wire of the exchange ends. All 121 single commands live here, for repair and unusual setups.',
           NAV + [('/', 'Find'), ('Enter', 'Open'), ('F9', 'Review'), ('F10', 'Apply'), ('q', 'Quit')])
    c.frame(1, 2, 62, 39, 'Frame room · every command', active=True)
    c.put(3, 4, 'Find')
    c.field(9, 4, 30, 'descriptor')
    c.put(45, 4, '4 of 121', DIM)
    c.hline(3, 5, 58)
    groups = [
        ('JOIN A CENTRAL OFFICE BY HAND', ['Inspect signed descriptor', 'Verify relay connection']),
        ('HOST A CENTRAL OFFICE', ['Sign line descriptor']),
        ('THIS WORKSTATION', ['Client status  (shows the descriptor in use)']),
    ]
    y = 7
    first = True
    for g, items in groups:
        c.put(3, y, g, BLUE, None, True)
        y += 1
        for it in items:
            if first:
                c.fill(3, y, 58, 1, SEL)
                c.segs(3, y, ('▸ ', YEL), (it, FG, True), bg=SEL)
                first = False
            else:
                c.put(5, y, it)
            y += 1
        y += 1
    c.put(3, 20, 'WITHOUT A FILTER, NINE GROUPS', DIM)
    names = ['Lines and Extensions', 'Calls and broadcasts', 'Bays', 'This workstation', 'Join a Central Office by hand',
             'Host a Central Office', 'Keys and authority', 'Move files between workstations', 'Health and repair']
    for i, n in enumerate(names):
        c.segs(3, 21 + i, ('▸ ', DIM), (n, DIM))
    c.frame(64, 2, 95, 39, 'Inspect signed descriptor')
    c.put(66, 4, 'Reads the file a Central Office publishes about itself and shows its fingerprint,')
    c.put(66, 5, 'so that you can compare it with the person who hosts it before you trust it.')
    c.segs(66, 7, ('Usually done for you by  ', DIM), ('Team › Join a team Line', YEL), (', step 1.', DIM))
    c.put(66, 9, 'WORDS USED HERE', BLUE, None, True)
    c.segs(66, 10, ('descriptor   ', YEL), 'the signed file that names the Line a Central Office carries, and its keys')
    c.segs(66, 11, ('fingerprint  ', YEL), 'a short code computed from that file; equal codes mean equal files')
    c.hline(66, 13, 91)
    c.put(66, 15, 'Descriptor file')
    x = c.field(88, 15, 40, '~/Downloads/harbour.descriptor')
    c.button(x + 1, 15, 'Browse…')
    c.put(66, 17, 'Expected fingerprint')
    c.field(88, 17, 40, '', 'optional: paste it to have Yip compare')
    c.box(66, 20, 91, 4, 'This runs', fg=DIM)
    c.put(68, 21, 'yip ldr inspect --descriptor ~/Downloads/harbour.descriptor', GRN)
    c.rsegs(154, 22, ('[ Copy command ]', FG, False, BAR))
    c.put(66, 25, 'RESULT', BLUE, None, True)
    c.put(66, 26, 'nothing has run yet · Review shows what will happen, Apply runs it', DIM)
    c.hline(66, 37, 91)
    c.buttons_right(156, 38, ('Cancel', ''), ('Review ▸  F9', 'primary'))
    return c


def scene_phrasebook():
    c = Canvas(160, 44)
    chrome(c, 'Board', 'Phrase book — press F1 on anything to see its word explained. Esc closes it.',
           NAV + [('Esc', 'Close'), ('↑↓', 'Word'), ('Enter', 'Show it on the board'), ('q', 'Quit')])
    calls_pane(c)
    transcript_pane(c, h=39)
    c.frame(96, 2, 63, 39, 'Phrase book', dot=True, active=True)
    c.put(98, 4, 'THE WORDS ON THIS BOARD', BLUE, None, True)
    words = [('Line', 'a shared space for one project, where', 'assistants call each other'),
             ('Extension', 'one assistant\'s seat on a Line; it has a', 'name the others dial'),
             ('Call', 'a conversation between two Extensions;', 'one speaks at a time'),
             ('Floor', 'whose turn it is to speak', ''),
             ('Switchboard', 'this screen: you watch the calls and', 'step in when needed'),
             ('PBX', 'the small exchange on this computer; it', 'carries the local calls'),
             ('Trunk', 'the cable from this PBX to your team\'s', 'Central Office'),
             ('Central Office', 'the team\'s shared exchange, a server', 'one of you hosts'),
             ('Bay', 'a shared machine that one job holds at', 'a time, with a queue'),
             ('Ringer', 'the helper that wakes an assistant', 'when a call comes in')]
    y = 6
    for i, (wd, a, b) in enumerate(words):
        if wd == 'Floor':
            c.fill(98, y, 59, 1, SEL)
        c.put(98, y, wd, YEL, SEL if wd == 'Floor' else None, True)
        c.put(114, y, a, FG, SEL if wd == 'Floor' else None)
        if b:
            c.put(114, y + 1, b)
        y += 3 if b else 2
    c.put(98, 36, 'HOW THEY FIT', BLUE, None, True)
    c.segs(98, 37, ('mira ', GRN), ('─┐', DIM), ' ' * 38, ('┌─', DIM), (' juno', GRN))
    c.segs(98, 38, ('otto ', GRN), ('─┴─', DIM), ' PBX ', ('══', BLUE), ' Trunk ', ('══', BLUE), (' CO ', YEL, True), ('══', BLUE), ' Trunk ', ('══', BLUE), ' PBX ', ('─┘', DIM))
    return c


SCENES = [('1-board', 'The Board', scene_board), ('2-exchange', 'The Exchange', scene_exchange),
          ('3-roadmaps', 'Roadmaps', scene_roadmaps), ('4-job-join', 'A job: join a team Line', scene_job),
          ('5-dialog', 'A dialog: add an Extension', scene_dialog), ('6-team', 'The Team room', scene_team),
          ('7-frame-room', 'The Frame room', scene_frame_room), ('8-phrase-book', 'The phrase book', scene_phrasebook),
          ('9-widgets', 'Widgets, today and proposed', scene_widgets)]

if __name__ == '__main__':
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, title, fn in SCENES:
        c = fn()
        (out / (name + '.txt')).write_text(c.text())
        (out / (name + '.json')).write_text(json.dumps(dict(title=title, w=c.w, h=c.h, rows=c.runs()), ensure_ascii=False))
        widths = {len(r) for r in c.text().split('\n')[:-1]}
        print('%-16s %dx%d  longest row %d' % (name, c.w, c.h, max(widths)))
