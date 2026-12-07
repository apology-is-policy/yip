"""Turn the bytes a terminal program wrote into an SVG picture of the screen."""
import re
import unicodedata
from xml.sax.saxutils import escape

BASE = [(0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16), (36, 114, 200), (188, 63, 188), (17, 168, 205),
        (229, 229, 229), (102, 102, 102), (241, 76, 76), (35, 209, 139), (245, 245, 67), (59, 142, 234),
        (214, 112, 214), (41, 184, 219), (255, 255, 255)]


def palette(n):
    if n < 16:
        return BASE[n]
    if n < 232:
        n -= 16
        steps = (0, 95, 135, 175, 215, 255)
        return steps[n // 36], steps[n // 6 % 6], steps[n % 6]
    v = 8 + 10 * (n - 232)
    return v, v, v


def cells(data, width, height):
    """Rows of (char, fg, bg, bold, reverse); a colour is an (r, g, b) or None."""
    blank = (' ', None, None, False, False)
    grid = [[blank] * width for _ in range(height)]
    x = y = 0
    fg = bg = None
    bold = reverse = False
    tokens = r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[ -?]*[@-~]|\x1b\([AB0]|.'
    for token in re.findall(tokens, data.decode(errors='replace'), re.S):
        if token.startswith('\x1b['):
            body, final = token[2:-1], token[-1]
            if final == 'H':
                coords = body.split(';')
                y = int(coords[0] or 1) - 1
                x = int(coords[1] or 1) - 1 if len(coords) > 1 else 0
            elif final == 'm':
                codes = [int(c) if c.isdigit() else 0 for c in body.replace(':', ';').split(';')] if body else [0]
                i = 0
                while i < len(codes):
                    c = codes[i]
                    if c == 0:
                        fg = bg = None
                        bold = reverse = False
                    elif c == 1:
                        bold = True
                    elif c == 7:
                        reverse = True
                    elif c == 22:
                        bold = False
                    elif c == 27:
                        reverse = False
                    elif 30 <= c <= 37:
                        fg = BASE[c - 30]
                    elif 90 <= c <= 97:
                        fg = BASE[c - 82]
                    elif 40 <= c <= 47:
                        bg = BASE[c - 40]
                    elif 100 <= c <= 107:
                        bg = BASE[c - 92]
                    elif c == 39:
                        fg = None
                    elif c == 49:
                        bg = None
                    elif c in (38, 48) and i + 1 < len(codes):
                        if codes[i + 1] == 5 and i + 2 < len(codes):
                            colour = palette(codes[i + 2])
                            i += 2
                        elif codes[i + 1] == 2 and i + 4 < len(codes):
                            colour = tuple(codes[i + 2:i + 5])
                            i += 4
                        else:
                            colour = None
                        if c == 38:
                            fg = colour
                        else:
                            bg = colour
                    i += 1
        elif token.startswith('\x1b'):
            continue
        elif token == '\r':
            x = 0
        elif token == '\n':
            y += 1
        elif token.isprintable():
            if 0 <= y < height and 0 <= x < width:
                grid[y][x] = (token, fg, bg, bold, reverse)
            x += 2 if unicodedata.east_asian_width(token) in ('W', 'F') else 1
    return grid


def svg(grid, ground=(10, 15, 23), ink=(204, 204, 204), size=14, square=False):
    cw, ch = size * 0.602, round(size * 1.25)
    width, height = len(grid[0]), len(grid)
    hexed = lambda c: '#%02x%02x%02x' % tuple(c)
    side = max(width * cw, height * ch) if square else None
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{side or width * cw:.0f}" height="{side or height * ch:.0f}" '
           f'viewBox="0 0 {side or width * cw:.1f} {side or height * ch:.1f}">',
           f'<g transform="translate({((side or 0) - width * cw) / 2 if side else 0:.1f} {((side or 0) - height * ch) / 2 if side else 0:.1f})">',
           f'<rect width="{width * cw:.1f}" height="{height * ch}" fill="{hexed(ground)}"/>']
    for y, row in enumerate(grid):
        x = 0
        while x < width:
            char, fg, bg, bold, reverse = row[x]
            f, b = fg or ink, bg
            if reverse:
                f, b = (bg or ground), (fg or ink)
            end = x
            while end < width and row[end][1:] == row[x][1:]:
                end += 1
            if b:
                out.append(f'<rect x="{x * cw:.1f}" y="{y * ch}" width="{(end - x) * cw + .3:.1f}" height="{ch}" fill="{hexed(b)}"/>')
            text = ''.join(c[0] for c in row[x:end])
            if text.strip():
                xs = ' '.join(f'{(x + i) * cw:.1f}' for i in range(end - x))
                weight = ' font-weight="bold"' if bold else ''
                out.append(f'<text x="{xs}" y="{y * ch + size}" font-family="Menlo" font-size="{size}"{weight} '
                           f'fill="{hexed(f)}" xml:space="preserve">{escape(text)}</text>')
            x = end
    out.append('</g></svg>')
    return '\n'.join(out)
