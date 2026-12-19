#!/usr/bin/env python3
"""Writes docs/assets/how.svg, the README's picture of how it works: what
baitwire does with an ordinary request, with a trap path, and with a request
that brings a fake secret back.

    python3 docs/assets/how.py > docs/assets/how.svg

Pink marks what is fake and brass what reaches you, as on the landing page.
The values are the landing page's: the token 3e8b1f0c6d2a... was made for
203.0.113.24 when it read /.env.
"""
from html import escape

W = 980
TOP, ROW = 64, 124
H = TOP + 3 * ROW + 12
BAND, BAND_W = 380, 200          # baitwire's column
APP, APP_W = 640, W - 640 - 24   # the app's column
MID = BAND + BAND_W / 2

INK, SOFT, RULE, SKY, PAPER = "#0B2A2D", "#45605F", "#B3CAC7", "#DFECEA", "#FFFFFF"
FOAM, FOAM_SOFT, BRASS = "#DCEBE9", "#9DBFBD", "#F2B632"
FAKE_INK, FAKE_WASH = "#B8144F", "#FCE0EA"
MONO = 8.45  # pixels of one 14px monospace character


def text(x, y, body, cls="", fill=None, **attrs):
    extra = "".join(f' {k.replace("_", "-")}="{v}"' for k, v in attrs.items())
    if fill:
        extra += f' style="fill:{fill}"'  # the style sheet's text rule would win over a fill attribute
    return f'<text x="{x}" y="{y}"{f" class={chr(34)}{cls}{chr(34)}" if cls else ""}{extra}>{body}</text>'


def chip(x, y, lines, fill=PAPER, colour=INK, wash=None):
    """A request or an answer as it goes over the wire: monospace lines in a
    box. wash is (line, first column, columns) of a fake value in it."""
    w = 24 + MONO * max(len(plain) for plain, _ in lines)
    h = 14 + 20 * len(lines)
    out = f'<rect x="{x}" y="{y}" width="{w:.0f}" height="{h}" fill="{fill}"/>'
    if wash:
        n, col, cols = wash
        out += f'<rect x="{x + 10 + MONO * col:.0f}" y="{y + 7 + 20 * n}" width="{MONO * cols + 4:.0f}" height="20" fill="{FAKE_WASH}"/>'
    for n, (_, marked) in enumerate(lines):
        out += text(x + 12, y + 22 + 20 * n, marked, "m", fill=colour)
    return out, x + w, h


def tag(x, y, word, fill, colour):
    w = 16 + 8.2 * len(word)
    return f'<rect x="{x}" y="{y}" width="{w:.0f}" height="24" fill="{fill}"/>' + text(x + 8, y + 17, word, "t", fill=colour)


def row(n):
    return TOP + n * ROW


def main():
    out = []
    # The columns.
    out.append(f'<rect width="{W}" height="{H}" rx="12" fill="{SKY}"/>')
    out.append(f'<rect x="{BAND}" y="12" width="{BAND_W}" height="{H - 24}" fill="{INK}"/>')
    out.append(f'<rect x="{APP}" y="12" width="{APP_W}" height="{H - 24}" fill="{PAPER}"/>')
    out.append(text(24, 42, "A client sends", "h"))
    out.append(text(MID, 42, "baitwire", "h", fill=FOAM, text_anchor="middle"))
    out.append(text(APP + 20, 42, "Your app", "h"))
    for n in (1, 2):
        y = row(n)
        out.append(f'<path d="M24 {y}H{BAND - 24}M{APP + 20} {y}H{APP + APP_W - 20}" stroke="{RULE}" stroke-width="1.5"/>')
        out.append(f'<path d="M{BAND + 16} {y}H{BAND + BAND_W - 16}" stroke="#24484B" stroke-width="1.5"/>')

    # An ordinary request goes through as it came.
    y = row(0)
    out.append(text(24, y + 28, "Anything else", "c"))
    c, end, _ = chip(24, y + 40, [("GET /products", "GET /products")])
    out.append(c)
    out.append(f'<path d="M{end + 6:.0f} {y + 57}H{APP + 10}" class="go"/>')
    out.append(f'<path d="M{BAND} {y + 57}H{BAND + BAND_W}" class="go lit"/>')
    out.append(text(MID, y + 84, "passes it on", "b", text_anchor="middle"))
    out.append(text(APP + 20, y + 52, "Answers, as always", "a"))
    out.append(text(APP + 20, y + 74, "Nothing it sends is changed.", "c"))

    # A trap path is answered by baitwire, with fake secrets for this client alone.
    y = row(1)
    out.append(text(24, y + 28, "A trap path", "c"))
    c, end, _ = chip(24, y + 40, [("GET /.env", "GET /.env")])
    out.append(c)
    back = "JWT_SECRET=9f2c4e7a1b8d…"
    f, fend, _ = chip(24, y + 80, [(back, escape(back))], FAKE_WASH, FAKE_INK)
    out.append(f)
    turn = MID + 6
    out.append(f'<path d="M{end + 6:.0f} {y + 57}H{BAND}" class="go"/>')
    out.append(f'<path d="M{BAND} {y + 57}H{turn - 18}q18 0 18 18v4q0 18-18 18H{BAND}" class="go lit back"/>')
    out.append(f'<path d="M{BAND} {y + 97}H{fend + 8:.0f}" class="go back"/>')
    out.append(tag(BAND + 16, y + 14, "suspect", FAKE_WASH, FAKE_INK))
    out.append(text(APP + 20, y + 52, "Never sees it", "a"))
    out.append(text(APP + 20, y + 74, "The file is made up on the spot,", "c"))
    out.append(text(APP + 20, y + 94, "different for every client.", "c"))

    # A fake secret that comes back names the client that was given it.
    y = row(2)
    out.append(text(24, y + 28, "A fake secret comes back", "c"))
    token = f'<tspan style="fill:{FAKE_INK}" class="w">3e8b1f0c6d2a…</tspan>'
    c, end, h = chip(24, y + 40, [("GET /api/internal/export", "GET /api/internal/export"),
                                  ("Bearer 3e8b1f0c6d2a…", "Bearer " + token)], wash=(1, 7, 13))
    out.append(c)
    out.append(f'<path d="M{end + 6:.0f} {y + 64}H{APP + 10}" class="go"/>')
    out.append(f'<path d="M{BAND} {y + 64}H{BAND + BAND_W}" class="go lit"/>')
    out.append(tag(BAND + 16, y + 14, "confirmed", BRASS, INK))
    out.append(text(MID, y + 92, "and you get an alert", "b", fill=BRASS, text_anchor="middle"))
    out.append(text(APP + 20, y + 52, "Observe: answers, as always", "a"))
    out.append(text(APP + 20, y + 76, "Block: your own not-found page,", "a"))
    out.append(text(APP + 20, y + 98, "from this request on", "c"))

    body = "\n".join(out)

    print(f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-labelledby="t d">
<title id="t">How baitwire handles a request</title>
<desc id="d">Three requests from one client. Anything else, such as GET /products, baitwire passes on to your app, which answers as always. A trap path, such as GET /.env, baitwire answers itself with a file of fake secrets made for this client alone; your app never sees it, and the client becomes suspect. A request that brings one of those fake secrets back, such as a bearer token on GET /api/internal/export, makes the client confirmed and sends you an alert; with observe your app answers as always, with block it gets your app's not-found page from that request on.</desc>
<defs><marker id="head" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5 0 10Z" fill="context-stroke"/></marker></defs>
<style>
text{{font:15px system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;fill:{INK}}}
.h{{font-weight:700;font-size:17px}}
.a{{font-weight:600}}
.c{{fill:{SOFT};font-size:14px}}
.b{{fill:{FOAM_SOFT};font-size:13px}}
.t{{font-size:13px;font-weight:600}}
.m,.w{{font:14px ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace}}
.go{{fill:none;stroke:{INK};stroke-width:2;marker-end:url(#head)}}
.lit{{stroke:{FOAM};marker-end:none}}
.back{{stroke:{FAKE_INK}}}
.lit.back{{stroke:#FF9CC0}}
</style>
{body}
</svg>""")


main()
