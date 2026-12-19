#!/usr/bin/env python3
"""Writes docs/assets/how.svg, the README's picture of how it works: what
baitwire does with an ordinary request, with a trap path, and with a request
that brings a fake secret back.

    python3 docs/assets/how.py > docs/assets/how.svg
    python3 docs/assets/how.py narrow > docs/assets/how-narrow.svg

The narrow one stacks each case, for a phone: the README and Getting started
pick it with <picture> below 600px.

Pink marks what is fake and brass what reaches you, as on the landing page.
The values are the landing page's: 203.0.113.24 reads ADMIN_API_TOKEN=3e8b1f...
in /.env and later sends it back as a bearer token on an ordinary request,
which is how the demo confirms a client too. The export endpoint is left out:
it is a trap itself, so a request to it never reaches the app.
"""
import sys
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
MONO = 9.05  # pixels of one 15px monospace character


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
    w = 18 + 8.6 * len(word)
    return f'<rect x="{x}" y="{y}" width="{w:.0f}" height="26" fill="{fill}"/>' + text(x + 9, y + 18, word, "t", fill=colour)


def row(n):
    return TOP + n * ROW


# What each case says, in both layouts.
REQUEST = "GET /orders"
TOKEN = "3e8b1f0c6d2a…"
GIVEN = "ADMIN_API_TOKEN=" + TOKEN
BEARER = "Authorization: Bearer " + TOKEN
CASES = [
    {"caption": "Anything else", "chip": [("GET /products", "GET /products")], "tag": None,
     "band": ["passes it on"], "app": [("a", "Answers, as always")]},
    {"caption": "A trap path", "chip": [("GET /.env", "GET /.env")], "tag": ("suspect", FAKE_WASH, FAKE_INK),
     "band": ["answers it itself;", "the alert is a hint"], "given": GIVEN,
     "app": [("a", "Does not answer it"), ("c", "The fake values are this client's"), ("c", "own, the same on every read.")]},
    {"caption": "A fake secret comes back", "chip": [(REQUEST, REQUEST), (BEARER, "Authorization: Bearer " + f'<tspan style="fill:{FAKE_INK}">{TOKEN}</tspan>')],
     "wash": (1, len("Authorization: Bearer "), len(TOKEN)), "tag": ("confirmed", BRASS, INK),
     "band": ["the alert to wake for"], "brass": True,
     "app": [("a", "Observe: answers, as always"), ("a", "Block: your own not-found page,"), ("c", "from this request on")]},
]
DESC = ("Three requests from one client. Anything else, such as GET /products, baitwire passes on to your app, "
        "which answers as always. A trap path, such as GET /.env, baitwire answers itself with fake secrets that are this "
        "client's own, such as ADMIN_API_TOKEN=3e8b1f0c6d2a; the client becomes suspect, an alert that is only a hint. "
        "When that token comes back, sent as a bearer token on an ordinary request such as GET /orders, the client is "
        "confirmed and you get the alert to wake for. With observe your app answers as always; with block the client "
        "gets your app's own not-found page from that request on.")


def wide():
    W, TOP, ROW = 980, 64, 128
    H = TOP + 3 * ROW + 12
    BAND, BAND_W, APP = 380, 200, 640
    APP_W, MID = W - APP - 24, BAND + 100
    out = [f'<rect width="{W}" height="{H}" rx="12" fill="{SKY}"/>',
           f'<rect x="{BAND}" y="12" width="{BAND_W}" height="{H - 24}" fill="{INK}"/>',
           f'<rect x="{APP}" y="12" width="{APP_W}" height="{H - 24}" fill="{PAPER}"/>',
           text(24, 42, "A client sends", "h"), text(MID, 42, "baitwire", "h", fill=FOAM, text_anchor="middle"),
           text(APP + 20, 42, "Your app", "h")]
    for n, case in enumerate(CASES):
        y = TOP + n * ROW
        if n:
            out.append(f'<path d="M24 {y}H{BAND - 24}M{APP + 20} {y}H{APP + APP_W - 20}" stroke="{RULE}" stroke-width="1.5"/>')
            out.append(f'<path d="M{BAND + 16} {y}H{BAND + BAND_W - 16}" stroke="#24484B" stroke-width="1.5"/>')
        out.append(text(24, y + 28, case["caption"], "c"))
        c, end, h = chip(24, y + 40, case["chip"], wash=case.get("wash"))
        out.append(c)
        at = y + 40 + h / 2
        if "given" in case:  # baitwire turns it round: the trap's answer goes back to the client
            g, gend, _ = chip(24, y + 84, [(case["given"], escape(case["given"]))], FAKE_WASH, FAKE_INK, wash=None)
            out.append(g)
            out.append(f'<path d="M{end + 6:.0f} {at:.0f}H{BAND}" class="go"/>')
            out.append(f'<path d="M{BAND} {at:.0f}H{BAND + 18}q18 0 18 18v4q0 18-18 18H{BAND}" class="go lit back"/>')
            out.append(f'<path d="M{BAND} {at + 40:.0f}H{gend + 8:.0f}" class="go back"/>')
        else:
            out.append(f'<path d="M{end + 6:.0f} {at:.0f}H{APP + 10}" class="go"/>')
            out.append(f'<path d="M{BAND} {at:.0f}H{BAND + BAND_W}" class="go lit"/>')
        if case["tag"]:
            out.append(tag(BAND + 16, y + 12, *case["tag"]))
        for k, line in enumerate(case["band"]):
            out.append(text(MID + (18 if "given" in case else 0), y + 96 + 19 * k - 9 * (len(case["band"]) - 1), line, "b", text_anchor="middle",
                            **({"fill": BRASS} if case.get("brass") else {})))
        for k, (cls, line) in enumerate(case["app"]):
            out.append(text(APP + 20, y + 40 + 22 * k, escape(line), cls))
    return W, H, out


def narrow():
    W, PAD = 440, 18
    out, y = [], 12
    blocks = []
    for case in CASES:
        b = [text(PAD, y + 22, case["caption"], "c")]
        c, _, h = chip(PAD, y + 34, case["chip"], wash=case.get("wash"))
        b.append(c)
        y += 34 + h + 12
        band_h = 44 + 20 * (len(case["band"]) - 1)
        b.append(f'<rect x="{PAD}" y="{y}" width="{W - 2 * PAD}" height="{band_h}" fill="{INK}"/>')
        b.append(text(PAD + 14, y + 27, "baitwire", "h", fill=FOAM))
        tx = PAD + 100
        if case["tag"]:
            b.append(tag(tx, y + 9, *case["tag"]))
            tx += 30 + 8.6 * len(case["tag"][0])
        for k, line in enumerate(case["band"]):
            b.append(text(tx, y + 27 + 20 * k, line, "b", **({"fill": BRASS} if case.get("brass") else {})))
        y += band_h
        if "given" in case:
            g, _, gh = chip(PAD + 24, y + 10, [(case["given"], escape(case["given"]))], FAKE_WASH, FAKE_INK)
            b.append(f'<path d="M{PAD + 12} {y}V{y + 10 + gh / 2:.0f}H{PAD + 20}" class="go back"/>')
            b.append(g)
            y += 10 + gh
        app_h = 18 + 22 * len(case["app"])
        b.append(f'<rect x="{PAD}" y="{y + 10}" width="{W - 2 * PAD}" height="{app_h}" fill="{PAPER}"/>')
        b.append(text(PAD + 14, y + 34, "Your app", "h"))
        for k, (cls, line) in enumerate(case["app"]):
            b.append(text(PAD + 110, y + 34 + 22 * k, escape(line), cls))
        y += 10 + app_h + 22
        blocks += b
    H = y - 4
    return W, H, [f'<rect width="{W}" height="{H}" rx="12" fill="{SKY}"/>'] + blocks


def main():
    W, H, out = narrow() if sys.argv[1:] == ["narrow"] else wide()
    body = "\n".join(out)
    print(f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-labelledby="t d">
<title id="t">How baitwire handles a request</title>
<desc id="d">{DESC}</desc>
<defs><marker id="head" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5 0 10Z" fill="context-stroke"/></marker></defs>
<style>
text{{font:16px system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;fill:{INK}}}
.h{{font-weight:700;font-size:18px}}
.a{{font-weight:600}}
.c{{fill:{SOFT};font-size:15px}}
.b{{fill:{FOAM_SOFT};font-size:15px}}
.t{{font-size:14px;font-weight:600}}
.m{{font:15px ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace}}
.go{{fill:none;stroke:{INK};stroke-width:2;marker-end:url(#head)}}
.lit{{stroke:{FOAM};marker-end:none}}
.back{{stroke:{FAKE_INK}}}
.lit.back{{stroke:#FF9CC0}}
</style>
{body}
</svg>""")


main()
