#!/usr/bin/env python3
"""Writes docs/assets/demo.svg, the README's picture: a terminal in which
`baitwire watch` shows a client read traps and be confirmed, the message a
chat channel gets then, and what `baitwire report` says of the client.

    python3 docs/assets/demo.py > docs/assets/demo.svg

The lines are the commands' real output for the visit recorded in
cmd/baitwire/testdata/visit, shortened where a line says "...", with the
client's address written as the documentation address 203.0.113.24. Each
line shows at its second and all leave together when the loop ends. Where
nothing is animated, or less motion is asked for, they are simply all
there: a line is hidden only by the animation's own first frame.
"""
from html import escape

LOOP = 22.0          # seconds of one round
W, PAD, LINE = 980, 28, 21
TOP = 66             # y of the first line

# (second it shows, text): {s:...} is a suspect, {c:...} a confirmed, {d:...} dim.
LINES = [
    (0.6, "{d:$} baitwire watch"),
    (1.2, "{d:time UTC  client           level                 what it did}"),
    (2.4, "23:29:16  203.0.113.24     {s:normal -> suspect}     read the trap /.git/config"),
    (2.4, "{d:          A hint: scanners and crawlers ask for such paths too.}"),
    (3.1, "23:29:16  203.0.113.24     {s:suspect}               read the trap /.env"),
    (3.8, "23:29:20  203.0.113.24     {s:suspect}               read the trap /openapi.json"),
    (5.4, "23:29:29  203.0.113.24     {c:suspect -> confirmed}  sent back a fake secret made for it alone, on GET /api/internal/export"),
    (5.4, "{d:          Proof: that value was made for this client alone.}"),
    (5.5, "{d:          since its first alert the app answered 16 of its requests}"),
    (5.6, "{d:          what it did, and what the app answered it: baitwire report --client 203.0.113.24}"),
    (None, ""),
    (9.0, "{d:$} baitwire report --client 203.0.113.24"),
    (9.7, "203.0.113.24  {c:confirmed}"),
    (10.1, "  23:28:07  first request: GET /"),
    (10.5, "  23:29:16  read the trap /.git/config"),
    (10.5, "            {s:normal -> suspect}"),
    (11.1, "  23:29:29  sent back a fake secret made for it alone, 12 s after it was given"),
    (11.1, "            on GET /api/internal/export"),
    (11.1, "            {c:suspect -> confirmed}"),
    (11.9, "{d:  ...}"),
    (12.3, "  What the app answered it, traps left out (170 requests in all, 17 of them for traps):"),
    (12.9, "    before any signal   17 requests, 23:28:07 to 23:29:16"),
    (13.3, "    as a suspect        16 requests, 23:29:16 to 23:29:20"),
    (13.7, "    once confirmed     120 requests, 23:30:16 to 23:30:40"),
]

# The message a channel gets when the client is confirmed.
CARD_AT = 6.2
CARD = [
    "{b:baitwire} to #alerts",
    "203.0.113.24 (now confirmed, was suspect)",
    "sent back a fake secret it was given:",
    "GET /api/internal/export",
]

COLOURS = {"s": "#F2B632", "c": "#FF9CC0", "d": "#9DBFBD"}


def spans(text):
    """The text as tspans, its {x:...} parts coloured."""
    out, i = "", 0
    while i < len(text):
        if text[i] == "{" and text[i + 2 : i + 3] == ":":
            end = text.index("}", i)
            kind, body = text[i + 1], escape(text[i + 3 : end])
            if kind == "b":
                out += f'<tspan font-weight="700">{body}</tspan>'
            else:
                out += f'<tspan fill="{COLOURS[kind]}">{body}</tspan>'
            i = end + 1
        else:
            j = text.find("{", i)
            j = len(text) if j < 0 else j
            out += escape(text[i:j])
            i = j
    return out


def frames(name, at):
    a, b = 100 * at / LOOP, 100 * (at + 0.25) / LOOP
    return f"@keyframes {name}{{0%,{a:.2f}%{{opacity:0}}{b:.2f}%,96%{{opacity:1}}100%{{opacity:0}}}}"


height = TOP + LINE * len(LINES) + 14
css, body = [], []
for n, (at, text) in enumerate(LINES):
    if at is None:
        continue
    css.append(frames(f"l{n}", at))
    body.append(f'<text class="l" style="animation-name:l{n}" x="{PAD}" y="{TOP + LINE * n}">{spans(text)}</text>')
css.append(frames("card", CARD_AT))
card = "".join(
    f'<text x="16" y="{26 + 19 * n}"{" opacity=\"0.75\"" if n == 0 else ""}>{spans(line)}</text>' for n, line in enumerate(CARD)
)

print(f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height}" width="{W}" height="{height}" role="img" aria-labelledby="t d">
<title id="t">baitwire watch and baitwire report in a terminal</title>
<desc id="d">baitwire watch shows the client 203.0.113.24 read three traps and become suspect, which it calls a hint, then send back a fake secret made for it alone and become confirmed, which it calls proof. A chat channel gets a message that says so. baitwire report then lists what that client did and how many requests the app answered it before any signal, as a suspect and once confirmed.</desc>
<style>
text{{font:13px ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;fill:#DCEBE9;white-space:pre}}
.l,.card{{animation-duration:{LOOP:g}s;animation-iteration-count:infinite;animation-timing-function:linear}}
.card{{animation-name:card}}
.card text{{font:12px system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;fill:#0B2A2D}}
{chr(10).join(css)}
@media (prefers-reduced-motion:reduce){{.l,.card{{animation:none}}}}
</style>
<rect width="{W}" height="{height}" rx="12" fill="#0B2A2D"/>
<path d="M0 12A12 12 0 0 1 12 0H{W - 12}A12 12 0 0 1 {W} 12V36H0Z" fill="#08343A"/>
<circle cx="22" cy="18" r="6" fill="#D81B60"/><circle cx="42" cy="18" r="6" fill="#F2B632"/><circle cx="62" cy="18" r="6" fill="#9DBFBD"/>
<text x="{W / 2}" y="23" text-anchor="middle" style="fill:#9DBFBD">on the server, beside baitwire serve</text>
<g xml:space="preserve">
{chr(10).join(body)}
</g>
<g class="card" transform="translate({W - 328} {TOP + LINE * 11.25})">
<rect width="300" height="{20 + 19 * len(CARD)}" rx="8" fill="#F2B632"/>
{card}
</g>
</svg>""")
