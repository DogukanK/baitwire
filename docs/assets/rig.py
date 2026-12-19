#!/usr/bin/env python3
"""Writes docs/assets/rig.svg, the picture at the top of the README: the
landing page's rig, as one loop. Baits hang from a wire into the water, a fish
takes the /.env bait, the pull runs along the wire to the bell at your end,
and the bell rings the alert in.

    python3 docs/assets/rig.py > docs/assets/rig.svg

site/rig.js moves the same scene with physics; a README image cannot run a
script, so this is drawn with CSS keyframes. Without animation, or when less
motion is asked for, the picture holds the moment of the bite with the alert
shown: everything that moves is hidden or moved only by its keyframes.
site/og.html draws the share image, site/og.png, from this same moment.
"""

W, H = 1280, 380
WIRE_Y, SAG = 110, 16      # the wire's ends, and how far its middle hangs below them
SURFACE = 188              # where the water starts: the bell rings clear of it
LOOP = 11.0                # seconds of one round
BELL_X = 1180

INK, WATER, SWELL, FOAM, FOAM_SOFT = "#0B2A2D", "#0E4A4F", "#2C6E71", "#DCEBE9", "#9DBFBD"
SKY, FAKE, FAKE_LIT, BRASS, BRASS_DARK = "#DFECEA", "#D81B60", "#FF6FA3", "#F2B632", "#D89A12"

# x of each bait, the length of its line, and the path it is named for.
BAITS = [(110, 95, "/backup/"), (370, 100, "/.env"), (640, 85, "/.git/config"), (900, 125, "/api/internal/export")]
TAKEN = 1  # the bait the fish takes


def wire_y(x):
    """Where the wire is at x. It is drawn as a quadratic curve whose control
    point hangs 2 * SAG below its ends, so its middle hangs SAG below them:
    y = WIRE_Y + 2 t (1 - t) * 2 * SAG, with x = t * W."""
    t = x / W
    return WIRE_Y + 4 * SAG * t * (1 - t)


# The baits hang from the wire, so wire_y must agree with the curve drawn.
for _t in (0.1, 0.3, 0.5, 0.8):
    _curve = (1 - _t) ** 2 * WIRE_Y + 2 * _t * (1 - _t) * (WIRE_Y + 2 * SAG) + _t ** 2 * WIRE_Y
    assert abs(wire_y(_t * W) - _curve) < 1e-9


def at(seconds):
    return f"{100 * seconds / LOOP:.2f}%"


def keyframes(name, frames):
    """frames: (seconds, css) pairs, in order."""
    return f"@keyframes {name}{{" + "".join(f"{at(s)}{{{css}}}" for s, css in frames) + "}"


SPOON = (
    f'<circle cx="0" cy="0" r="3.5" fill="none" stroke="{FOAM}" stroke-width="1.8"/>'
    f'<path d="M0 3C15 21 16 45 0 63-16 45-15 21 0 3Z" fill="{FAKE}"/>'
    f'<path d="M0 3C15 21 16 45 0 63 7 43 7 21 0 3Z" fill="{FAKE_LIT}"/>'
    '<circle cx="-2" cy="21" r="4.2" fill="#fff"/><circle cx="-2" cy="21" r="1.9" fill="#0B2A2D"/>'
    f'<path d="M0 63v13M0 75c0 11-13 11-13 1M0 75c0 11 13 11 13 1" fill="none" stroke="{FOAM}" stroke-width="2" stroke-linecap="round"/>'
)


def bait(n, x, length, name):
    top = wire_y(x)
    ring = top + length
    label_w = 28 + 10.25 * len(name)  # 17px monospace
    if n == TAKEN:
        # Its line is two: dry above the water, and wet below, which alone
        # stretches when the fish tugs, from the surface down.
        line = (f'<line x1="{x}" y1="{top:.1f}" x2="{x}" y2="{SURFACE}" stroke="{INK}" stroke-width="2"/>'
                f'<line class="line" x1="{x}" y1="{SURFACE}" x2="{x}" y2="{ring - 3.5:.1f}" stroke="{FOAM_SOFT}" stroke-width="2"/>')
        cls = "taken"
    else:
        line = f'<line x1="{x}" y1="{top:.1f}" x2="{x}" y2="{ring - 3.5:.1f}" stroke="url(#wet)" stroke-width="2"/>'
        cls = f"sway s{n}"
    return (
        f'<g class="{cls}" style="transform-origin:{x}px {top:.1f}px">{line}'
        f'<g transform="translate({x} {ring:.1f})"><g class="spoon">{SPOON}'
        f'<g transform="translate(30 28)"><rect width="{label_w:.0f}" height="31" fill="#fff"/>'
        f'<circle cx="12" cy="15.5" r="3.2" fill="{WATER}"/>'
        f'<text x="23" y="21.5">{name}</text></g></g></g></g>'
    )


def waves(cls, y, amp, period, fill):
    d = f"M{-2 * period} {H}V{y}"
    for x in range(-2 * period, W + 2 * period, period):
        d += f"q{period / 4} {-amp} {period / 2} 0t{period / 2} 0"
    return f'<path class="{cls}" d="{d}V{H}Z" fill="{fill}"/>'


def main():
    x0, ring0 = BAITS[TAKEN][0], wire_y(BAITS[TAKEN][0]) + BAITS[TAKEN][1]
    hook = (x0 - 4, ring0 + 80)        # where the fish's nose holds the bait
    wet0 = ring0 - 3.5 - SURFACE      # the stretching part of its line
    bell_top = wire_y(BELL_X) - 4

    # The bite: three tugs, as rig.js pulls, the bait and its line going down together.
    tugs = [(3.25, 0), (3.35, 16), (3.5, 2), (3.62, 12), (3.78, 1), (3.9, 13), (4.1, 0)]
    pull = [(s, f"transform:translateY({d}px)") for s, d in tugs]
    stretch = [(s, f"transform:scaleY({(wet0 + d) / wet0:.3f})") for s, d in tugs]

    # The fish: in from the left, holds on, backs off the hook and turns away.
    # While it holds, it stays at the hook and only thrashes: the tugs carry
    # it down with the bait (its .tug wrapper moves as the bait does).
    hx, hy = hook
    swim = [
        (0, f"transform:translate(-160px,{hy + 6}px) scale(1,1) rotate(0deg)"),
        (0.8, f"transform:translate(-160px,{hy + 6}px) scale(1,1) rotate(0deg)"),
        (2.1, f"transform:translate({hx - 150}px,{hy + 4}px) scale(1,1) rotate(-6deg)"),
        (3.2, f"transform:translate({hx}px,{hy}px) scale(1,1) rotate(-3deg)"),
        (3.5, f"transform:translate({hx}px,{hy}px) scale(1,1) rotate(7deg)"),
        (3.8, f"transform:translate({hx}px,{hy}px) scale(1,1) rotate(-7deg)"),
        (4.1, f"transform:translate({hx}px,{hy}px) scale(1,1) rotate(5deg)"),
        (4.35, f"transform:translate({hx - 70}px,{hy + 4}px) scale(1,1) rotate(0deg)"),
        (4.7, f"transform:translate({hx - 110}px,{hy + 2}px) scale(-1,1) rotate(-8deg)"),
        (6.2, f"transform:translate({hx - 560}px,{hy - 20}px) scale(-1,1) rotate(4deg)"),
        (LOOP, f"transform:translate({hx - 560}px,{hy - 20}px) scale(-1,1) rotate(0deg)"),
    ]

    # The pull runs along the wire to the bell; the bell rings when it arrives.
    run_from, run_to = 3.3, 4.25
    pulse = [(0, "stroke-dashoffset:9;opacity:0"), (run_from - 0.01, "stroke-dashoffset:9;opacity:0"),
             (run_from, "stroke-dashoffset:9;opacity:1"),
             (run_to, "stroke-dashoffset:-100;opacity:1"), (run_to + 0.01, "opacity:0"), (LOOP, "opacity:0")]
    ring = [(0, "transform:rotate(0)"), (run_to, "transform:rotate(0)"), (run_to + 0.12, "transform:rotate(22deg)"),
            (run_to + 0.4, "transform:rotate(-17deg)"), (run_to + 0.7, "transform:rotate(11deg)"),
            (run_to + 1.0, "transform:rotate(-6deg)"), (run_to + 1.35, "transform:rotate(2deg)"),
            (run_to + 1.7, "transform:rotate(0)"), (LOOP, "transform:rotate(0)")]
    clap = [(0, "transform:rotate(0)"), (run_to, "transform:rotate(0)"), (run_to + 0.15, "transform:rotate(-24deg)"),
            (run_to + 0.45, "transform:rotate(20deg)"), (run_to + 0.8, "transform:rotate(-10deg)"),
            (run_to + 1.2, "transform:rotate(4deg)"), (run_to + 1.6, "transform:rotate(0)"), (LOOP, "transform:rotate(0)")]
    alert = [(0, "opacity:0;transform:translateY(0)"), (run_to + 0.05, "opacity:0;transform:translateY(0)"),
             (run_to + 0.12, "opacity:1;transform:translateY(-9px)"), (run_to + 0.3, "transform:translateY(3px)"),
             (run_to + 0.45, "transform:translateY(-2px)"), (run_to + 0.6, "opacity:1;transform:translateY(0)"),
             (LOOP - 1.1, "opacity:1"), (LOOP - 0.5, "opacity:0"), (LOOP, "opacity:0")]

    # The pull's path: the wire from the bait to the bell.
    pts = [(x, wire_y(x)) for x in range(x0, BELL_X + 1, 10)]
    run_d = "M" + "L".join(f"{x} {y:.1f}" for x, y in pts)

    css = "\n".join([
        f"text{{font:17px ui-monospace,SFMono-Regular,\"SF Mono\",Menlo,Consolas,\"Liberation Mono\",monospace;fill:{INK}}}",
        ".alert text{font-size:19px}.alert .say{font-family:system-ui,-apple-system,\"Segoe UI\",Helvetica,Arial,sans-serif}",
        ".taken .spoon,.taken .line,.tug,.fish,.run,.bell,.clapper,.alert{animation-duration:%gs;animation-iteration-count:infinite}" % LOOP,
        ".taken .spoon,.tug{animation-name:pull;animation-timing-function:ease-out}",
        ".taken .line{transform-box:fill-box;transform-origin:50% 0;animation-name:stretch;animation-timing-function:ease-out}",
        ".fish{animation-name:swim;animation-timing-function:ease-in-out}",
        ".fish .tail{transform-origin:-74px 0;animation:wag .5s ease-in-out infinite alternate}",
        ".run{opacity:0;animation-name:run;animation-timing-function:cubic-bezier(.35,0,.65,1)}",
        f".bell{{transform-origin:{BELL_X}px {bell_top:.1f}px;animation-name:ring}}",
        f".clapper{{transform-origin:{BELL_X}px {bell_top + 12:.1f}px;animation-name:clap}}",
        ".alert{animation-name:alert;animation-timing-function:ease-out}",
        ".sway{animation:sway 5.4s ease-in-out infinite alternate}.s2{animation-duration:6.3s;animation-delay:-2s}.s3{animation-duration:4.8s;animation-delay:-1s}",
        ".near{animation:drift 3.8s linear infinite}.far{animation:drift 6s linear infinite reverse}",
        keyframes("pull", pull), keyframes("stretch", stretch), keyframes("swim", swim),
        keyframes("run", pulse), keyframes("ring", ring), keyframes("clap", clap), keyframes("alert", alert),
        "@keyframes wag{from{transform:rotate(-14deg)}to{transform:rotate(14deg)}}",
        "@keyframes sway{from{transform:rotate(-1.6deg)}to{transform:rotate(1.6deg)}}",
        "@keyframes drift{from{transform:translateX(0)}to{transform:translateX(-64px)}}",
        "@media (prefers-reduced-motion:reduce){*{animation:none!important}}",
    ])

    # The alert, above and left of the bell, with a tail down to it.
    say = "used the fake token from"
    say_w = 9.1 * len(say)            # held to this width, whatever the system font
    aw = 16 + 11.4 * len("203.0.113.24") + 9 + say_w + 9 + 11.4 * len("/.env") + 18
    ah = 46
    ax, ay = BELL_X - 40 - aw, 22
    tail = f"L{ax + aw - 26:.0f} {ay + ah}L{BELL_X - 9} {bell_top - 7:.1f}L{ax + aw - 52:.0f} {ay + ah}"
    alert_svg = (
        f'<g class="alert"><path d="M{ax:.0f} {ay}h{aw:.0f}v{ah}{tail}H{ax:.0f}Z" fill="{BRASS}"/>'
        f'<text x="{ax + 16:.0f}" y="{ay + 30}">203.0.113.24<tspan class="say" dx="9" textLength="{say_w:.0f}" lengthAdjust="spacingAndGlyphs">{say}</tspan>'
        f'<tspan dx="9">/.env</tspan></text></g>'
    )

    fish = (
        f'<g class="tug"><g class="fish" transform="translate({hx} {hy})"><g fill="#03181C" stroke="#3E8286" stroke-width="1.2">'
        '<path class="tail" d="M-72 0-104-19C-97-6-97 6-104 19Z"/>'
        '<path d="M-30-17C-42-31-58-31-64-25L-58-12ZM-36 14C-42 24-52 27-58 26L-52 12Z"/>'
        f'<path d="M0 1C-9-15-38-25-78-4V4C-38 23-10 14 0 1Z"/></g><circle cx="-17" cy="-5" r="3.2" fill="{FOAM}"/></g></g>'
    )

    bell = (
        f'<g class="bell"><path d="M{BELL_X} {bell_top:.1f}v11" stroke="{INK}" stroke-width="2.5"/>'
        f'<g transform="translate({BELL_X - 23} {bell_top:.1f})">'
        f'<path d="M23 9c11 0 14 9 14 19 0 11 3 15 8 19H1c5-4 8-8 8-19C9 18 12 9 23 9Z" fill="{BRASS}"/>'
        f'<path d="M23 9c11 0 14 9 14 19 0 11 3 15 8 19H30c2-12 1-30-7-38Z" fill="{BRASS_DARK}"/></g>'
        f'<circle class="clapper" cx="{BELL_X}" cy="{bell_top + 53:.1f}" r="5.5" fill="{INK}"/></g>'
    )

    title = "baitwire: fake secrets where attack agents look"
    desc = ("Baits named /backup/, /.env, /.git/config and /api/internal/export hang from a wire into the water. "
            "A fish takes the /.env bait, the pull runs along the wire to the bell at your end, the bell rings, "
            "and an alert says: 203.0.113.24 used the fake token from /.env.")

    print(f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-labelledby="t d">
<title id="t">{title}</title>
<desc id="d">{desc}</desc>
<style>
{css}
</style>
<defs><linearGradient id="wet" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="0" y2="{H}">
<stop offset="{SURFACE / H:.3f}" stop-color="{INK}"/><stop offset="{SURFACE / H:.3f}" stop-color="{FOAM_SOFT}"/></linearGradient></defs>
<rect width="{W}" height="{H}" fill="{SKY}"/>
{waves("far", SURFACE - 6, 7, 88, SWELL)}
{waves("near", SURFACE, 6, 64, WATER)}
<path d="M0 {WIRE_Y}Q{W / 2} {WIRE_Y + 2 * SAG} {W} {WIRE_Y}" fill="none" stroke="{INK}" stroke-width="2.5"/>
<path class="run" d="{run_d}" pathLength="100" fill="none" stroke="{BRASS}" stroke-width="6" stroke-linecap="round" stroke-dasharray="9 200"/>
{"".join(bait(n, *b) for n, b in enumerate(BAITS))}
{fish}
{bell}
{alert_svg}
</svg>""")


main()
