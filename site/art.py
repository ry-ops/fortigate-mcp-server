"""Inline SVG artwork for the site: six animated diagrams (each with a wide and a phone layout),
the social card, the ry-ops mark and the line icons.

Every diagram replays something the README shows from a real lab FortiGate-VM (FortiOS 7.6.7 on
the permanent evaluation license), with the same names, numbers and results:

- audit:   audit_hardening scans nine areas and returns findings in fix order (hero)
- trace:   route_lookup and policy_lookup follow one flow through the firewall
- rails:   five tool calls meet the four guard rails in front of the FortiGate
- meters:  the evaluation license's limits, as get_license_limits counts them
- fleet:   one server, three FortiGates, a per-device read-only switch
- zero:    zero to firewall in five tool calls

Colours come from the page's CSS variables (style.css), so the art follows light and dark mode.
The default styles are each diagram's last frame: with reduced motion, the pause button or a
still render (the social card), every outcome is on screen. Animation only ever starts from
blank and ends on that frame. Each diagram's keyframes are generated here (Timeline) and
collected in CSS, which build.py adds to the page's stylesheet.
"""

from __future__ import annotations

import re
from html import escape
from pathlib import Path

MONO_ADV = 0.6  # JetBrains Mono advance width, in em

# --- animation ---------------------------------------------------------------------------------

_RULES: list[str] = []


class Timeline:
    """Keyframes for one looping diagram. Times are seconds into the loop.

    show() returns a class that keeps an element hidden until `on`, optionally sliding in from
    (dx, dy), visible until `off`, then fading before the loop restarts. Outside the animation
    (reduced motion, paused, still render) the element simply sits at its final place."""

    def __init__(self, prefix: str, loop: float):
        self.prefix, self.loop, self.n = prefix, loop, 0

    def _p(self, t: float) -> str:
        return f"{max(0.0, min(100.0, 100 * t / self.loop)):.2f}".rstrip("0").rstrip(".") + "%"

    def _add(self, frames: str) -> str:
        self.n += 1
        name = f"{self.prefix}{self.n}"
        _RULES.append(
            f".art .{name}{{animation:{name} {self.loop:g}s linear infinite both}}"
            f"@keyframes {name}{{{frames}}}"
        )
        return name

    def show(
        self, on: float, off: float | None = None, dx: float = 0, dy: float = 0, fade: float = 0.3
    ) -> str:
        off = self.loop - 0.6 if off is None else off
        start = f"translate({dx:g}px,{dy:g}px)" if dx or dy else "none"
        return self._add(
            f"0%,{self._p(on)}{{opacity:0;transform:{start}}}"
            f"{self._p(on + fade)},{self._p(off)}{{opacity:1;transform:none}}"
            f"{self._p(off + 0.4)},100%{{opacity:0;transform:none}}"
        )

    def path(self, stops: list[tuple[float, float, float]], off: float | None = None) -> str:
        """Move along (time, dx, dy) stops, offsets from the final place; the last stop is (t, 0, 0)."""
        off = self.loop - 0.6 if off is None else off
        t0 = stops[0][0]
        frames = [
            f"0%,{self._p(t0 - 0.01)}{{opacity:0;transform:translate({stops[0][1]:g}px,{stops[0][2]:g}px)}}"
        ]
        for t, x, y in stops:
            frames.append(f"{self._p(t)}{{opacity:1;transform:translate({x:g}px,{y:g}px)}}")
        frames.append(f"{self._p(off)}{{opacity:1;transform:none}}")
        frames.append(f"{self._p(off + 0.4)},100%{{opacity:0;transform:none}}")
        return self._add("".join(frames))

    def sweep(self, stops: list[tuple[float, float, float]]) -> str:
        """Visible only while moving through (time, dx, dy) stops, then gone (a scan beam)."""
        t0, t1 = stops[0][0], stops[-1][0]
        frames = [
            f"0%,{self._p(t0 - 0.01)}{{opacity:0;transform:translate({stops[0][1]:g}px,{stops[0][2]:g}px)}}"
        ]
        frames += [f"{self._p(t)}{{opacity:1;transform:translate({x:g}px,{y:g}px)}}" for t, x, y in stops]
        frames.append(
            f"{self._p(t1 + 0.25)},100%{{opacity:0;transform:translate({stops[-1][1]:g}px,{stops[-1][2]:g}px)}}"
        )
        return self._add("".join(frames))

    def draw(self, on: float, dur: float, off: float | None = None) -> str:
        """Draw a path (pathLength=100) from its start, hold it, then fade before the loop restarts."""
        off = self.loop - 0.6 if off is None else off
        return self._add(
            f"0%,{self._p(on)}{{stroke-dashoffset:100;opacity:1}}"
            f"{self._p(on + dur)},{self._p(off)}{{stroke-dashoffset:0;opacity:1}}"
            f"{self._p(off + 0.4)},100%{{stroke-dashoffset:0;opacity:0}}"
        )

    def flash(self, on: float, off: float, prop: str, color: str, rest: str) -> str:
        """Hold a property at `color` between on and off, `rest` otherwise (for highlights)."""
        return self._add(
            f"0%,{self._p(on - 0.05)},{self._p(off + 0.05)},100%{{{prop}:{rest}}}"
            f"{self._p(on)},{self._p(off)}{{{prop}:{color}}}"
        )


def css() -> str:
    """Every diagram's keyframes, for the page's stylesheet. Call after drawing the art."""
    body = "".join(dict.fromkeys(_RULES))
    return f"@media (prefers-reduced-motion:no-preference){{{body}}}"


# --- drawing helpers -----------------------------------------------------------------------------


def t(
    x: float,
    y: float,
    s: str,
    cls: str = "",
    size: float = 14,
    anchor: str = "",
    weight: int = 0,
    extra: str = "",
) -> str:
    a = f' text-anchor="{anchor}"' if anchor else ""
    w = f";font-weight:{weight}" if weight else ""
    c = f' class="{cls}"' if cls else ""
    return f'<text x="{x:g}" y="{y:g}"{c}{a}{extra} style="font-size:{size:g}px{w}">{escape(s)}</text>'


def r(x: float, y: float, w: float, h: float, cls: str, rx: float = 0, extra: str = "") -> str:
    rr = f' rx="{rx:g}"' if rx else ""
    return f'<rect class="{cls}" x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}"{rr}{extra}/>'


def g(cls: str, body: str) -> str:
    return f'<g class="{cls}">{body}</g>' if cls else body


def label(x: float, y: float, s: str, size: float = 11, anchor: str = "") -> str:
    return t(x, y, s.upper(), "mono dim", size, anchor, extra=' letter-spacing=".08em"')


def mono_w(s: str, size: float) -> float:
    return len(s) * size * MONO_ADV


def tag(x: float, y: float, s: str, cls: str, size: float = 10.5) -> str:
    """A small rounded tag; (x, y) is its left edge and vertical centre."""
    w, h = mono_w(s, size) + size * 1.2, size * 1.9
    return (
        f'<g class="tag {cls}"><rect x="{x:g}" y="{y - h / 2:g}" width="{w:g}" height="{h:g}" rx="{h / 2:g}"/>'
        f'<text x="{x + w / 2:g}" y="{y + size * 0.36:g}" text-anchor="middle" style="font-size:{size:g}px">{escape(s)}</text></g>'
    )


def dots(w: int, h: int, pid: str) -> str:
    return (
        f'<defs><pattern id="{pid}" width="16" height="16" patternUnits="userSpaceOnUse">'
        '<circle cx="1" cy="1" r="1" style="fill:var(--rule)"/></pattern></defs>'
        f'<rect width="{w}" height="{h}" fill="url(#{pid})"/>'
    )


def svg(w: int, h: int, cls: str, title: str, desc: str, ids: str, body: str) -> str:
    return (
        f'<svg class="art {cls}" viewBox="0 0 {w} {h}" role="img" aria-labelledby="{ids}-t {ids}-d" '
        f'xmlns="http://www.w3.org/2000/svg"><title id="{ids}-t">{escape(title)}</title>'
        f'<desc id="{ids}-d">{escape(desc)}</desc>{body}</svg>'
    )


def check(x: float, y: float, cls: str = "okline") -> str:
    return f'<path class="{cls}" d="M{x - 5:g} {y:g}l3.5 3.5 7-7.5"/>'


def cross(x: float, y: float) -> str:
    return f'<path class="noline" d="M{x - 4:g} {y - 4:g}l8 8M{x + 4:g} {y - 4:g}l-8 8"/>'


def lock(x: float, y: float) -> str:
    return (
        f'<g class="lockico" transform="translate({x:g} {y:g})">'
        '<rect x="-5" y="-1" width="10" height="8" rx="1.5"/><path d="M-3 -1v-3a3 3 0 0 1 6 0v3"/></g>'
    )


# --- 1. the hardening audit (hero) ------------------------------------------------------------------

# From the README's audit graphic: a real audit_hardening run against the lab FortiGate-VM.
CHECKS = [
    ("Admin access", "1 warn · 2 info", "warn"),
    ("Logging", "3 warn", "warn"),
    ("Crypto and TLS", "2 info", "info"),
    ("SSL VPN", "1 info", "info"),
    ("Password policy", "1 info", "info"),
    ("Services (NTP)", "2 info", "info"),
    ("Policy protection", "1 info", "info"),
    ("FortiGuard", "n/a on eval", "na"),
    ("HA", "pass", "pass"),
]
FINDINGS = [("critical", 0), ("warn", 4), ("info", 9)]
FIX_PLAN = [
    ("implicit_deny_log", "log setting", False),
    ("local_in_deny_log", "log setting", False),
    ("remote_logging", "log targets", False),
    ("admin_telnet", "system global", False),
    ("strong_crypto", "system global", False),
    ("no_ips", "policy 1 LAN-to-WAN", False),
    ("local_in_admin", "port1", True),
    ("wan_admin_access", "port1", True),
]
AUDIT_TITLE = "audit_hardening: a FortiGate security review in one call"
AUDIT_ALT = (
    "Asked to run a hardening audit and say what to fix first, the assistant calls audit_hardening once, "
    "read-only, on the lab FortiGate-VM (FortiOS 7.6.7). It checks admin access (1 warning, 2 info), logging "
    "(3 warnings), crypto and TLS (2 info), SSL VPN (1 info), password policy (1 info), services (2 info), "
    "policy protection (1 info), FortiGuard (not available on the evaluation license) and HA (pass): 0 critical, "
    "4 warnings, 9 informational. The fix plan comes back in order: implicit-deny logging, local-in deny logging, "
    "a remote log target, telnet, strong crypto, IPS on policy 1, and last, flagged as lockout risks, local-in "
    "admin access and WAN admin access on port1."
)
_SEV = {"warn": "warnf", "info": "dim", "na": "dim", "pass": "okf"}


def _faceplate(x: float, y: float, w: float, h: float, tl: Timeline, narrow: bool) -> str:
    """A 1U FortiGate front panel: name, vents, port1 (WAN) and port2 (LAN) with link LEDs."""
    o = [r(x, y, w, h, "card", 12)]
    o.append(t(x + 18, y + h / 2 - 3, "FortiGate", "", 16 if not narrow else 14, weight=700))
    o.append(t(x + 18, y + h / 2 + 15, "fgt-lab · FortiOS 7.6.7", "mono dim", 10.5 if not narrow else 9.5))
    if not narrow:
        vx = x + 210
        o.append(
            "".join(f'<path class="vent" d="M{vx + i * 9:g} {y + 22:g}v{h - 44:g}"/>' for i in range(16))
        )
    px = x + w - (150 if not narrow else 118)
    for i, (port, role) in enumerate([("port1", "WAN"), ("port2", "LAN")]):
        bx = px + i * (66 if not narrow else 52)
        pw = 54 if not narrow else 44
        o.append(r(bx, y + 18, pw, h - 36, "port", 5))
        o.append(t(bx + pw / 2, y + h / 2 + 1, port, "mono", 10 if not narrow else 9, "middle", 600))
        o.append(t(bx + pw / 2, y + h / 2 + 13, role, "mono dim", 9 if not narrow else 8, "middle"))
        o.append(f'<circle class="led{" l2" if i else ""}" cx="{bx + pw - 7:g}" cy="{y + 25:g}" r="2.6"/>')
    o.append(f'<circle class="led pwr" cx="{x + w - 16:g}" cy="{y + 16:g}" r="3"/>')
    # a scan beam passes over the unit when the audit starts
    cid = f"fp-{int(x)}-{int(y)}"
    o.append(
        f'<clipPath id="{cid}"><rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="12"/></clipPath>'
        f'<g clip-path="url(#{cid})"><rect class="beam {tl.sweep([(1.6, -40, 0), (3.2, w, 0)])}" '
        f'x="{x:g}" y="{y:g}" width="34" height="{h:g}"/></g>'
    )
    return "".join(o)


def audit_wide() -> str:
    W, H = 960, 560
    tl = Timeline("au", 18)
    o = [dots(W, H, "au-dots")]
    o.append(label(32, 44, "You, to your assistant"))
    o.append(r(32, 58, 300, 78, "bubble " + tl.flash(0.2, 2.2, "stroke", "var(--ink)", "var(--rule)"), 18))
    o.append(t(52, 92, "Run a hardening audit and", "", 15.5))
    o.append(t(52, 116, "tell me what to fix first.", "dim", 15))
    o.append(
        g(
            tl.show(0.9, dx=-14),
            t(32, 166, "› audit_hardening()", "mono", 13.5, weight=600)
            + t(196, 166, "read-only · one call", "mono dim", 11.5),
        )
    )
    o.append(label(372, 44, "fgt-lab · FortiGate-VM · permanent evaluation license"))
    o.append(_faceplate(372, 58, 556, 88, tl, False))

    # checks, scanned top to bottom
    o.append(label(32, 214, "Checks"))
    y0, step = 240, 30
    o.append(
        r(28, y0 - 20, 428, 28, "scan " + tl.sweep([(2.0 + k * 0.66, 0, k * step) for k in range(9)]), 6)
    )
    for i, (name, result, sev) in enumerate(CHECKS):
        y = y0 + i * step
        o.append(t(32, y, name, "", 14.5))
        o.append(g(tl.show(2.25 + i * 0.66), t(452, y, result, f"mono {_SEV[sev]}", 12, "end", 600)))
        o.append(f'<path class="hair" d="M32 {y + 10}H452"/>')

    # findings and the fix plan
    o.append(label(500, 214, "Findings"))
    for i, (sev, n) in enumerate(FINDINGS):
        x = 500 + i * 140
        cls = {"critical": "", "warn": "warnf", "info": "dim"}[sev]
        o.append(
            g(
                tl.show(8.3 + i * 0.25, dy=8),
                t(x, 266, str(n), cls, 50, weight=700, extra=' letter-spacing="-2"'),
            )
        )
        o.append(
            t(
                x + 2,
                288,
                sev.upper(),
                "mono " + ("acc" if sev == "critical" else "dim"),
                10.5,
                extra=' letter-spacing=".08em"',
            )
        )
    o.append(label(500, 328, "Fix plan, in order"))
    for k, (chk, where, risk) in enumerate(FIX_PLAN):
        y = 354 + k * 22
        body = t(500, y, f"{k + 1:02d}", "mono acc", 11, weight=600) + t(
            528, y, chk, "mono", 12.5, weight=600
        )
        body += t(686, y, where, "dim", 12.5)
        if risk:
            body += tag(828, y - 4, "lockout risk", "risk")
        o.append(g(tl.show(9.2 + k * 0.6, dx=-10), body))
    o.append(
        t(
            480,
            538,
            "One read-only call. Fixes come back in order, and the two that could lock you out are flagged.",
            "mono dim",
            11.5,
            "middle",
        )
    )
    return svg(W, H, "wide", AUDIT_TITLE, AUDIT_ALT, "au", "".join(o))


def audit_narrow() -> str:
    W, H = 340, 860
    tl = Timeline("an", 18)
    o = [dots(W, H, "an-dots")]
    o.append(label(8, 22, "You, to your assistant", 10))
    o.append(r(4, 32, 332, 70, "bubble " + tl.flash(0.2, 2.2, "stroke", "var(--ink)", "var(--rule)"), 16))
    o.append(t(20, 62, "Run a hardening audit and", "", 15))
    o.append(t(20, 86, "tell me what to fix first.", "dim", 14.5))
    o.append(
        g(
            tl.show(0.9, dx=-12),
            t(8, 128, "› audit_hardening()", "mono", 12.5, weight=600)
            + t(166, 128, "read-only", "mono dim", 10.5),
        )
    )
    o.append(_faceplate(4, 142, 332, 66, tl, True))
    o.append(label(8, 238, "Checks", 10))
    y0, step = 262, 26
    o.append(r(2, y0 - 18, 336, 25, "scan " + tl.sweep([(2.0 + k * 0.66, 0, k * step) for k in range(9)]), 6))
    for i, (name, result, sev) in enumerate(CHECKS):
        y = y0 + i * step
        o.append(t(8, y, name, "", 13.5))
        o.append(g(tl.show(2.25 + i * 0.66), t(332, y, result, f"mono {_SEV[sev]}", 11, "end", 600)))
        o.append(f'<path class="hair" d="M8 {y + 9}H332"/>')
    o.append(label(8, 508, "Findings", 10))
    for i, (sev, n) in enumerate(FINDINGS):
        x = 8 + i * 112
        cls = {"critical": "", "warn": "warnf", "info": "dim"}[sev]
        o.append(g(tl.show(8.3 + i * 0.25, dy=8), t(x, 552, str(n), cls, 42, weight=700)))
        o.append(
            t(
                x + 2,
                572,
                sev.upper(),
                "mono " + ("acc" if sev == "critical" else "dim"),
                9.5,
                extra=' letter-spacing=".08em"',
            )
        )
    o.append(label(8, 610, "Fix plan, in order", 10))
    for k, (chk, where, risk) in enumerate(FIX_PLAN):
        y = 636 + k * 24
        body = t(8, y, f"{k + 1:02d}", "mono acc", 10.5, weight=600) + t(34, y, chk, "mono", 11.5, weight=600)
        if risk:
            body += tag(250, y - 4, "lockout risk", "risk", 9.5)
        else:
            body += t(332, y, where, "dim", 11, "end")
        o.append(g(tl.show(9.2 + k * 0.6, dx=-8), body))
    o.append(t(8, 840, "One read-only call. Lockout risks come last.", "mono dim", 10.5))
    return svg(W, H, "narrow", AUDIT_TITLE, AUDIT_ALT, "an", "".join(o))


# --- 2. tracing one flow -----------------------------------------------------------------------------

TRACE_TITLE = "Tracing one flow with route_lookup and policy_lookup"
TRACE_ALT = (
    "Asked whether 192.168.150.11 can reach 1.1.1.1 on port 443 and which rule decides, the assistant follows the "
    "packet: it arrives on port2 from the LAN, route_lookup finds the default route via 10.88.145.1 on port1, and "
    "policy_lookup finds that policy 1 (LAN-to-WAN) accepts it, so it leaves port1 for the internet. Both lookups "
    "are read-only; nothing changed."
)


def trace_wide() -> str:
    W, H = 960, 340
    tl = Timeline("tr", 12)
    o = [dots(W, H, "tr-dots")]
    o.append(label(32, 34, "troubleshoot_flow · fgt-lab"))
    o.append(t(32, 64, "Can 192.168.150.11 reach 1.1.1.1 on 443? Which rule decides?", "serif", 19))
    y = 170
    o.append(f'<path class="wire" d="M150 {y}H820"/>')
    o.append(r(320, 104, 340, 148, "fw", 16))
    o.append(t(336, 128, "FortiGate · fgt-lab", "mono dim", 10.5))
    stations = [
        (20, 130, "192.168.150.11", "LAN host", "node"),
        (186, 90, "port2", "ingress · LAN", "port"),
        (340, 140, "route_lookup", "", "stn"),
        (500, 140, "policy_lookup", "", "stn"),
        (692, 90, "port1", "egress · WAN", "port"),
        (820, 120, "1.1.1.1:443", "internet", "node"),
    ]
    for x, w, a, b, kind in stations:
        h = 50 if kind != "stn" else 40
        o.append(
            r(
                x,
                y - h / 2,
                w,
                h,
                {"node": "card", "port": "port", "stn": "stn"}[kind],
                10 if kind != "port" else 6,
            )
        )
        if b:
            o.append(t(x + w / 2, y - 2, a, "mono", 12, "middle", 600))
            o.append(t(x + w / 2, y + 14, b, "mono dim", 10, "middle"))
        else:
            o.append(t(x + w / 2, y + 4.5, a, "mono", 12.5, "middle", 600))
    # the two lookups answer as the packet reaches them
    o.append(
        g(
            tl.show(3.4, dy=6),
            t(410, 222, "default route · port1", "mono", 11.5, "middle")
            + t(410, 222 + 16, "via 10.88.145.1", "mono dim", 10.5, "middle"),
        )
    )
    o.append(
        g(
            tl.show(5.6, dy=6),
            t(570, 222, "policy 1 · accept", "mono okf", 11.5, "middle", 600)
            + t(570, 222 + 16, "LAN-to-WAN", "mono dim", 10.5, "middle"),
        )
    )
    o.append(g(tl.show(8.0), check(926, 150)))
    packet = tl.path(
        [(0.6, -655, 0), (1.6, -505, 0), (2.4, -440, 0), (4.6, -280, 0), (6.6, -120, 0), (7.6, 0, 0)]
    )
    o.append(f'<circle class="pkt {packet}" cx="805" cy="{y}" r="7"/>')
    o.append(
        g(
            tl.show(8.2),
            t(
                32,
                292,
                "Yes. Policy 1 (LAN-to-WAN) accepts it, and it leaves port1 via 10.88.145.1.",
                "",
                15.5,
                weight=600,
            )
            + t(32, 316, "Two read-only lookups. Nothing changed.", "dim", 14),
        )
    )
    return svg(W, H, "wide", TRACE_TITLE, TRACE_ALT, "tr", "".join(o))


def trace_narrow() -> str:
    W, H = 340, 640
    tl = Timeline("tn", 12)
    o = [dots(W, H, "tn-dots")]
    o.append(label(8, 22, "troubleshoot_flow · fgt-lab", 10))
    o.append(t(8, 50, "Can 192.168.150.11 reach 1.1.1.1", "serif", 17))
    o.append(t(8, 72, "on 443? Which rule decides?", "serif", 17))
    x = 40
    o.append(f'<path class="wire" d="M{x} 118V560"/>')
    o.append(r(8, 254, 324, 196, "fw", 14))
    o.append(t(320, 272, "FortiGate", "mono dim", 9.5, "end"))
    rows = [
        (118, "192.168.150.11", "LAN host", "card"),
        (196, "port2", "ingress · LAN", "port"),
        (302, "route_lookup", "", "stn"),
        (398, "policy_lookup", "", "stn"),
        (500, "port1", "egress · WAN", "port"),
        (566, "1.1.1.1:443", "internet", "card"),
    ]
    for y, a, b, cls in rows:
        # label first, each row in its own group, so the .stn+text rule (white text inside a station) skips it
        row = t(70, y - 1 if b else y + 4, a, "mono", 12.5, weight=600)
        row += t(70, y + 15, b, "mono dim", 10) if b else ""
        o.append(f"<g>{row}{r(x - 16, y - 16, 32, 32, cls, 8 if cls != 'port' else 5)}</g>")
    o.append(g(tl.show(3.4, dx=-6), t(70, 322, "default route · port1 via 10.88.145.1", "mono", 10.5)))
    o.append(
        g(tl.show(5.6, dx=-6), t(70, 418, "policy 1 (LAN-to-WAN) · accept", "mono okf", 10.5, weight=600))
    )
    o.append(g(tl.show(8.0), check(x, 566)))
    packet = tl.path(
        [(0.6, 0, -448), (1.6, 0, -370), (2.4, 0, -264), (4.6, 0, -168), (6.6, 0, -66), (7.6, 0, 0)]
    )
    o.append(f'<circle class="pkt {packet}" cx="{x}" cy="566" r="7"/>')
    o.append(
        g(
            tl.show(8.2),
            t(8, 610, "Yes: policy 1 accepts it, out port1.", "", 14.5, weight=600)
            + t(8, 630, "Two read-only lookups. Nothing changed.", "dim", 12.5),
        )
    )
    return svg(W, H, "narrow", TRACE_TITLE, TRACE_ALT, "tn", "".join(o))


# --- 3. the guard rails ---------------------------------------------------------------------------------

RAILS = [
    ("Schema", "bad arguments"),
    ("Read-only", "writes, when on"),
    ("Checks", "FortiOS traps"),
    ("Dry run", "unreviewed writes"),
]
# (call, stopped at rail index or None, result, class). From the README's guard rail graphic.
CALLS = [
    ("get_firewall_policy(policyid=1)", None, "200 OK · policy 1 LAN-to-WAN, accept", "okf"),
    ("get_address()", 0, "'name' is a required property. Nothing was sent.", "acc"),
    ('delete_address(name="old-host")', 1, "Read-only mode: refused before it left your machine.", "acc"),
    (
        "create_port_forward(…, attach_to_policy=3)",
        2,
        "Policy 3 can't mix VIPs with addresses. Nothing created.",
        "acc",
    ),
    ('set_config("log/setting", …)', 3, "Dry run: the change, schema-checked, not applied.", "holdf"),
]
RAILS_TITLE = "Five tool calls meet the four guard rails"
RAILS_ALT = (
    "Every tool call passes four guard rails before it reaches the FortiGate: the schema check stops bad arguments, "
    "the read-only switch stops writes when it is on, the pre-write checks stop known FortiOS traps, and the dry run "
    "stops unreviewed changes. get_firewall_policy passes them all and returns policy 1. get_address with no name "
    "stops at the schema check and nothing is sent. A delete stops at the read-only switch. A port forward onto "
    "policy 3, which has ordinary destinations FortiOS can't mix with VIPs, stops at the checks and nothing is "
    "created. set_config on log/setting stops at the dry run, which shows the change without applying it."
)


def rails_wide() -> str:
    W, H = 960, 430
    tl = Timeline("rl", 14)
    o = [dots(W, H, "rl-dots")]
    o.append(label(32, 34, "Every tool call, before it reaches the FortiGate"))
    xs = [480, 590, 700, 810]
    for (name, sub), x in zip(RAILS, xs, strict=True):
        o.append(t(x, 70, name, "", 14, "middle", 650))
        o.append(t(x, 88, sub, "dim", 11.5, "middle"))
        o.append(r(x - 3, 104, 6, 300, "slab", 3))
    o.append(r(880, 104, 56, 300, "fw", 12))
    o.append(
        '<text class="mono dim" transform="translate(913 254) rotate(-90)" text-anchor="middle" style="font-size:12px">FortiGate</text>'
    )
    for i, (call, stop, result, cls) in enumerate(CALLS):
        y = 140 + i * 60
        start = 2 + i * 2.3
        o.append(f'<path class="hair" d="M430 {y}H880"/>')
        o.append(g(tl.show(start - 0.4, dx=-10), t(32, y - 6, call, "mono", 12.5, weight=600)))
        end = 868 if stop is None else xs[stop] - 14
        o.append(
            f'<circle class="tok {"pass" if stop is None else ("hold" if stop == 3 else "no")} '
            f'{tl.path([(start, 430 - end, 0), (start + 1.1, 0, 0)])}" cx="{end}" cy="{y}" r="6"/>'
        )
        if stop is not None:
            o.append(
                g(
                    tl.show(start + 1.1),
                    r(xs[stop] - 6, y - 13, 12, 26, "hit " + ("hold" if stop == 3 else "no"), 4),
                )
            )
        o.append(g(tl.show(start + 1.2), t(32, y + 14, result, cls, 12.5)))
    return svg(W, H, "wide", RAILS_TITLE, RAILS_ALT, "rl", "".join(o))


def rails_narrow() -> str:
    W, H = 340, 600
    tl = Timeline("rn", 14)
    o = [dots(W, H, "rn-dots")]
    xs = [120, 178, 236, 294]
    o.append(label(8, 18, "Four guard rails, left to right", 9.5))
    for (name, _), x in zip(RAILS, xs, strict=True):
        o.append(t(x, 38, name.lower(), "mono dim", 9, "middle"))
    for i, (call, stop, result, cls) in enumerate(CALLS):
        y0 = 54 + i * 108
        start = 2 + i * 2.3
        o.append(g(tl.show(start - 0.4, dx=-8), t(8, y0 + 14, call, "mono", 11, weight=600)))
        ly = y0 + 44
        o.append(f'<path class="hair" d="M8 {ly}H330"/>')
        for x in xs:
            o.append(r(x - 2.5, ly - 13, 5, 26, "slab", 2.5))
        o.append(r(320, ly - 16, 12, 32, "fw", 4))
        end = 312 if stop is None else xs[stop] - 11
        o.append(
            f'<circle class="tok {"pass" if stop is None else ("hold" if stop == 3 else "no")} '
            f'{tl.path([(start, 12 - end, 0), (start + 1.1, 0, 0)])}" cx="{end}" cy="{ly}" r="5"/>'
        )
        if stop is not None:
            o.append(
                g(
                    tl.show(start + 1.1),
                    r(xs[stop] - 5, ly - 12, 10, 24, "hit " + ("hold" if stop == 3 else "no"), 3),
                )
            )
        o.append(g(tl.show(start + 1.2), t(8, ly + 34, result, cls, 11.5)))
    return svg(W, H, "narrow", RAILS_TITLE, RAILS_ALT, "rn", "".join(o))


# --- 4. the free license, metered -------------------------------------------------------------------

# From the README's free-license graphic: the lab FortiGate-VM, as get_license_limits reports it.
METERS = [
    ("Policies", 3, 3, ""),
    ("Interfaces", 2, 3, ""),
    ("Static routes", 0, 3, ""),
    ("vCPU", 1, 1, ""),
    ("RAM", 2, 2, " GB"),
]
METERS_TITLE = "The permanent evaluation license, metered"
METERS_ALT = (
    "Meters from the lab FortiGate-VM behind the README, as get_license_limits counts them: policies 3 of 3, "
    "interfaces 2 of 3, static routes 0 of 3, 1 of 1 vCPU and 2 of 2 GB of RAM."
)


def _meter(
    x: float, y: float, name: str, used: int, cap: int, unit: str, tl: Timeline, k: int, cell: float
) -> str:
    o = [label(x, y, name, 10.5)]
    full = used == cap
    o.append(
        t(
            x,
            y + 38,
            f"{used} / {cap}{unit}",
            "acc" if full else "",
            30,
            weight=700,
            extra=' letter-spacing="-1"',
        )
    )
    for c in range(cap):
        cx = x + c * (cell + 6)
        o.append(r(cx, y + 54, cell, 14, "cell", 3))
        if c < used:
            o.append(
                r(
                    cx,
                    y + 54,
                    cell,
                    14,
                    ("cell full " if full else "cell on ") + tl.show(0.6 + k * 0.5 + c * 0.25, off=7.2),
                    3,
                )
            )
    return "".join(o)


def meters_wide() -> str:
    W, H = 960, 150
    tl = Timeline("mt", 8)
    o = []
    for k, (name, used, cap, unit) in enumerate(METERS):
        o.append(
            _meter(
                32 + k * 186, 30, name, used, cap, unit, tl, k, 40 if cap == 3 else (58 if cap == 2 else 124)
            )
        )
    o.append(t(32, 130, "the lab FortiGate-VM, as get_license_limits counts it", "mono dim", 11))
    return svg(W, H, "wide", METERS_TITLE, METERS_ALT, "mt", "".join(o))


def meters_narrow() -> str:
    W, H = 340, 330
    tl = Timeline("mn", 8)
    o = []
    for k, (name, used, cap, unit) in enumerate(METERS):
        x, y = 8 + (k % 2) * 170, 22 + (k // 2) * 98
        o.append(_meter(x, y, name, used, cap, unit, tl, k, 42 if cap == 3 else (63 if cap == 2 else 138)))
    o.append(t(178, 270, "from get_license_limits", "mono dim", 10))
    o.append(t(178, 286, "on the README's lab", "mono dim", 10))
    return svg(W, H, "narrow", METERS_TITLE, METERS_ALT, "mn", "".join(o))


# --- 5. several FortiGates -----------------------------------------------------------------------------

DEVICES = [
    ("lab", "192.168.150.1", "read/write"),
    ("branch", "fgt-branch.example.com", "read/write"),
    ("prod", "fgt.example.com", "read-only"),
]
FLEET_CALLS = [
    ('list_firewall_policies(device="lab")', 0, "lab answers", "okf"),
    ('get_system_status(device="prod")', 2, "prod answers", "okf"),
    ('delete_address(name="old-host", device="prod")', None, "refused: prod is read-only", "acc"),
]
FLEET_TITLE = "One server, several FortiGates"
FLEET_ALT = (
    "A devices file named by FORTIGATE_DEVICES lists three FortiGates: lab and branch, which can be written, and "
    "prod, marked read-only. Every tool takes a device argument. Listing policies on lab and reading prod's status "
    "go through; a delete aimed at prod is refused by the server before any request is sent."
)


def fleet_wide() -> str:
    W, H = 960, 360
    tl = Timeline("fl", 12)
    o = [dots(W, H, "fl-dots")]
    o.append(label(32, 34, "FORTIGATE_DEVICES=~/.config/fortigates.yaml"))
    o.append(r(32, 116, 170, 72, "card", 12))
    o.append(t(117, 148, "Claude", "", 16, "middle", 650))
    o.append(t(117, 168, "any MCP client", "dim", 12, "middle"))
    o.append(r(330, 106, 240, 92, "card srv", 14))
    o.append(t(450, 142, "fortigate-mcp-server", "mono", 13, "middle", 650))
    o.append(t(450, 164, "every tool takes device=", "mono dim", 10.5, "middle"))
    o.append('<path class="wire" d="M202 152H330"/>')
    ys = [76, 152, 228]
    for (name, host, mode), y in zip(DEVICES, ys, strict=True):
        o.append(f'<path class="wire" d="M570 152C640 152 630 {y} 700 {y}"/>')
        ro = mode == "read-only"
        o.append(r(700, y - 32, 228, 64, "card" + (" ro" if ro else ""), 12))
        o.append(t(718, y - 6, name, "mono", 14, weight=700))
        o.append(t(718, y + 14, host, "mono dim", 10.5))
        o.append(tag(910 - mono_w(mode, 10) - 12, y - 10, mode, "ro" if ro else "rw", 10))
        if ro:
            o.append(lock(780, y - 11))
    for i, (call, dev, result, cls) in enumerate(FLEET_CALLS):
        start = 1 + i * 3.4
        ly = 288 + i * 24
        o.append(g(tl.show(start - 0.3, dx=-8), t(32, ly, "› " + call, "mono", 12, weight=600)))
        if dev is None:
            # stopped inside the server
            o.append(
                f'<circle class="tok no {tl.path([(start, -280, 0), (start + 0.9, 0, 0)])}" cx="560" cy="152" r="6"/>'
            )
            o.append(g(tl.show(start + 0.9), cross(592, 152)))
        else:
            ty = ys[dev]
            o.append(
                f'<circle class="tok pass {tl.path([(start, -488, 152 - ty), (start + 0.8, -128, 152 - ty), (start + 1.4, 0, 0)])}" cx="696" cy="{ty}" r="6"/>'
            )
        o.append(g(tl.show(start + 1.4), t(620, ly, result, cls, 12.5, weight=600 if dev is None else 0)))
    return svg(W, H, "wide", FLEET_TITLE, FLEET_ALT, "fl", "".join(o))


def fleet_narrow() -> str:
    W, H = 340, 520
    tl = Timeline("fn", 12)
    o = [dots(W, H, "fn-dots")]
    o.append(label(8, 20, "FORTIGATE_DEVICES", 9.5))
    o.append(r(4, 32, 332, 50, "card", 12))
    o.append(t(170, 62, "Claude · any MCP client", "", 14, "middle", 600))
    o.append('<path class="wire" d="M170 82V110"/>')
    o.append(r(4, 110, 332, 56, "card srv", 12))
    o.append(t(170, 135, "fortigate-mcp-server", "mono", 12.5, "middle", 650))
    o.append(t(170, 153, "every tool takes device=", "mono dim", 9.5, "middle"))
    xs = [4, 116, 228]
    for (name, _host, mode), x in zip(DEVICES, xs, strict=True):
        o.append(f'<path class="wire" d="M170 166C170 186 {x + 54} 180 {x + 54} 200"/>')
        ro = mode == "read-only"
        o.append(r(x, 200, 108, 66, "card" + (" ro" if ro else ""), 10))
        o.append(t(x + 12, 224, name, "mono", 13, weight=700))
        o.append(t(x + 12, 252, mode, "mono " + ("acc" if ro else "dim"), 10, weight=600 if ro else 0))
        if ro:
            o.append(lock(x + 90, 218))
    for i, (call, dev, result, cls) in enumerate(FLEET_CALLS):
        start = 1 + i * 3.4
        ly = 312 + i * 66
        lines = (
            ["› " + call] if dev is not None else ['› delete_address(name="old-host",', '    device="prod")']
        )
        o.append(
            g(
                tl.show(start - 0.3, dx=-8),
                "".join(t(8, ly + k * 16, s, "mono", 10.5, weight=600) for k, s in enumerate(lines)),
            )
        )
        if dev is None:
            o.append(
                f'<circle class="tok no {tl.path([(start, 0, -98), (start + 0.9, 0, 0)])}" cx="170" cy="178" r="5"/>'
            )
            o.append(g(tl.show(start + 0.9), cross(192, 178)))
        else:
            x = xs[dev] + 54
            o.append(
                f'<circle class="tok pass {tl.path([(start, 170 - x, -150), (start + 0.6, 170 - x, -40), (start + 1.2, 0, 0)])}" cx="{x}" cy="196" r="5"/>'
            )
        o.append(
            g(
                tl.show(start + 1.4),
                t(8, ly + 16 * len(lines) + 4, result, cls, 12, weight=600 if dev is None else 0),
            )
        )
    return svg(W, H, "narrow", FLEET_TITLE, FLEET_ALT, "fn", "".join(o))


# --- 6. zero to firewall -----------------------------------------------------------------------------

ZERO = [
    ("deploy_fortigate_vm", "image to VM, NICs", "on your VLANs", "proxmox-mcp-server"),
    ("activate_vm_eval_license", "free permanent license", "via FortiCloud", ""),
    ("forticonverter_setup_prompt", "hide the setup popup", "that never completes", ""),
    ("DHCP · DNS · policies", "reservations, a local zone,", "egress + ingress rules", ""),
    ("k8s_sync_ingress_dns", "cluster apps get", "names like whoami.lab", ""),
]
ZERO_TITLE = "Zero to firewall, in tool calls"
ZERO_ALT = (
    "Five steps from an empty Proxmox host to a working firewall: deploy_fortigate_vm (from proxmox-mcp-server) "
    "creates the VM with its NICs on your VLANs; activate_vm_eval_license turns on the free permanent license through "
    "FortiCloud; forticonverter_setup_prompt hides the setup popup that never completes; DHCP, DNS and policies set up "
    "the lab network; k8s_sync_ingress_dns gives cluster apps names like whoami.lab."
)


def zero_wide() -> str:
    W, H = 960, 190
    tl = Timeline("zr", 10)
    o = []
    xs = [96 + i * 192 for i in range(5)]
    o.append(f'<path class="track" d="M{xs[0]} 70H{xs[-1]}"/>')
    o.append(f'<path class="drawn {tl.draw(0.2, 5.4)}" pathLength="100" d="M{xs[0]} 70H{xs[-1]}"/>')
    for i, ((tool, a, b, note), x) in enumerate(zip(ZERO, xs, strict=True)):
        on = 0.4 + i * 1.3
        o.append(f'<circle class="stop" cx="{x}" cy="70" r="20"/>')
        o.append(
            g(
                tl.show(on, dy=0),
                f'<circle class="stop on" cx="{x}" cy="70" r="20"/>'
                + t(x, 75, f"{i + 1:02d}", "mono inv", 13, "middle", 700),
            )
        )
        if note:
            o.append(tag(x - mono_w(note, 9.5) / 2 - 6, 28, note, "rw", 9.5))
        o.append(t(x, 116, tool, "mono", 11 if len(tool) > 24 else 12, "middle", 650))
        o.append(t(x, 136, a, "dim", 12, "middle"))
        o.append(t(x, 152, b, "dim", 12, "middle"))
    return svg(W, H, "wide", ZERO_TITLE, ZERO_ALT, "zr", "".join(o))


def zero_narrow() -> str:
    W, H = 340, 440
    tl = Timeline("zn", 10)
    o = []
    x = 26
    o.append(f'<path class="track" d="M{x} 30V{30 + 4 * 92}"/>')
    o.append(f'<path class="drawn {tl.draw(0.2, 5.4)}" pathLength="100" d="M{x} 30V{30 + 4 * 92}"/>')
    for i, (tool, a, b, note) in enumerate(ZERO):
        y = 30 + i * 92
        on = 0.4 + i * 1.3
        o.append(f'<circle class="stop" cx="{x}" cy="{y}" r="17"/>')
        o.append(
            g(
                tl.show(on),
                f'<circle class="stop on" cx="{x}" cy="{y}" r="17"/>'
                + t(x, y + 4.5, f"{i + 1:02d}", "mono inv", 11.5, "middle", 700),
            )
        )
        o.append(t(58, y - 2, tool, "mono", 11.5, weight=650))
        o.append(t(58, y + 17, f"{a} {b}" if len(a + b) < 40 else a, "dim", 12))
        if len(a + b) >= 40:
            o.append(t(58, y + 33, b, "dim", 12))
        if note:
            o.append(t(58, y + 33 if len(a + b) < 40 else y + 49, f"from {note}", "mono acc", 10))
    return svg(W, H, "narrow", ZERO_TITLE, ZERO_ALT, "zn", "".join(o))


# --- social card -----------------------------------------------------------------------------------

LIGHT = {
    "--bg": "#f2f0e9", "--panel": "#faf9f5", "--clay": "#e6dfd2", "--clay2": "#d8cfbf", "--ink": "#161514",
    "--ink2": "#3d3c39", "--stone": "#5f5d57", "--rule": "#d8d4c9", "--accent": "#d9442a", "--accent-ink": "#b0331b",
    "--accent-wash": "#f6ddd3", "--ok": "#3f6b4a", "--ok-wash": "#dde9df", "--warn": "#94600f", "--warn-wash": "#f3e5c8",
}  # fmt: skip

# The art's static styles, with fixed colours, for renderers that see no page CSS (librsvg).
STILL_RULES = (
    "text{font-family:'Schibsted Grotesk',sans-serif;fill:var(--ink)}.mono{font-family:'JetBrains Mono',monospace}"
    ".serif{font-family:'Source Serif 4',serif}.dim{fill:var(--stone)}.acc{fill:var(--accent)}.okf{fill:var(--ok)}"
    ".warnf{fill:var(--warn)}.holdf{fill:var(--ink2)}.inv{fill:var(--bg)}"
    ".card{fill:var(--panel);stroke:var(--ink);stroke-width:1}.hair{fill:none;stroke:var(--rule);stroke-width:1}"
    ".bubble{fill:var(--bg);stroke:var(--rule)}.port{fill:var(--clay)}.vent{stroke:var(--rule);stroke-width:2}"
    ".led{fill:var(--ok)}.beam,.scan{opacity:0}.tag rect{fill:var(--accent-wash)}.tag text{fill:var(--accent-ink);font-family:'JetBrains Mono',monospace}"
)


def social_card(tools: int, toolsets: int, read_only: int) -> str:
    """1200x630 still card for og:image, in the light palette with fixed colours (link previews show a
    PNG with no page CSS around it). It shows tool counts but no version, so it only goes stale when
    the counts change, and tests/test_site.py catches that."""
    art = audit_wide()
    inner = art[art.index("</desc>") + 7 : art.rindex("</svg>")]
    body = (
        "<style>" + STILL_RULES + "</style>"
        '<rect width="1200" height="630" fill="var(--bg)"/>'
        '<rect width="1200" height="8" fill="var(--accent)"/>'
        f'<g transform="translate(1088 42) scale(.3)"><path fill="var(--ink)" d="{RYOPS_PATH}"/></g>'
        '<text x="1070" y="80" text-anchor="end" class="mono" style="font-size:18px;letter-spacing:.4px">ry-ops.dev</text>'
        '<text x="64" y="80" class="mono dim" style="font-size:18px;letter-spacing:1.4px">000 / RY-OPS / OPEN SOURCE / MIT</text>'
        '<text x="61" y="156" style="font-size:66px;font-weight:700;letter-spacing:-2.4px">fortigate-mcp-server</text>'
        '<text x="64" y="206" class="dim" style="font-size:29px;font-weight:500">Audit, troubleshoot and run a FortiGate from Claude.</text>'
        '<path d="M64 250H470" style="stroke:var(--ink);stroke-width:1"/>'
    )
    for i, (n, what) in enumerate(
        [(tools, "MCP tools"), (toolsets, "toolsets"), (read_only, "in read-only mode")]
    ):
        y = 318 + i * 84
        body += f'<text x="62" y="{y}" style="font-size:58px;font-weight:700;letter-spacing:-2px">{n}</text>'
        body += f'<text x="196" y="{y - 8}" class="dim" style="font-size:24px">{what}</text>'
        body += f'<path d="M64 {y + 22}H470" class="hair"/>'
    body += (
        '<text x="64" y="590" class="mono" style="font-size:17px">FortiOS 7.6 · read-only switch · dry runs</text>'
        '<g transform="translate(510 236) scale(.68)">'
        '<rect x="0" y="0" width="960" height="560" rx="24" style="fill:var(--panel);stroke:var(--rule)"/>'
        f"{inner}</g>"
    )
    # librsvg and most preview renderers don't resolve CSS variables: write the colours out.
    body = re.sub(r"var\(--([a-z0-9-]+)(?:,[^)]*)?\)", lambda m: LIGHT[f"--{m.group(1)}"], body)
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">{body}</svg>'


# --- small marks -----------------------------------------------------------------------------------

# The ry-ops mark, copied unchanged from ry-ops.dev (site/ry-ops.svg). Don't redraw it.
RYOPS_PATH = re.search(r' d="([^"]+)"', (Path(__file__).with_name("ry-ops.svg")).read_text()).group(1)
RYOPS_BOX = "0 0 163.493 180.469"


def ryops(cls: str = "mark", title: str = "") -> str:
    """The ry-ops mark in the current text colour, so it follows light and dark mode."""
    lab = f'role="img" aria-label="{escape(title)}"' if title else 'aria-hidden="true"'
    return f'<svg class="{cls}" viewBox="{RYOPS_BOX}" {lab} focusable="false"><path fill="currentColor" d="{RYOPS_PATH}"/></svg>'


SUN = (
    '<svg class="sun ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.5"/>'
    '<path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/></svg>'
)
MOON = '<svg class="moon ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/></svg>'

# 44x44 line icons for the "what makes it different" cards, each with a small motion of its own.
ICONS = {
    "audit": '<rect x="9" y="6" width="26" height="33" rx="3"/><path d="M16 6v-2h12v2"/><path d="M15 16h14M15 22h10M15 28h12"/>'
    '<path class="a scanline" d="M11 14h22"/>',
    "schema": '<path d="M15 8c-4 0-5 2-5 5v5c0 2-1 4-4 4 3 0 4 2 4 4v5c0 3 1 5 5 5M29 8c4 0 5 2 5 5v5c0 2 1 4 4 4-3 0-4 2-4 4v5c0 3-1 5-5 5"/>'
    '<g class="blink"><circle class="a" cx="17" cy="22" r="1.6"/><circle class="a" cx="22" cy="22" r="1.6"/><circle class="a" cx="27" cy="22" r="1.6"/></g>',
    "license": '<rect x="6" y="14" width="9" height="16" rx="2"/><rect x="18" y="14" width="9" height="16" rx="2"/><rect x="30" y="14" width="9" height="16" rx="2"/>'
    '<g class="fill3"><rect class="a f1" x="8" y="16" width="5" height="12" rx="1"/><rect class="a f2" x="20" y="16" width="5" height="12" rx="1"/><rect class="a f3" x="32" y="16" width="5" height="12" rx="1"/></g>',
    "trap": '<path d="M22 6L39 36H5z"/><path class="a" d="M22 16v10"/><circle class="a blink" cx="22" cy="31" r="1.3"/>',
    "infra": '<path d="M22 5l14 8v16l-14 8-14-8V13z"/><circle cx="22" cy="21" r="4"/><path class="a spin" d="M22 9v5M22 28v5M11 15l4 3M29 24l4 3M11 27l4-3M29 18l4-3"/>',
    "shield": '<path d="M22 5l14 5v10c0 9-6 15-14 19C14 35 8 29 8 20V10z"/><path class="a tick" d="M15 21l5 5 9-10"/>',
    "revisions": '<path d="M9 22a13 13 0 1 0 4-9.4"/><path d="M8 8v6h6"/><g class="hand"><path class="a" d="M22 14v8l6 4"/></g>',
    "devices": '<rect x="7" y="8" width="30" height="8" rx="2"/><rect x="7" y="19" width="30" height="8" rx="2"/><rect x="7" y="30" width="30" height="8" rx="2"/>'
    '<circle class="a led1" cx="31" cy="12" r="1.4"/><circle class="a led2" cx="31" cy="23" r="1.4"/><circle class="a led3" cx="31" cy="34" r="1.4"/>',
    "toolsets": '<path d="M8 12h28M8 22h28M8 32h28"/><g class="sw"><circle class="a" cx="14" cy="12" r="3"/></g><g class="sw2"><circle class="a" cx="28" cy="22" r="3"/></g>'
    '<g class="sw"><circle class="a" cx="20" cy="32" r="3"/></g>',
    "error": '<path d="M7 10h30v20H21l-8 6v-6H7z"/><path class="a" d="M22 14v8"/><circle class="a blink" cx="22" cy="26" r="1.3"/>',
    "tested": '<path d="M17 6h10M19 6v10L9 34a3 3 0 0 0 3 4h20a3 3 0 0 0 3-4L25 16V6"/><path class="a bubbles" d="M16 30h12"/>'
    '<circle class="a rise" cx="20" cy="26" r="1.4"/><circle class="a rise r2" cx="25" cy="28" r="1"/>',
}


def icon(name: str) -> str:
    return f'<svg class="ico" viewBox="0 0 44 44" aria-hidden="true" focusable="false">{ICONS[name]}</svg>'
