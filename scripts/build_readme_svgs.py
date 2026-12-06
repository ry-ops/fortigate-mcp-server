#!/usr/bin/env python3
"""Generate the README's animated feature graphics in docs/.

    audit.svg         audit_hardening() scanning a FortiGate and returning findings in fix order
    troubleshoot.svg  route_lookup + policy_lookup tracing one flow through the firewall
    safety.svg        the guard rails a tool call passes before anything reaches the FortiGate
    multi-device.svg  one server, several FortiGates, a per-device read-only switch
    toolsets.svg      every toolset and its tool count, read from the registry
    social-preview.svg  static 1280x640 card for the repository's social preview

The data mirrors a real read-only run against a FortiGate-VM (FortiOS 7.6.7, permanent evaluation
license). The animations are CSS only, so they play in GitHub's image proxy, and they stop for
readers who ask for reduced motion.

Run: python3 scripts/build_readme_svgs.py          (or --check in CI)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fortigate_mcp.registry import TOOLSETS  # noqa: E402

DOCS = ROOT / "docs"

BG, CARD, EDGE, WIRE = "#0d1117", "#161b22", "#30363d", "#21262d"
TEXT, DIM, FAINT = "#e6edf3", "#8b949e", "#6e7681"
TEAL, BLUE, GREEN, AMBER, RED, PURPLE = "#2dd4bf", "#58a6ff", "#3fb950", "#d29922", "#f85149", "#a371f7"

FONTS = """
      .sans{font-family:"Segoe UI",-apple-system,BlinkMacSystemFont,Helvetica,Arial,sans-serif}
      .mono{font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace}"""


def x(s: str) -> str:
    return escape(s, {'"': "&quot;"})


class Timeline:
    """Keyframes for one looping animation; every element's times are seconds into the loop."""

    def __init__(self, loop: float):
        self.loop, self.rules, self.n = loop, [], 0

    def p(self, t: float) -> str:
        return f"{max(0.0, min(100.0, 100 * t / self.loop)):.2f}".rstrip("0").rstrip(".") + "%"

    def _name(self) -> str:
        self.n += 1
        return f"k{self.n}"

    def show(self, on: float, off: float | None = None, fade: float = 0.25) -> str:
        """Hidden until on, shown until off (default: the end of the loop)."""
        off = self.loop - 0.4 if off is None else off
        n = self._name()
        self.rules.append(
            f".{n}{{animation:{n} {self.loop}s linear infinite}}"
            f"@keyframes {n}{{0%,{self.p(on)}{{opacity:0}}{self.p(on + fade)},{self.p(off)}{{opacity:1}}"
            f"{self.p(min(off + fade, self.loop))},100%{{opacity:0}}}}"
        )
        return n

    def move(self, pts: list[tuple[float, float, float, float]]) -> str:
        """(t, x, y, opacity) waypoints; hidden before the first and after the last."""
        n = self._name()
        t0, x0, y0, _ = pts[0]
        frames = [f"0%,{self.p(t0 - 0.05)}{{transform:translate({x0}px,{y0}px);opacity:0}}"]
        frames += [f"{self.p(t)}{{transform:translate({px}px,{py}px);opacity:{o}}}" for t, px, py, o in pts]
        _, xl, yl, _ = pts[-1]
        frames.append(f"100%{{transform:translate({xl}px,{yl}px);opacity:0}}")
        self.rules.append(
            f".{n}{{animation:{n} {self.loop}s linear infinite}}@keyframes {n}{{{''.join(frames)}}}"
        )
        return n

    def css(self) -> str:
        return "\n      ".join(self.rules)


def merge_classes(svg: str) -> str:
    """Fold a tag's several class attributes into one (animation class plus font class)."""

    def tag(m: re.Match) -> str:
        names = re.findall(r' class="([^"]*)"', m.group(0))
        if len(names) < 2:
            return m.group(0)
        rest = re.sub(r' class="[^"]*"', "", m.group(0))
        return rest.replace(" ", f' class="{" ".join(names)}" ', 1)

    return re.sub(r"<[^!/][^>]*>", tag, svg)


def frame(w: int, h: int, title: str, desc: str, css: str, body: str) -> str:
    return merge_classes(f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-labelledby="t d">
  <title id="t">{x(title)}</title>
  <desc id="d">{x(desc)}</desc>
  <defs>
    <pattern id="g" width="22" height="22" patternUnits="userSpaceOnUse"><path d="M22 0H0V22" fill="none" stroke="{CARD}"/></pattern>
    <clipPath id="frame"><rect x="1" y="1" width="{w - 2}" height="{h - 2}" rx="16"/></clipPath>
    <style>{FONTS}
      .tok{{transform-box:view-box}}
      {css}
      @media (prefers-reduced-motion:reduce){{*{{animation:none!important}}.tok{{display:none}}}}
    </style>
  </defs>
  <g clip-path="url(#frame)">
    <rect x="1" y="1" width="{w - 2}" height="{h - 2}" rx="16" fill="{BG}"/>
    <rect x="1" y="1" width="{w - 2}" height="{h - 2}" fill="url(#g)"/>
{body}
    <rect x="1" y="1" width="{w - 2}" height="{h - 2}" rx="16" fill="none" stroke="{EDGE}"/>
  </g>
</svg>
""")


def chrome(w: int, label: str) -> str:
    """A window title bar with traffic-light dots."""
    return f"""    <rect x="1" y="1" width="{w - 2}" height="34" fill="{CARD}"/>
    <path d="M1 35H{w - 1}" stroke="{EDGE}"/>
    <circle cx="22" cy="18" r="5.5" fill="#ff5f57"/><circle cx="40" cy="18" r="5.5" fill="#febc2e"/><circle cx="58" cy="18" r="5.5" fill="#28c840"/>
    <text x="{w / 2}" y="22" text-anchor="middle" class="mono" font-size="12" fill="{DIM}">{x(label)}</text>"""


def lock(cx: float, cy: float, color: str, cls: str = "") -> str:
    c = f' class="{cls}"' if cls else ""
    return (
        f'<g{c} transform="translate({cx - 7} {cy - 9})" fill="none" stroke="{color}" stroke-width="2">'
        f'<path d="M3 8V5a4 4 0 0 1 8 0v3"/><rect x="1" y="8" width="12" height="10" rx="2" fill="{color}" fill-opacity=".2"/></g>'
    )


# --------------------------------------------------------------------------------------------- audit

AUDIT_ROWS = [  # (area, result, color): the live run's findings grouped by section
    ("Admin access", "1 warn · 2 info", AMBER),
    ("Logging", "3 warn", AMBER),
    ("Crypto and TLS", "2 info", BLUE),
    ("SSL VPN", "1 info", BLUE),
    ("Password policy", "1 info", BLUE),
    ("Services (NTP)", "2 info", BLUE),
    ("Policy protection", "1 info", BLUE),
    ("FortiGuard", "n/a on eval", FAINT),
    ("HA", "pass", GREEN),
]
AUDIT_PLAN = [  # (order, check, object, lockout risk)
    (1, "implicit_deny_log", "log setting", False),
    (1, "local_in_deny_log", "log setting", False),
    (1, "remote_logging", "log targets", False),
    (1, "admin_telnet", "system global", False),
    (2, "strong_crypto", "system global", False),
    (2, "no_ips", "policy 1 LAN-to-WAN", False),
    (4, "local_in_admin", "port1", True),
    (4, "wan_admin_access", "port1", True),
]


def audit() -> str:
    w, h, tl = 900, 420, Timeline(14)
    out = [chrome(w, "audit_hardening()  ·  fgt-lab  ·  FortiOS 7.6.7")]
    # left: checks being scanned
    out.append(
        f'    <text x="28" y="66" class="sans" font-size="13" font-weight="600" fill="{DIM}">CHECKS</text>'
    )
    y0, step = 92, 33
    scan = tl.move(
        [
            (0.3, 0, 0, 1),
            (0.3 + 0.42 * len(AUDIT_ROWS), 0, step * (len(AUDIT_ROWS) - 1), 1),
            (0.5 + 0.42 * len(AUDIT_ROWS), 0, step * (len(AUDIT_ROWS) - 1), 0),
        ]
    )
    out.append(
        f'    <rect class="tok {scan}" x="20" y="{y0 - 17}" width="312" height="26" rx="6" fill="{TEAL}" fill-opacity=".09" stroke="{TEAL}" stroke-opacity=".5"/>'
    )
    for i, (area, result, color) in enumerate(AUDIT_ROWS):
        y, on = y0 + i * step, 0.55 + 0.42 * i
        k = tl.show(on)
        out.append(
            f'    <circle cx="38" cy="{y - 4}" r="5" fill="{WIRE}"/>'
            f'<circle class="{k}" cx="38" cy="{y - 4}" r="5" fill="{color}"/>'
            f'<text x="54" y="{y}" class="sans" font-size="14" fill="{TEXT}">{x(area)}</text>'
            f'<text class="{k}" x="318" y="{y}" text-anchor="end" class="mono" font-size="12" fill="{color}">{x(result)}</text>'
        )
    out.append(f'    <path d="M352 52V{h - 56}" stroke="{WIRE}"/>')
    # right: summary tiles, then the fix plan
    t_sum = 0.6 + 0.42 * len(AUDIT_ROWS)
    k = tl.show(t_sum)
    tiles = [("CRITICAL", "0", GREEN), ("WARN", "4", AMBER), ("INFO", "9", BLUE)]
    out.append(f'    <g class="{k}">')
    for j, (label, n, color) in enumerate(tiles):
        tx = 376 + j * 172
        out.append(
            f'      <rect x="{tx}" y="50" width="160" height="58" rx="10" fill="{CARD}" stroke="{EDGE}"/>'
            f'<rect x="{tx}" y="50" width="4" height="58" rx="2" fill="{color}"/>'
            f'<text x="{tx + 18}" y="74" class="sans" font-size="11" font-weight="600" fill="{DIM}">{label}</text>'
            f'<text x="{tx + 18}" y="100" class="sans" font-size="24" font-weight="700" fill="{color}">{n}</text>'
        )
    out.append("    </g>")
    k = tl.show(t_sum + 0.5)
    out.append(
        f'    <text class="{k}" x="376" y="138" class="sans" font-size="13" font-weight="600" fill="{DIM}">FIX PLAN, IN ORDER</text>'
    )
    for i, (order, check, obj, risk) in enumerate(AUDIT_PLAN):
        y, k = 164 + i * 27, tl.show(t_sum + 0.9 + 0.38 * i)
        color = RED if risk else (AMBER if order == 1 and i < 3 else TEXT)
        row = (
            f'<rect x="376" y="{y - 15}" width="20" height="20" rx="5" fill="{CARD}" stroke="{EDGE}"/>'
            f'<text x="386" y="{y}" text-anchor="middle" class="mono" font-size="12" fill="{DIM}">{order}</text>'
            f'<text x="408" y="{y}" class="mono" font-size="13" fill="{color}">{x(check)}</text>'
            f'<text x="572" y="{y}" class="sans" font-size="13" fill="{DIM}">{x(obj)}</text>'
        )
        if risk:
            row += (
                f'<g class="pill"><rect x="770" y="{y - 15}" width="104" height="20" rx="10" fill="{RED}" fill-opacity=".12" stroke="{RED}"/>'
                f'<text x="822" y="{y - 1}" text-anchor="middle" class="sans" font-size="11" font-weight="600" fill="{RED}">lockout risk</text></g>'
            )
        out.append(f'    <g class="{k}">{row}</g>')
    k = tl.show(t_sum + 0.9 + 0.38 * len(AUDIT_PLAN) + 0.3)
    out.append(
        f'    <text class="{k}" x="{w / 2}" y="{h - 24}" text-anchor="middle" class="sans" font-size="14" fill="{TEXT}">'
        f"One read-only call. Findings come back in the order to fix them, and the fixes that could lock you out are flagged.</text>"
    )
    css = (
        tl.css()
        + "\n      .pill{animation:pulse 1.6s ease-in-out infinite}@keyframes pulse{0%,100%{opacity:.65}50%{opacity:1}}"
    )
    return frame(
        w,
        h,
        "audit_hardening: a FortiGate security review in one call",
        "audit_hardening scans admin access, logging, crypto and TLS, SSL VPN, password policy, services, "
        "policy protection, FortiGuard and HA on a FortiGate-VM running FortiOS 7.6.7. It finds 0 critical, "
        "4 warning and 9 informational issues and returns a fix plan in order: enable implicit-deny and local-in "
        "deny logging, add a remote log target, disable telnet, enable strong crypto, attach IPS to policy 1, and "
        "last, because they risk locking you out, restrict admin access on the WAN port with a local-in policy.",
        css,
        "\n".join(out),
    )


# -------------------------------------------------------------------------------------- troubleshoot


def troubleshoot() -> str:
    w, h, tl = 900, 330, Timeline(13)
    out = [chrome(w, "troubleshoot_flow  ·  fgt-lab")]
    k = tl.show(0.2)
    out.append(
        f'    <g class="{k}"><text x="30" y="68" class="mono" font-size="15" fill="{TEAL}">›</text>'
        f'<text x="48" y="68" class="sans" font-size="15" fill="{TEXT}">Can 192.168.150.11 reach 1.1.1.1 on 443? Which rule decides?</text></g>'
    )
    nodes = [  # (cx, top label, bottom label, accent)
        (90, "192.168.150.11", "LAN host", BLUE),
        (240, "port2", "ingress · LAN", DIM),
        (390, "route_lookup", "", TEAL),
        (540, "policy_lookup", "", TEAL),
        (690, "port1", "egress · WAN", DIM),
        (830, "1.1.1.1:443", "internet", BLUE),
    ]
    cy = 160
    out.append(
        f'    <path d="M{nodes[0][0]} {cy}H{nodes[-1][0]}" stroke="{WIRE}" stroke-width="4" stroke-linecap="round"/>'
    )
    pts, t = [], 1.2
    for i, (cx, top, sub, accent) in enumerate(nodes):
        bw = 124 if i not in (0, 5) else 128
        if i in (0, 5):
            bw = 116
        out.append(
            f'    <rect x="{cx - bw / 2}" y="{cy - 30}" width="{bw}" height="60" rx="10" fill="{CARD}" stroke="{EDGE}"/>'
            f'<text x="{cx}" y="{cy - 4}" text-anchor="middle" class="mono" font-size="12.5" fill="{accent if accent != DIM else TEXT}">{x(top)}</text>'
            + (
                f'<text x="{cx}" y="{cy + 16}" text-anchor="middle" class="sans" font-size="11.5" fill="{DIM}">{x(sub)}</text>'
                if sub
                else ""
            )
        )
        arrive = t + i * 1.0
        k = tl.show(arrive, fade=0.15)
        out.append(
            f'    <rect class="{k}" x="{cx - bw / 2}" y="{cy - 30}" width="{bw}" height="60" rx="10" fill="{TEAL}" fill-opacity=".07" stroke="{TEAL}" stroke-width="1.5"/>'
        )
        pts += [(arrive - 0.45 if i else arrive - 0.2, cx, cy - 30 - 10, 1), (arrive, cx, cy - 30 - 10, 1)]
    # labels inside the lookup boxes once they answer
    for cx, line1, line2, at in [
        (390, "default route", "port1", t + 2.2),
        (540, "policy 1", "accept", t + 3.2),
    ]:
        k = tl.show(at)
        out.append(
            f'    <text class="{k}" x="{cx}" y="{cy + 16}" text-anchor="middle" class="sans" font-size="11.5" fill="{GREEN}">{x(line1)} · {x(line2)}</text>'
        )
    pts[0] = (0.9, nodes[0][0], cy - 40, 1)
    pts.append((pts[-1][0] + 0.3, nodes[-1][0], cy - 40, 0))
    mv = tl.move(pts)
    out.append(
        f'    <g class="tok {mv}"><circle r="7" fill="{TEAL}"/><circle r="12" fill="{TEAL}" fill-opacity=".25"/></g>'
    )
    # the two calls and the answer
    t_ans = t + 5.6
    k1, k2, k3 = tl.show(t + 1.9), tl.show(t + 2.9), tl.show(t_ans)
    out.append(
        f'    <text class="{k1}" x="30" y="232" class="mono" font-size="12.5" fill="{DIM}">route_lookup(destination="1.1.1.1")  →  <tspan fill="{TEXT}">static 0.0.0.0/0 via 10.88.145.1 on port1</tspan></text>\n'
        f'    <text class="{k2}" x="30" y="256" class="mono" font-size="12.5" fill="{DIM}">policy_lookup(srcintf="port2", sourceip="192.168.150.11", dest="1.1.1.1", destport=443)  →  <tspan fill="{TEXT}">policy 1, accept</tspan></text>\n'
        f'    <g class="{k3}"><text x="30" y="296" class="sans" font-size="15" fill="{GREEN}">✓</text>'
        f'<text x="50" y="296" class="sans" font-size="15" fill="{TEXT}">Yes. Policy 1 (LAN-to-WAN) accepts it and it leaves port1 via 10.88.145.1. Two read-only lookups; nothing changed.</text></g>'
    )
    return frame(
        w,
        h,
        "Tracing a flow through the FortiGate with route_lookup and policy_lookup",
        "Asked whether 192.168.150.11 can reach 1.1.1.1 on port 443, Claude follows the packet: it arrives on "
        "port2, route_lookup finds the default route via 10.88.145.1 on port1, and policy_lookup finds that "
        "policy 1 (LAN-to-WAN) accepts it. Both lookups are read-only.",
        tl.css(),
        "\n".join(out),
    )


# -------------------------------------------------------------------------------------------- safety

GATES = [  # (x, name, what it stops)
    (250, "Schema", "bad arguments"),
    (410, "Read-only", "writes, when on"),
    (570, "Checks", "known FortiOS traps"),
    (730, "Dry run", "unreviewed changes"),
]
SAFETY_SCENES = [  # (call, stop gate index or None, outcome, color)
    ("get_firewall_policy(policyid=1)", None, "200 OK · policy 1 LAN-to-WAN, accept", GREEN),
    ("get_address()", 0, "Input validation error: 'name' is a required property. Nothing was sent.", RED),
    (
        'delete_address(name="old-host")',
        1,
        "Read-only mode: refused before the request left your machine.",
        RED,
    ),
    (
        "create_port_forward(extport=8443, attach_to_policy=3)",
        2,
        "Policy 3 has ordinary destinations; FortiOS can't mix them with VIPs. Nothing was created.",
        AMBER,
    ),
    (
        'set_config("log/setting", {"fwpolicy-implicit-log": "enable"})',
        3,
        "dry_run=true: here is the change, validated against the schema. Applied only with dry_run=false.",
        BLUE,
    ),
]


def safety() -> str:
    w, h, scene = 900, 330, 3.8
    tl = Timeline(scene * len(SAFETY_SCENES))
    out = [chrome(w, "every tool call, before it reaches the FortiGate")]
    cy, x_start, x_fgt = 170, 70, 850
    out.append(
        f'    <path d="M{x_start} {cy}H{x_fgt - 40}" stroke="{WIRE}" stroke-width="4" stroke-linecap="round"/>'
    )
    out.append(
        f'    <circle cx="{x_start}" cy="{cy}" r="22" fill="{CARD}" stroke="{EDGE}"/>'
        f'<text x="{x_start}" y="{cy + 4}" text-anchor="middle" class="sans" font-size="11" fill="{TEXT}">call</text>'
        f'<text x="{x_start}" y="{cy + 44}" text-anchor="middle" class="sans" font-size="11.5" fill="{DIM}">Claude</text>'
    )
    out.append(
        f'    <rect x="{x_fgt - 40}" y="{cy - 34}" width="80" height="68" rx="10" fill="{CARD}" stroke="{EDGE}" stroke-width="1.5"/>'
        f'<rect x="{x_fgt - 40}" y="{cy - 34}" width="80" height="18" rx="9" fill="{WIRE}"/>'
        f'<circle cx="{x_fgt - 22}" cy="{cy + 8}" r="4" fill="{GREEN}"/><circle cx="{x_fgt - 8}" cy="{cy + 8}" r="4" fill="{GREEN}"/>'
        f'<circle cx="{x_fgt + 6}" cy="{cy + 8}" r="4" fill="{AMBER}"/><circle cx="{x_fgt + 20}" cy="{cy + 8}" r="4" fill="{BLUE}"/>'
        f'<text x="{x_fgt}" y="{cy + 54}" text-anchor="middle" class="sans" font-size="11.5" fill="{DIM}">FortiGate</text>'
    )
    for gx, name, stops in GATES:
        out.append(
            f'    <rect x="{gx - 7}" y="{cy - 46}" width="14" height="92" rx="7" fill="{CARD}" stroke="{EDGE}"/>'
            f'<text x="{gx}" y="{cy - 58}" text-anchor="middle" class="sans" font-size="14" font-weight="600" fill="{TEXT}">{name}</text>'
            f'<text x="{gx}" y="{cy + 66}" text-anchor="middle" class="sans" font-size="11.5" fill="{DIM}">stops {x(stops)}</text>'
        )
    for s, (call, stop, outcome, color) in enumerate(SAFETY_SCENES):
        t0 = s * scene
        end = t0 + scene - 0.25
        k = tl.show(t0 + 0.1, end - 0.1, fade=0.2)
        out.append(
            f'    <text class="{k}" x="30" y="76" class="mono" font-size="14" fill="{TEXT}"><tspan fill="{TEAL}">› </tspan>{x(call)}</text>'
        )
        # the token travels gate to gate
        pts = [(t0 + 0.45, x_start + 30, cy, 1)]
        tt = t0 + 0.45
        reached = GATES if stop is None else GATES[: stop + 1]
        for gi, (gx, _, _) in enumerate(reached):
            tt += 0.38
            last = stop is not None and gi == stop
            pts.append((tt, gx - (16 if last else 0), cy, 1))
            ok = tl.show(tt - 0.05, tt + (1.9 if last else 0.35), fade=0.1)
            gcol = color if last else GREEN
            out.append(
                f'    <rect class="{ok}" x="{gx - 7}" y="{cy - 46}" width="14" height="92" rx="7" fill="{gcol}" fill-opacity=".35" stroke="{gcol}"/>'
            )
            if last:
                xk = tl.show(tt, end - 0.1, fade=0.1)
                glyph = (
                    '<path d="M-4-7V7M4-7V7"/>' if gi == len(GATES) - 1 else '<path d="M-6-6L6 6M6-6L-6 6"/>'
                )
                out.append(
                    f'    <g class="{xk}" transform="translate({gx} {cy - 80})" stroke="{color}" stroke-width="3" '
                    f'stroke-linecap="round">{glyph}</g>'
                )
        if stop is None:
            tt += 0.45
            pts.append((tt, x_fgt - 44, cy, 1))
            fk = tl.show(tt, tt + 1.6, fade=0.1)
            out.append(
                f'    <rect class="{fk}" x="{x_fgt - 40}" y="{cy - 34}" width="80" height="68" rx="10" fill="{GREEN}" fill-opacity=".15" stroke="{GREEN}" stroke-width="1.5"/>'
            )
        pts.append((tt + 0.5, pts[-1][1], cy, 0))
        mv = tl.move(pts)
        out.append(f'    <circle class="tok {mv}" r="8" fill="{color}"/>')
        ko = tl.show(tt + 0.1, end - 0.1, fade=0.2)
        mark = "✓" if stop is None else ("◇" if stop == 3 else "✕")
        out.append(
            f'    <g class="{ko}"><text x="30" y="{h - 30}" class="sans" font-size="15" font-weight="700" fill="{color}">{mark}</text>'
            f'<text x="52" y="{h - 30}" class="sans" font-size="14.5" fill="{TEXT}">{x(outcome)}</text></g>'
        )
    return frame(
        w,
        h,
        "The guard rails between Claude and the FortiGate",
        "Every tool call passes four checks before it reaches the FortiGate. A read passes them all. A call with "
        "a missing argument stops at the schema check; a delete stops at the read-only switch; a port forward "
        "that FortiOS would reject stops at the pre-write checks; and set_config stops at the dry run, which "
        "shows the change without applying it.",
        tl.css(),
        "\n".join(out),
    )


# -------------------------------------------------------------------------------------- multi-device

DEVICES = [  # (name, detail, read_only, y)
    ("lab", "192.168.150.1", False, 104),
    ("branch", "fgt-branch.example.com", False, 186),
    ("prod", "fgt.example.com", True, 268),
]
MD_SCENES = [  # (call, device index, blocked, reply)
    ('list_firewall_policies(device="lab")', 0, False, "3 policies on lab"),
    ('get_system_status(device="prod")', 2, False, "prod: reads are allowed"),
    (
        'delete_address(name="old-host", device="prod")',
        2,
        True,
        "prod is read-only: refused before it left the server",
    ),
]


def multi_device() -> str:
    w, h, scene = 900, 360, 4.2
    tl = Timeline(scene * len(MD_SCENES))
    out = [chrome(w, "FORTIGATE_DEVICES=~/.config/fortigates.yaml")]
    cy = 186
    claude_x, srv_x0, srv_x1, dev_x = 92, 300, 520, 690
    out.append(
        f'    <rect x="{claude_x - 62}" y="{cy - 36}" width="124" height="72" rx="12" fill="{CARD}" stroke="{EDGE}"/>'
        f'<text x="{claude_x}" y="{cy - 4}" text-anchor="middle" class="sans" font-size="16" font-weight="600" fill="{TEXT}">Claude</text>'
        f'<text x="{claude_x}" y="{cy + 18}" text-anchor="middle" class="sans" font-size="11.5" fill="{DIM}">any MCP client</text>'
    )
    out.append(
        f'    <path d="M{claude_x + 62} {cy}H{srv_x0}" stroke="{WIRE}" stroke-width="4" stroke-linecap="round"/>'
    )
    out.append(
        f'    <rect x="{srv_x0}" y="{cy - 62}" width="{srv_x1 - srv_x0}" height="124" rx="14" fill="{CARD}" stroke="{TEAL}" stroke-opacity=".6" stroke-width="1.5"/>'
        f'<text x="{(srv_x0 + srv_x1) / 2}" y="{cy - 32}" text-anchor="middle" class="mono" font-size="14" font-weight="600" fill="{TEAL}">fortigate-mcp-server</text>'
    )
    for i, (name, _, ro, _) in enumerate(DEVICES):
        yy = cy - 8 + i * 22
        out.append(
            f'    <text x="{srv_x0 + 22}" y="{yy}" class="mono" font-size="12" fill="{TEXT}">{name}</text>'
            f'<text x="{srv_x1 - 22}" y="{yy}" text-anchor="end" class="mono" font-size="12" fill="{RED if ro else GREEN}">{"read-only" if ro else "read/write"}</text>'
        )
    for name, detail, ro, dy in DEVICES:
        out.append(
            f'    <path d="M{srv_x1} {cy}C{srv_x1 + 80} {cy} {dev_x - 90} {dy} {dev_x} {dy}" fill="none" stroke="{WIRE}" stroke-width="4" stroke-linecap="round"/>'
            f'<rect x="{dev_x}" y="{dy - 30}" width="180" height="60" rx="10" fill="{CARD}" stroke="{EDGE}"/>'
            f'<text x="{dev_x + 16}" y="{dy - 6}" class="mono" font-size="14" font-weight="600" fill="{TEXT}">{name}</text>'
            f'<text x="{dev_x + 16}" y="{dy + 15}" class="mono" font-size="11" fill="{DIM}">{x(detail)}</text>'
            + (
                lock(dev_x + 160, dy - 6, RED)
                if ro
                else f'<circle cx="{dev_x + 160}" cy="{dy - 10}" r="5" fill="{GREEN}"/>'
            )
        )
    for s, (call, di, blocked, reply) in enumerate(MD_SCENES):
        t0, end = s * scene, (s + 1) * scene - 0.3
        _, _, _, dy = DEVICES[di]
        k = tl.show(t0 + 0.1, end, fade=0.2)
        out.append(
            f'    <text class="{k}" x="30" y="72" class="mono" font-size="14" fill="{TEXT}"><tspan fill="{TEAL}">› </tspan>{x(call)}</text>'
        )
        hl = tl.show(t0 + 0.9, t0 + 1.9, fade=0.15)
        out.append(
            f'    <rect class="{hl}" x="{srv_x0 + 10}" y="{cy - 22 + di * 22}" width="{srv_x1 - srv_x0 - 20}" height="20" rx="5" fill="{RED if blocked else TEAL}" fill-opacity=".14"/>'
        )
        pts = [
            (t0 + 0.4, claude_x + 62, cy, 1),
            (t0 + 1.0, srv_x0 + 10, cy, 1),
            (t0 + 1.6, srv_x1 - 10, cy, 1),
        ]
        if blocked:
            pts.append((t0 + 2.0, srv_x1 + 6, cy, 1))
            pts.append((t0 + 2.4, srv_x1 + 6, cy, 0))
            xk = tl.show(t0 + 2.0, end, fade=0.1)
            out.append(
                f'    <g class="{xk}" transform="translate({srv_x1 + 22} {cy - 22})" stroke="{RED}" stroke-width="3" stroke-linecap="round"><path d="M-6-6L6 6M6-6L-6 6"/></g>'
            )
            lk = tl.show(t0 + 2.0, end, fade=0.1)
            out.append(
                f'    <rect class="{lk}" x="{dev_x}" y="{dy - 30}" width="180" height="60" rx="10" fill="{RED}" fill-opacity=".1" stroke="{RED}"/>'
            )
        else:
            pts += [
                (t0 + 2.0, srv_x1 + 70, cy + (dy - cy) * 0.25, 1),
                (t0 + 2.4, dev_x - 4, dy, 1),
                (t0 + 2.8, dev_x - 4, dy, 0),
            ]
            dk = tl.show(t0 + 2.4, end, fade=0.1)
            out.append(
                f'    <rect class="{dk}" x="{dev_x}" y="{dy - 30}" width="180" height="60" rx="10" fill="{TEAL}" fill-opacity=".1" stroke="{TEAL}"/>'
            )
        mv = tl.move(pts)
        out.append(f'    <circle class="tok {mv}" r="7" fill="{RED if blocked else TEAL}"/>')
        rk = tl.show(t0 + (2.1 if blocked else 2.6), end, fade=0.2)
        out.append(
            f'    <text class="{rk}" x="30" y="{h - 26}" class="sans" font-size="14.5" fill="{RED if blocked else GREEN}">'
            f'{"✕" if blocked else "✓"} <tspan fill="{TEXT}">{x(reply)}</tspan></text>'
        )
    return frame(
        w,
        h,
        "One fortigate-mcp-server, several FortiGates",
        "A devices file lists lab, branch and prod FortiGates. Every tool takes a device argument: listing "
        "policies on lab and reading prod's status go through, while a delete aimed at prod, which is marked "
        "read-only, is refused by the server before any request is sent.",
        tl.css(),
        "\n".join(out),
    )


# ------------------------------------------------------------------------------------------ toolsets

SHORT = {
    "system": "status · license",
    "devices": "several FortiGates",
    "fortiguard": "updates · firmware",
    "firewall": "policies · objects",
    "nat": "port forwards · VIPs",
    "appctrl": "application control",
    "profiles": "security profiles",
    "security": "inspection · certs",
    "traffic": "FortiView · talkers",
    "logs": "log search",
    "network": "static routes",
    "infrastructure": "VLANs · zones · DHCP",
    "identity": "local-in · users · bans",
    "admin": "admins · HA · certs",
    "connectivity": "IPsec · SD-WAN · BGP",
    "protection": "threat feeds · ACME",
    "lifecycle": "revisions · upgrades",
    "operations": "lookups · sessions",
    "dns_dhcp": "DNS · DHCP leases",
    "config": "any FortiOS setting",
    "raw": "raw REST API",
    "k8s": "k3s / Kubernetes",
    "pve": "Proxmox VE",
}
OPTIONAL = {"k8s", "pve"}


def tool_counts() -> dict[str, int]:
    missing = set(TOOLSETS) - set(SHORT)
    if missing:
        raise SystemExit(
            f"build_readme_svgs.py: add a SHORT label for toolset(s) {', '.join(sorted(missing))}"
        )
    return {key: len(mod.TOOLS) for key, mod in TOOLSETS.items()}


def toolsets() -> str:
    counts = tool_counts()
    total, n = sum(counts.values()), len(counts)
    cols, tw, th, gap, x0, y0 = 5, 163, 56, 10, 22, 92
    rows = -(-(n + 2) // cols)
    w, h = 900, y0 + rows * th + (rows - 1) * gap + 56
    biggest = max(counts.values())
    out = [
        f'    <text x="{x0}" y="50" class="sans" font-size="22" font-weight="700" fill="{TEXT}">{total} tools'
        f'<tspan fill="{DIM}" font-weight="400"> in {n} toolsets</tspan></text>',
        f'    <text x="{w - x0}" y="50" text-anchor="end" class="mono" font-size="12.5" fill="{DIM}">FORTIGATE_TOOLSETS=firewall,logs,…  loads only what you need</text>',
        f'    <text x="{x0}" y="72" class="sans" font-size="13" fill="{DIM}">Every FortiOS 7.6 REST API area, plus schema-driven tools that reach settings without a dedicated tool.</text>',
    ]
    period = 0.22 * n + 2
    for i, (key, count) in enumerate(counts.items()):
        cx, cy = x0 + (i % cols) * (tw + gap), y0 + (i // cols) * (th + gap)
        opt = key in OPTIONAL
        dash = ' stroke-dasharray="4 4"' if opt else ""
        bar = max(6, round((tw - 28) * count / biggest))
        out.append(
            f'    <g><rect x="{cx}" y="{cy}" width="{tw}" height="{th}" rx="10" fill="{CARD}" stroke="{EDGE}"{dash}/>'
            f'<rect class="glow" style="animation-delay:{0.22 * i - period:.2f}s" x="{cx}" y="{cy}" width="{tw}" height="{th}" rx="10" fill="{TEAL}" fill-opacity=".08" stroke="{TEAL}"/>'
            f'<text x="{cx + 14}" y="{cy + 22}" class="mono" font-size="12" fill="{PURPLE if opt else TEAL}">{key}</text>'
            f'<text x="{cx + tw - 14}" y="{cy + 23}" text-anchor="end" class="sans" font-size="17" font-weight="700" fill="{TEXT}">{count}</text>'
            f'<text x="{cx + 14}" y="{cy + 40}" class="sans" font-size="11.5" fill="{DIM}">{x(SHORT[key])}</text>'
            f'<rect x="{cx + 14}" y="{cy + 47}" width="{tw - 28}" height="3" rx="1.5" fill="{WIRE}"/>'
            f'<rect x="{cx + 14}" y="{cy + 47}" width="{bar}" height="3" rx="1.5" fill="{PURPLE if opt else TEAL}" fill-opacity=".8"/></g>'
        )
    i = n
    cx, cy = x0 + (i % cols) * (tw + gap), y0 + (i // cols) * (th + gap)
    span = (cols - i % cols) * (tw + gap) - gap
    out.append(
        f'    <rect x="{cx}" y="{cy}" width="{span}" height="{th}" rx="10" fill="{TEAL}" fill-opacity=".1" stroke="{TEAL}"/>'
        f'<text x="{cx + 16}" y="{cy + 25}" class="sans" font-size="13" fill="{TEXT}">+ <tspan class="mono" fill="{TEAL}">set_config</tspan> and <tspan class="mono" fill="{TEAL}">fortigate_api</tspan></text>'
        f'<text x="{cx + 16}" y="{cy + 44}" class="sans" font-size="11.5" fill="{DIM}">for everything else the firmware has</text>'
    )
    out.append(
        f'    <text x="{x0}" y="{h - 22}" class="sans" font-size="12.5" fill="{DIM}">'
        f'<tspan fill="{PURPLE}">Dashed</tspan>: optional, listed only when a kubeconfig or Proxmox token is configured. '
        f"Read-only mode hides tools that can only write.</text>"
    )
    css = (
        f".glow{{opacity:0;animation:glow {period:.2f}s ease-in-out infinite}}"
        "@keyframes glow{0%{opacity:0}4%{opacity:1}14%{opacity:0}100%{opacity:0}}"
    )
    return frame(
        w,
        h,
        f"fortigate-mcp-server: {total} MCP tools in {n} toolsets",
        f"{total} tools for the FortiOS REST API, grouped in {n} toolsets: "
        + ", ".join(f"{k} ({c})" for k, c in counts.items())
        + ". set_config and fortigate_api reach any other setting.",
        css,
        "\n".join(out),
    )


# ------------------------------------------------------------------------------------ social preview


def social_preview() -> str:
    total = sum(tool_counts().values())
    w, h = 1280, 640
    chips = [
        "security audits",
        "policies and NAT",
        "VPN and SD-WAN",
        "logs and traffic",
        "read-only mode",
        "free FortiGate-VM",
    ]
    cx, chip_svg = 96, []
    for c in chips:
        # Rounded: sum() of floats differs in the last digit between Python versions.
        cw = round(34 + sum(12.2 if ch.isupper() else 5.2 if ch == " " else 8.6 for ch in c))
        if cx + cw > w - 96:
            break
        chip_svg.append(
            f'<rect x="{cx}" y="470" width="{cw}" height="44" rx="22" fill="{CARD}" stroke="{EDGE}"/>'
            f'<text x="{cx + cw / 2:.0f}" y="499" text-anchor="middle" class="sans" font-size="18" fill="{TEXT}">{c}</text>'
        )
        cx += cw + 14
    body = f"""    <rect x="1" y="1" width="{w - 2}" height="{h - 2}" fill="url(#halo)"/>
    <text x="96" y="150" class="mono" font-size="28" fill="{DIM}">ry-ops /</text>
    <text x="92" y="250" class="sans" font-size="84" font-weight="700" fill="url(#title)">fortigate-mcp-server</text>
    <rect x="96" y="282" width="640" height="5" rx="2.5" fill="url(#title)"/>
    <text x="96" y="352" class="sans" font-size="34" fill="{TEXT}">Run and audit Fortinet FortiGate firewalls from Claude</text>
    <text x="96" y="404" class="sans" font-size="30" fill="{DIM}"><tspan fill="{TEAL}" font-weight="700">{total} MCP tools</tspan> for the FortiOS 7.6 REST API</text>
    {"".join(chip_svg)}
    <text x="96" y="584" class="mono" font-size="20" fill="{FAINT}">github.com/ry-ops/fortigate-mcp-server</text>"""
    svg = frame(
        w,
        h,
        "fortigate-mcp-server",
        f"Run and audit Fortinet FortiGate firewalls from Claude: {total} MCP tools for the FortiOS 7.6 REST API.",
        "",
        body,
    )
    return svg.replace(
        "<style>",
        '<radialGradient id="halo" cx="85%" cy="20%" r="60%"><stop offset="0" stop-color="#2dd4bf" stop-opacity=".16"/><stop offset="1" stop-color="#2dd4bf" stop-opacity="0"/></radialGradient>'
        '<linearGradient id="title" x1="0" x2="1"><stop offset="0" stop-color="#2dd4bf"/><stop offset="1" stop-color="#58a6ff"/></linearGradient>\n    <style>',
        1,
    )


OUTPUTS = {
    "audit.svg": audit,
    "troubleshoot.svg": troubleshoot,
    "safety.svg": safety,
    "multi-device.svg": multi_device,
    "toolsets.svg": toolsets,
    "social-preview.svg": social_preview,
}


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = []
    for name, build in OUTPUTS.items():
        path, svg = DOCS / name, build()
        if check:
            if not path.exists() or path.read_text() != svg:
                stale.append(name)
        else:
            path.write_text(svg)
            print(f"wrote docs/{name}")
    if stale:
        print(
            f"docs/ graphics are out of date ({', '.join(stale)}): run python3 scripts/build_readme_svgs.py"
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
