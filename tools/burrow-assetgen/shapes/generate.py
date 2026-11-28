#!/usr/bin/env python3
"""Generate the Chromatic-metal source silhouettes (star, torus, seal).

Original geometry, computed from simple closed-form formulas below; no
third-party source. Deterministic: running it twice yields byte-identical
files. Usage (from the repository root):

    python tools/burrow-assetgen/shapes/generate.py

Every SVG is a single filled path (`#D9D9D9`), tight-cropped so that the
`width`/`height`/`viewBox` equal the path's bounding box; `shapes.rs` fits
that box (aspect preserved) into the padded output canvas.
"""

import math
import os

FILL = "#D9D9D9"
HERE = os.path.dirname(os.path.abspath(__file__))


def fmt(v):
    s = f"{v:.3f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def pt(p):
    return f"{fmt(p[0])} {fmt(p[1])}"


def lerp(a, b, t):
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t)


def polar(r, theta):
    # Screen coordinates (y down); theta = 0 points straight up.
    return (r * math.sin(theta), -r * math.cos(theta))


def write_svg(name, w, h, d, fill_rule=None):
    rule = f' fill-rule="{fill_rule}"' if fill_rule else ""
    svg = (
        f'<svg width="{fmt(w)}" height="{fmt(h)}" viewBox="0 0 {fmt(w)} {fmt(h)}" '
        f'fill="none" xmlns="http://www.w3.org/2000/svg">\n'
        f'<path d="{d}" fill="{FILL}"{rule}/>\n'
        f"</svg>\n"
    )
    with open(os.path.join(HERE, f"{name}.svg"), "w", newline="\n") as f:
        f.write(svg)


def star():
    """Six-point star, inner/outer radius 0.56, quadratic-rounded corners.

    Vertices alternate between radius R (tips) and 0.56 R (valleys) every
    30 degrees. Each corner V is replaced by a quadratic Bezier from the
    point `cut` along the incoming edge, through control point V, to the
    point `cut` along the outgoing edge (tips cut 24% of the edge, valleys
    16%).
    """
    points, outer, inner = 6, 100.0, 56.0
    verts = []
    for i in range(points * 2):
        r = outer if i % 2 == 0 else inner
        verts.append((polar(r, math.pi * i / points), i % 2 == 0))
    n = len(verts)
    corners = []  # (a, control, b)
    for i, (v, is_tip) in enumerate(verts):
        prev, nxt = verts[i - 1][0], verts[(i + 1) % n][0]
        t = 0.24 if is_tip else 0.16
        corners.append((lerp(v, prev, t), v, lerp(v, nxt, t)))
    # Tight bbox: sample each quadratic plus the straight edges' ends.
    samples = []
    for a, c, b in corners:
        for k in range(65):
            s = k / 64
            samples.append(
                (
                    (1 - s) ** 2 * a[0] + 2 * (1 - s) * s * c[0] + s**2 * b[0],
                    (1 - s) ** 2 * a[1] + 2 * (1 - s) * s * c[1] + s**2 * b[1],
                )
            )
    minx = min(p[0] for p in samples)
    miny = min(p[1] for p in samples)
    w = max(p[0] for p in samples) - minx
    h = max(p[1] for p in samples) - miny

    def sh(p):
        return (p[0] - minx, p[1] - miny)

    d = [f"M{pt(sh(corners[0][0]))}"]
    for i, (a, c, b) in enumerate(corners):
        if i > 0:
            d.append(f"L{pt(sh(a))}")
        d.append(f"Q{pt(sh(c))} {pt(sh(b))}")
    d.append("Z")
    write_svg("star", w, h, "".join(d))


def torus():
    """Ring: outer radius 88, hole radius 0.34 * 88, even-odd fill."""
    ro = 88.0
    ri = ro * 0.34
    c = ro

    def circle(r):
        return (
            f"M{fmt(c - r)} {fmt(c)}"
            f"A{fmt(r)} {fmt(r)} 0 1 0 {fmt(c + r)} {fmt(c)}"
            f"A{fmt(r)} {fmt(r)} 0 1 0 {fmt(c - r)} {fmt(c)}Z"
        )

    write_svg("torus", 2 * ro, 2 * ro, circle(ro) + circle(ri), "evenodd")


def seal():
    """Scalloped seal: 14 outward circular arcs on a base circle.

    Anchor points sit on a circle of radius 84 every 360/14 degrees (offset half
    a step so a scallop crowns the top). Consecutive anchors are joined by a
    minor arc of radius 0.53 * chord whose centre lies inside the base
    circle, so each scallop bulges outward and neighbours meet in a cusp.
    """
    n, rc = 14, 84.0
    step = 2 * math.pi / n
    anchors = [polar(rc, step * (i + 0.5)) for i in range(n)]
    chord = 2 * rc * math.sin(step / 2)
    r = 0.53 * chord
    # Outermost reach of a scallop: centre offset + arc radius.
    mid = rc * math.cos(step / 2)
    centre_dist = mid - math.sqrt(r * r - (chord / 2) ** 2)
    reach = centre_dist + r
    # Bbox: scallop crowns at top/bottom (n even, offset by half a step) and
    # at +-90 degrees only if a crown lands there; sample to be exact.
    samples = []
    for i in range(n):
        crown_theta = step * (i + 1)
        ctr = polar(centre_dist, crown_theta)
        half = math.asin(chord / 2 / r)
        for k in range(65):
            a = crown_theta - half + 2 * half * k / 64
            samples.append((ctr[0] + r * math.sin(a), ctr[1] - r * math.cos(a)))
    minx = min(p[0] for p in samples)
    miny = min(p[1] for p in samples)
    w = max(p[0] for p in samples) - minx
    h = max(p[1] for p in samples) - miny
    assert reach * 2 >= h - 1e-6

    def sh(p):
        return (p[0] - minx, p[1] - miny)

    # Anchors advance clockwise on screen; sweep-flag 1 bulges outward.
    d = [f"M{pt(sh(anchors[0]))}"]
    for i in range(1, n + 1):
        d.append(f"A{fmt(r)} {fmt(r)} 0 0 1 {pt(sh(anchors[i % n]))}")
    d.append("Z")
    write_svg("seal", w, h, "".join(d))


if __name__ == "__main__":
    star()
    torus()
    seal()
