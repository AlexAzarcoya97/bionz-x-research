#!/usr/bin/env python3
"""Render Tier-1 mass-research status dashboards to deterministic SVG cards."""
from __future__ import annotations

import argparse
from html import escape
from pathlib import Path
import sys

try:
    from tools.research import (
        idtdmm_dashboard,
        spica_dashboard,
        uxcscn_dashboard,
        vcdcodec_dashboard,
    )
except ImportError:
    import idtdmm_dashboard  # type: ignore
    import spica_dashboard  # type: ignore
    import uxcscn_dashboard  # type: ignore
    import vcdcodec_dashboard  # type: ignore

ROOT = Path(__file__).resolve().parents[2]
STATES = ("SPEC_READY", "DECOMPILED", "LOCATED", "UNMAPPED")
STATE_COLORS = {
    "SPEC_READY": "#3fb950",
    "DECOMPILED": "#58a6ff",
    "LOCATED": "#d29922",
    "UNMAPPED": "#484f58",
}


def _collect_idtdmm(map_dir: Path) -> dict:
    problems = idtdmm_dashboard.check(map_dir)
    if problems:
        raise SystemExit("\n".join(problems))
    r = idtdmm_dashboard.progress(map_dir)
    rows = []
    for sid, info in r["shards"].items():
        rows.append((sid, info["title"], f"{info['total']} items", info["maturity"] * 100.0))
    return {
        "title": "idt_cam.bin + DmmConfig.bin Status",
        "subtitle": f"IDT / DMM Phase-0 ({r['total']} seeded items across {len(rows)} shards)",
        "overall_pct": r["maturity"] * 100.0,
        "counts": r["counts"],
        "rows": rows,
    }


def _collect_spica(map_dir: Path) -> dict:
    denom = spica_dashboard.load_denominators(map_dir)
    shards = spica_dashboard.load_shards(map_dir)
    spica_dashboard.validate(denom, shards)
    r = spica_dashboard.compute(denom, shards)
    rows = []
    for sid, info in r["shards"].items():
        code = sid.split("_", 1)[0]
        rows.append((code, info["title"], f"{info['objects']} obj", info["maturity"] * 100.0))
    ov = r["overall"]
    return {
        "title": "SPICA / CCNR & YC_PIN Status",
        "subtitle": f"SPICA Phase-0 ({ov['objects']} seeded objects across {len(rows)} shards)",
        "overall_pct": ov["maturity"] * 100.0,
        "counts": ov["states"],
        "rows": rows,
    }


def _collect_uxcscn(map_dir: Path) -> dict:
    r = uxcscn_dashboard.check(map_dir)
    rows = []
    for sid, info in r["shards"].items():
        code = sid.split("_", 1)[0]
        rows.append((code, info["title"], f"{info['objects']} obj", info["maturity"] * 100.0))
    ov = r["overall"]
    return {
        "title": "UXC / libmprctrl / CAMERA_SCN Status",
        "subtitle": f"UXC / SCN Phase-0 ({ov['objects']} seeded objects across {len(rows)} shards)",
        "overall_pct": ov["maturity"] * 100.0,
        "counts": ov["states"],
        "rows": rows,
    }


def _collect_vcdcodec(map_dir: Path) -> dict:
    denom = vcdcodec_dashboard.load_denominators(map_dir)
    shards = vcdcodec_dashboard.load_shards(map_dir)
    vcdcodec_dashboard.validate(shards, denom)
    r = vcdcodec_dashboard.compute(shards)
    counts = {s: 0 for s in STATES}
    for m in r["metrics"].values():
        for s, n in m["states"].items():
            counts[s] = counts.get(s, 0) + n
    rows = []
    for info in r["shards"]:
        cov = info["coverage"]["functions"]
        fn_tot = sum(cov.values())
        rows.append((info["shard"], info["title"], f"{fn_tot} fn", info["maturity"] * 100.0))
    return {
        "title": "VCD Codec & ZIMA SABIN Status",
        "subtitle": f"VCD Codec Phase-0 ({r['metrics']['functions']['total']} fn, {r['metrics']['strings']['total']} str)",
        "overall_pct": r["overall"] * 100.0,
        "counts": counts,
        "rows": rows,
    }


COLLECTORS = {
    "idtdmm": ("docs/idtdmm-map", _collect_idtdmm),
    "spica": ("docs/spica-map", _collect_spica),
    "uxcscn": ("docs/uxcscn-map", _collect_uxcscn),
    "vcdcodec": ("docs/vcdcodec-map", _collect_vcdcodec),
}


def _truncate(text: str, limit: int = 44) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def render_svg(summary: dict) -> str:
    """Render a collected summary dict to a deterministic SVG string."""
    width = 880
    rows = summary["rows"]
    row_h = 28
    top_y = 148
    height = top_y + len(rows) * row_h + 26
    pct = summary["overall_pct"]
    counts = summary["counts"]
    total = max(1, sum(counts.get(s, 0) for s in STATES))

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="{escape(summary["title"])}: {pct:.2f}%">',
        '  <defs><style>',
        '    .bg{fill:#0d1117}.card{fill:#161b22;stroke:#30363d;stroke-width:1}',
        '    .title{fill:#f0f6fc;font:700 20px -apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif}',
        '    .sub{fill:#8b949e;font:400 13px -apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif}',
        '    .pct{fill:#58a6ff;font:700 26px ui-monospace,SFMono-Regular,Consolas,monospace}',
        '    .lbl{fill:#c9d1d9;font:600 12px ui-monospace,SFMono-Regular,Consolas,monospace}',
        '    .txt{fill:#8b949e;font:400 12px -apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif}',
        '    .num{fill:#f0f6fc;font:600 12px ui-monospace,SFMono-Regular,Consolas,monospace}',
        '  </style></defs>',
        f'  <rect class="bg" width="{width}" height="{height}"/>',
        f'  <rect class="card" x="12" y="12" width="{width - 24}" height="{height - 24}" rx="10"/>',
        f'  <text class="title" x="28" y="44">{escape(summary["title"])}</text>',
        f'  <text class="sub" x="28" y="66">{escape(summary["subtitle"])}</text>',
        f'  <text class="pct" x="{width - 28}" y="52" text-anchor="end">{pct:.2f}%</text>',
    ]

    bar_x, bar_y, bar_w, bar_h = 28, 82, width - 56, 14
    lines.append(f'  <rect x="{bar_x}" y="{bar_y}" width="{bar_w}" height="{bar_h}" rx="4" fill="#21262d"/>')
    cur_x = float(bar_x)
    for st in STATES:
        n = counts.get(st, 0)
        if n <= 0:
            continue
        seg_w = (n / total) * bar_w
        lines.append(
            f'  <rect x="{cur_x:.2f}" y="{bar_y}" width="{seg_w:.2f}" height="{bar_h}" '
            f'fill="{STATE_COLORS[st]}"/>'
        )
        cur_x += seg_w

    lx = 28
    for st in STATES:
        n = counts.get(st, 0)
        lines.append(f'  <rect x="{lx}" y="108" width="10" height="10" rx="2" fill="{STATE_COLORS[st]}"/>')
        lines.append(f'  <text class="txt" x="{lx + 15}" y="117">{st}: {n}</text>')
        lx += 160

    for idx, (code, label, meta, mpct) in enumerate(rows):
        y = top_y + idx * row_h
        lines.append(f'  <text class="lbl" x="28" y="{y + 15}">{escape(code)}</text>')
        lines.append(f'  <text class="txt" x="88" y="{y + 15}">{escape(_truncate(label))}</text>')
        lines.append(f'  <text class="txt" x="455" y="{y + 15}" text-anchor="end">{escape(meta)}</text>')
        bx, bw = 472, 300
        fill_w = max(0.0, min(100.0, mpct)) / 100.0 * bw
        lines.append(f'  <rect x="{bx}" y="{y + 5}" width="{bw}" height="10" rx="3" fill="#21262d"/>')
        lines.append(f'  <rect x="{bx}" y="{y + 5}" width="{fill_w:.2f}" height="10" rx="3" fill="#58a6ff"/>')
        lines.append(f'  <text class="num" x="{width - 28}" y="{y + 15}" text-anchor="end">{mpct:6.2f}%</text>')

    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def render_map(name: str, map_dir: Path | None = None) -> str:
    """Validate and render one Tier-1 research map to SVG."""
    default_rel, collector = COLLECTORS[name]
    resolved = Path(map_dir) if map_dir is not None else ROOT / default_rel
    return render_svg(collector(resolved))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--map", required=True, choices=sorted(COLLECTORS))
    ap.add_argument("--map-dir", type=Path, default=None)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    svg = render_map(args.map, args.map_dir)
    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(svg.encode("utf-8"))
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
