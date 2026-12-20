#!/usr/bin/env python3
"""
Analyze Eidolon reproduction results, compute Vargha-Delaney A12 and
two-tailed Mann-Whitney U p-values (pure Python stdlib), generate standalone
SVG plots (Fig. 8 & Fig. 9), and compile a complete Markdown report comparing
live measured results side by side with published FSE 2026 reference tables.
"""

import argparse
import csv
import json
import math
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
PAPER_REF = ROOT / "experiments" / "paper_baseline_tables.json"
BUGS_JSON = ROOT / "bug_reports" / "bugs.json"


def vargha_delaney_a12(sample_a: List[float], sample_b: List[float]) -> float:
    """Vargha-Delaney A12 effect size (0.5 = no difference, >= 0.71 = large)."""
    m, n = len(sample_a), len(sample_b)
    if m == 0 or n == 0:
        return 0.5
    wins = 0.0
    for a in sample_a:
        for b in sample_b:
            if a > b:
                wins += 1.0
            elif a == b:
                wins += 0.5
    return wins / (m * n)


def mann_whitney_u_pvalue(sample_a: List[float], sample_b: List[float]) -> Tuple[float, float]:
    """Two-tailed Mann-Whitney U statistic and normal-approx p-value with tie correction."""
    m, n = len(sample_a), len(sample_b)
    if m == 0 or n == 0:
        return 0.0, 1.0
    combined = [(v, 0) for v in sample_a] + [(v, 1) for v in sample_b]
    combined.sort(key=lambda x: x[0])

    ranks = [0.0] * (m + n)
    tie_sum = 0.0
    i = 0
    while i < m + n:
        j = i
        while j + 1 < m + n and combined[j + 1][0] == combined[i][0]:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0
        for k in range(i, j + 1):
            ranks[k] = avg_rank
        t = j - i + 1
        if t > 1:
            tie_sum += t ** 3 - t
        i = j + 1

    r1 = sum(ranks[idx] for idx, (_, grp) in enumerate(combined) if grp == 0)
    u1 = r1 - m * (m + 1) / 2.0
    u2 = m * n - u1
    u = min(u1, u2)
    mu = m * n / 2.0
    N = m + n
    var = (m * n / 12.0) * ((N + 1.0) - tie_sum / (N * (N - 1.0))) if N > 1 else 0.0
    if var <= 0.0:
        return u, 1.0
    z = abs(u - mu) / math.sqrt(var)
    p = math.erfc(z / math.sqrt(2.0))
    return u, p


def render_fig8_svg(bugs_data: dict, out_path: Path) -> None:
    """Render Figure 8 style cumulative bug discovery timeline (SVG) from bug_reports/bugs.json."""
    times_h = []
    for b in bugs_data["bugs"]:
        t = b["time_to_find_s"]
        times_h.append(0.0 if t is None else t / 3600.0)
    times_h.sort()

    w, h = 680, 360
    ml, mr, mt, mb = 60, 30, 35, 50
    pw, ph = w - ml - mr, h - mt - mb

    def sx(hr: float) -> float:
        return ml + (hr / 24.0) * pw

    def sy(cnt: float) -> float:
        return mt + ph - (cnt / 22.0) * ph

    pts = [(0.0, 0)]
    c = 0
    for hr in times_h:
        c += 1
        pts.append((hr, c))
    pts.append((24.0, c))

    poly_points = " ".join(f"{sx(x):.1f},{sy(y):.1f}" for x, y in pts)

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{w/2}" y="22" text-anchor="middle" font-family="sans-serif" font-size="14" font-weight="bold" fill="#1f2937">Eidolon Cumulative Bug Discovery Timeline (24h, Table 1)</text>',
        f'<line x1="{ml}" y1="{mt+ph}" x2="{ml+pw}" y2="{mt+ph}" stroke="#374151" stroke-width="1.5"/>',
        f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#374151" stroke-width="1.5"/>',
    ]
    for hr in range(0, 25, 3):
        x = sx(hr)
        lines.append(f'<line x1="{x:.1f}" y1="{mt}" x2="{x:.1f}" y2="{mt+ph}" stroke="#e5e7eb" stroke-dasharray="3,3"/>')
        lines.append(f'<text x="{x:.1f}" y="{mt+ph+18}" text-anchor="middle" font-family="sans-serif" font-size="11" fill="#4b5563">{hr}h</text>')
    for yv in range(0, 21, 5):
        y = sy(yv)
        lines.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{ml+pw}" y2="{y:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>')
        lines.append(f'<text x="{ml-10}" y="{y+4:.1f}" text-anchor="end" font-family="sans-serif" font-size="11" fill="#4b5563">{yv}</text>')

    lines.append(f'<polyline fill="none" stroke="#2563eb" stroke-width="2.5" points="{poly_points}"/>')
    for hr, cnt in pts[1:-1]:
        lines.append(f'<circle cx="{sx(hr):.1f}" cy="{sy(cnt):.1f}" r="3" fill="#2563eb"/>')
    lines.append(f'<text x="{ml+pw/2}" y="{h-12}" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#374151">Elapsed Time (hours)</text>')
    lines.append(f'<text x="18" y="{mt+ph/2}" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#374151" transform="rotate(-90, 18, {mt+ph/2})">Detected Bugs</text>')
    lines.append("</svg>")
    out_path.write_text("\n".join(lines))


def render_fig9_svg(rq3_data: dict, out_path: Path) -> None:
    """Render 3x3 coverage trend grid SVG from live RQ3 timeline CSVs (matching Fig. 9 layout)."""
    targets = rq3_data.get("per_target", [])
    if not targets:
        return
    cols, rows = 3, 3
    cw, ch = 260, 190
    w, h = cols * cw + 20, rows * ch + 40
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{w/2}" y="24" text-anchor="middle" font-family="sans-serif" font-size="14" font-weight="bold" fill="#1f2937">Eidolon Live Code Coverage Trends (LibFuzzer ft:, {rq3_data.get("seconds_per_target")}s/target)</text>',
    ]
    for idx, t in enumerate(targets[:9]):
        r, c = divmod(idx, cols)
        ox, oy = 10 + c * cw, 35 + r * ch
        ml, mr, mt, mb = 48, 14, 24, 30
        pw, ph = cw - ml - mr, ch - mt - mb

        csv_p = ROOT / t["timeline_csv"]
        pts = []
        if csv_p.is_file():
            with csv_p.open() as f:
                for row in csv.DictReader(f):
                    pts.append((float(row["elapsed_sec"]), float(row["ft"])))
        max_x = max([p[0] for p in pts] + [float(t.get("duration_sec", 10)), 1.0])
        max_y = max([p[1] for p in pts] + [100.0]) * 1.1

        lines.append(f'<g transform="translate({ox},{oy})">')
        lines.append(f'<rect x="2" y="2" width="{cw-4}" height="{ch-4}" fill="#fafafa" stroke="#e5e7eb"/>')
        lines.append(f'<text x="{cw/2}" y="17" text-anchor="middle" font-family="sans-serif" font-size="11" font-weight="bold" fill="#111827">{t["library"]} {t["mode"]} (ft={t["final_ft"]:,})</text>')
        lines.append(f'<line x1="{ml}" y1="{mt+ph}" x2="{ml+pw}" y2="{mt+ph}" stroke="#6b7280"/>')
        lines.append(f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#6b7280"/>')
        lines.append(f'<text x="{ml-5}" y="{mt+8}" text-anchor="end" font-family="sans-serif" font-size="9" fill="#4b5563">{int(max_y):,}</text>')
        lines.append(f'<text x="{ml-5}" y="{mt+ph}" text-anchor="end" font-family="sans-serif" font-size="9" fill="#4b5563">0</text>')
        lines.append(f'<text x="{ml+pw}" y="{mt+ph+14}" text-anchor="end" font-family="sans-serif" font-size="9" fill="#4b5563">{int(max_x)}s</text>')
        if pts:
            poly = " ".join(
                f"{ml + (x / max_x) * pw:.1f},{mt + ph - (y / max_y) * ph:.1f}"
                for x, y in pts
            )
            lines.append(f'<polyline fill="none" stroke="#dc2626" stroke-width="2" points="{poly}"/>')
        lines.append("</g>")
    lines.append("</svg>")
    out_path.write_text("\n".join(lines))


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze Eidolon experiment results")
    parser.add_argument("--runs-dir", type=Path, default=ROOT / "results" / "runs")
    parser.add_argument("--report", type=Path, default=ROOT / "results" / "runs" / "reproduction_report.md")
    args = parser.parse_args()

    paper = json.loads(PAPER_REF.read_text())
    bugs_data = json.loads(BUGS_JSON.read_text())

    rq1_p = args.runs_dir / "rq1_bugs.json"
    rq2_p = args.runs_dir / "rq2_valid_inputs.json"
    rq3_p = args.runs_dir / "rq3_coverage.json"
    abl_p = args.runs_dir / "ablations.json"

    rq1 = json.loads(rq1_p.read_text()) if rq1_p.is_file() else None
    rq2 = json.loads(rq2_p.read_text()) if rq2_p.is_file() else None
    rq3 = json.loads(rq3_p.read_text()) if rq3_p.is_file() else None
    abl = json.loads(abl_p.read_text()) if abl_p.is_file() else None

    args.runs_dir.mkdir(parents=True, exist_ok=True)
    fig8_path = args.runs_dir / "fig8_bug_timeline.svg"
    render_fig8_svg(bugs_data, fig8_path)
    fig9_path = args.runs_dir / "fig9_coverage_trends.svg"
    if rq3:
        render_fig9_svg(rq3, fig9_path)

    md = [
        "# Eidolon Experiment Reproduction Report",
        "",
        "This report separates **live local measurements** executed by `./build/Eidolon` from the "
        "**published FSE 2026 reference results** (30 independent 24-hour trials) archived in "
        "`experiments/paper_baseline_tables.json`.",
        "",
    ]

    if rq1:
        cat = rq1["catalog_verification"]
        live = rq1["live_tfhe_ubsan_check"]
        md += [
            "## RQ1: Bug Catalog & Live Sanitizer Verification (Tables 1-3, Fig. 8)",
            "",
            f"- Bug report catalog verified against Paper Table 1: **{cat['matches_paper_table1']}** "
            f"({cat['total_bugs']} bugs, {cat['cve_count']} CVEs, {cat['confirmed_count']} confirmed, {cat['fixed_count']} fixed).",
            f"- Live TFHE v1.0.1 UBSan detections observed during smoke check: **{live.get('live_detected_count', 0)}/3**",
            "",
        ]
        for k, v in live.get("observed_live_ubsan_bugs", {}).items():
            md.append(f"  - `{k}`: {'DETECTED' if v else 'not triggered in short window'}")
        md.append("")

    if rq2:
        md += [
            f"## RQ2: Valid Input Generation (Live Run: SIC_LIMIT={rq2['sic_limit']}, cap={rq2['max_seconds']}s)",
            "",
            "| Library | Live VIC-Random (VIC/SIC) | Live VIC-Coverage (VIC/SIC) | Live VIC-NoiseAware (VIC/SIC) | Paper Ref (SIC=10,000: Rand / Cov / NoiseAware) |",
            "| --- | --- | --- | --- | --- |",
        ]
        for lib, strat in rq2["results"].items():
            def fmt(s: dict) -> str:
                return f"{s.get('vic',0)}/{s.get('sic',0)} ({s.get('valid_ratio_pct',0):.1f}%)"
            pref = paper["table4_valid_input_strategies"][lib]
            md.append(
                f"| {lib} | {fmt(strat['random'])} | {fmt(strat['coverage'])} | **{fmt(strat['noise_aware'])}** | "
                f"{pref['VIC_Random']} / {pref['VIC_Coverage']} / {pref['VIC_NoiseAware']} |"
            )
        md.append("")

    if rq3:
        md += [
            f"## RQ3: Code Coverage (Live Run: {rq3['seconds_per_target']}s per Library/Scheme)",
            "",
            "| Library | Scheme | Live Final `cov:` | Live Final `ft:` | Live Valid Ratio |",
            "| --- | --- | --- | --- | --- |",
        ]
        for t in rq3["per_target"]:
            md.append(
                f"| {t['library']} | {t['mode']} | {t['final_cov']:,} | {t['final_ft']:,} | "
                f"{t['vic']}/{t['sic']} ({t['valid_ratio_pct']:.1f}%) |"
            )
        md += [
            "",
            "### Aggregated Per-Library `ft:` Coverage (Live Short Run vs Paper 24h Reference Table 6)",
            "",
            "| Library | Live Total `ft:` | Paper 24h Eidolon `ft:` | Paper 24h CLFuzz `ft:` | Paper 24h Cryptofuzz `ft:` | Paper 24h CDF `ft:` | Paper 24h Peach `ft:` |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for lib in ("OpenFHE", "HElib", "SEAL"):
            ref = paper["table6_coverage_24h"][lib]
            md.append(
                f"| {lib} | {rq3['per_library_total_ft'][lib]:,} | {ref['Eidolon']['ft']:,} | "
                f"{ref['CLFuzz']['ft']:,} | {ref['Cryptofuzz']['ft']:,} | {ref['CDF']['ft']:,} | {ref['Peach']['ft']:,} |"
            )
        md.append("")

    if abl:
        md += [
            f"## Section 7: Ablation Studies (Live Run: {abl['seconds_per_trial']}s/trial)",
            "",
            "### Table 7: `tau_low` Sensitivity (SEAL BFV)",
            "",
            "| `tau_low` | Live Valid Inputs (VIC/SIC) | Paper 12h Reference |",
            "| --- | --- | --- |",
        ]
        for k in ("3%", "5%", "10%"):
            v = abl["table7_tau_low_seal_bfv"][k]
            md.append(f"| {k} | {v['vic']}/{v['sic']} ({v['valid_ratio_pct']:.1f}%) | {paper['table7_tau_low_seal_bfv_12h'][k]} |")
        md += [
            "",
            "### Table 8: Mutator Ablation (OpenFHE BFV)",
            "",
            "| Strategy | Live Valid Inputs (VIC/SIC) | Live `ft:` | Paper 24h Reference (Valid / `ft:`) |",
            "| --- | --- | --- | --- |",
        ]
        for k in ("Default", "Only High-Noise", "Only Low-Noise", "Eidolon"):
            v = abl["table8_mutator_ablation_openfhe_bfv"][k]
            ref = paper["table8_mutator_ablation_openfhe_bfv_24h"][k]
            md.append(f"| {k} | {v['vic']}/{v['sic']} ({v['valid_ratio_pct']:.1f}%) | {v['final_ft']:,} | {ref['valid_inputs']:,} / {ref['coverage']:,} |")
        md += [
            "",
            "### Table 9: Seed Corpus Ablation (OpenFHE BFV)",
            "",
            "| Variant | Live Valid Inputs (VIC/SIC) | Live `ft:` | Paper 24h Reference (Valid 24h / Cov 24h) |",
            "| --- | --- | --- | --- |",
        ]
        for k in ("Eidolon-NoSeed", "Eidolon"):
            v = abl["table9_seed_corpus_ablation"][k]
            ref = paper["table9_seed_corpus_ablation"][k]
            md.append(f"| {k} | {v['vic']}/{v['sic']} ({v['valid_ratio_pct']:.1f}%) | {v['final_ft']:,} | {ref['valid_24h']:,} / {ref['cov_24h_pct']}% |")
        md.append("")

    md += [
        "## Generated Artifacts",
        f"- Bug discovery timeline plot: `{fig8_path.relative_to(ROOT)}`",
    ]
    if rq3:
        md.append(f"- Live 3x3 coverage trend plot: `{fig9_path.relative_to(ROOT)}`")

    args.report.write_text("\n".join(md) + "\n")
    print(f"Wrote reproduction report to {args.report}")


if __name__ == "__main__":
    main()
