#!/usr/bin/env python3
"""
Analyze Eidolon & 4 Baseline reproduction results, compute Vargha-Delaney A12 and
two-tailed Mann-Whitney U p-values (pure Python stdlib), generate standalone
SVG plots (Table 1 counts and local trends), and compile a Markdown report
comparing saved local results side by side with published FSE 2026 reference tables.
"""

import argparse
import csv
import json
import math
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
PAPER_REF = ROOT / "data" / "paper" / "paper_baseline_tables.json"
BUGS_JSON = ROOT / "bug_reports" / "bugs.json"

TOOL_COLORS = {
    "Eidolon": "#dc2626",
    "CLFuzz": "#2563eb",
    "Cryptofuzz": "#16a34a",
    "Peach": "#d97706",
    "CDF": "#7c3aed",
}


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


def render_catalog_svg(bugs_data: dict, out_path: Path) -> None:
    """Render the catalog count bar chart (SVG) from bug_reports/bugs.json.

    The published discovery-latency axis is intentionally not rendered: this
    repository does not measure discovery latency, so the figure shows only how
    many Table-1 bugs each library accounts for.
    """
    counts: dict[str, int] = {}
    for b in bugs_data["bugs"]:
        counts[b["library"]] = counts.get(b["library"], 0) + 1
    order = ["OpenFHE", "HElib", "SEAL", "TFHE"]
    libs = [l for l in order if l in counts] + sorted(l for l in counts if l not in order)
    vals = [counts[l] for l in libs]

    w, h = 680, 360
    ml, mr, mt, mb = 60, 30, 35, 60
    pw, ph = w - ml - mr, h - mt - mb
    vmax = max(vals) if vals else 1

    def sy(cnt: float) -> float:
        return mt + ph - (cnt / (vmax + 2)) * ph

    n = len(libs)
    band = pw / n if n else pw
    bar_w = band * 0.6

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{w/2}" y="22" text-anchor="middle" font-family="sans-serif" font-size="14" font-weight="bold" fill="#1f2937">Eidolon Bugs by Library (Table 1, 20 total)</text>',
        f'<line x1="{ml}" y1="{mt+ph}" x2="{ml+pw}" y2="{mt+ph}" stroke="#374151" stroke-width="1.5"/>',
        f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#374151" stroke-width="1.5"/>',
    ]
    for yv in range(0, vmax + 1, 5):
        y = sy(yv)
        lines.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{ml+pw}" y2="{y:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>')
        lines.append(f'<text x="{ml-10}" y="{y+4:.1f}" text-anchor="end" font-family="sans-serif" font-size="11" fill="#4b5563">{yv}</text>')
    for i, (lib, v) in enumerate(zip(libs, vals)):
        cx = ml + band * i + band / 2
        x = cx - bar_w / 2
        y = sy(v)
        lines.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{(mt+ph-y):.1f}" fill="#dc2626"/>')
        lines.append(f'<text x="{cx:.1f}" y="{y-6:.1f}" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#1f2937">{v}</text>')
        lines.append(f'<text x="{cx:.1f}" y="{mt+ph+18}" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#374151">{lib}</text>')
    lines.append(f'<text x="18" y="{mt+ph/2}" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#374151" transform="rotate(-90, 18, {mt+ph/2})">Detected Bugs</text>')
    lines.append("</svg>")
    out_path.write_text("\n".join(lines))


def render_fig9_svg(rq3_data: dict, out_path: Path) -> None:
    """Render 3x3 5-tool coverage trend grid SVG from saved repetition 1 CSVs."""
    entries = rq3_data.get("per_target", [])
    if not entries:
        return

    tools = rq3_data.get("tools", ["Eidolon"])
    order = [
        ("OpenFHE", "BFV"), ("OpenFHE", "BGV"), ("OpenFHE", "CKKS"),
        ("OpenFHE", "TFHE"), ("SEAL", "BFV"), ("SEAL", "BGV"),
        ("SEAL", "CKKS"), ("HElib", "BGV"), ("HElib", "CKKS"),
    ]
    # Keep rep==1 for plotting each (library, mode, tool)
    by_pair = {}
    for e in entries:
        if e.get("rep", 1) != 1:
            continue
        by_pair.setdefault((e["library"], e["mode"]), {})[e.get("tool", "Eidolon")] = e

    cols, rows = 3, 3
    cw, ch = 270, 195
    w, h = cols * cw + 20, rows * ch + 68
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{w/2}" y="22" text-anchor="middle" font-family="sans-serif" font-size="14" font-weight="bold" fill="#1f2937">Local feature counts, repetition 1 (LibFuzzer ft:, {rq3_data.get("seconds_per_target")}s/target)</text>',
    ]
    # Legend row
    lx = 120
    for t in tools:
        col = TOOL_COLORS.get(t, "#111827")
        lines.append(f'<line x1="{lx}" y1="42" x2="{lx+18}" y2="42" stroke="{col}" stroke-width="2.5"/>')
        lines.append(f'<text x="{lx+24}" y="46" font-family="sans-serif" font-size="11" fill="#111827">{t}</text>')
        lx += 115

    for idx, (lib, mode) in enumerate(order):
        r, c = divmod(idx, cols)
        ox, oy = 10 + c * cw, 58 + r * ch
        ml, mr, mt, mb = 50, 14, 24, 28
        pw, ph = cw - ml - mr, ch - mt - mb

        tool_series = {}
        max_x = float(rq3_data.get("seconds_per_target", 6))
        max_y = 100.0
        for t in tools:
            info = by_pair.get((lib, mode), {}).get(t)
            if not info:
                continue
            csv_p = ROOT / info["timeline_csv"]
            pts = []
            if csv_p.is_file():
                with csv_p.open() as f:
                    for row in csv.DictReader(f):
                        x_v, y_v = float(row["elapsed_sec"]), float(row["ft"])
                        pts.append((x_v, y_v))
                        max_x = max(max_x, x_v)
                        max_y = max(max_y, y_v)
            if pts:
                tool_series[t] = pts
        max_y *= 1.12

        lines.append(f'<g transform="translate({ox},{oy})">')
        lines.append(f'<rect x="2" y="2" width="{cw-4}" height="{ch-4}" fill="#fafafa" stroke="#e5e7eb"/>')
        lines.append(f'<text x="{cw/2}" y="17" text-anchor="middle" font-family="sans-serif" font-size="11" font-weight="bold" fill="#111827">({chr(97+idx)}) {lib} {mode}</text>')
        lines.append(f'<line x1="{ml}" y1="{mt+ph}" x2="{ml+pw}" y2="{mt+ph}" stroke="#6b7280"/>')
        lines.append(f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt+ph}" stroke="#6b7280"/>')
        lines.append(f'<text x="{ml-5}" y="{mt+8}" text-anchor="end" font-family="sans-serif" font-size="9" fill="#4b5563">{int(max_y):,}</text>')
        lines.append(f'<text x="{ml-5}" y="{mt+ph}" text-anchor="end" font-family="sans-serif" font-size="9" fill="#4b5563">0</text>')
        lines.append(f'<text x="{ml+pw}" y="{mt+ph+14}" text-anchor="end" font-family="sans-serif" font-size="9" fill="#4b5563">{max_x:.1f}s</text>')
        for t in reversed(tools):
            pts = tool_series.get(t)
            if not pts:
                continue
            col = TOOL_COLORS.get(t, "#111827")
            sw = "2.4" if t == "Eidolon" else "1.6"
            poly = " ".join(
                f"{ml + (x / max_x) * pw:.1f},{mt + ph - (y / max_y) * ph:.1f}"
                for x, y in pts
            )
            lines.append(f'<polyline fill="none" stroke="{col}" stroke-width="{sw}" points="{poly}"/>')
        lines.append("</g>")
    lines.append("</svg>")
    out_path.write_text("\n".join(lines))


def write_paper_reference_report(paper: dict, bugs_data: dict, out_path: Path) -> None:
    """Render all published FSE 2026 reference tables (Tables 1-9) clearly labeled as archived paper data."""
    md = [
        "# Published FSE 2026 Paper Reference Tables",
        "",
        "> Published summaries from [FSE 2026](https://doi.org/10.1145/3808109). Table 1 uses the repository catalog. "
        "Tables 2–9 use the transcribed values. Trial records are absent. "
        "See data/paper/README.md for table-specific limits and offline checks.",
        "",
        "## Table 1: Discovered Bugs (20 Total, 12 CVEs, 15 Confirmed Including 13 Fixed)",
        "",
        "| # | Library | ID | Status | Description |",
        "| --- | --- | --- | --- | --- |",
    ]
    for b in bugs_data["bugs"]:
        md.append(
            f"| {b['bug_number']} | {b['library']} | `{b['id']}` | {b['status']} | "
            f"{b['description']} |"
        )
    md += [
        "",
        "## Table 2: Bugs Detected by Tool",
        "",
        "| Tool | Bug Count | Bug IDs |",
        "| --- | --- | --- |",
    ]
    for tool, info in paper["table2_bugs_by_tool"].items():
        ids = ", ".join(f"#{i}" for i in info["bug_ids"]) if info["bug_ids"] else "-"
        md.append(f"| {tool} | {info['count']} | {ids} |")
    md += [
        "",
        "## Table 3: Historical Bug Reproduction Rates (Detected / Total)",
        "",
        "| Tool | OpenFHE | SEAL | HElib | TFHE | Total |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for tool, row in paper["table3_historical_bugs"].items():
        md.append(
            f"| {tool} | {row['OpenFHE']} | {row['SEAL']} | {row['HElib']} | {row['TFHE']} | **{row['Total']}** |"
        )
    md += [
        "",
        "## Table 4: Valid Input Generation Across Mutation Strategies (SIC = 10,000)",
        "",
        "| Library | SIC | VIC-Random | VIC-Coverage | VIC-NoiseAware | Improvement |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for lib, row in paper["table4_valid_input_strategies"].items():
        md.append(
            f"| {lib} | {row['SIC']:,} | {row['VIC_Random']:,} | {row['VIC_Coverage']:,} | "
            f"**{row['VIC_NoiseAware']:,}** | {row['Improvement']} |"
        )
    md += [
        "",
        "## Table 5: Valid Input Ratio Across Fuzzers (24h)",
        "",
        "| Library | Eidolon | CLFuzz | Cryptofuzz | CDF | Peach |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for lib, row in paper["table5_valid_input_ratio_24h"].items():
        cells = [f"{row[t]['ratio_pct']}% ({row[t]['valid']:,}/{row[t]['total']:,})"
                 for t in ("Eidolon", "CLFuzz", "Cryptofuzz", "CDF", "Peach")]
        md.append(f"| {lib} | " + " | ".join(cells) + " |")
    md += [
        "",
        "## Table 6: 24-Hour Code Coverage (`ft:`)",
        "",
        "| Library | Tool | Coverage (`ft:`) | Improvement | $p$-value | $A_{12}$ |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for lib, row in paper["table6_coverage_24h"].items():
        for tool in ("Eidolon", "CLFuzz", "Cryptofuzz", "CDF", "Peach"):
            info = row[tool]
            if tool == "Eidolon":
                md.append(f"| {lib} | **{tool}** | **{info['ft']:,}** | - | - | - |")
            else:
                display_a12 = "1.00" if info["a12"] == 1 else f"{info['a12']:.4f}"
                md.append(
                    f"| {lib} | {tool} | {info['ft']:,} | {info['improvement_pct']}% | "
                    f"{info['p_value']:.2e} | {display_a12} |"
                )
    md += [
        "",
        "## Table 7: Impact of $\\tau_{\\text{low}}$ Threshold on Valid Input Generation (SEAL BFV, 12h)",
        "",
        "| $\\tau_{\\text{low}}$ Threshold | Valid Inputs Generated |",
        "| --- | ---: |",
    ]
    for thresh, cnt in paper["table7_tau_low_seal_bfv_12h"].items():
        label = f"{thresh} (Default)" if thresh == "10%" else thresh
        md.append(f"| {label} | {cnt:,} |")
    md += [
        "",
        "## Table 8: Ablation Study of Mutation Strategies (OpenFHE BFV, 24h)",
        "",
        "| Strategy | Valid Inputs | Coverage (`ft:`) |",
        "| --- | ---: | ---: |",
    ]
    for strat, row in paper["table8_mutator_ablation_openfhe_bfv_24h"].items():
        bold = "**" if strat == "Eidolon" else ""
        md.append(f"| {bold}{strat}{bold} | {bold}{row['valid_inputs']:,}{bold} | {bold}{row['coverage']:,}{bold} |")
    md += [
        "",
        "## Table 9: Impact of Seed Corpus on Coverage and Efficiency\n\nThe 1 h and 24 h columns are checkpoints. The later milestones have an unverified observation window.",
        "",
        "| Variant | Cov. (1h) | Cov. (24h) | Valid (1h) | Valid (24h) | First Bug | All Bugs | Convergence |",
        "| --- | ---: | ---: | ---: | ---: | --- | --- | --- |",
    ]
    for var, row in paper["table9_seed_corpus_ablation"].items():
        bold = "**" if var == "Eidolon" else ""
        md.append(
            f"| {bold}{var}{bold} | {row['cov_1h_pct']}% | {row['cov_24h_pct']}% | "
            f"{row['valid_1h']:,} | {row['valid_24h']:,} | {row['first_bug']} | {row['all_bugs']} | {row['convergence']} |"
        )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(md) + "\n")
    print(f"Wrote published paper reference tables to {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze Eidolon & baseline experiment results")
    parser.add_argument("--runs-dir", type=Path, default=ROOT / "results" / "runs")
    parser.add_argument("--report", type=Path, default=ROOT / "results" / "runs" / "reproduction_report.md")
    parser.add_argument("--paper-reference", action="store_true",
                        help="Also export standalone published FSE 2026 reference tables (clearly labeled)")
    args = parser.parse_args()

    paper = json.loads(PAPER_REF.read_text())
    bugs_data = json.loads(BUGS_JSON.read_text())
    if args.paper_reference:
        write_paper_reference_report(paper, bugs_data, args.runs_dir / "paper_reference_tables.md")

    rq1_p = args.runs_dir / "rq1_bugs.json"
    rq2_p = args.runs_dir / "rq2_valid_inputs.json"
    rq3_p = args.runs_dir / "rq3_coverage.json"
    abl_p = args.runs_dir / "ablations.json"

    rq1 = json.loads(rq1_p.read_text()) if rq1_p.is_file() else None
    rq2 = json.loads(rq2_p.read_text()) if rq2_p.is_file() else None
    rq3 = json.loads(rq3_p.read_text()) if rq3_p.is_file() else None
    abl = json.loads(abl_p.read_text()) if abl_p.is_file() else None

    args.runs_dir.mkdir(parents=True, exist_ok=True)
    catalog_path = args.runs_dir / "table1_by_library.svg"
    render_catalog_svg(bugs_data, catalog_path)
    fig9_path = args.runs_dir / "fig9_coverage_trends.svg"
    has_plot = bool(rq3 and any(e.get("rep", 1) == 1 and (ROOT / e["timeline_csv"]).is_file()
                                for e in rq3.get("per_target", [])))
    if has_plot:
        render_fig9_svg(rq3, fig9_path)

    md = [
        "# Eidolon local results and published references",
        "",
        "Local sections use saved result files and may come from different runs. "
        "Paper columns quote published summaries. Original trial records are unavailable here. "
        "See data/paper/README.md for sources and measurement limits.",
        "",
        "N/A indicates unavailable or undefined values. Short runs are exploratory. "
        "Counts of features, lines of code and percentages have different units.",
        "",
    ]
    if not any((rq1, rq2, rq3, abl)):
        md += ["**No local measurements were supplied.** The catalog plot uses published counts.", ""]

    if rq1:
        cat = rq1["catalog_verification"]
        live = rq1["live_tfhe_ubsan_check"]
        md += [
            "## RQ1: Table 1 catalog and separate short check",
            "",
            f"- Table 1 counts and report-file presence match: **{cat['matches_paper_table1']}** "
            f"({cat['total_bugs']} bugs, {cat['cve_count']} CVEs, {cat['confirmed_count']} confirmed, {cat['fixed_count']} fixed).",
            (f"- Local smoke check: **{live['live_detected_count']}/3**"
             if live.get("ran") and "live_detected_count" in live else "- Local smoke check: no recorded outcome."),
            "",
        ]
        for k, v in live.get("observed_live_ubsan_bugs", {}).items():
            md.append(f"  - `{k}`: {'DETECTED' if v else 'not triggered in short window'}")
        md.append("")

    if rq2:
        md += [
            f"## RQ2: Valid Input Generation Across Mutation Strategies (Table 4 — Local: SIC_LIMIT={rq2['sic_limit']}, cap={rq2['max_seconds']}s)",
            "",
            "| Library | Local VIC-Random | Local VIC-Coverage | Local VIC-NoiseAware | Paper Ref (SIC=10,000: Rand / Cov / NoiseAware) |",
            "| --- | --- | --- | --- | --- |",
        ]
        for lib, strat in rq2["results"].items():
            def fmt(s: dict) -> str:
                if not s or not s.get("sic") or "vic" not in s or "valid_ratio_pct" not in s:
                    return "N/A"
                return f"{s.get('vic',0)}/{s.get('sic',0)} ({s.get('valid_ratio_pct',0):.1f}%)"
            pref = paper["table4_valid_input_strategies"][lib]
            md.append(
                f"| {lib} | {fmt(strat.get('random'))} | {fmt(strat.get('coverage'))} | **{fmt(strat.get('noise_aware'))}** | "
                f"{pref['VIC_Random']} / {pref['VIC_Coverage']} / {pref['VIC_NoiseAware']} |"
            )
        md.append("")

    if rq3:
        tools = rq3.get("tools", ["Eidolon"])
        reps = rq3.get("reps", 1)
        valid_map = rq3.get("per_library_valid_inputs", {})
        if valid_map:
            md += [
                f"## RQ2 (Table 5): Local VIC/SIC ({rq3['seconds_per_target']}s/target × {reps} rep)",
                "",
                "| Library | " + " | ".join(tools) + " |",
                "| --- | " + " | ".join(["---"] * len(tools)) + " |",
            ]
            for lib in ("OpenFHE", "SEAL", "HElib"):
                cells = []
                for t in tools:
                    vinfo = valid_map.get(t, {}).get(lib, {})
                    if vinfo.get("sic") and "vic" in vinfo and "ratio_pct" in vinfo:
                        cells.append(f"{vinfo['ratio_pct']:.1f}% ({vinfo['vic']}/{vinfo['sic']})")
                    else:
                        cells.append("N/A")
                md.append(f"| {lib} | " + " | ".join(cells) + " |")
            md.append("")

        ft_map = rq3.get("per_library_total_ft", {})
        rep_ft_map = rq3.get("per_library_rep_ft", {})
        md += [
            f"## RQ3 (Table 6 & Fig. 9): Local feature counts (`ft:`, {rq3['seconds_per_target']}s/target × {reps} rep)",
            "",
            "| Library | Tool | Local Mean `ft:` | Local Improvement vs Tool | Local Stats ($p$ / $A_{12}$) | Paper 24h Ref `ft:` |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for lib in ("OpenFHE", "HElib", "SEAL"):
            eid_ft = ft_map.get("Eidolon", {}).get(lib)
            eid_samples = rep_ft_map.get("Eidolon", {}).get(lib, [])
            for t in tools:
                t_ft = ft_map.get(t, {}).get(lib)
                ref_ft = paper["table6_coverage_24h"][lib][t]["ft"]
                if t_ft is None or eid_ft is None:
                    imp_s = stat_s = "N/A"
                elif t == "Eidolon":
                    imp_s = "-"
                    stat_s = "-"
                else:
                    imp_s = f"{(eid_ft - t_ft) / t_ft * 100.0:+.1f}%" if t_ft > 0 else "N/A"
                    t_samples = rep_ft_map.get(t, {}).get(lib, [])
                    if len(eid_samples) >= 2 and len(t_samples) >= 2:
                        _, pv = mann_whitney_u_pvalue(eid_samples, t_samples)
                        a12 = vargha_delaney_a12(eid_samples, t_samples)
                        stat_s = f"p={pv:.3g}, A12={a12:.3f}"
                    else:
                        stat_s = "need reps>=2"
                shown = f"{t_ft:,}" if t_ft is not None else "N/A"
                md.append(f"| {lib} | **{t}** | {shown} | {imp_s} | {stat_s} | {ref_ft:,} |")
        md.append("")

        md += [
            "### Per-Scheme Local `ft:` Breakdown (Rep 1)",
            "",
            "| Library | Scheme | " + " | ".join(tools) + " |",
            "| --- | --- | " + " | ".join(["---"] * len(tools)) + " |",
        ]
        by_pair = {}
        for e in rq3.get("per_target", []):
            if e.get("rep", 1) == 1:
                by_pair.setdefault((e["library"], e["mode"]), {})[e.get("tool", "Eidolon")] = e["final_ft"]
        for lib, mode in [
            ("OpenFHE", "BFV"), ("OpenFHE", "BGV"), ("OpenFHE", "CKKS"), ("OpenFHE", "TFHE"),
            ("SEAL", "BFV"), ("SEAL", "BGV"), ("SEAL", "CKKS"),
            ("HElib", "BGV"), ("HElib", "CKKS"),
        ]:
            pair = by_pair.get((lib, mode), {})
            cells = [f"{pair[t]:,}" if pair.get(t) is not None else "N/A" for t in tools]
            md.append(f"| {lib} | {mode} | " + " | ".join(cells) + " |")
        md.append("")

    if abl:
        md += [
            f"## Section 7: Ablation Studies (Local Run: {abl['seconds_per_trial']}s/trial)",
            "",
            "### Table 7: `tau_low` Sensitivity (SEAL BFV)",
            "",
            "| `tau_low` | Local Valid Inputs (VIC/SIC) | Paper 12h Reference |",
            "| --- | --- | --- |",
        ]
        for k in ("3%", "5%", "10%"):
            v = abl["table7_tau_low_seal_bfv"][k]
            md.append(f"| {k} | {v['vic']}/{v['sic']} ({v['valid_ratio_pct']:.1f}%) | {paper['table7_tau_low_seal_bfv_12h'][k]} |")
        md += [
            "",
            "### Table 8: Mutator Ablation (OpenFHE BFV)\n\nThe historical Default label and measurement scope need clarification. See data/paper/README.md.",
            "",
            "| Strategy | Local Valid Inputs (VIC/SIC) | Local `ft:` | Paper 24h Reference (Valid / `ft:`) |",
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
            "| Variant | Local Valid Inputs (VIC/SIC) | Local `ft:` | Paper 24h reference (valid count / percentage, different unit from local `ft:`) |",
            "| --- | --- | --- | --- |",
        ]
        for k in ("Eidolon-NoSeed", "Eidolon"):
            v = abl["table9_seed_corpus_ablation"][k]
            ref = paper["table9_seed_corpus_ablation"][k]
            md.append(f"| {k} | {v['vic']}/{v['sic']} ({v['valid_ratio_pct']:.1f}%) | {v['final_ft']:,} | {ref['valid_24h']:,} / {ref['cov_24h_pct']}% |")
        md.append("")

    md += [
        "## Generated Artifacts",
        f"- Table 1 catalog by library: `{catalog_path.name}`",
    ]
    if has_plot:
        md.append(f"- Local feature trends (repetition 1): `{fig9_path.name}`")

    args.report.write_text("\n".join(md) + "\n")
    print(f"Wrote reproduction report to {args.report}")


if __name__ == "__main__":
    main()
