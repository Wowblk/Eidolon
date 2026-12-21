"""Offline editorial checks for the fixed publication snapshot. See data/paper/README.md."""

import csv
import hashlib
import json
import math
import sys
from pathlib import Path

PAPER_DIR = Path(__file__).resolve().parents[1] / "data" / "paper"
TABLE_DIGEST = "87e2f943cbe7f5170afa47fd24b055425e6dc762068bf071cb612042b337edaf"
FIGURE_DIGEST = "a3edc27115b45b2f12491e2f8c019a080c14be9247017519fd633c4df9086b87"


def check():
    paper = json.loads((PAPER_DIR / "paper_baseline_tables.json").read_text(encoding="utf-8"))
    meta = paper.pop("metadata")
    figure = (PAPER_DIR / "figure9_endpoints.csv").read_text(encoding="utf-8")
    problems = []
    if (meta.get("original_trials_included") is not False
            or meta.get("evidence_type") != "published_summary"
            or meta.get("paper_doi") != "10.1145/3808109"
            or set(meta.get("scope_by_table", {})) != set("23456789")):
        problems.append("Check the provenance and table scopes.")
    if hashlib.sha256(json.dumps(paper, sort_keys=True).encode()).hexdigest() != TABLE_DIGEST:
        problems.append("Published table entries changed since the review.")
    if hashlib.sha256(figure.encode()).hexdigest() != FIGURE_DIGEST:
        problems.append("Figure 9 transcription changed since the review.")

    ratios = []
    for lib, row in paper["table4_valid_input_strategies"].items():
        for field, printed in zip(("VIC_Random", "VIC_Coverage"), row["Improvement"].split(" / ")):
            computed = format(row["VIC_NoiseAware"] / row[field], ".2f") + "x"
            if computed != printed:
                ratios.append((lib, field, printed, computed))
    print("Table 4 | printed vs ratio of displayed counts:", ratios)
    if ratios != [("OpenFHE", "VIC_Random", "2.87x", "2.88x")]:
        problems.append("Table 4 differences changed.")

    counts = [v for row in paper["table5_valid_input_ratio_24h"].values() for v in row.values()]
    forward = sum(round(100 * v["valid"] / v["total"], 1) == v["ratio_pct"] for v in counts)
    reverse = sum(round(v["ratio_pct"] * v["total"] / 100) == v["valid"] for v in counts)
    print(f"Table 5 | matching displayed percentages {forward}/15, reverse rounding {reverse}/15")
    if (len(counts), forward, reverse) != (15, 15, 15):
        problems.append("Table 5 rounding pattern changed.")

    panels = list(csv.DictReader(figure.splitlines()))
    differences, off_grid = [], []
    matches = 0
    possible = {format(k / 1800, ".4f") for k in range(1801)}
    for lib, row in paper["table6_coverage_24h"].items():
        for label, v in row.items():
            endpoint = sum(int(p[label]) for p in panels if p["library"] == lib)
            if endpoint != v["ft"]:
                differences.append((lib, label, v["ft"], endpoint))
            # Entries printed as 1.00 have only two decimal places.
            if label == "Eidolon" or v["a12"] == 1:
                continue
            a = v["a12"]
            if format(a, ".4f") not in possible:
                off_grid.append((lib, label, a))
            p = math.erfc(abs(900 * a - 450) / math.sqrt(900 * 61 / 6))
            matches += format(p, ".2e") == format(v["p_value"], ".2e")
    print("Table 6 | outside the 30 by 30 rounding grid:", off_grid)
    print(f"Table 6 | approximate p from printed A below 1 matches {matches}/9")
    print("Table 6 vs Figure 9 | table value vs figure sum:", differences)
    if off_grid != [("SEAL", "Peach", 0.9923)] or matches != 9:
        problems.append("Table 6 statistical review changed.")
    if differences != [("SEAL", "Peach", 51872, 50641)]:
        problems.append("Figure 9 comparison changed.")
    t8 = paper["table8_mutator_ablation_openfhe_bfv_24h"]["Eidolon"]["coverage"]
    panel_a = next(int(r["Eidolon"]) for r in panels if r["panel"] == "a")
    print(f"Table 8 vs Figure 9(a) | {t8} vs {panel_a}. Common scope unverified.")
    if problems:
        raise ValueError(" ".join(problems))
    print("Review matches the published snapshot. Known discrepancies remain open.")


if __name__ == "__main__":
    try:
        check()
    except (OSError, ValueError, TypeError, KeyError, StopIteration, ArithmeticError, csv.Error) as exc:
        sys.exit(f"Publication check failed: {type(exc).__name__} {exc}")
