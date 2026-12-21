# Published data

[Tables 2–9 (JSON)](paper_baseline_tables.json) · [Figure 9 (CSV)](figure9_endpoints.csv) · [Published paper](https://doi.org/10.1145/3808109) · [Correction process](../../.github/CONTRIBUTING.md)

The reviewed [repository snapshot](https://github.com/Wowblk/Eidolon/tree/a4fc22fa86e5678ecc9b2910a88b4a379d4fc65b) includes a catalog and transcribed publication tables. **The original trial records and the exact submission revision have not been identified in this snapshot.** The dates below describe access and Git history, not experiment dates.

On 2026-12-21 the [directory endpoint](https://anonymous.4open.science/api/repo/Jsd2wwewq0sdaSvsFds35nxsjai/files/) for the [anonymous repository cited in Section 10](https://anonymous.4open.science/r/Jsd2wwewq0sdaSvsFds35nxsjai/) returned HTTP 410 with `repository_expired`. That response cannot establish what reviewers could access at submission or what the authors retain elsewhere.

## Evidence by paper item

| Item | Published scope | Evidence in this repository | Missing for historical verification |
| --- | --- | --- | --- |
| Table 1, p. 13 | Four libraries | [Catalog](../../bug_reports/bugs.json) and historical labels. The 15 confirmed include 13 fixed. | Per-trial outcomes and dated status evidence |
| Tables 2–3, pp. 14–15 | New and historical findings | Published totals in [reference JSON](paper_baseline_tables.json) | Individual trials behind the totals |
| Figure 8, p. 15 | Cumulative discoveries over 24 h | The catalog chart groups counts by library | Time-stamped discoveries for each trial |
| Table 4, p. 16 | Stop at 10,000 supported inputs | Published counts | Individual stopping records |
| Table 5, p. 17 | 24 h | Displayed percentages and counts | Numerators, denominators and aggregation order per run |
| Figure 9 and Table 6, pp. 17–18 | 24 h, 30 repetitions reported | [Figure endpoints](figure9_endpoints.csv) read from the PDF and Table 6 summaries | Minute series, replicate endpoints, grouping and original statistics code |
| Table 7, p. 19 | 12 h | Published counts | Run identifiers and durations |
| Table 8, p. 19 | 24 h, OpenFHE BFV | Published summary | Definition of Default and scope of the feature totals |
| Table 9, p. 19 | 1 h and 24 h checkpoints | Published percentages, counts and approximate milestones | Coverage denominator, observation window and milestone definitions |

## Checking the transcription

From the repository root, run `python3 scripts/check_publication.py` to compare the archived values with the reviewed snapshot. A successful check means the transcription and its known differences are unchanged. It does not validate the original experiments. The Figure 9 endpoints were read from the final vector coordinates using the labeled grid spacing of each panel and rounded to the nearest feature.

## Interpreting generated files

- `paper_reference_tables.md` renders the catalog and published summaries. Generating it requires no trial evidence.
- `reproduction_report.md` reads saved files. Different sections may have different dates, budgets or sample sizes. Check each section separately. The long preset gives the Section 7 local summaries a single 12 h budget. That falls short of Table 8's 24 h and Table 9's later checkpoints.
- `table1_by_library.svg` is a catalog chart. Older checkouts may leave a file named `fig8_bug_timeline.svg` with a misleading name. The renderer does not remove old files.
- `fig9_coverage_trends.svg` displays the first local repetition. It cannot establish an average over 30 repetitions. Feature counts and percentages have different units.
- [Git exclusions](../../.gitignore) cover local run directories and logs. A file found in one checkout may be absent from a fresh clone. For independent work record the full revision, date, input provenance, units, trial identifiers and aggregation choices alongside the results.

Keep new measurements separate from recovered historical files. Cite the paper by DOI and the software by its own revision. See [history](../../CHANGELOG.md).
