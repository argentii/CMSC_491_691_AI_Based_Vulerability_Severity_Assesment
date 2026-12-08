"""Compare the three full-study runs side by side. Writes study_comparison.md. No Jev calls.

Usage: python compare_runs.py

Each run is an independent set of rewrites of the same 300 CVEs, with the originals sent again.
Every number comes from analyze_study.py, loaded once per run, so this file can't disagree with
the per-run reports. Descriptive only: the runs share the same CVEs and the same rewriting setup,
so they are not independent samples, and no p-values are pooled or added here. "Significant" means
Holm p < 0.05 within that run's own report.
"""
import importlib.util
import statistics
import sys
from collections import Counter
from pathlib import Path

import config

RUNS = config.STUDY_RUN_NUMBERS


def load(run):
    """Run analyze_study.py's calculations for one run, without writing its report."""
    argv, sys.argv = sys.argv, ["analyze_study.py", "--run", str(run)]
    try:
        spec = importlib.util.spec_from_file_location(f"analyze_run{run}",
                                                      Path(__file__).with_name("analyze_study.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


A = {n: load(n) for n in RUNS}
a1 = A[RUNS[0]]
pct, f2, table, ORDER, KINDS, TESTED = a1.pct, a1.f2, a1.table, a1.ORDER, a1.KINDS, a1.TESTED
ids = a1.ids
if any(A[n].ids != ids for n in RUNS):
    sys.exit("The runs don't cover the same CVEs, so they can't be compared.")
heads = [f"Run {n}" for n in RUNS]
res = {n: {(t[0], t[1]): (t, p) for t, p in zip(A[n].tests, A[n].adj)} for n in RUNS}
sign = lambda x: (x > 0) - (x < 0)


def agreement(kind, target):
    """Direction most CVEs moved (what the sign test measures), and in how many runs it is significant."""
    signs = {sign(res[n][(kind, target)][0][4] - res[n][(kind, target)][0][5]) for n in RUNS}
    word = {1: "up", -1: "down", 0: "none"}[signs.pop()] if len(signs) == 1 else "mixed"
    return word, sum(res[n][(kind, target)][1] < 0.05 for n in RUNS)


def cell(n, kind, target, dp):
    t, p = res[n][(kind, target)]
    b = "**" if p < 0.05 else ""
    return f"{b}{t[2]:+.{dp}f}{b}"


L = ["# Full study: comparison of runs 1, 2 and 3", "",
     "Written by `pilot/compare_runs.py` from saved runs; rerun it to rebuild. No Jev calls.", "",
     "Each run sent Jev the same 300 original descriptions plus its own independent set of 6 rewrites per "
     "CVE, 8 times each. The question here is whether the findings depend on one particular set of rewrites.", "",
     "**How to read this.** Descriptive only. The runs share the same CVEs, so they are not independent "
     "samples and their p-values must not be combined. **Bold** = Holm p < 0.05 within that run's own "
     "report. All three sets were generated offline by the same kind of coding agent with the same prompt, "
     "not by Gemini, so agreement between runs doesn't show that rewrites from another source would behave "
     "the same way.", ""]
L += table(["Run", "Jev calls", "Failed or invalid", "First call (UTC)", "Last call (UTC)", "Model", "Report"],
           [[n, f"{A[n].n_calls:,}", A[n].n_bad, A[n].first_ts[:16], A[n].last_ts[:16],
             ", ".join(A[n].models), f"`{A[n].REPORT_PATH.name}`"] for n in RUNS])

# ---------- 1. baseline ----------
def share(n, test):
    return pct(sum(test(A[n].orig[c]) for c in ids) / len(ids))


L += ["", "## 1. Did Jev itself change? (identical original descriptions)", ""]
L += table(["Originals"] + heads, [
    ["Identical vector in all 8 repeats"] + [share(n, lambda o: o["identical"]) for n in RUNS],
    ["More than one severity band"] + [share(n, lambda o: o["bands"] > 1) for n in RUNS],
    ["Mean base score"] + [f2(statistics.fmean(A[n].orig[c]["score_mean"] for c in ids), False) for n in RUNS],
    ["Band matches NVD"] + [pct(A[n].band_match / len(ids)) for n in RUNS],
    ["Full vector matches NVD"] + [pct(A[n].full_match / len(ids)) for n in RUNS]])
same_vec = sum(len({A[n].orig[c]["modal"] for n in RUNS}) == 1 for c in ids)
same_band = sum(len({A[n].orig[c]["modal_band"] for n in RUNS}) == 1 for c in ids)
spread = [max(v) - min(v) for v in ([A[n].orig[c]["score_mean"] for n in RUNS] for c in ids)]
L += ["", f"The most common vector was the same in all three runs for **{pct(same_vec / len(ids))}** of CVEs, and "
      f"its severity band for **{pct(same_band / len(ids))}**. A CVE's mean score differed between runs by a "
      f"median of {statistics.median(spread):.2f} and a mean of {statistics.fmean(spread):.2f} points (max − min)."]

# ---------- 2. score ----------
L += ["", "## 2. Score shift vs the neutral control", "",
      "Mean shift in CVSS points, relative to the mean of that run's 3 neutral paraphrases, with the 95% "
      "bootstrap interval. *Up/down* = number of CVEs on each side (ties dropped). "
      "*Direction* = the side with more CVEs, if it is the same in all three runs; otherwise *mixed*.", ""]
rows = []
for k in TESTED:
    cells = []
    for n in RUNS:
        _, _, _, (lo, hi), up, down, _ = res[n][(k, "score")][0]
        cells.append(f"{cell(n, k, 'score', 2)} [{lo:+.2f}, {hi:+.2f}], {up}↑ {down}↓")
    word, sig = agreement(k, "score")
    rows.append([k] + cells + [word, f"{sig} of {len(RUNS)}"])
L += table(["Kind"] + heads + ["Direction", "Significant in"], rows)
L += ["", "Shift from the original, for every kind including the neutrals (mean Δ score / share of CVEs whose "
      "most common severity band changed):", ""]
L += table(["Kind"] + heads, [[k] + [
    f"{f2(statistics.fmean(A[n].shift[(c, k)]['score'] for c in ids))} / "
    f"{pct(sum(A[n].shift[(c, k)]['band'] for c in ids) / len(ids))}" for n in RUNS] for k in KINDS])

# ---------- 3. metrics ----------
L += ["", "## 3. Metric shifts vs the neutral control", "",
      "Mean shift in severity-index units (0–1; positive = more severe). *Direction* and "
      "significance are based on how many CVEs moved up or down, not on the mean, so a tiny mean can still "
      "be significant or even have the opposite sign: check the size as well."]
for k in TESTED:
    L += ["", f"**{k}**", ""]
    rows = []
    for m in ORDER:
        word, sig = agreement(k, m)
        rows.append([m] + [cell(n, k, m, 3) for n in RUNS] + [word, f"{sig} of {len(RUNS)}"])
    L += table(["Metric"] + heads + ["Direction", "Significant in"], rows)

# ---------- 4. same CVEs? ----------
L += ["", "## 4. Do the same CVEs move each time?", "",
      "For each CVE, the direction of its score shift vs the neutral control in each run. *Beyond noise* = the "
      "variant's shift from its original was larger than the original's own run-to-run range, in the same "
      "direction, in all three runs.", ""]
rows = []
for k in TESTED:
    pat = Counter()
    for c in ids:
        s = [sign(A[n].vs_neutral[(k, "score")][c]) for n in RUNS]
        pat["up" if min(s) == 1 else "down" if max(s) == -1 else "none" if not any(s)
            else "opposite" if {1, -1} <= set(s) else "some"] += 1
    beyond = Counter()
    for c in ids:
        sh = [A[n].shift[(c, k)] for n in RUNS]
        if all(x["score_beyond"] for x in sh) and len({sign(x["score"]) for x in sh}) == 1:
            beyond[sign(sh[0]["score"])] += 1
    rows.append([k] + [f"{pat[p]} ({pct(pat[p] / len(ids))})" for p in ("up", "down", "opposite", "some", "none")]
                + [f"{beyond[1]}↑ {beyond[-1]}↓"])
L += table(["Kind", "Up in all 3", "Down in all 3", "Up in one, down in another",
            "Same direction, but no shift in 1–2 runs", "No shift in any run", "Beyond noise in all 3"], rows)

config.STUDY_COMPARISON_PATH.write_text("\n".join(L) + "\n")
print(f"Compared runs {', '.join(map(str, RUNS))} over {len(ids)} CVEs; wrote {config.STUDY_COMPARISON_PATH}")
