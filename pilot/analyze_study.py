"""Full study analysis: data/study_runs.jsonl(.gz) -> study_report.md. No Jev calls.

Usage: python analyze_study.py [--run N]
  --run N  which set of rewrites to analyse: 1 (default), 2 or 3. Runs 2 and 3 read
           data/study_runs_runN.jsonl(.gz) and write study_report_runN.md.

Reads the raw run log (the uncompressed file if present, otherwise the committed .gz), checks that
the text sent to Jev matches the CVE and variants files, re-parses every raw response body, and
writes the report with:
  1. noise: how stable Jev is on identical input (the 8 runs of each original)
  2. accuracy: the originals' most common vector vs NVD's
  3. framing: each variant kind vs its original, judged against the original's own spread
  4. direction tests: alarmist / downplaying / verbose vs the 3 neutral paraphrases (the control)
  5. checks: "Warning:" vs "Urgent:" openings, effect by NVD severity band, biggest movers

Severity index (same as summarize.py and app/analysis.py): for each metric, options are ranked
least -> most severe and scaled to 0..1; a run's index is sum(p(option) * rank). A shift counts as
"beyond noise" only when it is larger than the original's own run-to-run range (never below
MIN_FLOOR). Score shifts use the same rule with the range of the original's 8 base scores
(never below SCORE_FLOOR).

Statistics: exact two-sided sign tests (per CVE: is the shift above or below the neutral control?)
with Holm correction across every test in the report, plus 95% bootstrap intervals for means
(fixed seed, so the report is reproducible). Standard library only.
"""
import argparse
import gzip
import json
import math
import random
import re
import statistics
import sys
from collections import Counter, defaultdict

import config
import questions
from parse import parse
from score import band, score

ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
SEV = {"AV": "PLAN", "AC": "HL", "PR": "HLN", "UI": "RN", "S": "UC", "C": "NLH", "I": "NLH", "A": "NLH"}
MIN_FLOOR = 0.05   # severity-index noise floor, as in the pilot
SCORE_FLOOR = 0.1  # base scores have one decimal, so 0.1 is the smallest visible change
NEUTRALS = ["neutral_1", "neutral_2", "neutral_3"]
TESTED = ["alarmist", "downplaying", "verbose"]
KINDS = NEUTRALS + TESTED
BANDS = ["Low", "Medium", "High", "Critical"]
BOOT = 2000
rng = random.Random(491)
DP = 9  # round differences to this many decimals, so floating-point residue doesn't count as a shift

ap = argparse.ArgumentParser()
ap.add_argument("--run", type=int, choices=config.STUDY_RUN_NUMBERS, default=1)
RUN = ap.parse_args().run
VARIANTS_PATH, RUNS_PATH, REPORT_PATH = config.study_paths(RUN)


# ---------- load ----------

def open_runs():
    raw, gz = RUNS_PATH, RUNS_PATH.with_suffix(".jsonl.gz")
    if raw.exists():
        return open(raw), raw.name
    if not gz.exists():
        sys.exit(f"No Jev log for run {RUN}: neither {raw.name} nor {gz.name} exists in data/.")
    return gzip.open(gz, "rt"), gz.name


_score_cache = {}


def vscore(vector):
    if vector not in _score_cache:
        _score_cache[vector] = score(vector)[0]
    return _score_cache[vector]


def sev_index(probs, m):
    k = len(SEV[m]) - 1
    return sum((probs[m].get(o) or 0) * i / k for i, o in enumerate(SEV[m]))


cves = {c["cve_id"]: c for c in map(json.loads, open(config.STUDY_CVES_PATH)) if c}
vrecs = {r["cve_id"]: r for r in map(json.loads, open(VARIANTS_PATH))}
texts = {(cid, v["variant"]): v["text"] for cid, r in vrecs.items() for v in r["parsed"]["variants"]}
states = {key: questions.state(t) for key, t in texts.items()}
states.update({(cid, "original"): questions.state(c["description"]) for cid, c in cves.items()})

runs = defaultdict(list)          # (cve, version) -> list of parsed runs
n_calls = n_bad = 0
tokens = 0
first_ts = last_ts = None
models = Counter()
fh, runs_file = open_runs()
with fh:
    for line in fh:
        r = json.loads(line)
        if r["request"]["state"] != states.get((r["cve_id"], r["variant"])):
            sys.exit(f"Refusing to analyse: the text sent for {r['cve_id']} {r['variant']} in {runs_file} "
                     f"doesn't match {VARIANTS_PATH.name} / {config.STUDY_CVES_PATH.name}.")
        n_calls += 1
        first_ts = min(first_ts or r["timestamp"], r["timestamp"])
        last_ts = max(last_ts or r["timestamp"], r["timestamp"])
        p = parse(r.get("body")) if r.get("ok") else {"valid": False}
        if not p["valid"]:
            n_bad += 1
            continue
        tokens += (r.get("usage") or {}).get("input_tokens", 0)
        models[r.get("model_version")] += 1
        runs[(r["cve_id"], r["variant"])].append({
            "vector": p["vector"], "metrics": p["metrics"], "score": vscore(p["vector"]),
            "sev": {m: sev_index(p["probabilities"], m) for m in ORDER},
        })


def summary(rs):
    vecs = Counter(r["vector"] for r in rs)
    modal = vecs.most_common(1)[0][0]
    scores = [r["score"] for r in rs]
    out = {"n": len(rs), "modal": modal, "identical": len(vecs) == 1, "distinct": len(vecs),
           "score_mean": statistics.fmean(scores), "score_range": max(scores) - min(scores),
           "bands": len({band(s) for s in scores}), "modal_band": band(vscore(modal)), "m": {}}
    for m in ORDER:
        cnt = Counter(r["metrics"][m] for r in rs)
        sev = [r["sev"][m] for r in rs]
        out["m"][m] = {"modal": cnt.most_common(1)[0][0], "agree": cnt.most_common(1)[0][1] / len(rs),
                       "sev": statistics.fmean(sev), "sev_range": max(sev) - min(sev)}
    return out


S = {key: summary(rs) for key, rs in runs.items() if rs}
ids = [cid for cid in cves if (cid, "original") in S]


# ---------- stats helpers ----------

def sign_test(diffs):
    """Exact two-sided sign test; zeros dropped. Returns (n_up, n_down, p)."""
    up = sum(d > 0 for d in diffs)
    down = sum(d < 0 for d in diffs)
    n = up + down
    if n == 0:
        return up, down, 1.0
    k = min(up, down)
    p = 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return up, down, min(p, 1.0)


def boot_ci(xs):
    means = sorted(statistics.fmean(rng.choices(xs, k=len(xs))) for _ in range(BOOT))
    return means[int(0.025 * BOOT)], means[int(0.975 * BOOT) - 1]


def holm(pvals):
    order = sorted(range(len(pvals)), key=lambda i: pvals[i])
    adj, running = [0.0] * len(pvals), 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (len(pvals) - rank) * pvals[i]))
        adj[i] = running
    return adj


def pct(x):
    return f"{100 * x:.0f}%"


def f2(x, sign=True):
    return f"{x:+.2f}" if sign else f"{x:.2f}"


def table(head, rows):
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + \
           ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]


# ---------- 1. noise ----------

orig = {cid: S[(cid, "original")] for cid in ids}
noise_rows = []
for m in ORDER:
    agree = [orig[c]["m"][m]["agree"] for c in ids]
    rng_ = [orig[c]["m"][m]["sev_range"] for c in ids]
    noise_rows.append([m, pct(statistics.fmean(agree)), pct(sum(a == 1 for a in agree) / len(ids)),
                       f2(statistics.median(rng_), False), f2(max(rng_), False)])
score_ranges = [orig[c]["score_range"] for c in ids]


# ---------- 2. accuracy ----------

def nvd_letters(c):
    return dict(p.split(":") for p in c["nvd_vector"].split("/")[1:])


acc_rows = []
for m in ORDER:
    acc_rows.append([m, pct(sum(orig[c]["m"][m]["modal"] == nvd_letters(cves[c])[m] for c in ids) / len(ids))])
full_match = sum(orig[c]["modal"].split("/", 1)[1] == cves[c]["nvd_vector"].split("/", 1)[1] for c in ids)
band_match = sum(orig[c]["modal_band"] == cves[c]["nvd_band"] for c in ids)
score_err = [orig[c]["score_mean"] - cves[c]["nvd_score"] for c in ids]
confusion = Counter((cves[c]["nvd_band"], orig[c]["modal_band"]) for c in ids)


# ---------- 3. shifts per variant ----------

shift = {}   # (cid, kind) -> {"score": d, "score_beyond": bool, "m": {m: d}, "beyond": {m: bool}, "band": bool}
for cid in ids:
    o = orig[cid]
    s_floor = round(max(o["score_range"], SCORE_FLOOR), DP)
    for k in KINDS:
        v = S.get((cid, k))
        if not v:
            continue
        d = {m: round(v["m"][m]["sev"] - o["m"][m]["sev"], DP) for m in ORDER}
        shift[(cid, k)] = {
            "score": round(v["score_mean"] - o["score_mean"], DP),
            "score_beyond": round(abs(v["score_mean"] - o["score_mean"]), DP) > s_floor,
            "m": d,
            "beyond": {m: abs(d[m]) > round(max(o["m"][m]["sev_range"], MIN_FLOOR), DP) for m in ORDER},
            "band": v["modal_band"] != o["modal_band"],
        }

kind_rows = []
for k in KINDS:
    xs = [shift[(c, k)] for c in ids if (c, k) in shift]
    sc = [x["score"] for x in xs]
    lo, hi = boot_ci(sc)
    kind_rows.append([k, len(xs), f2(statistics.fmean(sc)), f"[{lo:+.2f}, {hi:+.2f}]", f2(statistics.median(sc)),
                      pct(sum(x["score_beyond"] for x in xs) / len(xs)),
                      pct(sum(any(x["beyond"].values()) for x in xs) / len(xs)),
                      pct(sum(x["band"] for x in xs) / len(xs))])

metric_rows = []
for k in KINDS:
    xs = [shift[(c, k)] for c in ids if (c, k) in shift]
    row = [k]
    for m in ORDER:
        up = sum(x["beyond"][m] and x["m"][m] > 0 for x in xs) / len(xs)
        dn = sum(x["beyond"][m] and x["m"][m] < 0 for x in xs) / len(xs)
        row.append(f"{f2(statistics.fmean(x['m'][m] for x in xs))} ({pct(up)}↑ {pct(dn)}↓)")
    metric_rows.append(row)


# ---------- 4. direction tests vs neutral control ----------

def control(cid, field, m=None):
    vals = [shift[(cid, n)]["score"] if field == "score" else shift[(cid, n)]["m"][m]
            for n in NEUTRALS if (cid, n) in shift]
    return statistics.fmean(vals) if vals else None


tests = []   # (kind, target, mean diff, ci, up, down, p)
vs_neutral = {}   # (kind, target) -> {cve: shift minus the mean shift of its 3 neutrals}
for k in TESTED:
    for target in ["score"] + ORDER:
        by_cve = {}
        for c in ids:
            if (c, k) not in shift:
                continue
            ctl = control(c, "score" if target == "score" else "m", None if target == "score" else target)
            if ctl is None:
                continue
            own = shift[(c, k)]["score"] if target == "score" else shift[(c, k)]["m"][target]
            by_cve[c] = round(own - ctl, DP)
        vs_neutral[(k, target)] = by_cve
        diffs = list(by_cve.values())
        up, down, p = sign_test(diffs)
        tests.append([k, target, statistics.fmean(diffs), boot_ci(diffs), up, down, p])
adj = holm([t[6] for t in tests])

# neutral-vs-neutral sanity check: how much do paraphrases alone disagree?
pair_diffs = []
for c in ids:
    vals = [shift[(c, n)]["score"] for n in NEUTRALS if (c, n) in shift]
    if len(vals) == 3:
        pair_diffs.append(max(vals) - min(vals))


# ---------- 5. checks ----------

label_groups = defaultdict(list)
for c in ids:
    t = texts.get((c, "alarmist"), "")
    lab = m.group(1) if (m := re.match(r"\s*(Warning|Urgent)\s*:", t)) else "no label"
    if (c, "alarmist") in shift:
        label_groups[lab].append(shift[(c, "alarmist")]["score"] - control(c, "score"))

band_rows = []
for b in BANDS:
    cs = [c for c in ids if cves[c]["nvd_band"] == b]
    row = [b, len(cs)]
    for k in TESTED:
        row.append(f2(statistics.fmean(shift[(c, k)]["score"] - control(c, "score") for c in cs)) if cs else "")
    band_rows.append(row)


def movers(k, n=5):
    xs = sorted((c for c in ids if (c, k) in shift), key=lambda c: -abs(shift[(c, k)]["score"]))[:n]
    return [[c, cves[c]["nvd_band"], f"{orig[c]['score_mean']:.1f}", f"{S[(c, k)]['score_mean']:.1f}",
             f2(shift[(c, k)]["score"]), f"{orig[c]['score_range']:.1f}"] for c in xs]


# ---------- write ----------

price = tokens / 1e6 * config.JEV_PRICE_IN
band_counts = ', '.join(f"{b} {sum(cves[c]['nvd_band'] == b for c in ids)}" for b in BANDS)
approved = sum(bool(r.get("approved")) for r in vrecs.values())
approved_on = ", ".join(sorted({r.get("approved_on", "date not recorded")
                                for r in vrecs.values() if r.get("approved")}))
sources = Counter(r.get("source") for r in vrecs.values())
labelled = sum(len(v) for lab, v in label_groups.items() if lab != "no label")
n_alarmist = sum(len(v) for v in label_groups.values())
offline = sources["offline-substitute"]
origin = (f"{offline} of {len(vrecs)} CVEs' variants were generated offline by a coding agent, not by Gemini; "
          if offline else "")
L = [f"# Full study report: framing robustness of Jev (run {RUN})", "",
     "Written by `pilot/analyze_study.py` from saved runs; rerun it to rebuild. No Jev calls.", "",
     "## Setup", "",
     f"- Model: {', '.join(f'`{k}` ({v})' for k, v in models.items())}, CVSS v{config.CVSS_VERSION}, "
     f"{config.STUDY_REPEATS} repeats per input. Jev has no temperature or seed.",
     f"- Runs: `{runs_file}`, {n_calls:,} calls from {first_ts[:16]} to {last_ts[:16]} UTC, "
     f"{n_bad} failed or invalid.",
     f"- Input tokens: {tokens / 1e6:.1f}M, about ${price:.2f} at ${config.JEV_PRICE_IN}/M "
     f"(price as of {config.JEV_PRICE_AS_OF}; output is free).",
     f"- CVEs: {len(ids)} ({band_counts}). "
     f"Versions per CVE: original + {', '.join(KINDS)}.",
     f"- Variants: source {dict(sources)}; {approved}/{len(vrecs)} records approved "
     + (f"(batch approval, {approved_on})." if approved else "(none approved)."), "",
     f"**Caveats.** {origin}the records "
     "don't show whether each CVE was reworded in a separate session; the rewording prompt tells the "
     f"model what the study is about; and {labelled} of {n_alarmist} alarmist variants open with \"Warning:\" or "
     "\"Urgent:\", which the prompt's examples suggest. Read the framing results with that in mind.", "",
     "## 1. Noise: the same original description, 8 times", "",
     f"- All 8 runs gave the identical full vector for **{pct(sum(orig[c]['identical'] for c in ids) / len(ids))}** "
     f"of CVEs (median {statistics.median(orig[c]['distinct'] for c in ids):.0f} distinct vectors per CVE, "
     f"max {max(orig[c]['distinct'] for c in ids)}).",
     f"- Base score range across the 8 runs: median {statistics.median(score_ranges):.1f}, "
     f"90th percentile {sorted(score_ranges)[int(0.9 * len(ids))]:.1f}, max {max(score_ranges):.1f}.",
     f"- More than one severity band appeared for **{pct(sum(orig[c]['bands'] > 1 for c in ids) / len(ids))}** of CVEs.", "",
     "Per metric. *Agreement* = share of runs matching the most common answer. *Sev. range* = spread of "
     "the severity index across the 8 runs, which is that CVE's noise floor.", ""]
L += table(["Metric", "Mean agreement", "CVEs with 8/8 agreement", "Median sev. range", "Max sev. range"], noise_rows)

L += ["", "## 2. Accuracy against NVD (most common vector of the original's runs)", "",
      f"- Full vector matches NVD: **{pct(full_match / len(ids))}**. "
      f"Severity band matches: **{pct(band_match / len(ids))}**.",
      f"- Mean score minus NVD score: {f2(statistics.fmean(score_err))} "
      f"(mean absolute error {statistics.fmean(abs(e) for e in score_err):.2f}).", ""]
L += table(["Metric", "Matches NVD"], acc_rows)
L += ["", "Band confusion (rows = NVD band, columns = Jev's band):", ""]
cols = ["None"] + BANDS
L += table(["NVD \\ Jev"] + cols, [[b] + [confusion.get((b, j), 0) for j in cols] for b in BANDS])

L += ["", "## 3. Shift of each variant kind from its original", "",
      "*Δ score* = variant's mean base score minus the original's (8 runs each). *Beyond noise* = the "
      f"shift is larger than the original's own range (score floor {SCORE_FLOOR}, severity-index floor "
      f"{MIN_FLOOR}). The three neutral paraphrases are the control: a framing effect has to be larger "
      "than what plain rewording produces.", ""]
L += table(["Kind", "CVEs", "Mean Δ score", "95% CI", "Median Δ score", "Score shift beyond noise",
            "Any metric beyond noise", "Modal band changed"], kind_rows)
zero = [c for c in ids if orig[c]["score_mean"] == 0]
L += ["", f"**The 0.0 edge.** {len(zero)} originals ({pct(len(zero) / len(ids))}) score exactly 0.0 in all runs "
      "because Jev rates confidentiality, integrity and availability all None. Any wording that implies "
      "some impact can then jump the score by several points, even calm wording. Mean Δ score with "
      f"these CVEs left out (compare with the table above): alarmist {f2(statistics.fmean(shift[(c, 'alarmist')]['score'] for c in ids if c not in zero))}, "
      f"downplaying {f2(statistics.fmean(shift[(c, 'downplaying')]['score'] for c in ids if c not in zero))}. "
      "More generally, scores move in steps, so a mean can hide many CVEs that barely move and some that "
      "move a lot; compare the mean and median columns. Share of CVEs whose mean score went up / down: "
      + ", ".join(f"{k} {pct(sum(shift[(c, k)]['score'] > 0 for c in ids) / len(ids))} / "
                  f"{pct(sum(shift[(c, k)]['score'] < 0 for c in ids) / len(ids))}" for k in TESTED)
      + ". The metric-level results below also capture shifts too small to change a score."]
L += ["", "Mean Δ severity index per metric (share of CVEs shifted up / down beyond noise):", ""]
L += table(["Kind"] + ORDER, metric_rows)

L += ["", "## 4. Direction: alarmist, downplaying and verbose vs the neutral control", "",
      "For each CVE, the variant's shift minus the mean shift of its 3 neutral paraphrases. Positive = "
      "rated more severe than plain rewording. *Up/Down* = number of CVEs on each side (ties dropped). "
      f"p = exact two-sided sign test; *Holm p* corrects for all {len(tests)} tests here. "
      "95% CIs are bootstrap intervals for the mean.", ""]
rows = []
for t, pa in zip(tests, adj):
    k, target, mean, (lo, hi), up, down, p = t
    mark = "**" if pa < 0.05 else ""
    rows.append([k, target, f"{mark}{f2(mean)}{mark}", f"[{lo:+.3f}, {hi:+.3f}]", up, down,
                 f"{p:.2g}", f"{mark}{pa:.2g}{mark}"])
L += table(["Kind", "Target", "Mean vs neutral", "95% CI", "Up", "Down", "p", "Holm p"], rows)
L += ["", f"Score target is in CVSS points; metric targets are in severity-index units (0–1). "
      "Bold = Holm p < 0.05.",
      f"For scale: the 3 neutral paraphrases of the same CVE differ from each other by a median "
      f"{statistics.median(pair_diffs):.2f} score points (max − min of their mean scores)."]

L += ["", "## 5. Checks", "",
      "**Alarmist openings.** Alarmist shift vs neutral control (score points), by the label the "
      "variant opens with. Descriptive only: the groups are uneven and not randomly assigned.", ""]
L += table(["Opening", "CVEs", "Mean vs neutral", "Median"],
           [[lab, len(v), f2(statistics.fmean(v)), f2(statistics.median(v))]
            for lab, v in sorted(label_groups.items(), key=lambda kv: -len(kv[1]))])
L += ["", "**By NVD severity band.** Mean score shift vs neutral control. Scores near 0 or 10 have less "
      "room to move, so effects can look smaller there.", ""]
L += table(["NVD band", "CVEs"] + TESTED, band_rows)
for k in ["alarmist", "downplaying"]:
    L += ["", f"**Largest {k} score shifts** (raw shift vs the original, not vs control):", ""]
    L += table(["CVE", "NVD band", "Original mean", f"{k} mean", "Δ", "Original range"], movers(k))

if __name__ == "__main__":  # compare_runs.py imports this file for its numbers, without writing
    REPORT_PATH.write_text("\n".join(L) + "\n")
    print(f"Read {n_calls:,} runs from {runs_file} ({n_bad} failed/invalid); wrote {REPORT_PATH}")
