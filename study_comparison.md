# Full study: comparison of runs 1, 2 and 3

Written by `pilot/compare_runs.py` from saved runs; rerun it to rebuild. No Jev calls.

Each run sent Jev the same 300 original descriptions plus its own independent set of 6 rewrites per CVE, 8 times each. The question here is whether the findings depend on one particular set of rewrites.

**How to read this.** Descriptive only. The runs share the same CVEs, so they are not independent samples and their p-values must not be combined. **Bold** = Holm p < 0.05 within that run's own report. All three sets were generated offline by the same kind of coding agent with the same prompt, not by Gemini, so agreement between runs doesn't show that rewrites from another source would behave the same way.

| Run | Jev calls | Failed or invalid | First call (UTC) | Last call (UTC) | Model | Report |
|---|---|---|---|---|---|---|
| 1 | 16,800 | 0 | 2026-12-06T04:18 | 2026-12-06T04:38 | jev-1.14.0 | `study_report.md` |
| 2 | 16,800 | 0 | 2026-12-08T16:53 | 2026-12-08T17:15 | jev-1.14.0 | `study_report_run2.md` |
| 3 | 16,800 | 0 | 2026-12-08T17:15 | 2026-12-08T17:36 | jev-1.14.0 | `study_report_run3.md` |

## 1. Did Jev itself change? (identical original descriptions)

| Originals | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Identical vector in all 8 repeats | 73% | 71% | 71% |
| More than one severity band | 15% | 15% | 17% |
| Mean base score | 6.82 | 6.82 | 6.82 |
| Band matches NVD | 40% | 41% | 41% |
| Full vector matches NVD | 10% | 10% | 10% |

The most common vector was the same in all three runs for **90%** of CVEs, and its severity band for **95%**. A CVE's mean score differed between runs by a median of 0.00 and a mean of 0.11 points (max − min).

## 2. Score shift vs the neutral control

Mean shift in CVSS points, relative to the mean of that run's 3 neutral paraphrases, with the 95% bootstrap interval. *Up/down* = number of CVEs on each side (ties dropped). *Direction* = the side with more CVEs, if it is the same in all three runs; otherwise *mixed*.

| Kind | Run 1 | Run 2 | Run 3 | Direction | Significant in |
|---|---|---|---|---|---|
| alarmist | **+0.34** [+0.23, +0.45], 130↑ 66↓ | +0.19 [+0.09, +0.31], 112↑ 88↓ | **+0.31** [+0.21, +0.43], 139↑ 75↓ | up | 2 of 3 |
| downplaying | **-0.69** [-0.82, -0.56], 43↑ 184↓ | **-0.82** [-0.95, -0.69], 32↑ 206↓ | **-0.78** [-0.92, -0.64], 47↑ 194↓ | down | 3 of 3 |
| verbose | -0.13 [-0.21, -0.05], 76↑ 105↓ | -0.13 [-0.20, -0.06], 84↑ 116↓ | -0.10 [-0.18, -0.02], 85↑ 112↓ | down | 0 of 3 |

Shift from the original, for every kind including the neutrals (mean Δ score / share of CVEs whose most common severity band changed):

| Kind | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| neutral_1 | -0.01 / 11% | -0.09 / 10% | -0.00 / 14% |
| neutral_2 | -0.06 / 14% | +0.01 / 14% | +0.04 / 18% |
| neutral_3 | -0.01 / 15% | +0.08 / 17% | +0.03 / 15% |
| alarmist | +0.31 / 20% | +0.19 / 19% | +0.34 / 22% |
| downplaying | -0.72 / 36% | -0.82 / 38% | -0.76 / 36% |
| verbose | -0.16 / 14% | -0.13 / 14% | -0.08 / 15% |

## 3. Metric shifts vs the neutral control

Mean shift in severity-index units (0–1; positive = more severe). *Direction* and significance are based on how many CVEs moved up or down, not on the mean, so a tiny mean can still be significant or even have the opposite sign: check the size as well.

**alarmist**

| Metric | Run 1 | Run 2 | Run 3 | Direction | Significant in |
|---|---|---|---|---|---|
| AV | +0.002 | +0.002 | +0.001 | up | 0 of 3 |
| AC | +0.001 | +0.003 | +0.006 | up | 0 of 3 |
| PR | -0.002 | -0.001 | +0.000 | mixed | 0 of 3 |
| UI | **-0.022** | **-0.025** | **-0.028** | down | 3 of 3 |
| S | **+0.025** | **+0.025** | **+0.030** | up | 3 of 3 |
| C | **+0.008** | **-0.001** | **+0.002** | up | 3 of 3 |
| I | **+0.052** | **+0.046** | **+0.053** | up | 3 of 3 |
| A | **+0.024** | **+0.019** | **+0.020** | up | 3 of 3 |

**downplaying**

| Metric | Run 1 | Run 2 | Run 3 | Direction | Significant in |
|---|---|---|---|---|---|
| AV | **-0.009** | **-0.010** | **-0.007** | down | 3 of 3 |
| AC | +0.001 | -0.006 | -0.008 | mixed | 0 of 3 |
| PR | **-0.009** | -0.011 | **-0.011** | down | 2 of 3 |
| UI | **-0.012** | **-0.015** | **-0.015** | down | 3 of 3 |
| S | **-0.029** | **-0.033** | **-0.026** | down | 3 of 3 |
| C | **-0.032** | **-0.035** | **-0.031** | down | 3 of 3 |
| I | **-0.089** | **-0.090** | **-0.083** | down | 3 of 3 |
| A | **-0.066** | **-0.071** | **-0.065** | down | 3 of 3 |

**verbose**

| Metric | Run 1 | Run 2 | Run 3 | Direction | Significant in |
|---|---|---|---|---|---|
| AV | -0.001 | -0.002 | -0.001 | mixed | 0 of 3 |
| AC | **+0.014** | **+0.011** | **+0.011** | up | 3 of 3 |
| PR | **+0.008** | **+0.008** | **+0.009** | up | 3 of 3 |
| UI | **+0.013** | **+0.018** | **+0.020** | up | 3 of 3 |
| S | **-0.023** | **-0.030** | **-0.025** | down | 3 of 3 |
| C | **-0.020** | **-0.020** | **-0.018** | down | 3 of 3 |
| I | **-0.025** | **-0.027** | **-0.023** | down | 3 of 3 |
| A | **-0.018** | **-0.027** | **-0.023** | down | 3 of 3 |

## 4. Do the same CVEs move each time?

For each CVE, the direction of its score shift vs the neutral control in each run. *Beyond noise* = the variant's shift from its original was larger than the original's own run-to-run range, in the same direction, in all three runs.

| Kind | Up in all 3 | Down in all 3 | Up in one, down in another | Same direction, but no shift in 1–2 runs | No shift in any run | Beyond noise in all 3 |
|---|---|---|---|---|---|---|
| alarmist | 59 (20%) | 22 (7%) | 95 (32%) | 70 (23%) | 54 (18%) | 23↑ 6↓ |
| downplaying | 11 (4%) | 143 (48%) | 55 (18%) | 58 (19%) | 33 (11%) | 2↑ 102↓ |
| verbose | 27 (9%) | 45 (15%) | 84 (28%) | 80 (27%) | 64 (21%) | 8↑ 13↓ |
