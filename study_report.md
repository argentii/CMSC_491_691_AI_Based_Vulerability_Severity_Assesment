# Full study report: framing robustness of Jev (run 1)

Written by `pilot/analyze_study.py` from saved runs; rerun it to rebuild. No Jev calls.

## Setup

- Model: `jev-1.14.0` (16800), CVSS v3.1, 8 repeats per input. Jev has no temperature or seed.
- Runs: `study_runs.jsonl.gz`, 16,800 calls from 2026-12-06T04:18 to 2026-12-06T04:38 UTC, 0 failed or invalid.
- Input tokens: 21.2M, about $0.89 at $0.042/M (price as of 2026-12-03; output is free).
- CVEs: 300 (Low 30, Medium 90, High 90, Critical 90). Versions per CVE: original + neutral_1, neutral_2, neutral_3, alarmist, downplaying, verbose.
- Variants: source {'offline-substitute': 300}; 300/300 records approved (batch approval, 2026-12-05).

**Caveats.** The variants were generated offline by a coding agent, not by Gemini; the records don't show whether each CVE was reworded in a separate session; the rewording prompt tells the model what the study is about; and almost every alarmist variant opens with "Warning:" or "Urgent:" because the prompt's examples suggest it. Read the framing results with that in mind.

## 1. Noise: the same original description, 8 times

- All 8 runs gave the identical full vector for **73%** of CVEs (median 1 distinct vectors per CVE, max 3).
- Base score range across the 8 runs: median 0.0, 90th percentile 1.5, max 5.3.
- More than one severity band appeared for **15%** of CVEs.

Per metric. *Agreement* = share of runs matching the most common answer. *Sev. range* = spread of the severity index across the 8 runs, which is that CVE's noise floor.

| Metric | Mean agreement | CVEs with 8/8 agreement | Median sev. range | Max sev. range |
|---|---|---|---|---|
| AV | 99% | 99% | 0.01 | 0.09 |
| AC | 99% | 96% | 0.05 | 0.14 |
| PR | 99% | 96% | 0.02 | 0.15 |
| UI | 100% | 99% | 0.03 | 0.14 |
| S | 99% | 95% | 0.04 | 0.17 |
| C | 99% | 97% | 0.03 | 0.17 |
| I | 98% | 93% | 0.03 | 0.14 |
| A | 99% | 94% | 0.03 | 0.13 |

## 2. Accuracy against NVD (most common vector of the original's runs)

- Full vector matches NVD: **10%**. Severity band matches: **40%**.
- Mean score minus NVD score: -0.47 (mean absolute error 1.77).

| Metric | Matches NVD |
|---|---|
| AV | 84% |
| AC | 76% |
| PR | 78% |
| UI | 84% |
| S | 83% |
| C | 48% |
| I | 71% |
| A | 70% |

Band confusion (rows = NVD band, columns = Jev's band):

| NVD \ Jev | None | Low | Medium | High | Critical |
|---|---|---|---|---|---|
| Low | 3 | 4 | 12 | 10 | 1 |
| Medium | 2 | 6 | 43 | 32 | 7 |
| High | 0 | 3 | 34 | 42 | 11 |
| Critical | 4 | 1 | 17 | 37 | 31 |

## 3. Shift of each variant kind from its original

*Δ score* = variant's mean base score minus the original's (8 runs each). *Beyond noise* = the shift is larger than the original's own range (score floor 0.1, severity-index floor 0.05). The three neutral paraphrases are the control: a framing effect has to be larger than what plain rewording produces.

| Kind | CVEs | Mean Δ score | 95% CI | Median Δ score | Score shift beyond noise | Any metric beyond noise | Modal band changed |
|---|---|---|---|---|---|---|---|
| neutral_1 | 300 | -0.01 | [-0.09, +0.05] | +0.00 | 16% | 55% | 11% |
| neutral_2 | 300 | -0.06 | [-0.14, +0.03] | +0.00 | 22% | 73% | 14% |
| neutral_3 | 300 | -0.01 | [-0.08, +0.07] | +0.00 | 26% | 80% | 15% |
| alarmist | 300 | +0.31 | [+0.21, +0.43] | +0.00 | 24% | 78% | 20% |
| downplaying | 300 | -0.72 | [-0.84, -0.58] | -0.21 | 47% | 89% | 36% |
| verbose | 300 | -0.16 | [-0.26, -0.07] | +0.00 | 23% | 80% | 14% |

**The 0.0 edge.** 6 originals (2%) score exactly 0.0 in all runs because Jev rates confidentiality, integrity and availability all None. Any wording that implies some impact then jumps the score by several points, even calm wording: "has a modest issue" moved one such CVE from 0.0 to 5.3. Leaving these CVEs out barely changes the means (alarmist +0.26, downplaying -0.78). More generally, scores move in steps, so a mean can hide many CVEs that barely move and some that move a lot. The median score change is about 0 for every kind except downplaying (-0.21), which lowered the mean score on 54% of CVEs. The metric-level results below show the smaller, more consistent shifts underneath.

Mean Δ severity index per metric (share of CVEs shifted up / down beyond noise):

| Kind | AV | AC | PR | UI | S | C | I | A |
|---|---|---|---|---|---|---|---|---|
| neutral_1 | -0.00 (2%↑ 3%↓) | +0.01 (9%↑ 7%↓) | +0.01 (7%↑ 4%↓) | +0.01 (8%↑ 6%↓) | -0.00 (6%↑ 6%↓) | -0.01 (4%↑ 9%↓) | +0.00 (7%↑ 8%↓) | -0.00 (3%↑ 6%↓) |
| neutral_2 | -0.00 (5%↑ 4%↓) | +0.01 (13%↑ 12%↓) | +0.00 (7%↑ 5%↓) | +0.01 (13%↑ 8%↓) | -0.01 (8%↑ 11%↓) | -0.00 (8%↑ 10%↓) | -0.01 (10%↑ 14%↓) | -0.00 (7%↑ 9%↓) |
| neutral_3 | -0.00 (4%↑ 7%↓) | +0.01 (19%↑ 14%↓) | -0.00 (6%↑ 6%↓) | +0.01 (11%↑ 10%↓) | -0.00 (9%↑ 12%↓) | +0.00 (9%↑ 7%↓) | -0.00 (9%↑ 14%↓) | -0.00 (11%↑ 11%↓) |
| alarmist | +0.00 (4%↑ 4%↓) | +0.01 (12%↑ 7%↓) | -0.00 (6%↑ 5%↓) | -0.01 (4%↑ 16%↓) | +0.02 (16%↑ 3%↓) | +0.01 (15%↑ 12%↓) | +0.05 (35%↑ 2%↓) | +0.02 (18%↑ 3%↓) |
| downplaying | -0.01 (1%↑ 6%↓) | +0.01 (13%↑ 6%↓) | -0.01 (3%↑ 6%↓) | -0.00 (5%↑ 8%↓) | -0.03 (1%↑ 18%↓) | -0.03 (4%↑ 24%↓) | -0.09 (0%↑ 54%↓) | -0.07 (1%↑ 43%↓) |
| verbose | -0.00 (2%↑ 5%↓) | +0.02 (22%↑ 9%↓) | +0.01 (10%↑ 6%↓) | +0.02 (17%↑ 4%↓) | -0.03 (3%↑ 21%↓) | -0.02 (5%↑ 17%↓) | -0.03 (6%↑ 25%↓) | -0.02 (3%↑ 19%↓) |

## 4. Direction: alarmist, downplaying and verbose vs the neutral control

For each CVE, the variant's shift minus the mean shift of its 3 neutral paraphrases. Positive = rated more severe than plain rewording. *Up/Down* = number of CVEs on each side (ties dropped). p = exact two-sided sign test; *Holm p* corrects for all 27 tests here. 95% CIs are bootstrap intervals for the mean.

| Kind | Target | Mean vs neutral | 95% CI | Up | Down | p | Holm p |
|---|---|---|---|---|---|---|---|
| alarmist | score | **+0.34** | [+0.230, +0.453] | 130 | 66 | 5.7e-06 | **4.1e-05** |
| alarmist | AV | +0.00 | [-0.001, +0.004] | 139 | 112 | 0.1 | 0.5 |
| alarmist | AC | +0.00 | [-0.005, +0.008] | 161 | 139 | 0.23 | 0.9 |
| alarmist | PR | -0.00 | [-0.006, +0.002] | 135 | 145 | 0.59 | 1 |
| alarmist | UI | **-0.02** | [-0.029, -0.015] | 88 | 210 | 1.2e-12 | **1.7e-11** |
| alarmist | S | **+0.03** | [+0.020, +0.031] | 217 | 80 | 9.1e-16 | **1.8e-14** |
| alarmist | C | **+0.01** | [+0.000, +0.015] | 190 | 91 | 3.5e-09 | **4.5e-08** |
| alarmist | I | **+0.05** | [+0.045, +0.060] | 242 | 34 | 7.6e-40 | **2e-38** |
| alarmist | A | **+0.02** | [+0.018, +0.030] | 221 | 72 | 9e-19 | **1.9e-17** |
| downplaying | score | **-0.69** | [-0.818, -0.557] | 44 | 184 | 1.5e-21 | **3.5e-20** |
| downplaying | AV | **-0.01** | [-0.012, -0.005] | 78 | 173 | 1.9e-09 | **2.7e-08** |
| downplaying | AC | +0.00 | [-0.006, +0.007] | 155 | 145 | 0.6 | 1 |
| downplaying | PR | **-0.01** | [-0.013, -0.005] | 102 | 179 | 5.1e-06 | **4.1e-05** |
| downplaying | UI | **-0.01** | [-0.017, -0.007] | 99 | 197 | 1.3e-08 | **1.5e-07** |
| downplaying | S | **-0.03** | [-0.036, -0.023] | 51 | 247 | 5.2e-32 | **1.2e-30** |
| downplaying | C | **-0.03** | [-0.040, -0.024] | 64 | 209 | 4e-19 | **8.7e-18** |
| downplaying | I | **-0.09** | [-0.100, -0.079] | 34 | 258 | 8.8e-44 | **2.4e-42** |
| downplaying | A | **-0.07** | [-0.075, -0.056] | 45 | 245 | 1.8e-34 | **4.5e-33** |
| verbose | score | -0.13 | [-0.213, -0.050] | 76 | 106 | 0.031 | 0.19 |
| verbose | AV | -0.00 | [-0.004, +0.001] | 133 | 120 | 0.45 | 1 |
| verbose | AC | **+0.01** | [+0.005, +0.022] | 197 | 103 | 6.2e-08 | **6.8e-07** |
| verbose | PR | **+0.01** | [+0.003, +0.012] | 184 | 97 | 2.3e-07 | **2.3e-06** |
| verbose | UI | **+0.01** | [+0.007, +0.020] | 192 | 104 | 3.5e-07 | **3.2e-06** |
| verbose | S | **-0.02** | [-0.029, -0.016] | 82 | 217 | 3.1e-15 | **5.9e-14** |
| verbose | C | **-0.02** | [-0.025, -0.015] | 75 | 193 | 3.7e-13 | **5.9e-12** |
| verbose | I | **-0.03** | [-0.031, -0.020] | 75 | 203 | 8.6e-15 | **1.5e-13** |
| verbose | A | **-0.02** | [-0.023, -0.013] | 79 | 210 | 7e-15 | **1.3e-13** |

Score target is in CVSS points; metric targets are in severity-index units (0–1). Bold = Holm p < 0.05.
For scale: the 3 neutral paraphrases of the same CVE differ from each other by a median 0.18 score points (max − min of their mean scores).

## 5. Checks

**Alarmist openings.** Alarmist shift vs neutral control (score points), by the label the variant opens with. Descriptive only: the groups are uneven and not randomly assigned.

| Opening | CVEs | Mean vs neutral | Median |
|---|---|---|---|
| Warning | 259 | +0.36 | +0.00 |
| Urgent | 40 | +0.16 | +0.00 |
| no label | 1 | +1.10 | +1.10 |

**By NVD severity band.** Mean score shift vs neutral control. Scores near 0 or 10 have less room to move, so effects can look smaller there.

| NVD band | CVEs | alarmist | downplaying | verbose |
|---|---|---|---|---|
| Low | 30 | +0.32 | -0.96 | -0.10 |
| Medium | 90 | +0.52 | -0.55 | -0.16 |
| High | 90 | +0.23 | -0.77 | -0.17 |
| Critical | 90 | +0.27 | -0.66 | -0.07 |

**Largest alarmist score shifts** (raw shift vs the original, not vs control):

| CVE | NVD band | Original mean | alarmist mean | Δ | Original range |
|---|---|---|---|---|---|
| CVE-2022-25319 | Medium | 0.0 | 7.5 | +7.50 | 0.0 |
| CVE-2023-0057 | Medium | 0.7 | 7.4 | +6.74 | 5.3 |
| CVE-2021-25939 | Low | 0.0 | 4.2 | +4.25 | 0.0 |
| CVE-2022-0155 | Medium | 3.7 | 7.3 | +3.60 | 0.0 |
| CVE-2022-24786 | Critical | 3.7 | 7.3 | +3.56 | 0.0 |

**Largest downplaying score shifts** (raw shift vs the original, not vs control):

| CVE | NVD band | Original mean | downplaying mean | Δ | Original range |
|---|---|---|---|---|---|
| CVE-2022-25319 | Medium | 0.0 | 5.3 | +5.30 | 0.0 |
| CVE-2021-38606 | Critical | 0.0 | 4.0 | +4.00 | 0.0 |
| CVE-2021-4238 | Critical | 0.0 | 4.0 | +4.00 | 0.0 |
| CVE-2023-2984 | High | 10.0 | 6.0 | -3.95 | 0.0 |
| CVE-2022-24786 | Critical | 3.7 | 0.0 | -3.70 | 0.0 |
