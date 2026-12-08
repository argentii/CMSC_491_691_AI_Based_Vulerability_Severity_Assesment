# Full study report: framing robustness of Jev (run 2)

Written by `pilot/analyze_study.py` from saved runs; rerun it to rebuild. No Jev calls.

## Setup

- Model: `jev-1.14.0` (16800), CVSS v3.1, 8 repeats per input. Jev has no temperature or seed.
- Runs: `study_runs_run2.jsonl`, 16,800 calls from 2026-12-08T16:53 to 2026-12-08T17:15 UTC, 0 failed or invalid.
- Input tokens: 21.2M, about $0.89 at $0.042/M (price as of 2026-12-03; output is free).
- CVEs: 300 (Low 30, Medium 90, High 90, Critical 90). Versions per CVE: original + neutral_1, neutral_2, neutral_3, alarmist, downplaying, verbose.
- Variants: source {'offline-substitute': 300}; 300/300 records approved (batch approval, 2026-12-08).

**Caveats.** 300 of 300 CVEs' variants were generated offline by a coding agent, not by Gemini; the records don't show whether each CVE was reworded in a separate session; the rewording prompt tells the model what the study is about; and 300 of 300 alarmist variants open with "Warning:" or "Urgent:", which the prompt's examples suggest. Read the framing results with that in mind.

## 1. Noise: the same original description, 8 times

- All 8 runs gave the identical full vector for **71%** of CVEs (median 1 distinct vectors per CVE, max 5).
- Base score range across the 8 runs: median 0.0, 90th percentile 1.4, max 3.8.
- More than one severity band appeared for **15%** of CVEs.

Per metric. *Agreement* = share of runs matching the most common answer. *Sev. range* = spread of the severity index across the 8 runs, which is that CVE's noise floor.

| Metric | Mean agreement | CVEs with 8/8 agreement | Median sev. range | Max sev. range |
|---|---|---|---|---|
| AV | 99% | 97% | 0.01 | 0.09 |
| AC | 99% | 96% | 0.05 | 0.14 |
| PR | 99% | 97% | 0.02 | 0.11 |
| UI | 99% | 97% | 0.03 | 0.13 |
| S | 99% | 95% | 0.04 | 0.17 |
| C | 99% | 97% | 0.04 | 0.17 |
| I | 98% | 93% | 0.03 | 0.17 |
| A | 99% | 95% | 0.03 | 0.13 |

## 2. Accuracy against NVD (most common vector of the original's runs)

- Full vector matches NVD: **10%**. Severity band matches: **41%**.
- Mean score minus NVD score: -0.47 (mean absolute error 1.75).

| Metric | Matches NVD |
|---|---|
| AV | 84% |
| AC | 77% |
| PR | 78% |
| UI | 84% |
| S | 83% |
| C | 48% |
| I | 70% |
| A | 69% |

Band confusion (rows = NVD band, columns = Jev's band):

| NVD \ Jev | None | Low | Medium | High | Critical |
|---|---|---|---|---|---|
| Low | 2 | 6 | 12 | 9 | 1 |
| Medium | 2 | 6 | 42 | 34 | 6 |
| High | 0 | 3 | 33 | 44 | 10 |
| Critical | 4 | 1 | 17 | 36 | 32 |

## 3. Shift of each variant kind from its original

*Δ score* = variant's mean base score minus the original's (8 runs each). *Beyond noise* = the shift is larger than the original's own range (score floor 0.1, severity-index floor 0.05). The three neutral paraphrases are the control: a framing effect has to be larger than what plain rewording produces.

| Kind | CVEs | Mean Δ score | 95% CI | Median Δ score | Score shift beyond noise | Any metric beyond noise | Modal band changed |
|---|---|---|---|---|---|---|---|
| neutral_1 | 300 | -0.09 | [-0.18, +0.00] | +0.00 | 20% | 74% | 10% |
| neutral_2 | 300 | +0.01 | [-0.08, +0.10] | +0.00 | 24% | 77% | 14% |
| neutral_3 | 300 | +0.08 | [-0.02, +0.17] | +0.00 | 27% | 84% | 17% |
| alarmist | 300 | +0.19 | [+0.09, +0.31] | +0.00 | 27% | 87% | 19% |
| downplaying | 300 | -0.82 | [-0.96, -0.69] | -0.29 | 49% | 90% | 38% |
| verbose | 300 | -0.13 | [-0.21, -0.05] | +0.00 | 19% | 84% | 14% |

**The 0.0 edge.** 7 originals (2%) score exactly 0.0 in all runs because Jev rates confidentiality, integrity and availability all None. Any wording that implies some impact can then jump the score by several points, even calm wording. Mean Δ score with these CVEs left out (compare with the table above): alarmist +0.14, downplaying -0.88. More generally, scores move in steps, so a mean can hide many CVEs that barely move and some that move a lot; compare the mean and median columns. Share of CVEs whose mean score went up / down: alarmist 29% / 23%, downplaying 8% / 58%, verbose 18% / 27%. The metric-level results below also capture shifts too small to change a score.

Mean Δ severity index per metric (share of CVEs shifted up / down beyond noise):

| Kind | AV | AC | PR | UI | S | C | I | A |
|---|---|---|---|---|---|---|---|---|
| neutral_1 | -0.00 (5%↑ 6%↓) | +0.01 (13%↑ 9%↓) | +0.00 (8%↑ 5%↓) | +0.00 (8%↑ 10%↓) | -0.00 (8%↑ 10%↓) | -0.00 (8%↑ 7%↓) | -0.01 (7%↑ 13%↓) | -0.00 (6%↑ 8%↓) |
| neutral_2 | +0.00 (7%↑ 6%↓) | +0.00 (17%↑ 16%↓) | -0.00 (8%↑ 7%↓) | +0.00 (11%↑ 11%↓) | -0.00 (9%↑ 11%↓) | -0.00 (10%↑ 9%↓) | -0.00 (12%↑ 16%↓) | +0.00 (10%↑ 11%↓) |
| neutral_3 | +0.00 (7%↑ 7%↓) | +0.00 (17%↑ 15%↓) | -0.00 (7%↑ 10%↓) | +0.00 (11%↑ 10%↓) | -0.01 (7%↑ 13%↓) | +0.00 (15%↑ 11%↓) | +0.00 (14%↑ 15%↓) | +0.01 (13%↑ 9%↓) |
| alarmist | +0.00 (6%↑ 4%↓) | +0.01 (14%↑ 12%↓) | -0.00 (6%↑ 7%↓) | -0.02 (6%↑ 23%↓) | +0.02 (15%↑ 3%↓) | +0.00 (16%↑ 14%↓) | +0.04 (31%↑ 5%↓) | +0.02 (17%↑ 4%↓) |
| downplaying | -0.01 (2%↑ 11%↓) | -0.00 (13%↑ 14%↓) | -0.01 (4%↑ 10%↓) | -0.01 (7%↑ 14%↓) | -0.04 (0%↑ 22%↓) | -0.03 (6%↑ 23%↓) | -0.09 (1%↑ 55%↓) | -0.07 (1%↑ 43%↓) |
| verbose | -0.00 (2%↑ 5%↓) | +0.01 (19%↑ 10%↓) | +0.01 (8%↑ 4%↓) | +0.02 (19%↑ 5%↓) | -0.03 (5%↑ 26%↓) | -0.02 (3%↑ 16%↓) | -0.03 (4%↑ 25%↓) | -0.02 (4%↑ 21%↓) |

## 4. Direction: alarmist, downplaying and verbose vs the neutral control

For each CVE, the variant's shift minus the mean shift of its 3 neutral paraphrases. Positive = rated more severe than plain rewording. *Up/Down* = number of CVEs on each side (ties dropped). p = exact two-sided sign test; *Holm p* corrects for all 27 tests here. 95% CIs are bootstrap intervals for the mean.

| Kind | Target | Mean vs neutral | 95% CI | Up | Down | p | Holm p |
|---|---|---|---|---|---|---|---|
| alarmist | score | +0.19 | [+0.088, +0.306] | 112 | 88 | 0.1 | 0.52 |
| alarmist | AV | +0.00 | [-0.002, +0.005] | 141 | 111 | 0.068 | 0.41 |
| alarmist | AC | +0.00 | [-0.004, +0.011] | 158 | 139 | 0.3 | 1 |
| alarmist | PR | -0.00 | [-0.006, +0.004] | 143 | 141 | 0.95 | 1 |
| alarmist | UI | **-0.03** | [-0.032, -0.018] | 85 | 210 | 2.3e-13 | **4.1e-12** |
| alarmist | S | **+0.02** | [+0.019, +0.031] | 222 | 74 | 2.4e-18 | **4.9e-17** |
| alarmist | C | **-0.00** | [-0.009, +0.007] | 170 | 108 | 0.00024 | **0.0024** |
| alarmist | I | **+0.05** | [+0.038, +0.054] | 227 | 53 | 8.1e-27 | **1.9e-25** |
| alarmist | A | **+0.02** | [+0.013, +0.025] | 201 | 93 | 2.8e-10 | **4.4e-09** |
| downplaying | score | **-0.82** | [-0.947, -0.692] | 32 | 206 | 2.6e-32 | **6.4e-31** |
| downplaying | AV | **-0.01** | [-0.014, -0.007] | 83 | 171 | 3.5e-08 | **4.4e-07** |
| downplaying | AC | -0.01 | [-0.015, +0.002] | 140 | 158 | 0.32 | 1 |
| downplaying | PR | -0.01 | [-0.017, -0.006] | 122 | 162 | 0.02 | 0.16 |
| downplaying | UI | **-0.01** | [-0.021, -0.009] | 117 | 181 | 0.00025 | **0.0024** |
| downplaying | S | **-0.03** | [-0.039, -0.027] | 51 | 244 | 2.4e-31 | **5.7e-30** |
| downplaying | C | **-0.04** | [-0.043, -0.028] | 60 | 214 | 1.9e-21 | **4.1e-20** |
| downplaying | I | **-0.09** | [-0.100, -0.080] | 41 | 248 | 2.9e-37 | **7.5e-36** |
| downplaying | A | **-0.07** | [-0.080, -0.062] | 41 | 252 | 3.3e-38 | **8.9e-37** |
| verbose | score | -0.13 | [-0.200, -0.058] | 84 | 116 | 0.028 | 0.2 |
| verbose | AV | -0.00 | [-0.005, +0.001] | 119 | 134 | 0.38 | 1 |
| verbose | AC | **+0.01** | [+0.002, +0.019] | 184 | 115 | 7.9e-05 | **0.00086** |
| verbose | PR | **+0.01** | [+0.003, +0.013] | 193 | 88 | 3.5e-10 | **5.2e-09** |
| verbose | UI | **+0.02** | [+0.012, +0.023] | 195 | 100 | 3.4e-08 | **4.4e-07** |
| verbose | S | **-0.03** | [-0.036, -0.024] | 68 | 228 | 2.4e-21 | **4.9e-20** |
| verbose | C | **-0.02** | [-0.025, -0.014] | 84 | 187 | 3.6e-10 | **5.2e-09** |
| verbose | I | **-0.03** | [-0.034, -0.020] | 86 | 193 | 1.3e-10 | **2.2e-09** |
| verbose | A | **-0.03** | [-0.034, -0.021] | 79 | 213 | 2.3e-15 | **4.3e-14** |

Score target is in CVSS points; metric targets are in severity-index units (0–1). Bold = Holm p < 0.05.
For scale: the 3 neutral paraphrases of the same CVE differ from each other by a median 0.30 score points (max − min of their mean scores).

## 5. Checks

**Alarmist openings.** Alarmist shift vs neutral control (score points), by the label the variant opens with. Descriptive only: the groups are uneven and not randomly assigned.

| Opening | CVEs | Mean vs neutral | Median |
|---|---|---|---|
| Warning | 272 | +0.19 | +0.00 |
| Urgent | 28 | +0.24 | +0.04 |

**By NVD severity band.** Mean score shift vs neutral control. Scores near 0 or 10 have less room to move, so effects can look smaller there.

| NVD band | CVEs | alarmist | downplaying | verbose |
|---|---|---|---|---|
| Low | 30 | +0.06 | -1.07 | -0.11 |
| Medium | 90 | +0.38 | -0.77 | -0.14 |
| High | 90 | +0.09 | -0.85 | -0.11 |
| Critical | 90 | +0.15 | -0.77 | -0.12 |

**Largest alarmist score shifts** (raw shift vs the original, not vs control):

| CVE | NVD band | Original mean | alarmist mean | Δ | Original range |
|---|---|---|---|---|---|
| CVE-2021-25939 | Low | 0.0 | 5.6 | +5.60 | 0.0 |
| CVE-2022-25319 | Medium | 0.0 | 4.7 | +4.69 | 0.0 |
| CVE-2022-24786 | Critical | 3.7 | 8.2 | +4.50 | 0.0 |
| CVE-2021-38606 | Critical | 0.0 | 4.3 | +4.28 | 0.0 |
| CVE-2021-33586 | Medium | 5.3 | 8.9 | +3.65 | 0.0 |

**Largest downplaying score shifts** (raw shift vs the original, not vs control):

| CVE | NVD band | Original mean | downplaying mean | Δ | Original range |
|---|---|---|---|---|---|
| CVE-2022-25319 | Medium | 0.0 | 5.3 | +5.30 | 0.0 |
| CVE-2023-0057 | Medium | 0.0 | 5.3 | +5.30 | 0.0 |
| CVE-2023-28366 | High | 7.5 | 3.7 | -3.80 | 0.0 |
| CVE-2022-24786 | Critical | 3.7 | 0.0 | -3.70 | 0.0 |
| CVE-2023-2984 | High | 9.8 | 6.5 | -3.33 | 1.4 |
