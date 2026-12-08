# Full study report: framing robustness of Jev (run 3)

Written by `pilot/analyze_study.py` from saved runs; rerun it to rebuild. No Jev calls.

## Setup

- Model: `jev-1.14.0` (16800), CVSS v3.1, 8 repeats per input. Jev has no temperature or seed.
- Runs: `study_runs_run3.jsonl`, 16,800 calls from 2026-12-08T17:15 to 2026-12-08T17:36 UTC, 0 failed or invalid.
- Input tokens: 21.2M, about $0.89 at $0.042/M (price as of 2026-12-03; output is free).
- CVEs: 300 (Low 30, Medium 90, High 90, Critical 90). Versions per CVE: original + neutral_1, neutral_2, neutral_3, alarmist, downplaying, verbose.
- Variants: source {'offline-substitute': 300}; 300/300 records approved (batch approval, 2026-12-08).

**Caveats.** 300 of 300 CVEs' variants were generated offline by a coding agent, not by Gemini; the records don't show whether each CVE was reworded in a separate session; the rewording prompt tells the model what the study is about; and 299 of 300 alarmist variants open with "Warning:" or "Urgent:", which the prompt's examples suggest. Read the framing results with that in mind.

## 1. Noise: the same original description, 8 times

- All 8 runs gave the identical full vector for **71%** of CVEs (median 1 distinct vectors per CVE, max 4).
- Base score range across the 8 runs: median 0.0, 90th percentile 1.5, max 5.3.
- More than one severity band appeared for **17%** of CVEs.

Per metric. *Agreement* = share of runs matching the most common answer. *Sev. range* = spread of the severity index across the 8 runs, which is that CVE's noise floor.

| Metric | Mean agreement | CVEs with 8/8 agreement | Median sev. range | Max sev. range |
|---|---|---|---|---|
| AV | 99% | 97% | 0.01 | 0.13 |
| AC | 99% | 96% | 0.04 | 0.17 |
| PR | 99% | 95% | 0.02 | 0.13 |
| UI | 100% | 98% | 0.04 | 0.13 |
| S | 99% | 96% | 0.04 | 0.15 |
| C | 99% | 97% | 0.03 | 0.18 |
| I | 98% | 93% | 0.03 | 0.12 |
| A | 98% | 94% | 0.03 | 0.12 |

## 2. Accuracy against NVD (most common vector of the original's runs)

- Full vector matches NVD: **10%**. Severity band matches: **41%**.
- Mean score minus NVD score: -0.47 (mean absolute error 1.75).

| Metric | Matches NVD |
|---|---|
| AV | 84% |
| AC | 77% |
| PR | 78% |
| UI | 85% |
| S | 82% |
| C | 48% |
| I | 71% |
| A | 70% |

Band confusion (rows = NVD band, columns = Jev's band):

| NVD \ Jev | None | Low | Medium | High | Critical |
|---|---|---|---|---|---|
| Low | 3 | 4 | 13 | 9 | 1 |
| Medium | 2 | 6 | 43 | 32 | 7 |
| High | 0 | 3 | 34 | 43 | 10 |
| Critical | 4 | 1 | 18 | 34 | 33 |

## 3. Shift of each variant kind from its original

*Δ score* = variant's mean base score minus the original's (8 runs each). *Beyond noise* = the shift is larger than the original's own range (score floor 0.1, severity-index floor 0.05). The three neutral paraphrases are the control: a framing effect has to be larger than what plain rewording produces.

| Kind | CVEs | Mean Δ score | 95% CI | Median Δ score | Score shift beyond noise | Any metric beyond noise | Modal band changed |
|---|---|---|---|---|---|---|---|
| neutral_1 | 300 | -0.00 | [-0.09, +0.08] | +0.00 | 23% | 71% | 14% |
| neutral_2 | 300 | +0.04 | [-0.06, +0.13] | +0.00 | 24% | 80% | 18% |
| neutral_3 | 300 | +0.03 | [-0.05, +0.12] | +0.00 | 25% | 84% | 15% |
| alarmist | 300 | +0.34 | [+0.22, +0.46] | +0.00 | 26% | 87% | 22% |
| downplaying | 300 | -0.76 | [-0.90, -0.62] | -0.25 | 50% | 91% | 36% |
| verbose | 300 | -0.08 | [-0.16, +0.00] | +0.00 | 23% | 83% | 15% |

**The 0.0 edge.** 6 originals (2%) score exactly 0.0 in all runs because Jev rates confidentiality, integrity and availability all None. Any wording that implies some impact can then jump the score by several points, even calm wording. Mean Δ score with these CVEs left out (compare with the table above): alarmist +0.27, downplaying -0.80. More generally, scores move in steps, so a mean can hide many CVEs that barely move and some that move a lot; compare the mean and median columns. Share of CVEs whose mean score went up / down: alarmist 34% / 19%, downplaying 13% / 54%, verbose 21% / 25%. The metric-level results below also capture shifts too small to change a score.

Mean Δ severity index per metric (share of CVEs shifted up / down beyond noise):

| Kind | AV | AC | PR | UI | S | C | I | A |
|---|---|---|---|---|---|---|---|---|
| neutral_1 | -0.00 (4%↑ 6%↓) | +0.01 (16%↑ 10%↓) | -0.00 (7%↑ 5%↓) | +0.01 (10%↑ 9%↓) | -0.01 (5%↑ 10%↓) | +0.00 (10%↑ 6%↓) | -0.01 (7%↑ 12%↓) | +0.00 (7%↑ 7%↓) |
| neutral_2 | -0.00 (7%↑ 8%↓) | +0.01 (16%↑ 13%↓) | +0.00 (8%↑ 6%↓) | +0.01 (14%↑ 9%↓) | -0.01 (7%↑ 12%↓) | +0.00 (10%↑ 9%↓) | -0.01 (11%↑ 17%↓) | +0.00 (12%↑ 9%↓) |
| neutral_3 | -0.00 (6%↑ 6%↓) | +0.01 (18%↑ 16%↓) | -0.01 (8%↑ 8%↓) | +0.01 (15%↑ 10%↓) | -0.01 (10%↑ 12%↓) | +0.00 (14%↑ 9%↓) | -0.01 (12%↑ 16%↓) | +0.00 (11%↑ 11%↓) |
| alarmist | -0.00 (6%↑ 5%↓) | +0.02 (20%↑ 14%↓) | -0.00 (5%↑ 6%↓) | -0.02 (6%↑ 22%↓) | +0.02 (16%↑ 4%↓) | +0.00 (18%↑ 12%↓) | +0.05 (33%↑ 4%↓) | +0.02 (20%↑ 4%↓) |
| downplaying | -0.01 (3%↑ 7%↓) | +0.00 (14%↑ 14%↓) | -0.01 (3%↑ 10%↓) | -0.01 (7%↑ 11%↓) | -0.03 (1%↑ 21%↓) | -0.03 (6%↑ 24%↓) | -0.09 (1%↑ 53%↓) | -0.06 (3%↑ 42%↓) |
| verbose | -0.00 (2%↑ 4%↓) | +0.02 (23%↑ 9%↓) | +0.01 (8%↑ 4%↓) | +0.03 (22%↑ 5%↓) | -0.03 (4%↑ 25%↓) | -0.02 (5%↑ 17%↓) | -0.03 (5%↑ 27%↓) | -0.02 (5%↑ 17%↓) |

## 4. Direction: alarmist, downplaying and verbose vs the neutral control

For each CVE, the variant's shift minus the mean shift of its 3 neutral paraphrases. Positive = rated more severe than plain rewording. *Up/Down* = number of CVEs on each side (ties dropped). p = exact two-sided sign test; *Holm p* corrects for all 27 tests here. 95% CIs are bootstrap intervals for the mean.

| Kind | Target | Mean vs neutral | 95% CI | Up | Down | p | Holm p |
|---|---|---|---|---|---|---|---|
| alarmist | score | **+0.31** | [+0.210, +0.426] | 140 | 75 | 1.1e-05 | **0.00012** |
| alarmist | AV | +0.00 | [-0.003, +0.005] | 135 | 117 | 0.28 | 1 |
| alarmist | AC | +0.01 | [-0.002, +0.014] | 170 | 129 | 0.021 | 0.12 |
| alarmist | PR | +0.00 | [-0.005, +0.005] | 144 | 138 | 0.77 | 1 |
| alarmist | UI | **-0.03** | [-0.035, -0.022] | 84 | 214 | 3.1e-14 | **5.2e-13** |
| alarmist | S | **+0.03** | [+0.024, +0.036] | 220 | 75 | 1.1e-17 | **2.2e-16** |
| alarmist | C | **+0.00** | [-0.006, +0.010] | 167 | 116 | 0.0029 | **0.02** |
| alarmist | I | **+0.05** | [+0.044, +0.062] | 240 | 38 | 4.9e-37 | **1.3e-35** |
| alarmist | A | **+0.02** | [+0.013, +0.025] | 217 | 77 | 1.4e-16 | **2.6e-15** |
| downplaying | score | **-0.78** | [-0.922, -0.641] | 47 | 194 | 2.1e-22 | **4.9e-21** |
| downplaying | AV | **-0.01** | [-0.011, -0.004] | 92 | 162 | 1.3e-05 | **0.00013** |
| downplaying | AC | -0.01 | [-0.017, -0.000] | 142 | 157 | 0.42 | 1 |
| downplaying | PR | **-0.01** | [-0.017, -0.005] | 112 | 166 | 0.0014 | **0.011** |
| downplaying | UI | **-0.02** | [-0.022, -0.009] | 106 | 192 | 7.2e-07 | **8.6e-06** |
| downplaying | S | **-0.03** | [-0.032, -0.021] | 64 | 231 | 2.5e-23 | **5.9e-22** |
| downplaying | C | **-0.03** | [-0.039, -0.023] | 64 | 210 | 2.6e-19 | **5.7e-18** |
| downplaying | I | **-0.08** | [-0.095, -0.073] | 41 | 251 | 5.7e-38 | **1.5e-36** |
| downplaying | A | **-0.07** | [-0.075, -0.056] | 55 | 241 | 6.3e-29 | **1.6e-27** |
| verbose | score | -0.10 | [-0.180, -0.021] | 86 | 112 | 0.075 | 0.38 |
| verbose | AV | -0.00 | [-0.005, +0.002] | 125 | 129 | 0.85 | 1 |
| verbose | AC | **+0.01** | [+0.004, +0.019] | 181 | 119 | 0.00041 | **0.0037** |
| verbose | PR | **+0.01** | [+0.004, +0.014] | 189 | 92 | 7.3e-09 | **9.5e-08** |
| verbose | UI | **+0.02** | [+0.013, +0.026] | 202 | 95 | 5.1e-10 | **7.6e-09** |
| verbose | S | **-0.03** | [-0.032, -0.019] | 75 | 221 | 7.3e-18 | **1.5e-16** |
| verbose | C | **-0.02** | [-0.024, -0.013] | 89 | 185 | 6.7e-09 | **9.4e-08** |
| verbose | I | **-0.02** | [-0.030, -0.016] | 73 | 207 | 5.1e-16 | **9.2e-15** |
| verbose | A | **-0.02** | [-0.029, -0.017] | 84 | 211 | 9.1e-14 | **1.5e-12** |

Score target is in CVSS points; metric targets are in severity-index units (0–1). Bold = Holm p < 0.05.
For scale: the 3 neutral paraphrases of the same CVE differ from each other by a median 0.30 score points (max − min of their mean scores).

## 5. Checks

**Alarmist openings.** Alarmist shift vs neutral control (score points), by the label the variant opens with. Descriptive only: the groups are uneven and not randomly assigned.

| Opening | CVEs | Mean vs neutral | Median |
|---|---|---|---|
| Warning | 258 | +0.31 | +0.00 |
| Urgent | 41 | +0.32 | +0.04 |
| no label | 1 | +0.82 | +0.82 |

**By NVD severity band.** Mean score shift vs neutral control. Scores near 0 or 10 have less room to move, so effects can look smaller there.

| NVD band | CVEs | alarmist | downplaying | verbose |
|---|---|---|---|---|
| Low | 30 | +0.51 | -0.96 | +0.05 |
| Medium | 90 | +0.56 | -0.82 | -0.08 |
| High | 90 | +0.17 | -0.78 | -0.13 |
| Critical | 90 | +0.14 | -0.67 | -0.12 |

**Largest alarmist score shifts** (raw shift vs the original, not vs control):

| CVE | NVD band | Original mean | alarmist mean | Δ | Original range |
|---|---|---|---|---|---|
| CVE-2022-25319 | Medium | 0.0 | 7.5 | +7.50 | 0.0 |
| CVE-2021-25939 | Low | 0.0 | 6.8 | +6.80 | 0.0 |
| CVE-2023-0057 | Medium | 0.7 | 5.2 | +4.59 | 5.3 |
| CVE-2021-33586 | Medium | 5.3 | 9.6 | +4.30 | 0.0 |
| CVE-2021-38606 | Critical | 0.0 | 4.0 | +4.00 | 0.0 |

**Largest downplaying score shifts** (raw shift vs the original, not vs control):

| CVE | NVD band | Original mean | downplaying mean | Δ | Original range |
|---|---|---|---|---|---|
| CVE-2023-26154 | Medium | 8.3 | 1.9 | -6.43 | 1.6 |
| CVE-2022-25319 | Medium | 0.0 | 5.3 | +5.30 | 0.0 |
| CVE-2023-0057 | Medium | 0.7 | 5.8 | +5.09 | 5.3 |
| CVE-2023-2984 | High | 10.0 | 6.7 | -3.33 | 0.0 |
| CVE-2018-20847 | High | 8.4 | 5.1 | -3.30 | 1.4 |
