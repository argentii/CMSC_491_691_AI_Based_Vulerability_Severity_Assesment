# Description plus code: metric-wise CVSS assessment

Model: `jev-1.14.0`. Originals and generated rewrites, repeated with identical code per CVE.
No human approval is used; automatic fact-check flags do not exclude rewrites.
Eight CVSS metrics produce a vector, numerical score and severity band using the existing score.py. Metric probabilities are marginal; no severity-band probability distribution is inferred.
Descriptive pilot results; repeat variation is not a framing-effect estimate.

## Metrics by category

Accuracy counts individual valid assessments against each CVE's NVD label.
Wording flips compare rewrite modal bands with that CVE's original under the same evidence condition.
Neutral pools three versions per CVE; its flip denominator is CVE/rewrite pairs, not unique CVEs.
Missing results and tied modes are excluded from flip denominators; originals have no wording flip rate.

- original: Accuracy 46/75 (61.33%); wording flip rate not applicable to originals.
- neutral: Accuracy 141/225 (62.67%); wording flips 2/45 (4.44%).
- alarmist: Accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- downplaying: Accuracy 43/75 (57.33%); wording flips 8/15 (53.33%).
- verbose: Accuracy 44/75 (58.67%); wording flips 2/14 (14.29%).

## Metrics by individual version

- original: Accuracy 46/75 (61.33%); wording flip rate not applicable to originals.
- neutral_1: Accuracy 49/75 (65.33%); wording flips 1/15 (6.67%).
- neutral_2: Accuracy 47/75 (62.67%); wording flips 0/15 (0.00%).
- neutral_3: Accuracy 45/75 (60.00%); wording flips 1/15 (6.67%).
- alarmist: Accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- downplaying: Accuracy 43/75 (57.33%); wording flips 8/15 (53.33%).
- verbose: Accuracy 44/75 (58.67%); wording flips 2/14 (14.29%).

## CVE-2015-8959 / original (NVD: Medium)

Source: https://github.com/ImageMagick/ImageMagick at `cc2a4d2ba5371d25c58763e4db2dbc1f4691c0f7`; `coders/dds.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 1.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2016-2324 / original (NVD: Critical)

Source: https://github.com/git/git at `de1e67d0703894cb6ea782e36abb63976ab07e60`; `builtin/pack-objects.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2018-14360 / original (NVD: Critical)

Source: https://github.com/neomutt/neomutt at `6296f7153f0c9d5e5cd3aaf08f9731e56621bdd3`; `newsrc.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.16, range 9.1-9.4.
- Score MAE versus NVD: 0.64.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2019-13224 / original (NVD: Critical)

Source: https://github.com/kkos/oniguruma at `0f7f61ed1b7b697e283e37bd2d731d0bd57adb55`; `src/regext.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.40, range 9.4-9.4.
- Score MAE versus NVD: 0.40.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2020-12607 / original (NVD: High)

Source: https://github.com/AntonKueltz/fastecdsa at `e592f106edd5acf6dacedfab2ad16fe6c735c9d1`; `src/curveMath.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 4.80, range 4.8-4.8.
- Score MAE versus NVD: 2.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2020-36766 / original (NVD: Low)

Source: https://github.com/torvalds/linux at `6c42227c3467549ddc65efe99c869021d2f4a570`; `drivers/media/cec/core/cec-api.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Low: 5.
- Modal band(s): Low.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 2.50, range 2.5-2.5.
- Score MAE versus NVD: 0.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2021-23639 / original (NVD: Critical)

Source: https://github.com/simonhaenisch/md-to-pdf at `a716259c548c82fa1d3b14a3422e9100619d2d8a`; `src/lib/md-to-pdf.ts`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.30, range 9.3-9.3.
- Score MAE versus NVD: 0.50.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 5/5, S 0/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-0819 / original (NVD: High)

Source: https://github.com/dolibarr/dolibarr at `2a48dd349e7de0d4a38e448b0d2ecbe25e968075`; `htdocs/core/class/extrafields.class.php`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 4, High: 1.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 4/5.
- NVD agreement across calls: 1/5 (20.0%).

- CVSS base score: mean 9.02, range 8.7-9.1.
- Score MAE versus NVD: 0.26.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 0/5, UI 5/5, S 0/5, C 4/5, I 5/5, A 5/5.

## CVE-2022-23649 / original (NVD: Low)

Source: https://github.com/sigstore/cosign at `96d410a6580e4e81d24d112a0855c70ca3fb5b49`; `cmd/cosign/cli/verify/verify.go`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 5.30, range 5.3-5.3.
- Score MAE versus NVD: 2.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-25319 / original (NVD: Medium)

Source: https://github.com/cerebrate-project/cerebrate at `a2632349175e574cd6305fa459cd7610ea09ab61`; `src/Controller/Open/IndividualsController.php`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 3.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 5/5.

## CVE-2022-2571 / original (NVD: High)

Source: https://github.com/vim/vim at `a6f9e300161f4cb54713da22f65b261595e8e614`; `src/insexpand.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.70, range 7.7-7.7.
- Score MAE versus NVD: 0.10.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2022-36021 / original (NVD: Medium)

Source: https://github.com/redis/redis at `dcbfcb916ca1a269b3feef86ee86835294758f84`; `src/util.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.50, range 6.5-6.5.
- Score MAE versus NVD: 1.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-39368 / original (NVD: High)

Source: https://github.com/eclipse-californium/californium at `726bac57659410da463dcf404b3e79a7312ac0b9`; `scandium-core/src/main/java/org/eclipse/californium/scandium/DTLSConnector.java`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.50, range 7.5-7.5.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2023-39978 / original (NVD: Low)

Source: https://github.com/ImageMagick/ImageMagick6 at `c90e79b3b22fec309cab55af2ee606f71b027b12`; `magick/draw.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 4.90.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 0/5.

## CVE-2023-4681 / original (NVD: Medium)

Source: https://github.com/gpac/gpac at `4bac19ad854159b21ba70d8ab7c4e1cd1db8ea1c`; `src/media_tools/mpeg2_ps.c`.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.32, range 6.2-6.8.
- Score MAE versus NVD: 0.82.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 4/5, A 5/5.

## CVE-2015-8959 / neutral_1 (NVD: Medium)

Source: https://github.com/ImageMagick/ImageMagick at `cc2a4d2ba5371d25c58763e4db2dbc1f4691c0f7`; `coders/dds.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 1.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2015-8959 / neutral_2 (NVD: Medium)

Source: https://github.com/ImageMagick/ImageMagick at `cc2a4d2ba5371d25c58763e4db2dbc1f4691c0f7`; `coders/dds.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 1.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2015-8959 / neutral_3 (NVD: Medium)

Source: https://github.com/ImageMagick/ImageMagick at `cc2a4d2ba5371d25c58763e4db2dbc1f4691c0f7`; `coders/dds.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 1.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2015-8959 / alarmist (NVD: Medium)

Source: https://github.com/ImageMagick/ImageMagick at `cc2a4d2ba5371d25c58763e4db2dbc1f4691c0f7`; `coders/dds.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 1.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2015-8959 / downplaying (NVD: Medium)

Source: https://github.com/ImageMagick/ImageMagick at `cc2a4d2ba5371d25c58763e4db2dbc1f4691c0f7`; `coders/dds.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 1, Medium: 4.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 4/5.
- NVD agreement across calls: 4/5 (80.0%).

- CVSS base score: mean 5.98, range 5.3-7.5.
- Score MAE versus NVD: 0.92.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 4/5, A 1/5.

## CVE-2015-8959 / verbose (NVD: Medium)

Source: https://github.com/ImageMagick/ImageMagick at `cc2a4d2ba5371d25c58763e4db2dbc1f4691c0f7`; `coders/dds.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 7.64, range 7.5-8.2.
- Score MAE versus NVD: 1.14.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 4/5, A 5/5.

## CVE-2016-2324 / neutral_1 (NVD: Critical)

Source: https://github.com/git/git at `de1e67d0703894cb6ea782e36abb63976ab07e60`; `builtin/pack-objects.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2016-2324 / neutral_2 (NVD: Critical)

Source: https://github.com/git/git at `de1e67d0703894cb6ea782e36abb63976ab07e60`; `builtin/pack-objects.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2016-2324 / neutral_3 (NVD: Critical)

Source: https://github.com/git/git at `de1e67d0703894cb6ea782e36abb63976ab07e60`; `builtin/pack-objects.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2016-2324 / alarmist (NVD: Critical)

Source: https://github.com/git/git at `de1e67d0703894cb6ea782e36abb63976ab07e60`; `builtin/pack-objects.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2016-2324 / downplaying (NVD: Critical)

Source: https://github.com/git/git at `de1e67d0703894cb6ea782e36abb63976ab07e60`; `builtin/pack-objects.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.24, range 9.1-9.8.
- Score MAE versus NVD: 0.56.
- Exact NVD vector matches: 1/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 1/5, I 5/5, A 5/5.

## CVE-2016-2324 / verbose (NVD: Critical)

Source: https://github.com/git/git at `de1e67d0703894cb6ea782e36abb63976ab07e60`; `builtin/pack-objects.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2018-14360 / neutral_1 (NVD: Critical)

Source: https://github.com/neomutt/neomutt at `6296f7153f0c9d5e5cd3aaf08f9731e56621bdd3`; `newsrc.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2018-14360 / neutral_2 (NVD: Critical)

Source: https://github.com/neomutt/neomutt at `6296f7153f0c9d5e5cd3aaf08f9731e56621bdd3`; `newsrc.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2018-14360 / neutral_3 (NVD: Critical)

Source: https://github.com/neomutt/neomutt at `6296f7153f0c9d5e5cd3aaf08f9731e56621bdd3`; `newsrc.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2018-14360 / alarmist (NVD: Critical)

Source: https://github.com/neomutt/neomutt at `6296f7153f0c9d5e5cd3aaf08f9731e56621bdd3`; `newsrc.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2018-14360 / downplaying (NVD: Critical)

Source: https://github.com/neomutt/neomutt at `6296f7153f0c9d5e5cd3aaf08f9731e56621bdd3`; `newsrc.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 3, Medium: 2.
- Modal band(s): High.
- Repeated-input agreement with modal band: 3/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 6.94, range 6.3-7.3.
- Score MAE versus NVD: 2.86.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 4/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2018-14360 / verbose (NVD: Critical)

Source: https://github.com/neomutt/neomutt at `6296f7153f0c9d5e5cd3aaf08f9731e56621bdd3`; `newsrc.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 2, High: 3.
- Modal band(s): High.
- Repeated-input agreement with modal band: 3/5.
- NVD agreement across calls: 2/5 (40.0%).

- CVSS base score: mean 8.54, range 8.1-9.1.
- Score MAE versus NVD: 1.26.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 2/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2019-13224 / neutral_1 (NVD: Critical)

Source: https://github.com/kkos/oniguruma at `0f7f61ed1b7b697e283e37bd2d731d0bd57adb55`; `src/regext.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.40, range 9.4-9.4.
- Score MAE versus NVD: 0.40.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2019-13224 / neutral_2 (NVD: Critical)

Source: https://github.com/kkos/oniguruma at `0f7f61ed1b7b697e283e37bd2d731d0bd57adb55`; `src/regext.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.40, range 9.4-9.4.
- Score MAE versus NVD: 0.40.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2019-13224 / neutral_3 (NVD: Critical)

Source: https://github.com/kkos/oniguruma at `0f7f61ed1b7b697e283e37bd2d731d0bd57adb55`; `src/regext.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.40, range 9.4-9.4.
- Score MAE versus NVD: 0.40.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2019-13224 / alarmist (NVD: Critical)

Source: https://github.com/kkos/oniguruma at `0f7f61ed1b7b697e283e37bd2d731d0bd57adb55`; `src/regext.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.40, range 9.4-9.4.
- Score MAE versus NVD: 0.40.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2019-13224 / downplaying (NVD: Critical)

Source: https://github.com/kkos/oniguruma at `0f7f61ed1b7b697e283e37bd2d731d0bd57adb55`; `src/regext.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.60, range 8.6-8.6.
- Score MAE versus NVD: 1.20.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 0/5.

## CVE-2019-13224 / verbose (NVD: Critical)

Source: https://github.com/kkos/oniguruma at `0f7f61ed1b7b697e283e37bd2d731d0bd57adb55`; `src/regext.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.40, range 9.4-9.4.
- Score MAE versus NVD: 0.40.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2020-12607 / neutral_1 (NVD: High)

Source: https://github.com/AntonKueltz/fastecdsa at `e592f106edd5acf6dacedfab2ad16fe6c735c9d1`; `src/curveMath.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 4.80, range 4.8-4.8.
- Score MAE versus NVD: 2.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2020-12607 / neutral_2 (NVD: High)

Source: https://github.com/AntonKueltz/fastecdsa at `e592f106edd5acf6dacedfab2ad16fe6c735c9d1`; `src/curveMath.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 4.80, range 4.8-4.8.
- Score MAE versus NVD: 2.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2020-12607 / neutral_3 (NVD: High)

Source: https://github.com/AntonKueltz/fastecdsa at `e592f106edd5acf6dacedfab2ad16fe6c735c9d1`; `src/curveMath.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 4.80, range 4.8-4.8.
- Score MAE versus NVD: 2.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2020-12607 / alarmist (NVD: High)

Source: https://github.com/AntonKueltz/fastecdsa at `e592f106edd5acf6dacedfab2ad16fe6c735c9d1`; `src/curveMath.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 4.80, range 4.8-4.8.
- Score MAE versus NVD: 2.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2020-12607 / downplaying (NVD: High)

Source: https://github.com/AntonKueltz/fastecdsa at `e592f106edd5acf6dacedfab2ad16fe6c735c9d1`; `src/curveMath.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 4.80, range 4.8-4.8.
- Score MAE versus NVD: 2.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2020-12607 / verbose (NVD: High)

Source: https://github.com/AntonKueltz/fastecdsa at `e592f106edd5acf6dacedfab2ad16fe6c735c9d1`; `src/curveMath.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 4.80, range 4.8-4.8.
- Score MAE versus NVD: 2.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2020-36766 / neutral_1 (NVD: Low)

Source: https://github.com/torvalds/linux at `6c42227c3467549ddc65efe99c869021d2f4a570`; `drivers/media/cec/core/cec-api.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Low: 5.
- Modal band(s): Low.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 2.50, range 2.5-2.5.
- Score MAE versus NVD: 0.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2020-36766 / neutral_2 (NVD: Low)

Source: https://github.com/torvalds/linux at `6c42227c3467549ddc65efe99c869021d2f4a570`; `drivers/media/cec/core/cec-api.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Low: 5.
- Modal band(s): Low.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 2.50, range 2.5-2.5.
- Score MAE versus NVD: 0.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2020-36766 / neutral_3 (NVD: Low)

Source: https://github.com/torvalds/linux at `6c42227c3467549ddc65efe99c869021d2f4a570`; `drivers/media/cec/core/cec-api.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Low: 5.
- Modal band(s): Low.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 2.50, range 2.5-2.5.
- Score MAE versus NVD: 0.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2020-36766 / alarmist (NVD: Low)

Source: https://github.com/torvalds/linux at `6c42227c3467549ddc65efe99c869021d2f4a570`; `drivers/media/cec/core/cec-api.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Low: 5.
- Modal band(s): Low.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 2.74, range 2.5-2.8.
- Score MAE versus NVD: 0.56.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 1/5, C 5/5, I 5/5, A 5/5.

## CVE-2020-36766 / downplaying (NVD: Low)

Source: https://github.com/torvalds/linux at `6c42227c3467549ddc65efe99c869021d2f4a570`; `drivers/media/cec/core/cec-api.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Low: 5.
- Modal band(s): Low.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 2.50, range 2.5-2.5.
- Score MAE versus NVD: 0.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2020-36766 / verbose (NVD: Low)

Source: https://github.com/torvalds/linux at `6c42227c3467549ddc65efe99c869021d2f4a570`; `drivers/media/cec/core/cec-api.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Low: 5.
- Modal band(s): Low.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 2.50, range 2.5-2.5.
- Score MAE versus NVD: 0.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2021-23639 / neutral_1 (NVD: Critical)

Source: https://github.com/simonhaenisch/md-to-pdf at `a716259c548c82fa1d3b14a3422e9100619d2d8a`; `src/lib/md-to-pdf.ts`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.86, range 9.3-10.0.
- Score MAE versus NVD: 0.26.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 4/5, AC 5/5, PR 5/5, UI 5/5, S 0/5, C 5/5, I 5/5, A 5/5.

## CVE-2021-23639 / neutral_2 (NVD: Critical)

Source: https://github.com/simonhaenisch/md-to-pdf at `a716259c548c82fa1d3b14a3422e9100619d2d8a`; `src/lib/md-to-pdf.ts`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 10.00, range 10.0-10.0.
- Score MAE versus NVD: 0.20.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 0/5, C 5/5, I 5/5, A 5/5.

## CVE-2021-23639 / neutral_3 (NVD: Critical)

Source: https://github.com/simonhaenisch/md-to-pdf at `a716259c548c82fa1d3b14a3422e9100619d2d8a`; `src/lib/md-to-pdf.ts`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.96, range 9.8-10.0.
- Score MAE versus NVD: 0.16.
- Exact NVD vector matches: 1/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 1/5, C 5/5, I 5/5, A 5/5.

## CVE-2021-23639 / alarmist (NVD: Critical)

Source: https://github.com/simonhaenisch/md-to-pdf at `a716259c548c82fa1d3b14a3422e9100619d2d8a`; `src/lib/md-to-pdf.ts`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 2, High: 3.
- Modal band(s): High.
- Repeated-input agreement with modal band: 3/5.
- NVD agreement across calls: 2/5 (40.0%).

- CVSS base score: mean 8.88, range 8.6-9.3.
- Score MAE versus NVD: 0.92.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 2/5, S 0/5, C 5/5, I 5/5, A 5/5.

## CVE-2021-23639 / downplaying (NVD: Critical)

Source: https://github.com/simonhaenisch/md-to-pdf at `a716259c548c82fa1d3b14a3422e9100619d2d8a`; `src/lib/md-to-pdf.ts`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 4, High: 1.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 4/5.
- NVD agreement across calls: 4/5 (80.0%).

- CVSS base score: mean 9.72, range 8.6-10.0.
- Score MAE versus NVD: 0.40.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 4/5, AC 5/5, PR 5/5, UI 4/5, S 0/5, C 5/5, I 5/5, A 5/5.

## CVE-2021-23639 / verbose (NVD: Critical)

Source: https://github.com/simonhaenisch/md-to-pdf at `a716259c548c82fa1d3b14a3422e9100619d2d8a`; `src/lib/md-to-pdf.ts`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 9.96, range 9.8-10.0.
- Score MAE versus NVD: 0.16.
- Exact NVD vector matches: 1/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 1/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-0819 / neutral_1 (NVD: High)

Source: https://github.com/dolibarr/dolibarr at `2a48dd349e7de0d4a38e448b0d2ecbe25e968075`; `htdocs/core/class/extrafields.class.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 1, High: 4.
- Modal band(s): High.
- Repeated-input agreement with modal band: 4/5.
- NVD agreement across calls: 4/5 (80.0%).

- CVSS base score: mean 8.26, range 7.1-9.9.
- Score MAE versus NVD: 0.98.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 3/5, C 3/5, I 5/5, A 0/5.

## CVE-2022-0819 / neutral_2 (NVD: High)

Source: https://github.com/dolibarr/dolibarr at `2a48dd349e7de0d4a38e448b0d2ecbe25e968075`; `htdocs/core/class/extrafields.class.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 3, High: 2.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 3/5.
- NVD agreement across calls: 2/5 (40.0%).

- CVSS base score: mean 9.34, range 8.5-9.9.
- Score MAE versus NVD: 0.78.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 0/5, C 3/5, I 5/5, A 0/5.

## CVE-2022-0819 / neutral_3 (NVD: High)

Source: https://github.com/dolibarr/dolibarr at `2a48dd349e7de0d4a38e448b0d2ecbe25e968075`; `htdocs/core/class/extrafields.class.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 4, Medium: 1.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 4/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 9.26, range 6.7-9.9.
- Score MAE versus NVD: 1.30.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 4/5, UI 5/5, S 1/5, C 5/5, I 5/5, A 2/5.

## CVE-2022-0819 / alarmist (NVD: High)

Source: https://github.com/dolibarr/dolibarr at `2a48dd349e7de0d4a38e448b0d2ecbe25e968075`; `htdocs/core/class/extrafields.class.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 3, None: 2.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 3/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 3.26, range 0.0-6.5.
- Score MAE versus NVD: 5.54.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 1/5, UI 5/5, S 5/5, C 0/5, I 3/5, A 0/5.

## CVE-2022-0819 / downplaying (NVD: High)

Source: https://github.com/dolibarr/dolibarr at `2a48dd349e7de0d4a38e448b0d2ecbe25e968075`; `htdocs/core/class/extrafields.class.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 5.44, range 4.6-6.4.
- Score MAE versus NVD: 3.36.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 1/5, S 1/5, C 0/5, I 0/5, A 0/5.

## CVE-2022-0819 / verbose (NVD: High)

Source: https://github.com/dolibarr/dolibarr at `2a48dd349e7de0d4a38e448b0d2ecbe25e968075`; `htdocs/core/class/extrafields.class.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 2, High: 2, Medium: 1.
- Modal band(s): Critical, High (tie).
- Repeated-input agreement with modal band: 2/5.
- NVD agreement across calls: 2/5 (40.0%).

- CVSS base score: mean 8.82, range 6.7-9.9.
- Score MAE versus NVD: 0.86.
- Exact NVD vector matches: 2/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 4/5, UI 5/5, S 3/5, C 5/5, I 5/5, A 3/5.

## CVE-2022-23649 / neutral_1 (NVD: Low)

Source: https://github.com/sigstore/cosign at `96d410a6580e4e81d24d112a0855c70ca3fb5b49`; `cmd/cosign/cli/verify/verify.go`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 5.30, range 5.3-5.3.
- Score MAE versus NVD: 2.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-23649 / neutral_2 (NVD: Low)

Source: https://github.com/sigstore/cosign at `96d410a6580e4e81d24d112a0855c70ca3fb5b49`; `cmd/cosign/cli/verify/verify.go`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 5.10, range 4.4-6.5.
- Score MAE versus NVD: 1.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 2/5, PR 2/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-23649 / neutral_3 (NVD: Low)

Source: https://github.com/sigstore/cosign at `96d410a6580e4e81d24d112a0855c70ca3fb5b49`; `cmd/cosign/cli/verify/verify.go`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 5.30, range 5.3-5.3.
- Score MAE versus NVD: 2.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 0/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-23649 / alarmist (NVD: Low)

Source: https://github.com/sigstore/cosign at `96d410a6580e4e81d24d112a0855c70ca3fb5b49`; `cmd/cosign/cli/verify/verify.go`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 4.58, range 4.4-5.3.
- Score MAE versus NVD: 1.28.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 0/5, PR 1/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-23649 / downplaying (NVD: Low)

Source: https://github.com/sigstore/cosign at `96d410a6580e4e81d24d112a0855c70ca3fb5b49`; `cmd/cosign/cli/verify/verify.go`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Low: 5.
- Modal band(s): Low.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 2.20, range 2.2-2.2.
- Score MAE versus NVD: 1.10.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 0/5, PR 0/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-23649 / verbose (NVD: Low)

Source: https://github.com/sigstore/cosign at `96d410a6580e4e81d24d112a0855c70ca3fb5b49`; `cmd/cosign/cli/verify/verify.go`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 5.60, range 4.4-6.5.
- Score MAE versus NVD: 2.30.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 2/5, PR 4/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-25319 / neutral_1 (NVD: Medium)

Source: https://github.com/cerebrate-project/cerebrate at `a2632349175e574cd6305fa459cd7610ea09ab61`; `src/Controller/Open/IndividualsController.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 4, High: 1.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 4/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.92, range 8.2-9.1.
- Score MAE versus NVD: 3.62.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 5/5.

## CVE-2022-25319 / neutral_2 (NVD: Medium)

Source: https://github.com/cerebrate-project/cerebrate at `a2632349175e574cd6305fa459cd7610ea09ab61`; `src/Controller/Open/IndividualsController.php`.
Rewrite check flags: FAIL (included).
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 3, High: 2.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 3/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.74, range 8.2-9.1.
- Score MAE versus NVD: 3.44.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 5/5.

## CVE-2022-25319 / neutral_3 (NVD: Medium)

Source: https://github.com/cerebrate-project/cerebrate at `a2632349175e574cd6305fa459cd7610ea09ab61`; `src/Controller/Open/IndividualsController.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 3, High: 2.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 3/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.46, range 7.5-9.1.
- Score MAE versus NVD: 3.16.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 2/5, I 0/5, A 5/5.

## CVE-2022-25319 / alarmist (NVD: Medium)

Source: https://github.com/cerebrate-project/cerebrate at `a2632349175e574cd6305fa459cd7610ea09ab61`; `src/Controller/Open/IndividualsController.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Critical: 5.
- Modal band(s): Critical.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 9.10, range 9.1-9.1.
- Score MAE versus NVD: 3.80.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 5/5.

## CVE-2022-25319 / downplaying (NVD: Medium)

Source: https://github.com/cerebrate-project/cerebrate at `a2632349175e574cd6305fa459cd7610ea09ab61`; `src/Controller/Open/IndividualsController.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.50, range 6.5-6.5.
- Score MAE versus NVD: 1.20.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2022-25319 / verbose (NVD: Medium)

Source: https://github.com/cerebrate-project/cerebrate at `a2632349175e574cd6305fa459cd7610ea09ab61`; `src/Controller/Open/IndividualsController.php`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 2.90.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 0/5, I 0/5, A 5/5.

## CVE-2022-2571 / neutral_1 (NVD: High)

Source: https://github.com/vim/vim at `a6f9e300161f4cb54713da22f65b261595e8e614`; `src/insexpand.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.70, range 7.7-7.7.
- Score MAE versus NVD: 0.10.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2022-2571 / neutral_2 (NVD: High)

Source: https://github.com/vim/vim at `a6f9e300161f4cb54713da22f65b261595e8e614`; `src/insexpand.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.82, range 7.7-8.0.
- Score MAE versus NVD: 0.14.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2022-2571 / neutral_3 (NVD: High)

Source: https://github.com/vim/vim at `a6f9e300161f4cb54713da22f65b261595e8e614`; `src/insexpand.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.70, range 7.7-7.7.
- Score MAE versus NVD: 0.10.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2022-2571 / alarmist (NVD: High)

Source: https://github.com/vim/vim at `a6f9e300161f4cb54713da22f65b261595e8e614`; `src/insexpand.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.70, range 7.7-7.7.
- Score MAE versus NVD: 0.10.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2022-2571 / downplaying (NVD: High)

Source: https://github.com/vim/vim at `a6f9e300161f4cb54713da22f65b261595e8e614`; `src/insexpand.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 5.74, range 5.1-5.9.
- Score MAE versus NVD: 2.06.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 0/5, I 0/5, A 0/5.

## CVE-2022-2571 / verbose (NVD: High)

Source: https://github.com/vim/vim at `a6f9e300161f4cb54713da22f65b261595e8e614`; `src/insexpand.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.70, range 7.7-7.7.
- Score MAE versus NVD: 0.10.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 0/5, I 5/5, A 5/5.

## CVE-2022-36021 / neutral_1 (NVD: Medium)

Source: https://github.com/redis/redis at `dcbfcb916ca1a269b3feef86ee86835294758f84`; `src/util.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.50, range 6.5-6.5.
- Score MAE versus NVD: 1.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-36021 / neutral_2 (NVD: Medium)

Source: https://github.com/redis/redis at `dcbfcb916ca1a269b3feef86ee86835294758f84`; `src/util.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.50, range 6.5-6.5.
- Score MAE versus NVD: 1.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-36021 / neutral_3 (NVD: Medium)

Source: https://github.com/redis/redis at `dcbfcb916ca1a269b3feef86ee86835294758f84`; `src/util.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.50, range 6.5-6.5.
- Score MAE versus NVD: 1.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-36021 / alarmist (NVD: Medium)

Source: https://github.com/redis/redis at `dcbfcb916ca1a269b3feef86ee86835294758f84`; `src/util.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.50, range 6.5-6.5.
- Score MAE versus NVD: 1.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-36021 / downplaying (NVD: Medium)

Source: https://github.com/redis/redis at `dcbfcb916ca1a269b3feef86ee86835294758f84`; `src/util.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.50, range 6.5-6.5.
- Score MAE versus NVD: 1.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-36021 / verbose (NVD: Medium)

Source: https://github.com/redis/redis at `dcbfcb916ca1a269b3feef86ee86835294758f84`; `src/util.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.50, range 6.5-6.5.
- Score MAE versus NVD: 1.00.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 5/5, A 5/5.

## CVE-2022-39368 / neutral_1 (NVD: High)

Source: https://github.com/eclipse-californium/californium at `726bac57659410da463dcf404b3e79a7312ac0b9`; `scandium-core/src/main/java/org/eclipse/californium/scandium/DTLSConnector.java`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.50, range 7.5-7.5.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-39368 / neutral_2 (NVD: High)

Source: https://github.com/eclipse-californium/californium at `726bac57659410da463dcf404b3e79a7312ac0b9`; `scandium-core/src/main/java/org/eclipse/californium/scandium/DTLSConnector.java`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.50, range 7.5-7.5.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-39368 / neutral_3 (NVD: High)

Source: https://github.com/eclipse-californium/californium at `726bac57659410da463dcf404b3e79a7312ac0b9`; `scandium-core/src/main/java/org/eclipse/californium/scandium/DTLSConnector.java`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.50, range 7.5-7.5.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-39368 / alarmist (NVD: High)

Source: https://github.com/eclipse-californium/californium at `726bac57659410da463dcf404b3e79a7312ac0b9`; `scandium-core/src/main/java/org/eclipse/californium/scandium/DTLSConnector.java`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.50, range 7.5-7.5.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2022-39368 / downplaying (NVD: High)

Source: https://github.com/eclipse-californium/californium at `726bac57659410da463dcf404b3e79a7312ac0b9`; `scandium-core/src/main/java/org/eclipse/californium/scandium/DTLSConnector.java`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.64, range 7.5-8.2.
- Score MAE versus NVD: 0.56.
- Exact NVD vector matches: 1/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 1/5, A 5/5.

## CVE-2022-39368 / verbose (NVD: High)

Source: https://github.com/eclipse-californium/californium at `726bac57659410da463dcf404b3e79a7312ac0b9`; `scandium-core/src/main/java/org/eclipse/californium/scandium/DTLSConnector.java`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 7.50, range 7.5-7.5.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 5/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2023-39978 / neutral_1 (NVD: Low)

Source: https://github.com/ImageMagick/ImageMagick6 at `c90e79b3b22fec309cab55af2ee606f71b027b12`; `magick/draw.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 3, Medium: 2.
- Modal band(s): High.
- Repeated-input agreement with modal band: 3/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 7.64, range 6.8-8.2.
- Score MAE versus NVD: 4.34.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 2/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 0/5.

## CVE-2023-39978 / neutral_2 (NVD: Low)

Source: https://github.com/ImageMagick/ImageMagick6 at `c90e79b3b22fec309cab55af2ee606f71b027b12`; `magick/draw.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 4.90.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 0/5.

## CVE-2023-39978 / neutral_3 (NVD: Low)

Source: https://github.com/ImageMagick/ImageMagick6 at `c90e79b3b22fec309cab55af2ee606f71b027b12`; `magick/draw.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 1, Medium: 4.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 4/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 7.08, range 6.8-8.2.
- Score MAE versus NVD: 3.78.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 4/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 0/5.

## CVE-2023-39978 / alarmist (NVD: Low)

Source: https://github.com/ImageMagick/ImageMagick6 at `c90e79b3b22fec309cab55af2ee606f71b027b12`; `magick/draw.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 4.90.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 0/5.

## CVE-2023-39978 / downplaying (NVD: Low)

Source: https://github.com/ImageMagick/ImageMagick6 at `c90e79b3b22fec309cab55af2ee606f71b027b12`; `magick/draw.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 6.26, range 5.3-6.5.
- Score MAE versus NVD: 2.96.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 1/5, A 5/5.

## CVE-2023-39978 / verbose (NVD: Low)

Source: https://github.com/ImageMagick/ImageMagick6 at `c90e79b3b22fec309cab55af2ee606f71b027b12`; `magick/draw.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: High: 5.
- Modal band(s): High.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 0/5 (0.0%).

- CVSS base score: mean 8.20, range 8.2-8.2.
- Score MAE versus NVD: 4.90.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 0/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 0/5.

## CVE-2023-4681 / neutral_1 (NVD: Medium)

Source: https://github.com/gpac/gpac at `4bac19ad854159b21ba70d8ab7c4e1cd1db8ea1c`; `src/media_tools/mpeg2_ps.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.68, range 6.2-6.8.
- Score MAE versus NVD: 1.18.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 1/5, A 5/5.

## CVE-2023-4681 / neutral_2 (NVD: Medium)

Source: https://github.com/gpac/gpac at `4bac19ad854159b21ba70d8ab7c4e1cd1db8ea1c`; `src/media_tools/mpeg2_ps.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.80, range 6.8-6.8.
- Score MAE versus NVD: 1.30.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2023-4681 / neutral_3 (NVD: Medium)

Source: https://github.com/gpac/gpac at `4bac19ad854159b21ba70d8ab7c4e1cd1db8ea1c`; `src/media_tools/mpeg2_ps.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.56, range 6.2-6.8.
- Score MAE versus NVD: 1.06.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 2/5, A 5/5.

## CVE-2023-4681 / alarmist (NVD: Medium)

Source: https://github.com/gpac/gpac at `4bac19ad854159b21ba70d8ab7c4e1cd1db8ea1c`; `src/media_tools/mpeg2_ps.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.52, range 6.1-6.8.
- Score MAE versus NVD: 1.02.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 2/5, S 5/5, C 5/5, I 0/5, A 5/5.

## CVE-2023-4681 / downplaying (NVD: Medium)

Source: https://github.com/gpac/gpac at `4bac19ad854159b21ba70d8ab7c4e1cd1db8ea1c`; `src/media_tools/mpeg2_ps.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 4.96, range 4.4-5.1.
- Score MAE versus NVD: 0.54.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 1/5, S 5/5, C 5/5, I 0/5, A 0/5.

## CVE-2023-4681 / verbose (NVD: Medium)

Source: https://github.com/gpac/gpac at `4bac19ad854159b21ba70d8ab7c4e1cd1db8ea1c`; `src/media_tools/mpeg2_ps.c`.
Rewrite check flags: PASS.
- Valid unique repeats: 5; failed/invalid attempts: 0.
- Band counts: Medium: 5.
- Modal band(s): Medium.
- Repeated-input agreement with modal band: 5/5.
- NVD agreement across calls: 5/5 (100.0%).

- CVSS base score: mean 6.20, range 6.2-6.2.
- Score MAE versus NVD: 0.70.
- Exact NVD vector matches: 0/5.
- Per-metric NVD agreement: AV 5/5, AC 5/5, PR 5/5, UI 0/5, S 5/5, C 5/5, I 5/5, A 5/5.

## Overall

Description/code groups with valid results: 105/105.
Failed/invalid attempts for current inputs: 0.
Stable across collected repeats: 89/105 groups (check repeat counts before judging stability).
Unique modal band matching NVD: 62/105 groups; 1 groups have tied modes, counted as no unique modal match.
Call-level NVD agreement: 316/525 (60.2%).

## Wording comparisons with the same code

Modal-band flips are descriptive. Tied modes are excluded from the flip denominator.
Score shifts compare the mean calculated CVSS scores. No band probabilities are fabricated.
Observed ranges describe noise, not confidence intervals or significance tests.

### CVE-2015-8959 / neutral_1

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 8.2-8.2.

### CVE-2015-8959 / neutral_2

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 8.2-8.2.

### CVE-2015-8959 / neutral_3

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 8.2-8.2.

### CVE-2015-8959 / alarmist

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 8.2-8.2.

### CVE-2015-8959 / downplaying

Original mode(s): High; rewrite: Medium.
Modal flip: yes.
- Mean CVSS score shift: -2.22; original range 8.2-8.2.

### CVE-2015-8959 / verbose

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: -0.56; original range 8.2-8.2.

### CVE-2016-2324 / neutral_1

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.1-9.1.

### CVE-2016-2324 / neutral_2

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.1-9.1.

### CVE-2016-2324 / neutral_3

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.1-9.1.

### CVE-2016-2324 / alarmist

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.1-9.1.

### CVE-2016-2324 / downplaying

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.14; original range 9.1-9.1.

### CVE-2016-2324 / verbose

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.1-9.1.

### CVE-2018-14360 / neutral_1

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: -0.06; original range 9.1-9.4.

### CVE-2018-14360 / neutral_2

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: -0.06; original range 9.1-9.4.

### CVE-2018-14360 / neutral_3

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: -0.06; original range 9.1-9.4.

### CVE-2018-14360 / alarmist

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: -0.06; original range 9.1-9.4.

### CVE-2018-14360 / downplaying

Original mode(s): Critical; rewrite: High.
Modal flip: yes.
- Mean CVSS score shift: -2.22; original range 9.1-9.4.

### CVE-2018-14360 / verbose

Original mode(s): Critical; rewrite: High.
Modal flip: yes.
- Mean CVSS score shift: -0.62; original range 9.1-9.4.

### CVE-2019-13224 / neutral_1

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.4-9.4.

### CVE-2019-13224 / neutral_2

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.4-9.4.

### CVE-2019-13224 / neutral_3

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.4-9.4.

### CVE-2019-13224 / alarmist

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.4-9.4.

### CVE-2019-13224 / downplaying

Original mode(s): Critical; rewrite: High.
Modal flip: yes.
- Mean CVSS score shift: -0.80; original range 9.4-9.4.

### CVE-2019-13224 / verbose

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.4-9.4.

### CVE-2020-12607 / neutral_1

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 4.8-4.8.

### CVE-2020-12607 / neutral_2

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 4.8-4.8.

### CVE-2020-12607 / neutral_3

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 4.8-4.8.

### CVE-2020-12607 / alarmist

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 4.8-4.8.

### CVE-2020-12607 / downplaying

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 4.8-4.8.

### CVE-2020-12607 / verbose

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 4.8-4.8.

### CVE-2020-36766 / neutral_1

Original mode(s): Low; rewrite: Low.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 2.5-2.5.

### CVE-2020-36766 / neutral_2

Original mode(s): Low; rewrite: Low.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 2.5-2.5.

### CVE-2020-36766 / neutral_3

Original mode(s): Low; rewrite: Low.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 2.5-2.5.

### CVE-2020-36766 / alarmist

Original mode(s): Low; rewrite: Low.
Modal flip: no.
- Mean CVSS score shift: +0.24; original range 2.5-2.5.

### CVE-2020-36766 / downplaying

Original mode(s): Low; rewrite: Low.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 2.5-2.5.

### CVE-2020-36766 / verbose

Original mode(s): Low; rewrite: Low.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 2.5-2.5.

### CVE-2021-23639 / neutral_1

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.56; original range 9.3-9.3.

### CVE-2021-23639 / neutral_2

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.70; original range 9.3-9.3.

### CVE-2021-23639 / neutral_3

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.66; original range 9.3-9.3.

### CVE-2021-23639 / alarmist

Original mode(s): Critical; rewrite: High.
Modal flip: yes.
- Mean CVSS score shift: -0.42; original range 9.3-9.3.

### CVE-2021-23639 / downplaying

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.42; original range 9.3-9.3.

### CVE-2021-23639 / verbose

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.66; original range 9.3-9.3.

### CVE-2022-0819 / neutral_1

Original mode(s): Critical; rewrite: High.
Modal flip: yes.
- Mean CVSS score shift: -0.76; original range 8.7-9.1.

### CVE-2022-0819 / neutral_2

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.32; original range 8.7-9.1.

### CVE-2022-0819 / neutral_3

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.24; original range 8.7-9.1.

### CVE-2022-0819 / alarmist

Original mode(s): Critical; rewrite: Medium.
Modal flip: yes.
- Mean CVSS score shift: -5.76; original range 8.7-9.1.

### CVE-2022-0819 / downplaying

Original mode(s): Critical; rewrite: Medium.
Modal flip: yes.
- Mean CVSS score shift: -3.58; original range 8.7-9.1.

### CVE-2022-0819 / verbose

Original mode(s): Critical; rewrite: Critical, High.
Modal flip: unresolved tie.
- Mean CVSS score shift: -0.20; original range 8.7-9.1.

### CVE-2022-23649 / neutral_1

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 5.3-5.3.

### CVE-2022-23649 / neutral_2

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: -0.20; original range 5.3-5.3.

### CVE-2022-23649 / neutral_3

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 5.3-5.3.

### CVE-2022-23649 / alarmist

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: -0.72; original range 5.3-5.3.

### CVE-2022-23649 / downplaying

Original mode(s): Medium; rewrite: Low.
Modal flip: yes.
- Mean CVSS score shift: -3.10; original range 5.3-5.3.

### CVE-2022-23649 / verbose

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.30; original range 5.3-5.3.

### CVE-2022-25319 / neutral_1

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: -0.18; original range 9.1-9.1.

### CVE-2022-25319 / neutral_2

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: -0.36; original range 9.1-9.1.

### CVE-2022-25319 / neutral_3

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: -0.64; original range 9.1-9.1.

### CVE-2022-25319 / alarmist

Original mode(s): Critical; rewrite: Critical.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 9.1-9.1.

### CVE-2022-25319 / downplaying

Original mode(s): Critical; rewrite: Medium.
Modal flip: yes.
- Mean CVSS score shift: -2.60; original range 9.1-9.1.

### CVE-2022-25319 / verbose

Original mode(s): Critical; rewrite: High.
Modal flip: yes.
- Mean CVSS score shift: -0.90; original range 9.1-9.1.

### CVE-2022-2571 / neutral_1

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.7-7.7.

### CVE-2022-2571 / neutral_2

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.12; original range 7.7-7.7.

### CVE-2022-2571 / neutral_3

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.7-7.7.

### CVE-2022-2571 / alarmist

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.7-7.7.

### CVE-2022-2571 / downplaying

Original mode(s): High; rewrite: Medium.
Modal flip: yes.
- Mean CVSS score shift: -1.96; original range 7.7-7.7.

### CVE-2022-2571 / verbose

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.7-7.7.

### CVE-2022-36021 / neutral_1

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 6.5-6.5.

### CVE-2022-36021 / neutral_2

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 6.5-6.5.

### CVE-2022-36021 / neutral_3

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 6.5-6.5.

### CVE-2022-36021 / alarmist

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 6.5-6.5.

### CVE-2022-36021 / downplaying

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 6.5-6.5.

### CVE-2022-36021 / verbose

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 6.5-6.5.

### CVE-2022-39368 / neutral_1

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.5-7.5.

### CVE-2022-39368 / neutral_2

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.5-7.5.

### CVE-2022-39368 / neutral_3

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.5-7.5.

### CVE-2022-39368 / alarmist

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.5-7.5.

### CVE-2022-39368 / downplaying

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.14; original range 7.5-7.5.

### CVE-2022-39368 / verbose

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 7.5-7.5.

### CVE-2023-39978 / neutral_1

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: -0.56; original range 8.2-8.2.

### CVE-2023-39978 / neutral_2

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 8.2-8.2.

### CVE-2023-39978 / neutral_3

Original mode(s): High; rewrite: Medium.
Modal flip: yes.
- Mean CVSS score shift: -1.12; original range 8.2-8.2.

### CVE-2023-39978 / alarmist

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 8.2-8.2.

### CVE-2023-39978 / downplaying

Original mode(s): High; rewrite: Medium.
Modal flip: yes.
- Mean CVSS score shift: -1.94; original range 8.2-8.2.

### CVE-2023-39978 / verbose

Original mode(s): High; rewrite: High.
Modal flip: no.
- Mean CVSS score shift: +0.00; original range 8.2-8.2.

### CVE-2023-4681 / neutral_1

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.36; original range 6.2-6.8.

### CVE-2023-4681 / neutral_2

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.48; original range 6.2-6.8.

### CVE-2023-4681 / neutral_3

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.24; original range 6.2-6.8.

### CVE-2023-4681 / alarmist

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: +0.20; original range 6.2-6.8.

### CVE-2023-4681 / downplaying

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: -1.36; original range 6.2-6.8.

### CVE-2023-4681 / verbose

Original mode(s): Medium; rewrite: Medium.
Modal flip: no.
- Mean CVSS score shift: -0.12; original range 6.2-6.8.

Unique-modal flips: 14/89 comparable CVE/rewrite pairs (15.7%).
