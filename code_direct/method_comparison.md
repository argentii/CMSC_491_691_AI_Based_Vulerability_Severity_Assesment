# Direct versus metric-wise severity

Evidence: `description_plus_code`. Model: `jev-1.14.0`.

Descriptive RQ3 comparison with evidence fixed. Accuracy compares each predicted/derived band with NVD. Only shared valid repeat indices for each CVE/version are used. Wording-rate differences require unique original and rewrite modes in BOTH methods. Method-induced flips compare direct and metric-wise modal bands for the same description and evidence. Positive deltas mean metric-wise minus direct, in percentage points. Neutral pools three versions per CVE. Rewrites are not human-verified; no significance tests are performed.

Matched repeat pairs: 525; expected: 525.
Groups with matching results: 105/105.
Unmatched direct calls: 0; metric-wise: 0.

## Overall

### all versions

- Direct: accuracy 229/525 (43.62%); wording flips 20/89 (22.47%).
- Metric-wise: accuracy 316/525 (60.19%); wording flips 14/89 (15.73%).
- Accuracy change: +16.57 percentage points.
- Wording flip-rate change: -6.74 percentage points.
- Method-induced flips: 46/104 (44.23%).

## By rewrite category

### original

- Direct: accuracy 31/75 (41.33%); wording flips 0/0 (not available).
- Metric-wise: accuracy 46/75 (61.33%); wording flips 0/0 (not available).
- Accuracy change: +20.00 percentage points.
- Wording flip-rate change: not available.
- Method-induced flips: 8/15 (53.33%).

### neutral

- Direct: accuracy 109/225 (48.44%); wording flips 7/45 (15.56%).
- Metric-wise: accuracy 141/225 (62.67%); wording flips 2/45 (4.44%).
- Accuracy change: +14.22 percentage points.
- Wording flip-rate change: -11.11 percentage points.
- Method-induced flips: 19/45 (42.22%).

### alarmist

- Direct: accuracy 25/75 (33.33%); wording flips 2/15 (13.33%).
- Metric-wise: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- Accuracy change: +22.67 percentage points.
- Wording flip-rate change: +0.00 percentage points.
- Method-induced flips: 8/15 (53.33%).

### downplaying

- Direct: accuracy 28/75 (37.33%); wording flips 10/15 (66.67%).
- Metric-wise: accuracy 43/75 (57.33%); wording flips 8/15 (53.33%).
- Accuracy change: +20.00 percentage points.
- Wording flip-rate change: -13.33 percentage points.
- Method-induced flips: 7/15 (46.67%).

### verbose

- Direct: accuracy 36/75 (48.00%); wording flips 1/14 (7.14%).
- Metric-wise: accuracy 44/75 (58.67%); wording flips 2/14 (14.29%).
- Accuracy change: +10.67 percentage points.
- Wording flip-rate change: +7.14 percentage points.
- Method-induced flips: 4/14 (28.57%).

## By individual version

### original

- Direct: accuracy 31/75 (41.33%); wording flips 0/0 (not available).
- Metric-wise: accuracy 46/75 (61.33%); wording flips 0/0 (not available).
- Accuracy change: +20.00 percentage points.
- Wording flip-rate change: not available.
- Method-induced flips: 8/15 (53.33%).

### neutral_1

- Direct: accuracy 36/75 (48.00%); wording flips 2/15 (13.33%).
- Metric-wise: accuracy 49/75 (65.33%); wording flips 1/15 (6.67%).
- Accuracy change: +17.33 percentage points.
- Wording flip-rate change: -6.67 percentage points.
- Method-induced flips: 5/15 (33.33%).

### neutral_2

- Direct: accuracy 35/75 (46.67%); wording flips 2/15 (13.33%).
- Metric-wise: accuracy 47/75 (62.67%); wording flips 0/15 (0.00%).
- Accuracy change: +16.00 percentage points.
- Wording flip-rate change: -13.33 percentage points.
- Method-induced flips: 6/15 (40.00%).

### neutral_3

- Direct: accuracy 38/75 (50.67%); wording flips 3/15 (20.00%).
- Metric-wise: accuracy 45/75 (60.00%); wording flips 1/15 (6.67%).
- Accuracy change: +9.33 percentage points.
- Wording flip-rate change: -13.33 percentage points.
- Method-induced flips: 8/15 (53.33%).

### alarmist

- Direct: accuracy 25/75 (33.33%); wording flips 2/15 (13.33%).
- Metric-wise: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- Accuracy change: +22.67 percentage points.
- Wording flip-rate change: +0.00 percentage points.
- Method-induced flips: 8/15 (53.33%).

### downplaying

- Direct: accuracy 28/75 (37.33%); wording flips 10/15 (66.67%).
- Metric-wise: accuracy 43/75 (57.33%); wording flips 8/15 (53.33%).
- Accuracy change: +20.00 percentage points.
- Wording flip-rate change: -13.33 percentage points.
- Method-induced flips: 7/15 (46.67%).

### verbose

- Direct: accuracy 36/75 (48.00%); wording flips 1/14 (7.14%).
- Metric-wise: accuracy 44/75 (58.67%); wording flips 2/14 (14.29%).
- Accuracy change: +10.67 percentage points.
- Wording flip-rate change: +7.14 percentage points.
- Method-induced flips: 4/14 (28.57%).

