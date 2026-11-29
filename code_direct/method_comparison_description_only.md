# Direct versus metric-wise severity

Evidence: `description_only`. Model: `jev-1.14.0`.

Descriptive RQ3 comparison with evidence fixed. Accuracy compares each predicted/derived band with NVD. Only shared valid repeat indices for each CVE/version are used. Wording-rate differences require unique original and rewrite modes in BOTH methods. Method-induced flips compare direct and metric-wise modal bands for the same description and evidence. Positive deltas mean metric-wise minus direct, in percentage points. Neutral pools three versions per CVE. Rewrites are not human-verified; no significance tests are performed.

Matched repeat pairs: 525; expected: 525.
Groups with matching results: 105/105.
Unmatched direct calls: 0; metric-wise: 0.

## Overall

### all versions

- Direct: accuracy 258/525 (49.14%); wording flips 20/90 (22.22%).
- Metric-wise: accuracy 317/525 (60.38%); wording flips 23/90 (25.56%).
- Accuracy change: +11.24 percentage points.
- Wording flip-rate change: +3.33 percentage points.
- Method-induced flips: 54/105 (51.43%).

## By rewrite category

### original

- Direct: accuracy 44/75 (58.67%); wording flips 0/0 (not available).
- Metric-wise: accuracy 40/75 (53.33%); wording flips 0/0 (not available).
- Accuracy change: -5.33 percentage points.
- Wording flip-rate change: not available.
- Method-induced flips: 8/15 (53.33%).

### neutral

- Direct: accuracy 126/225 (56.00%); wording flips 3/45 (6.67%).
- Metric-wise: accuracy 142/225 (63.11%); wording flips 8/45 (17.78%).
- Accuracy change: +7.11 percentage points.
- Wording flip-rate change: +11.11 percentage points.
- Method-induced flips: 23/45 (51.11%).

### alarmist

- Direct: accuracy 27/75 (36.00%); wording flips 5/15 (33.33%).
- Metric-wise: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- Accuracy change: +20.00 percentage points.
- Wording flip-rate change: -20.00 percentage points.
- Method-induced flips: 6/15 (40.00%).

### downplaying

- Direct: accuracy 20/75 (26.67%); wording flips 11/15 (73.33%).
- Metric-wise: accuracy 49/75 (65.33%); wording flips 10/15 (66.67%).
- Accuracy change: +38.67 percentage points.
- Wording flip-rate change: -6.67 percentage points.
- Method-induced flips: 10/15 (66.67%).

### verbose

- Direct: accuracy 41/75 (54.67%); wording flips 1/15 (6.67%).
- Metric-wise: accuracy 44/75 (58.67%); wording flips 3/15 (20.00%).
- Accuracy change: +4.00 percentage points.
- Wording flip-rate change: +13.33 percentage points.
- Method-induced flips: 7/15 (46.67%).

## By individual version

### original

- Direct: accuracy 44/75 (58.67%); wording flips 0/0 (not available).
- Metric-wise: accuracy 40/75 (53.33%); wording flips 0/0 (not available).
- Accuracy change: -5.33 percentage points.
- Wording flip-rate change: not available.
- Method-induced flips: 8/15 (53.33%).

### neutral_1

- Direct: accuracy 44/75 (58.67%); wording flips 0/15 (0.00%).
- Metric-wise: accuracy 46/75 (61.33%); wording flips 1/15 (6.67%).
- Accuracy change: +2.67 percentage points.
- Wording flip-rate change: +6.67 percentage points.
- Method-induced flips: 9/15 (60.00%).

### neutral_2

- Direct: accuracy 40/75 (53.33%); wording flips 1/15 (6.67%).
- Metric-wise: accuracy 49/75 (65.33%); wording flips 3/15 (20.00%).
- Accuracy change: +12.00 percentage points.
- Wording flip-rate change: +13.33 percentage points.
- Method-induced flips: 6/15 (40.00%).

### neutral_3

- Direct: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- Metric-wise: accuracy 47/75 (62.67%); wording flips 4/15 (26.67%).
- Accuracy change: +6.67 percentage points.
- Wording flip-rate change: +13.33 percentage points.
- Method-induced flips: 8/15 (53.33%).

### alarmist

- Direct: accuracy 27/75 (36.00%); wording flips 5/15 (33.33%).
- Metric-wise: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- Accuracy change: +20.00 percentage points.
- Wording flip-rate change: -20.00 percentage points.
- Method-induced flips: 6/15 (40.00%).

### downplaying

- Direct: accuracy 20/75 (26.67%); wording flips 11/15 (73.33%).
- Metric-wise: accuracy 49/75 (65.33%); wording flips 10/15 (66.67%).
- Accuracy change: +38.67 percentage points.
- Wording flip-rate change: -6.67 percentage points.
- Method-induced flips: 10/15 (66.67%).

### verbose

- Direct: accuracy 41/75 (54.67%); wording flips 1/15 (6.67%).
- Metric-wise: accuracy 44/75 (58.67%); wording flips 3/15 (20.00%).
- Accuracy change: +4.00 percentage points.
- Wording flip-rate change: +13.33 percentage points.
- Method-induced flips: 7/15 (46.67%).

