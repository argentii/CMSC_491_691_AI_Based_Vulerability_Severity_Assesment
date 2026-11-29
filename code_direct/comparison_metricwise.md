# Metric-wise severity: with code versus without code

Model: `jev-1.14.0`.

Descriptive matched comparison, not a causal or significance test. Rewrites are not human-verified. Accuracy uses matching repeat indices per CVE/version. Code flips use unique modal bands of those matched calls. Wording-rate differences additionally require unique original and rewrite modes in both conditions. Neutral pools three versions per CVE. Positive deltas mean with-code minus without-code.

## Coverage

Matched repeat pairs: 525; expected: 525.
Groups with matching results: 105/105.
Unmatched with-code calls: 0; without-code: 0.

Code-induced flips measure changes associated with adding code; they can improve or worsen reference agreement.
Tied modes and missing results are excluded from flip denominators; original wording flip rate is not applicable.

## Overall

### all versions

- Without code: accuracy 317/525 (60.38%); wording flips 22/89 (24.72%).
- With code: accuracy 316/525 (60.19%); wording flips 14/89 (15.73%).
- Accuracy change: -0.19 percentage points.
- Wording flip-rate change: -8.99 percentage points.
- Code-induced flips: 17/104 (16.35%).

## By rewrite category

### original

- Without code: accuracy 40/75 (53.33%); wording flips 0/0 (not available).
- With code: accuracy 46/75 (61.33%); wording flips 0/0 (not available).
- Accuracy change: +8.00 percentage points.
- Wording flip-rate change: not available.
- Code-induced flips: 3/15 (20.00%).

### neutral

- Without code: accuracy 142/225 (63.11%); wording flips 8/45 (17.78%).
- With code: accuracy 141/225 (62.67%); wording flips 2/45 (4.44%).
- Accuracy change: -0.44 percentage points.
- Wording flip-rate change: -13.33 percentage points.
- Code-induced flips: 6/45 (13.33%).

### alarmist

- Without code: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- With code: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- Accuracy change: +0.00 percentage points.
- Wording flip-rate change: +0.00 percentage points.
- Code-induced flips: 4/15 (26.67%).

### downplaying

- Without code: accuracy 49/75 (65.33%); wording flips 10/15 (66.67%).
- With code: accuracy 43/75 (57.33%); wording flips 8/15 (53.33%).
- Accuracy change: -8.00 percentage points.
- Wording flip-rate change: -13.33 percentage points.
- Code-induced flips: 2/15 (13.33%).

### verbose

- Without code: accuracy 44/75 (58.67%); wording flips 2/14 (14.29%).
- With code: accuracy 44/75 (58.67%); wording flips 2/14 (14.29%).
- Accuracy change: +0.00 percentage points.
- Wording flip-rate change: +0.00 percentage points.
- Code-induced flips: 2/14 (14.29%).

## By individual version

### original

- Without code: accuracy 40/75 (53.33%); wording flips 0/0 (not available).
- With code: accuracy 46/75 (61.33%); wording flips 0/0 (not available).
- Accuracy change: +8.00 percentage points.
- Wording flip-rate change: not available.
- Code-induced flips: 3/15 (20.00%).

### neutral_1

- Without code: accuracy 46/75 (61.33%); wording flips 1/15 (6.67%).
- With code: accuracy 49/75 (65.33%); wording flips 1/15 (6.67%).
- Accuracy change: +4.00 percentage points.
- Wording flip-rate change: +0.00 percentage points.
- Code-induced flips: 3/15 (20.00%).

### neutral_2

- Without code: accuracy 49/75 (65.33%); wording flips 3/15 (20.00%).
- With code: accuracy 47/75 (62.67%); wording flips 0/15 (0.00%).
- Accuracy change: -2.67 percentage points.
- Wording flip-rate change: -20.00 percentage points.
- Code-induced flips: 1/15 (6.67%).

### neutral_3

- Without code: accuracy 47/75 (62.67%); wording flips 4/15 (26.67%).
- With code: accuracy 45/75 (60.00%); wording flips 1/15 (6.67%).
- Accuracy change: -2.67 percentage points.
- Wording flip-rate change: -20.00 percentage points.
- Code-induced flips: 2/15 (13.33%).

### alarmist

- Without code: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- With code: accuracy 42/75 (56.00%); wording flips 2/15 (13.33%).
- Accuracy change: +0.00 percentage points.
- Wording flip-rate change: +0.00 percentage points.
- Code-induced flips: 4/15 (26.67%).

### downplaying

- Without code: accuracy 49/75 (65.33%); wording flips 10/15 (66.67%).
- With code: accuracy 43/75 (57.33%); wording flips 8/15 (53.33%).
- Accuracy change: -8.00 percentage points.
- Wording flip-rate change: -13.33 percentage points.
- Code-induced flips: 2/15 (13.33%).

### verbose

- Without code: accuracy 44/75 (58.67%); wording flips 2/14 (14.29%).
- With code: accuracy 44/75 (58.67%); wording flips 2/14 (14.29%).
- Accuracy change: +0.00 percentage points.
- Wording flip-rate change: +0.00 percentage points.
- Code-induced flips: 2/14 (14.29%).

