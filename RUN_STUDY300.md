# Finish the 300-CVE experiment

This extension preserves the existing Jev model, prompts, scoring, and paired
analysis rules. It reuses one existing 300-CVE rewrite set and its completed
description-only metric-wise assessments. It collects the other three conditions:

* direct severity, description only;
* direct severity, description plus code;
* metric-wise assessment, description plus code.

Defaults: rewrite set 1, eight repeats, 16,800 calls per condition, **50,400 new
Jev assessments** before retries. No rewrite-generation calls are made. The
direct and metric-wise prompts remain different, exactly as in the existing
experiment; retain that limitation when interpreting RQ3.

## Install

Extract the supplied ZIP **into the repository root**, so the new script is
`code_direct/study300.py`. It adds files; existing runners, prompts, datasets,
pilot logs, and reports are not replaced. Use the repository's Python environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Skip environment creation/installation if your existing environment works.
Keep the existing Jev key in the repository-root `.env` (`JEV_API_KEY` or
`TYPESAFE_API_KEY`). No OpenRouter or Gemini key is needed for this extension.

Required existing data:

* `cleaned_dataset/cvss_framing_dataset.csv`
* `data/study_cves.jsonl`
* `data/gemini_variants_study_cves.jsonl`
* `data/study_runs.jsonl.gz` (or its uncompressed `.jsonl`)

The default rewrite files retain `gemini` in their names but contain documented
offline substitutes. The extension preserves their provenance; it does not claim
they are Gemini API outputs or human-verified equivalents.

## Validate without making calls

From the repository root:

```bash
.venv/bin/python code_direct/study300.py plan
```

This command does not call Jev, create an API client, or write experiment files.
It joins source code to the exact saved 300 CVEs, verifies descriptions and
reference labels, checks the six rewrites per CVE, reparses raw archived outputs,
and verifies the baseline's exact request, questions, model, and repeat coverage.
On the reference snapshot it reports:

```text
metricwise_text: 16,800 valid completed; 0 pending (archived baseline, no calls)
direct_text: 0 valid completed; 16,800 pending
direct_code: 0 valid completed; 16,800 pending
metricwise_code: 0 valid completed; 16,800 pending
Total pending Jev assessments: 50,400
```

If the baseline is missing, incompatible, or incomplete, collection fails before
making calls. Existing cached parsed results are not trusted.

## Collect and analyze

**The following command starts paid API calls immediately; there is no prompt.**

```bash
.venv/bin/python code_direct/study300.py run
```

On macOS, keep the machine awake during the run:

```bash
caffeinate -i .venv/bin/python code_direct/study300.py run
```

The same command resumes after Ctrl-C, sleep, or a provider error. Successful
repeat identities are skipped; unsuccessful or malformed outputs are retried on
the next invocation. Responses are appended after each call. The SDK retains
the existing retry/backoff policy. Authentication/billing/access failures or ten
consecutive invalid/failed assessments stop the collector rather than exhausting
the full pending list. No speed or cost estimate is assumed from the text-only
pilot; code changes input token usage.

For a small real-API smoke run, then continuation:

```bash
.venv/bin/python code_direct/study300.py run --max-calls 100
.venv/bin/python code_direct/study300.py run
```

The smoke run intentionally leaves partial coverage and returns exit status 2.
Collection is sequential. Only one collector may use an output directory at a
time. A lock is removed on a normal exit or Ctrl-C; after a forced kill, verify
the old process has stopped before removing its stale `.collector.lock` file.

## Outputs and offline analysis

Default directory: `code_direct/study300/run1/`:

* `manifest.json`: frozen selection, input/request hashes, model, repeat count,
  source files, and rewrite-set identity;
* `inputs.json`: exact originals/rewrites joined to code and provenance;
* `direct_text_runs.jsonl`, `direct_code_runs.jsonl`,
  `metricwise_code_runs.jsonl`: new raw responses and metadata;
* `analysis/overview.md`: four-condition completion and headline results;
* `analysis/direct_text.*`, `direct_code.*`, `metricwise_text.*`,
  `metricwise_code.*`: per-condition JSON details and Markdown summaries;
* `analysis/code_effect_direct.*`, `code_effect_metricwise.*`: matched code
  comparisons for RQ2;
* `analysis/method_effect_text.*`, `method_effect_code.*`: matched method
  comparisons for RQ3.

Analysis runs automatically after a collection pass. To rebuild it without calls:

```bash
.venv/bin/python code_direct/study300.py analyze
```

The existing archived baseline is read directly and adapted in memory. Its raw
responses are neither overwritten nor fabricated. The new analysis uses the
15-CVE experiment's per-call band accuracy and unique-modal-band flip rules.
The earlier full-study report's modal-vector accuracy is a different statistic,
so its accuracy percentage need not match this four-condition report.

Reports explicitly mark incomplete coverage. Comparisons use only shared valid
repeat indices. Wording-rate differences require unique original/rewrite modes
on both sides; tied modes are excluded. JSON files retain per-CVE and per-version
details, metric agreement, scores, coverage, failures, and category breakdowns.
No new significance tests are introduced, preserving the existing descriptive
comparison method. Do not interpret repeated calls as independent CVEs.

All new runtime files under `code_direct/study300/` are git-ignored to avoid
accidentally committing large logs. Back them up separately. Malformed JSONL
is reported with its filename and line number rather than silently discarded;
if a crash left a partial final line, back up and repair that line before resuming.

## Other rewrite sets or selected conditions

Run 1 is sufficient to finish a four-condition experiment. Runs 2 and 3 are
optional additional replications, each requiring up to another 50,400 calls:

```bash
.venv/bin/python code_direct/study300.py plan --rewrite-run 2
.venv/bin/python code_direct/study300.py run --rewrite-run 2
```

The default output becomes `code_direct/study300/run2/`. Use the same options
when rebuilding analysis. Never pool rewrite sets without accounting for their
shared CVEs.

To collect one condition at a time:

```bash
.venv/bin/python code_direct/study300.py run --conditions direct_text
.venv/bin/python code_direct/study300.py run --conditions direct_code
.venv/bin/python code_direct/study300.py run --conditions metricwise_code
```

Use `--output PATH` for a separate output directory. Once created, its manifest
rejects changed data, prompts, model, rewrite set, or repeat count. Preserve the
same baseline source file form (`.jsonl` versus `.jsonl.gz`) across a run.

## Offline verification

```bash
.venv/bin/python -m unittest discover -s code_direct -p 'test_study300.py' -v
```

Tests exercise real archived-baseline import, the 50,400-call plan, mocked API
collection and resume, invalid-output retry, manifest protection, locking,
duplicate repeats, ties, partial coverage, indexed-analysis equivalence, and
all four comparison reports. No real API calls are made by these tests.

Exit codes: 0 = requested plan succeeded or all four conditions complete;
1 = input/provider/log error; 2 = collection/analysis succeeded but coverage
is partial. Rerun collection to retry missing calls, then require COMPLETE
coverage before using the results as the final experiment.
