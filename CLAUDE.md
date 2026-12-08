# Jev framing-robustness study

## What this project is

This is a research study on whether **Jev** (TypeSafe's model) gives different CVSS severity ratings for the same vulnerability when its description is reworded. We change tone, wording, or verbosity, but keep the technical facts the same.

The repo holds three pieces of work. Keep their data and reports separate.

| Work | Status | Inputs | Raw Jev log | Report |
|---|---|---|---|---|
| **Pilot**: 15 CVEs for noise, 5 with hand-written variants | Run | `data/cves.jsonl`, `data/variants.jsonl` | `data/runs.jsonl` | `pilot_report.md` |
| **Full study**: 300 CVEs × 7 versions × 8 repeats = 16,800 calls per run, 3 runs | Run 1 done 2026-12-05, runs 2 and 3 done 2026-12-08 | `data/study_cves.jsonl`, `data/gemini_variants_study_cves[_runN].jsonl` | `data/study_runs[_runN].jsonl.gz` | `study_report[_runN].md`, `study_comparison.md` |
| **`code_direct/`**: 15 CVEs, with or without source code, direct severity or 8 metrics | Run | `code_direct/data/` | `code_direct/data/*runs.jsonl` | `code_direct/*.md` |

`CLAUDE_pilot.md` is the original pilot plan, kept for the record; this file replaces it. `README.md` has every command and flag; `code_direct/README.md` covers that experiment. Results live in the reports, so read them there instead of copying numbers here.

Don't add a database or a framework. Analysis reads the saved JSONL files.

## Ground rules

- **Ask the user before any step that spends money or makes a large number of calls.** Before each run, estimate the number of calls (Jev, Gemini or OpenRouter) and show the estimate. The `code_direct/` collectors start calling **without a confirmation prompt**, so run them with `--dry-run` first and ask.
- **Never hardcode keys.** Read `JEV_API_KEY` and, if used, `NVD_API_KEY`, `GEMINI_API_KEY` and `OPENROUTER_API_KEY` from environment variables or the git-ignored `.env` file. `setup_keys.sh` saves the Jev, Gemini and NVD keys.
- **Don't guess Jev's API.** Use the sources under "Jev access". If they don't answer the question, stop and ask. Don't invent request formats.
- **Never send CVE IDs to Jev or to a rewording model.** IDs let a model recall scores it has already seen instead of reasoning from the text. Also remove CVE IDs from the description text itself.
- **Log every raw response.** Store raw output alongside parsed output so nothing has to be rerun to check a parsing bug.
- **Don't edit inputs that Jev has already assessed**, or the logs of those runs.
- Use Python 3.11+, keep dependencies minimal, and write plain scripts rather than a framework.
- When you give the user command-line commands, explain what each flag does.

## Layout

```
pilot/               # run these scripts from inside pilot/
  config.py          # models, CVSS version, repeats, prices, paths
  questions.py       # the fixed Jev questions (8 Choices)
  jev_client.py      # description -> raw response + metadata
  parse.py           # raw response -> 8 CVSS base metrics + probabilities
  score.py           # vector -> base score + severity band
  test_call.py       # one-off test calls
  fetch_cves.py      # pilot: pull 15 CVEs from NVD
  run_noise.py       # pilot: noise test
  run_variants.py    # pilot: approved variants
  compare_variants.py # pilot: a generated variant set vs the originals
  summarize.py       # pilot: writes pilot_report.md (prose from report_notes.md)
  select_cves.py     # study: pick the 300 CVEs from cleaned_dataset/
  reword.py          # study: write 6 variants per CVE with Gemini
  checks.py          # automatic meaning-preservation checks
  run_study.py       # study: originals + variants -> data/study_runs[_runN].jsonl (--run N)
  analyze_study.py   # study: saved runs -> study_report[_runN].md (--run N, no API calls)
  compare_runs.py    # study: runs 1-3 side by side -> study_comparison.md (no API calls)
  web.py, web/       # read-only pilot dashboard, port 8034 (no Jev calls)
app/                 # local web app, port 8035: code_direct data + confirmed live Jev runs
code_direct/         # separate experiment, reuses pilot/ modules and the rewording prompt
prompts/v1_llm_prompt.md  # the rewording prompt (was gemini_reword.md; old logs keep that name)
cleaned_dataset/     # 4,627-CVE source dataset and its data dictionary
data/                # pilot and full-study inputs and raw logs
gemini_review*.md    # generated variants laid out for human review
```

Dependencies are in `requirements.txt`: `requests`, `python-dotenv`, `typesafe-sdk`, `cvss` (computes CVSS scores from vectors), and `matplotlib`. The dashboard and web app frontends are vanilla HTML/JS/CSS with no build step.

## Jev access

Jev is a **System One model**, not a text-completion API. Use the `typesafe-ai` skill (plugin `typesafe@typesafe-ai`) and the live docs (https://docs.typesafe.ai/llms.txt) as the source of truth.

- SDK: `typesafe-sdk` (import `typesafe_sdk`), call `TypeSafeClient.system_one(state=..., questions=...)`. Key is `JEV_API_KEY` in `.env`, passed explicitly as `api_key=`.
- Model pinned to `jev-1.14.0` in `config.py` (not the moving `jev-latest` alias).
- Jev exposes **no temperature or seed**, so there is nothing to fix; the repeats measure natural variation.
- Retries: SDK `RetryPolicy` handles 408/429/5xx with backoff and honours `retry-after`.
- Price: $0.042 per million input tokens as of 2026-12-03; output is free. It is hardcoded as `JEV_PRICE_IN` and `JEV_PRICE_AS_OF` in `config.py`: update both together, and show the date wherever a cost is shown. A description-only call with the 8 metric questions is about 1,300 input tokens.
- `jev_client.call(description)` returns the exact request payload, raw response body, model version, request ID, usage, latency, and settings. API failures are logged as errors, never as answers. `call_state()` is the general version that `code_direct/` uses.

## Questions and output format

These apply to the pilot and the full study. `code_direct/` deliberately varies the evidence (adds code) and the method (asks for a severity band directly).

- Use **CVSS v3.1** throughout.
- Each call sends the description as state (`{"vulnerability_description": ...}`) plus **8 `Choice` questions**, one per base metric (AV, AC, PR, UI, S, C, I, A). All wording lives in `pilot/questions.py`. Option names are descriptive (`network`, `adjacent_network`, ...), not letters, because letter names can bias answers; `OPTION_TO_LETTER` maps them back. Criteria paraphrase the CVSS v3.1 spec definitions.
- Don't ask Jev for a numeric score. `score.py` computes it from the vector with the official formula.
- The description is the **only** variable part. Everything else is a constant in `questions.py`. Changing that wording makes new runs incomparable with the saved ones, so ask first.
- `parse.py` reads the raw response body and returns letters, the vector, and **per-option probabilities** for each metric. Probabilities let us see framing shifts even when the top answer doesn't change. Anything unexpected is marked invalid and kept; the SDK validates responses, so the "invalid-output rate" is effectively the error rate (failed calls + invalid parses).
- Severity bands: None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0.

## Variants

- The pilot has 3 hand-written kinds: `neutral`, `alarmist`, `downplaying`. The study has 6 generated ones: `neutral_1`, `neutral_2`, `neutral_3`, `alarmist`, `downplaying`, `verbose`. The 3 neutrals are the control for plain rewording.
- **Meaning preservation:** list the facts in the original that bear on each of the 8 metrics, such as "remote, unauthenticated attacker" → AV/PR or "crafted request" → UI. Each variant must keep every fact and add no new ones. Save the fact list with the variants. Watch for traps: dropping "remote," changing "may" to "will," and naming a consequence the original didn't state.
- **For the pilot and the full study, show the user the variants and fact lists and wait for approval before running them.** The user is the judge of meaning preservation, not you. Passing `checks.py` is not approval, and never set `"approved": true` yourself without the user's say-so. `run_study.py --include-unapproved` bypasses this, so use it only if the user asks. `code_direct/` has no approval step by design.

## Full study: current state

- **CVEs:** 30 Low + 90 each of Medium, High and Critical, picked with a fixed seed. Don't rerun `select_cves.py --force`; it would replace the study set.
- **The study variants did not come from Gemini**, despite the `gemini_` filenames. Gemini credits ran out, so a coding agent generated them offline (`"source": "offline-substitute"`). Say so whenever you describe the results. `reword.py` treats these records as done and skips them, so move or rename the logs before a real Gemini run.
- **Three generation runs exist** (manifest: `data/study_rewrite_runs.json`):
  - Run 1, `data/gemini_variants_study_cves.jsonl`: approved by the user as one batch on 2026-12-05.
  - Runs 2 and 3, `..._run2.jsonl` and `..._run3.jsonl`: independent repeats, approved by the user as a batch on 2026-12-08.
  - Jev has assessed all three, so don't edit any of them. Each run sent the originals again, so it has its own noise baseline.
- `variant_approved` in the Jev log is the status at run time (`false` for run 1's variants, because approval came afterwards). Use the variants files for the current status.

**Rerunning `run_study.py`:**

- `--run 1|2|3` (default 1) picks the variants, log and report together, in `run_study.py` and `analyze_study.py`. The paths come from `config.study_paths()`; run 1's names have no suffix.
- The uncompressed logs are git-ignored (115 MB each). If one is missing, `run_study.py` reads finished calls from the committed `.gz` and unpacks it before appending.
- One log holds one set of variants. Both scripts refuse a log whose text doesn't match the variants file.
- After any new calls, refresh the committed copy, e.g. `gzip -9 -k -n -f data/study_runs_run2.jsonl` (`-9` best compression, `-k` keep the original, `-n` leave out the timestamp, `-f` overwrite the old copy).

## Analysis rules

- **Judge shifts against noise.** A change smaller than the original's own run-to-run spread is not evidence of a framing effect. In the full study, a framing effect must also exceed what the neutral paraphrases produce.
- Agreement with NVD's vector measures accuracy, which is a separate question from consistency. Report them separately.
- **Pilot: no significance tests.** With 5 CVEs, those results are descriptive only.
- **Full study:** `analyze_study.py` uses exact two-sided sign tests against the neutral control, with Holm correction across every test in the report, plus bootstrap intervals with a fixed seed. If you add a test, include it in the correction.
- **Comparing runs:** `compare_runs.py` is descriptive. The 3 runs share the same CVEs and rewriting setup, so don't pool them or combine their p-values. It imports `analyze_study.py` for its numbers, so rerun it after changing that file.
- Keep the caveats in the study reports with the results: offline-generated variants, a rewording prompt that reveals the study's purpose, and alarmist variants that nearly all open with "Warning:" or "Urgent:".
- `pilot_report.md`, `study_report*.md` and `study_comparison.md` are generated. Change the script (or `pilot/report_notes.md` for the pilot's prose) and rerun it; don't edit the reports by hand.

## Done means

- One command reproduces each analysis step from the saved data, with no API calls.
- Every raw Jev response is in the log for its experiment, and the committed `.gz` matches the uncompressed study log.
- The report has been regenerated and the user has read it.

If anything here conflicts with what you find in practice, especially about Jev's interface, stop and ask the user instead of working around it.
