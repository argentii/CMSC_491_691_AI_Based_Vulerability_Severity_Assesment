# Jev framing-robustness study

Does **Jev** (TypeSafe's System One model) give a different CVSS v3.1 severity for the same
vulnerability when its description is reworded (different tone, wording, or length) but the
technical facts stay the same?

This repo holds three pieces of work:

- **Pilot** (`pilot_report.md`): 15 CVEs for the noise test, 5 of them with hand-written rewordings.
- **Full study** (`study_report.md`, `study_report_run2.md`, `study_report_run3.md`): 300 CVEs, each with its original description and 6 rewordings, 8 repeats each. Runs 1–3 use three independent sets of rewordings, compared in `study_comparison.md`.
- **Description plus code** ([code_direct/README.md](code_direct/README.md)): 15 CVEs, with and without source code.

The pilot came first, to answer three questions before the full study:

1. Can a script call Jev and reliably get structured CVSS output back?
2. How noisy is Jev on **identical** input? This is the baseline for every later comparison.
3. Do a few hand-written rewordings move the ratings at all?

## Requirements

- **Python 3.11+** (developed on 3.12)
- **A TypeSafe API key**, for calling Jev
- **A Gemini API key**, only for generating variants with `prompts/v1_llm_prompt.md`. Get one at https://aistudio.google.com/apikey
- *Optional:* **an NVD API key**. Without one, NVD allows 5 requests per 30 seconds, so `fetch_cves.py` is slower but still works. Request a free key at https://nvd.nist.gov/developers/request-an-api-key
- Python packages (listed in `requirements.txt`):

  | Package | Used for |
  |---|---|
  | `typesafe-sdk` | Calling Jev |
  | `requests` | Fetching CVEs from the NVD API |
  | `python-dotenv` | Reading keys from `.env` |
  | `cvss` | Computing official CVSS v3.1 base scores from vectors |

## Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

- `python3 -m venv .venv`: creates an isolated Python environment in the `.venv/` folder. `-m venv` runs Python's built-in `venv` module.
- `.venv/bin/pip install -r requirements.txt`: installs the packages into that environment. `-r` reads the package list from the file.

### Provide necessary keys

Run this from the repo root:

```bash
./setup_keys.sh
```

`./` runs the script in the current folder. It asks for each key in turn (Jev, then Gemini, then
NVD). For each one, **paste your key and press Enter**. Nothing appears on screen while you paste,
so paste once only.

- **Jev** is required. Gemini is needed only to generate variants, and NVD is optional
  (`fetch_cves.py` is slower without it). To skip a key, just press Enter.
- If a key is already saved, the script asks whether to replace it. Press Enter to keep it.
  Running the script again is always safe.
- The keys go in `.env` in the repo root. `.env` is git-ignored and is never committed, and the
  script makes it readable only by your user account.
- When it finishes, it lists the names of the saved keys (never the keys themselves).

If you get `permission denied`, run `bash setup_keys.sh` instead. `bash` runs the file directly,
so it doesn't need execute permission.

To check which keys are saved later, without printing them:

```bash
cut -d= -f1 .env
```

`-d=` splits each line at `=`, and `-f1` prints only the first part (the variable name).

## How to run

Run the scripts from the `pilot/` folder with the virtual environment's Python:

```bash
cd pilot
../.venv/bin/python <script>.py
```

| Step | Command | Calls Jev? | What it does |
|---|---|---|---|
| 2. Test access | `../.venv/bin/python test_call.py [CVE_ID] [REPEATS] [--raw] [-v]` | Yes, `REPEATS` calls (default 1) | Fetches one CVE from NVD, removes the ID from the text, sends it to Jev, and shows each metric's answer and probability next to NVD's vector. `--raw` also prints the raw response. `-v`/`--verbose` shows everything for every call: the NVD fetch, the exact request (all question wording), call metadata and cost, every option's probability, the raw body, the option→letter mapping and the step-by-step score. Defaults: `CVE-2023-38545`, 1 repeat. |
| 4.1 Pick CVEs | `../.venv/bin/python fetch_cves.py [END_DATE]` | No | Picks 15 CVEs (3 Low, 4 Medium, 4 High, 4 Critical) that have NVD-assigned v3.1 vectors, one per product and CWE type where possible, from the 120 days before `END_DATE` (default `2026-06-30`). Overwrites `data/cves.jsonl`. |
| 4.2 Noise test | `../.venv/bin/python run_noise.py [--yes]` | Yes, 15 × 8 = 120 | Sends each original description unchanged 8 times. It prints the call count and asks `Proceed? [y/N]` first, unless you pass `--yes`, which skips the prompt. If interrupted, rerunning it skips the calls already done. |
| 5. Variants | `../.venv/bin/python run_variants.py [--yes]` | Yes, approved variants × 8 (pilot: 5 × 3 × 8 = 120) | Sends each variant in `data/variants.jsonl` that is marked `"approved": true`, 8 times. Shows the call count and asks first, unless you pass `--yes`. If interrupted, rerunning it skips the calls already done. |
| 6. Report | `../.venv/bin/python summarize.py` | No | Builds every table from `data/*.jsonl` and writes `pilot_report.md`. The written findings and recommendation come from `pilot/report_notes.md`. |
| Dashboard | `../.venv/bin/python web.py [--host HOST] [--port PORT]` | No | Read-only web dashboard of the saved data (see below). Keeps running until you stop it with Ctrl-C. |
| Full study: pick CVEs | `../.venv/bin/python select_cves.py [--force]` | No | Picks the 300 full-study CVEs into `data/study_cves.jsonl` (see [Generating variants](#generating-variants-with-gemini-for-the-full-study)). |
| Full study: variants | `../.venv/bin/python reword.py --input ../data/study_cves.jsonl [--yes]` | No (calls Gemini, 1 per CVE) | Writes 6 variants per CVE with Gemini. Asks first, resumes if rerun. |

Every script that calls Jev shows the call count before it runs. At $0.042 per million input tokens,
with output free, one call costs about $0.00006. The whole pilot of about 240 calls costs about $0.015.

> **Price disclaimer:** the Jev price is hardcoded as of 2026-12-03 (`JEV_PRICE_IN` and
> `JEV_PRICE_AS_OF` in `pilot/config.py`). It is not fetched live, so every cost estimate in the
> scripts, the dashboards and this README may be out of date. Check TypeSafe's current price before
> relying on a cost figure, and update both settings when it changes.

## Web dashboard

`pilot/web.py` serves a read-only view of `data/*.jsonl` at **http://127.0.0.1:8034**. It adds
**no dependencies** (Python stdlib `http.server`, plain HTML/CSS/JS in `pilot/web/`, no build
step) and **never calls Jev** or reads `.env` — everything shown is already on disk, and the
aggregate numbers are computed with the same code `summarize.py` uses, so the dashboard and
`pilot_report.md` cannot disagree. Reload the page after a run to pick up new data.

```bash
../.venv/bin/python web.py                # serve on 127.0.0.1:8034
../.venv/bin/python web.py --port 9000    # use a different port
../.venv/bin/python web.py --host 0.0.0.0 # also reachable from other machines — only on purpose
```

- `--port`: the TCP port to listen on (default 8034).
- `--host`: the network interface to bind. The default `127.0.0.1` is reachable only from this machine; `0.0.0.0` lets anyone on the network read the data.

Three tabs, mirroring the report:

- **Noise test** — one row per CVE (same-vector stability, per-metric agreement, score range, bands, probability spread, match against NVD). Click a row for per-run detail: distinct vectors with counts and how each differs from NVD, stacked probability bars (one per run, plus the mean), and a run log including errors.
- **Variants** — per CVE: the noise floor row, then each variant's modal vector (chips red where it differs from the original's), mean score, Δ score, and per-metric severity-index Δ. Bold means beyond the noise floor; `[L→H]` marks a changed most-common answer. Click a row for the variant text, the original, the fact list, and that variant's probability bars.
- **Direction** — for each version and metric, how many CVEs moved beyond the noise floor toward more severe (↑) or less severe (↓), plus the mean Δ score.

## Web app (study data + live runs)

`app/server.py` is a local web app for the metric-wise experiment. Like the dashboard, it uses only
the Python standard library plus this repo's own modules, has no build step, and works the same on
Linux, macOS and Windows. Run it from the repo root:

```bash
.venv/bin/python app/server.py --open
```

On Windows, use `.venv\Scripts\python app\server.py --open`.

- `--open`: opens http://127.0.0.1:8035 in your default browser.
- `--port 9000`: listens on another port (default 8035, so it can run beside the dashboard on 8034).
- `--host`: the network interface to bind. Keep the default `127.0.0.1`. Any other value lets other
  machines read the study data and **turns live runs off**, so nobody else can spend your Jev credit.

Stop it with Ctrl-C. It has two modes:

- **Study data**: pick one of the 15 `code_direct` CVEs and the evidence condition (description only, or
  description + code). It shows Jev's most common vector next to NVD's, the mean probability of every
  option for all 8 metrics, and a table of the 6 rewordings with Δ score and the metrics that moved
  beyond the noise floor. Click a version to see a word-level diff against the original. This reads
  the saved `code_direct/data/metricwise*_runs.jsonl` files and **never calls Jev**.
- **New description**: paste a description (and optionally code), write your own rewordings with the
  same facts, and choose the repeats. The button shows the call count; clicking it opens a
  confirmation with the call count and estimated cost, and nothing is sent until you confirm. CVE IDs
  are replaced with "this vulnerability" first. Every raw response goes to `data/app_runs.jsonl` and
  each run's inputs to `data/app_jobs.jsonl`, so **Previous runs** can reopen any run without new
  calls. These two files are git-ignored because they hold whatever text you paste.

The noise floor is the same as the dashboard's: a metric counts as moved when its probability-weighted
severity index shifts by more than the original's own spread across repeats (at least 0.05).

Your Jev key is read from `.env` on the server side and never sent to the browser. The page can only
start runs from its own address: requests need a custom header and a matching `Host`, which blocks
other websites from triggering calls through your browser.

Offline tests (fake Jev client, no API calls):

```bash
.venv/bin/python -m unittest discover -s app -p 'test_*.py' -v
```

- `-m unittest discover`: finds and runs test files automatically.
- `-s app`: searches the `app/` folder.
- `-p 'test_*.py'`: runs only files matching that name pattern.
- `-v`: prints each test's name and result.

## What gets sent to Jev

Each call sends one CVE description and **nothing else that varies**:

- **State:** `{"vulnerability_description": "<NVD description with CVE IDs replaced by 'this vulnerability'>"}`. CVE IDs are never sent, so Jev can't recall a known score.
- **Questions:** 8 fixed `Choice` questions, one per CVSS v3.1 base metric (AV, AC, PR, UI, S, C, I, A). The wording is in `pilot/questions.py`. Options have descriptive names (`network`, `adjacent_network`, …) and code converts them to vector letters.
- **Model:** pinned to `jev-1.14.0` in `pilot/config.py`. Jev has no temperature or seed setting.

Jev is never asked for a numeric score. `pilot/score.py` computes the score from the vector with the
official CVSS v3.1 formula.

## Where results go

| File | Contents |
|---|---|
| `data/cves.jsonl` | One line per pilot CVE: ID (for our records only), description as sent, NVD vector, score, band, CWE type, product. |
| `data/variants.jsonl` | The rewordings (Step 5) and their fact lists. |
| `data/runs.jsonl` | **One line per Jev call**: the exact request, raw response body, model version, request ID, token usage, latency, and the parsed result. Parsing can be redone from this file without new calls. |
| `pilot_report.md` | The summary (Step 6). |

## How to interpret the results

Each Jev call gives, **for each of the 8 metrics**:

- **`choice`:** Jev's top answer, for example `network` → `AV:N`.
- **`probabilities`:** how likely Jev rates each option, summing to 1, for example `{"network": 0.84, "local": 0.16}`. These show small changes even when the top answer stays the same.
- **`confidence`:** how concentrated the probabilities are. This is **not** the chance the answer is correct, and the pilot doesn't use it as a gate.

From the 8 choices we build the vector, for example `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:L`,
then the base score and severity band: None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9,
Critical 9.0–10.0.

**Noise test (same input, repeated):**

- *All 8 runs give the same vector:* Jev is stable on this description.
- *Per-metric agreement:* the share of runs that match the most common answer. Anything below 100% means that metric changes between identical calls.
- *Probability spread:* the range of each option's probability across the 8 runs. In early testing, probabilities moved by about ±0.05–0.07 between identical calls while the top answers stayed the same.
- *Score range and number of severity bands:* the practical effect of any change.
- *Agreement with NVD:* this measures **accuracy**, which is a separate question from **consistency**. Jev can be perfectly consistent and still disagree with NVD.

**Variants (reworded input):**

- Each metric gets a **severity index** from 0 to 1: each option's probability multiplied by its rank (least to most severe), averaged over the runs. For example, AV ranks physical = 0, local = ⅓, adjacent = ⅔, network = 1.
- **Δ** is the variant's index minus the original's. It is shown in **bold** only when it is bigger than the original's own run-to-run range of that index (the "noise floor" row, never below 0.05). **A shift smaller than the noise floor is not evidence of a framing effect.**
- `[L→H]` means the most common answer changed, for example from low to high.
- What to look for is a metric moving **in one direction** consistently, for example alarmist wording raising C/I/A or lowering AC, while downplaying wording does the opposite.
- With 5 CVEs these results are **descriptive only**. The pilot runs no significance tests.

## Generating variants with Gemini (for the full study)

The pilot's variants were written by hand. For the full study, `pilot/reword.py` asks Gemini to
write them, using the prompt in `prompts/v1_llm_prompt.md`. For each CVE, Gemini returns a list of
the facts relevant to each of the 8 metrics, plus 6 variants: `neutral_1`, `neutral_2`,
`neutral_3`, `alarmist`, `downplaying` and `verbose`, each with a fact-by-fact self-check.

You need `GEMINI_API_KEY` in `.env` (see [Provide necessary keys](#provide-necessary-keys)).
The model is set in `pilot/config.py`: `gemini-3.8-flash` at temperature 1.0, which works on a
free-tier key. Run everything from the `pilot/` folder.

> **Status 2026-12-05:** Gemini credits ran out after the pilot. The 300-CVE study set was
> generated offline **three independent times** by the coding agent under the same system
> instruction, not by Gemini. Run 1 is `data/gemini_variants_study_cves.jsonl`; the repeats are
> `data/gemini_variants_study_cves_run2.jsonl` and `..._run3.jsonl`. Each run has 300 records and
> 1,800 variants (900 records / 5,400 variants total). Every record is marked
> `"source": "offline-substitute"` and `"generation_run": 1|2|3`; all three runs are
> approved (below) and have been sent to Jev. The model is logged as
> `litellm/deepseek-flash (offline substitute for Gemini)`. All 5,400 variants pass the automatic
> checks in `pilot/checks.py`; runs 2 and 3 also meet the extra quality gates (verbose at least
> 1.6x, distinct neutrals). **These are the exact sets that Jev assessed**, so they must not be
> edited. Review files: `gemini_review_study_cves.md`, `..._run2.md`,
> `..._run3.md`; `data/study_rewrite_runs.json` is the run manifest. These are not Gemini API
> responses. They are stored with `"ok": true`, so `reword.py` skips them; move or rename the logs
> before a real Gemini rerun. The prompt file was later renamed from
> `prompts/gemini_reword.md` to `prompts/v1_llm_prompt.md`; its text and hash are unchanged, and
> existing logs keep the filename they were made with.
>
> **Approved 2026-12-05:** the user approved all 1,800 variants in run 1 as one batch, not one by
> one. Each record in `data/gemini_variants_study_cves.jsonl` has `"approved": true`,
> `"approved_on": "2026-12-05"` and an `approval_scope` field saying so. Runs 2 and 3
> were approved the same way on 2026-12-08, with `"approved_on": "2026-12-08"`. The run 1
> Jev calls in `data/study_runs.jsonl` were made on 2026-12-05 (local time), before run 1 was
> approved, so their `variant_approved` field says `false`. It records the status at run time; use
> the variants files for the current approval status.
>
> `data/study_runs.jsonl` is 115 MB, over GitHub's 100 MB file limit, so git holds a gzipped copy,
> `data/study_runs.jsonl.gz` (3.4 MB, same content). Read it with Python's `gzip.open(path, "rt")`.
> `run_study.py` appends to the uncompressed file, unpacking it from the `.gz` first if it is
> missing. Runs 2 and 3 have their own logs, `data/study_runs_run2.jsonl` and `..._run3.jsonl`,
> stored the same way. It refuses to mix two sets of variants in one log. After a rerun, refresh the copy with
> `gzip -9 -k -n -f data/study_runs.jsonl` (`-9` best compression, `-k` keep the original,
> `-n` leave out the timestamp so identical data gives an identical file, `-f` overwrite the old copy).

**1. Pick the 300 CVEs** (no API calls):

```bash
../.venv/bin/python select_cves.py
```

This writes `data/study_cves.jsonl`: 30 Low + 90 each of Medium, High and Critical from
`cleaned_dataset/cvss_framing_dataset.csv`. It keeps only CVEs with an NVD-scored label that no other
source disagrees with, leaves out descriptions that contain rating words (low/medium/high/critical)
or IDs such as `VDB-…` or `GHSA-…`, and takes one CVE per repository. It uses a fixed random seed,
so it always picks the same 300. It refuses to overwrite an existing file unless you add `--force`,
so the CVE set can't change halfway through a study.

**2. Generate the variants** (300 Gemini calls, about 1–4 minutes each, so several hours):

```bash
caffeinate -i ../.venv/bin/python reword.py --input ../data/study_cves.jsonl
```

- `caffeinate -i` is a built-in macOS command that keeps the Mac awake until the script finishes.
- `--input` is the file of CVEs to rewrite. Without it, `reword.py` reruns the 5 pilot CVEs, for
  comparison with the hand-written variants.
- It shows the number of calls and the estimated cost, and asks `Proceed? [y/N]` first. Add
  `--yes` to skip the question.
- Only the description is sent. The CVE ID, CVSS vector, score and source code never are.
- Every raw response is saved to `data/gemini_variants_study_cves.jsonl`, with `"approved": false`.
- **Google's "high demand" (503) errors** are handled for you. Each call is retried 4 times.
  A CVE that still fails is tried again at the end of the run. After 3 such failures in a row, the
  script pauses 5 minutes before going on, and after 6 pauses with no success it stops.
- **If it stops** (Ctrl-C, the laptop sleeps, a long Google outage, or the free tier's daily
  limit), run the same command again. It skips the CVEs that already succeeded and retries
  the rest. The last line it prints says how many are still missing.

**3. Review** `gemini_review_study_cves.md`. It shows each original description, Gemini's fact
list, and the 6 variants, marked PASS or FAIL by the automatic checks (versions kept, hedges kept,
"remote" not added or dropped, no rating words, no CVE IDs). A PASS is not an approval. A person
must check that each variant keeps every fact and adds none, especially `verbose`, where new
facts slip in most easily. To rebuild the review file without making any calls, run:

```bash
../.venv/bin/python reword.py --input ../data/study_cves.jsonl --review-only
```

To try the prompt by hand instead (for example in Google AI Studio), paste the **System
instruction** block as the system instructions, the **Response schema** block as the structured
output schema, and the **User message template** filled in with one description.

**4. Send a set to Jev** (16,800 calls, about $0.89 and 20 minutes per run):

```bash
caffeinate -i ../.venv/bin/python run_study.py --run 2
```

- `caffeinate -i` keeps the Mac awake until the script finishes.
- `--run`: which set of rewordings to send, 1 (default), 2 or 3. All three are already done, so this
  reports 0 calls to run.
- It shows the call count and estimated cost and asks first. `--yes` skips the question.
- `--include-unapproved` also sends variants not marked `"approved": true`.

**5. Analyse the Jev runs** (no API calls, a few seconds):

```bash
../.venv/bin/python analyze_study.py --run 1
```

To compare the three runs side by side (also no API calls), run `../.venv/bin/python compare_runs.py`.
It writes `study_comparison.md`, using `analyze_study.py` for every number.

`--run` picks the set: 1 (default), 2 or 3. Runs 2 and 3 use files ending in `_run2` and `_run3`, and
the script stops if the log doesn't match the rewordings. For run 1:

This reads `data/study_runs.jsonl` (or the committed `data/study_runs.jsonl.gz` if the uncompressed
file isn't there) and writes `study_report.md`: noise on identical input, accuracy against NVD, each
variant kind's shift from its original, and sign tests of alarmist, downplaying and verbose against
the 3 neutral paraphrases.

## Description plus code: direct-severity experiment

See [code_direct/README.md](code_direct/README.md) for the separate 15-CVE experiment,
OpenRouter description rewrites, automatic repeated Jev assessment and saved analysis.
It reuses the existing rewrite prompt and Jev client; its inputs and results live under
`code_direct/` and do not change the original pilot logs or reports.

## Project layout

```
pilot/
  config.py        model, CVSS version, repeats, paths
  questions.py     all Jev question wording (the fixed part of every call)
  jev_client.py    description -> raw response + metadata
  parse.py         raw response -> 8 metric letters, vector, probabilities
  score.py         vector -> base score + severity band
  test_call.py     Step 2: one-off test calls
  fetch_cves.py    Step 4.1: pick CVEs from NVD
  run_noise.py     Step 4.2: noise test
  run_variants.py  Step 5: approved variants
  summarize.py     Step 6: writes pilot_report.md
  report_notes.md  written findings and recommendation included in the report
  select_cves.py   picks the 300 full-study CVEs from cleaned_dataset/
  run_study.py     full study: originals + 6 variants x 8 repeats -> data/study_runs[_runN].jsonl
  analyze_study.py full study: saved runs -> study_report[_runN].md (no API calls)
  compare_runs.py  full study: runs 1-3 side by side -> study_comparison.md (no API calls)
  reword.py        writes variants with Gemini (prompt in prompts/v1_llm_prompt.md)
  web.py           read-only web dashboard (stdlib http.server, no Jev calls)
  web/             dashboard frontend: index.html + app.js + style.css (no build step)
app/
  server.py        local web app: study data viewer + confirmed live Jev runs
  analysis.py      saved runs -> per-version stats, noise floor, deltas (no API calls)
  static/          app frontend: index.html + app.js + style.css (no build step)
  test_app.py      offline tests with a fake Jev client
prompts/
  v1_llm_prompt.md the LLM prompt that writes variants for the full study (see above)
data/              inputs and every raw Jev response (see above)
setup_keys.sh      asks for your API keys and saves them to .env
CLAUDE.md          project state and ground rules for Claude Code
CLAUDE_pilot.md    the original pilot plan, kept for the record
```
