"""Pilot settings. Jev values are filled in once the API details are confirmed (Step 2)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
CVES_PATH = DATA / "cves.jsonl"
VARIANTS_PATH = DATA / "variants.jsonl"
RUNS_PATH = DATA / "runs.jsonl"
REPORT_PATH = ROOT / "pilot_report.md"

CVSS_VERSION = "3.1"
REPEATS = 8
N_NOISE_CVES = 15

# --- Jev (from docs.typesafe.ai, 2026-11-08) ---
# Pinned version, not the moving `jev-latest` alias, so answers can't change mid-study.
JEV_MODEL = "jev-1.14.0"
JEV_MAX_RETRIES = 4  # SDK retries 408/429/5xx with backoff and honours retry-after
# Disclaimer: hardcoded price as of 2026-12-03, not fetched live. TypeSafe may change it; check the
# current price before quoting costs, and update both lines below when it changes.
JEV_PRICE_IN = 0.042  # USD per million input tokens; output tokens are free
JEV_PRICE_AS_OF = "2026-12-03"
# Jev exposes no temperature or seed, so nothing to fix: the noise test measures natural variation.

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# --- Gemini (writes variants for the full study; see prompts/v1_llm_prompt.md) ---
# Chosen 2026-11-22. gemini-2.5-pro is closed to new API keys (HTTP 404), and gemini-3.1-pro-preview
# has no free-tier quota (HTTP 429, limit 0). gemini-3.8-flash works on the free tier.
# The exact modelVersion Gemini reports is logged on every call.
GEMINI_MODEL = "gemini-3.8-flash"
GEMINI_TEMPERATURE = 1.0  # Google's default for Gemini 3; lower values can cause looping
GEMINI_MAX_RETRIES = 4
# If this many CVEs in a row fail with a server error (e.g. 503 "high demand") even after their
# retries, pause before trying more. Give up after this many pauses with no success in between.
GEMINI_OVERLOAD_STREAK = 3
GEMINI_OVERLOAD_PAUSE_S = 300        # 5 minutes
GEMINI_OVERLOAD_MAX_PAUSES = 6       # about 30 minutes of pauses in a row, then stop
# Pricing used only for the cost estimate (USD per million tokens; thinking tokens bill as output).
# 0 because the key is on the free tier. Set real prices here if billing is turned on.
GEMINI_PRICE_IN, GEMINI_PRICE_OUT = 0.0, 0.0
PROMPT_PATH = ROOT / "prompts" / "v1_llm_prompt.md"
GEMINI_PATH = DATA / "gemini_variants.jsonl"   # one line per Gemini call: raw + parsed + checks
GEMINI_REVIEW_PATH = ROOT / "gemini_review.md"  # side-by-side for human review

# --- Full-study CVE selection (select_cves.py) ---
DATASET_PATH = ROOT / "cleaned_dataset" / "cvss_framing_dataset.csv"
STUDY_CVES_PATH = DATA / "study_cves.jsonl"
SELECT_SEED = 491  # fixed, so the selection can be reproduced exactly

# --- Full-study Jev runs (run_study.py) ---
STUDY_REPEATS = 8  # chosen 2026-12-05 (pilot report suggested 10)
STUDY_COMPARISON_PATH = ROOT / "study_comparison.md"  # written by compare_runs.py
STUDY_RUN_NUMBERS = (1, 2, 3)  # independent sets of rewrites of the same 300 CVEs


def study_paths(run: int):
    """(variants file, Jev log, report) for one set of rewrites. Run 1's names have no suffix."""
    s = "" if run == 1 else f"_run{run}"
    return (DATA / f"gemini_variants_study_cves{s}.jsonl", DATA / f"study_runs{s}.jsonl",
            ROOT / f"study_report{s}.md")
