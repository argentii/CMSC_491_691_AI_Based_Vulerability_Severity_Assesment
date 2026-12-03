"""Step 2: Jev test call(s) on one NVD description (CVE ID stripped). Logs every call to runs.jsonl.

    python test_call.py [CVE_ID] [REPEATS] [--raw] [--verbose]
"""
import argparse
import json
import os
import re
import shutil
import sys
import textwrap
from collections import Counter

import requests
from cvss import CVSS3
from cvss.constants3 import METRICS_VALUES

import config
import jev_client
from parse import parse
from questions import OPTION_TO_LETTER
from score import score

NAMES = {"AV": "Attack vector", "AC": "Attack complexity", "PR": "Privileges required",
         "UI": "User interaction", "S": "Scope", "C": "Confidentiality", "I": "Integrity",
         "A": "Availability"}
LETTER_TO_OPTION = {m: {l: o for o, l in opts.items()} for m, opts in OPTION_TO_LETTER.items()}
CVE_RE = r"CVE-\d{4}-\d{4,}"

# ---------- terminal styling (stdlib only; off when piped or NO_COLOR is set) ----------
COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
WIDTH = min(shutil.get_terminal_size((100, 24)).columns, 120)


def st(text, *codes):
    return f"\033[{';'.join(codes)}m{text}\033[0m" if COLOR and codes else str(text)


BOLD, DIM, RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN = "1", "2", "31", "32", "33", "34", "35", "36"
BAND_STYLE = {"None": (DIM,), "Low": (GREEN,), "Medium": (YELLOW,), "High": (RED,),
              "Critical": (MAGENTA, BOLD)}


def band_tag(s, b):
    return st(f"{s:>4} {b}", *BAND_STYLE.get(b, ()))


def bar(p, width=16):
    full = round(p * width)
    style = GREEN if p >= 0.8 else YELLOW if p >= 0.6 else RED
    return st("█" * full, style) + st("░" * (width - full), DIM)


def header(title, sub):
    inner = WIDTH - 2
    print(st("╭" + "─" * inner + "╮", CYAN))
    for line in (st(title, BOLD), sub):
        pad = inner - 2 - len(re.sub(r"\033\[[0-9;]*m", "", line))
        print(st("│", CYAN) + " " + line + " " * max(pad, 0) + " " + st("│", CYAN))
    print(st("╰" + "─" * inner + "╯", CYAN))


def section(title):
    print("\n" + st(f"── {title} ", BOLD) + st("─" * max(WIDTH - len(title) - 4, 0), DIM))


def sub(title):
    print("\n  " + st(f"▸ {title}", CYAN, BOLD))


def kv(key, value, indent=4):
    print(" " * indent + st(f"{key:<22}", DIM) + " " + str(value))


def block(text, indent=6, style=()):
    """Print text verbatim (line breaks kept), wrapped to the terminal and indented."""
    pad = " " * indent
    for line in str(text).splitlines() or [""]:
        wrapped = textwrap.wrap(line, WIDTH - indent - 1, break_on_hyphens=False) or [""]
        for w in wrapped:
            print(pad + st(w, *style))


# ---------- verbose-only views ----------
def v_nvd(resp, cve, raw_desc, desc, nvd_metric):
    section("NVD fetch")
    kv("Request URL", resp.url)
    kv("HTTP status", resp.status_code)
    kv("NVD record", f"{cve.get('vulnStatus')} · published {cve.get('published')} · "
                     f"last modified {cve.get('lastModified')}")
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w["description"]})
    kv("CWE", ", ".join(cwes) or "none listed")
    for m in cve["metrics"].get("cvssMetricV31", []):
        used = m is nvd_metric
        kv(f"v3.1 {m.get('type')}",
           f"{m['cvssData']['vectorString']}  {m['cvssData']['baseScore']}  source {m.get('source')}"
           + (st("  ← used for comparison", GREEN) if used else ""))
    if not cve["metrics"].get("cvssMetricV31"):
        kv("v3.1 vector", st("none", DIM))
    sub("Raw English description from NVD (verbatim)")
    block(raw_desc, style=(DIM,))
    sub("CVE ID removal")
    found = re.findall(CVE_RE, raw_desc)
    if found:
        for f, c in Counter(found).items():
            kv(f, f'replaced with "this vulnerability" ({c}×)', indent=6)
    else:
        print("      no CVE IDs in the text; nothing replaced")
    saved = next((json.loads(l) for l in open(config.CVES_PATH)
                  if json.loads(l).get("cve_id") == cve["id"]), None) if config.CVES_PATH.exists() else None
    if saved:
        same = saved["description"] == desc
        kv("vs data/cves.jsonl", st("identical to the text the pilot runs used", GREEN) if same else
           st("DIFFERS from the text the pilot runs used (NVD edited it since)", YELLOW), indent=6)
    else:
        kv("vs data/cves.jsonl", "not one of the pilot CVEs", indent=6)


def v_request(rec):
    req = rec["request"]
    sub("Request: exact payload sent to Jev")
    kv("model", req["model"], indent=6)
    for key, val in req["state"].items():
        kv(f"state.{key}", f"({len(val)} characters, verbatim below)", indent=6)
        block(val, indent=8)
    for qk, q in req["questions"].items():
        print()
        kv(f"questions.{qk}", st(f"{NAMES.get(qk, '')} · type={q.get('type')}", BOLD), indent=6)
        for field, val in q.items():
            if field == "type":
                continue
            if isinstance(val, dict):
                print(" " * 8 + st(f"{field}:", DIM))
                for opt, text in val.items():
                    print(" " * 10 + st(opt, BOLD))
                    block(text, indent=12)
            else:
                print(" " * 8 + st(f"{field}:", DIM))
                block(val, indent=10)


def v_meta(rec):
    sub("Call metadata")
    s = rec.get("settings", {})
    kv("ok", st("yes", GREEN) if rec["ok"] else st("NO", RED), indent=6)
    kv("timestamp (UTC)", rec.get("timestamp"), indent=6)
    kv("model requested", s.get("model"), indent=6)
    if rec["ok"]:
        served = rec.get("model_version")
        kv("model served", served if served == s.get("model") else st(f"{served} (differs!)", YELLOW), indent=6)
        kv("request ID", rec.get("request_id"), indent=6)
    kv("SDK version", f"typesafe-sdk {s.get('sdk')}", indent=6)
    kv("max retries", f"{s.get('max_retries')} (SDK retries 408/429/5xx, honours retry-after)", indent=6)
    kv("latency", f"{rec.get('latency_s')} s (includes any retries)", indent=6)
    u = rec.get("usage") or {}
    if u:
        kv("tokens", f"{u.get('input_tokens')} input · {u.get('output_tokens')} output", indent=6)
        kv("cost", f"${u.get('input_tokens', 0) * config.JEV_PRICE_IN / 1e6:.7f} "
                   f"({u.get('input_tokens')} × ${config.JEV_PRICE_IN}/M input; output free; "
                   f"price as of {config.JEV_PRICE_AS_OF}, may have changed)", indent=6)
    if not rec["ok"]:
        kv("error type", st(rec.get("error_type"), RED), indent=6)
        kv("HTTP status", rec.get("status"), indent=6)
        kv("error", st(rec.get("error"), RED), indent=6)


def v_response(rec):
    sub("Response: answers (every option, as returned)")
    body = rec.get("body") or {}
    for m, ans in (body.get("answers") or {}).items():
        print()
        kv(f"{m:<3}{NAMES.get(m, '')}",
           f"choice={st(ans.get('choice'), BOLD)}  confidence={ans.get('confidence')}  type={ans.get('type')}",
           indent=6)
        for opt, p in (ans.get("probabilities") or {}).items():
            mark = st("▶", GREEN) if opt == ans.get("choice") else " "
            print(f"        {mark} {opt:<18}{bar(p)} {p:>5.2f}")
    sub("Response: raw body (verbatim, as stored in runs.jsonl)")
    block(rec.get("raw"), style=(DIM,))


def v_parse(parsed, body):
    sub("Parse: option name → vector letter")
    answers = (body or {}).get("answers") or {}
    for m in OPTION_TO_LETTER:
        choice = (answers.get(m) or {}).get("choice")
        letter = parsed["metrics"].get(m) if parsed["valid"] else OPTION_TO_LETTER[m].get(choice)
        probs = "  ".join(f"{o}→{l}" for o, l in OPTION_TO_LETTER[m].items())
        res = st(f"{m}:{letter}", BOLD) if letter else st("unmapped", RED)
        print(f"      {m:<3} {str(choice):<18} → {res:<6}   " + st(f"map: {probs}", DIM))
    kv("valid", st("yes", GREEN) if parsed["valid"] else st(f"NO: {parsed['error']}", RED), indent=6)
    if parsed["valid"]:
        kv("vector", parsed["vector"], indent=6)


def v_score(vector):
    sub("Score: CVSS v3.1 base score, step by step")
    c = CVSS3(vector)
    m = c.metrics
    changed = m["S"] == "C"
    w = {k: float(METRICS_VALUES[k][m[k]]) for k in ("AV", "AC", "UI", "C", "I", "A")}
    w["PR"] = {"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]] if changed else float(METRICS_VALUES["PR"][m["PR"]])
    for k in ("AV", "AC", "PR", "UI", "C", "I", "A"):
        note = " (scope changed raises PR weight)" if k == "PR" and changed and m["PR"] != "N" else ""
        print(f"      {k:<3}{m[k]} = {LETTER_TO_OPTION[k][m[k]]:<18} weight {w[k]:.2f}{note}")
    print(f"      S  {m['S']} = {LETTER_TO_OPTION['S'][m['S']]}")
    iss, imp, exp = float(c.isc_base), float(c.isc), float(c.esc)
    print()
    print(f"      Exploitability = 8.22 × {w['AV']} × {w['AC']} × {w['PR']} × {w['UI']}"
          f" = {st(f'{exp:.4f}', BOLD)}")
    print(f"      ISS            = 1 − (1 − {w['C']}) × (1 − {w['I']}) × (1 − {w['A']})"
          f" = {st(f'{iss:.4f}', BOLD)}")
    if changed:
        print(f"      Impact         = 7.52 × (ISS − 0.029) − 3.25 × (ISS − 0.02)^15"
              f" = {st(f'{imp:.4f}', BOLD)}   (scope changed)")
    else:
        print(f"      Impact         = 6.42 × ISS = {st(f'{imp:.4f}', BOLD)}   (scope unchanged)")
    s, b = score(vector)
    if imp <= 0:
        rule = "Impact ≤ 0, so base score = 0"
    elif changed:
        rule = f"roundup(min(1.08 × ({imp:.4f} + {exp:.4f}), 10))"
    else:
        rule = f"roundup(min({imp:.4f} + {exp:.4f}, 10))"
    print(f"      Base score     = {rule} = {band_tag(s, b)}")
    print(st("      roundup = smallest number with one decimal ≥ the input; "
             "bands: None 0 · Low 0.1–3.9 · Medium 4–6.9 · High 7–8.9 · Critical 9–10", DIM))


# ---------- args ----------
ap = argparse.ArgumentParser(description="Send one CVE description to Jev and show the result.")
ap.add_argument("cve_id", nargs="?", default="CVE-2023-38545", help="CVE to fetch from NVD (ID is never sent to Jev)")
ap.add_argument("repeats", nargs="?", type=int, default=1, help="number of Jev calls (default 1)")
ap.add_argument("--raw", action="store_true", help="also print each raw Jev response body")
ap.add_argument("-v", "--verbose", action="store_true",
                help="show everything: NVD fetch, exact request, metadata, every probability, "
                     "parse mapping and score calculation, for every call")
args = ap.parse_args()

# ---------- fetch from NVD ----------
r = requests.get(config.NVD_API, params={"cveId": args.cve_id}, timeout=30)
r.raise_for_status()
vulns = r.json().get("vulnerabilities") or []
if not vulns:
    sys.exit(f"NVD has no record for {args.cve_id}")
cve = vulns[0]["cve"]
raw_desc = next(d["value"] for d in cve["descriptions"] if d["lang"] == "en")
desc = re.sub(CVE_RE, "this vulnerability", raw_desc)
nvd_metric = next((m for m in cve["metrics"].get("cvssMetricV31", []) if m.get("type") == "Primary"), None)
nvd = nvd_metric["cvssData"]["vectorString"] if nvd_metric else None
nvd_letters = dict(p.split(":") for p in nvd.split("/")[1:]) if nvd else {}

header("Jev test call" + (" · verbose" if args.verbose else ""),
       f"{args.cve_id} {st('(ID kept locally, not sent)', DIM)}   model {config.JEV_MODEL}   "
       f"{args.repeats} call{'s' if args.repeats != 1 else ''}")

if args.verbose:
    v_nvd(r, cve, raw_desc, desc, nvd_metric)
else:
    section("Description sent")
    for para in desc.splitlines() or [""]:
        print(textwrap.fill(para, WIDTH - 2, initial_indent="  ", subsequent_indent="  ") if para.strip() else "")

# ---------- calls ----------
if not args.verbose:
    section("Calls")
results = []
total_tokens = 0
for i in range(args.repeats):
    rec = jev_client.call(desc)
    rec.update(run_type="test", cve_id=args.cve_id)  # ID kept locally only, never sent
    parsed = parse(rec.get("body"))
    rec["parsed"] = parsed
    with open(config.RUNS_PATH, "a") as f:
        f.write(json.dumps(rec) + "\n")
    valid = rec["ok"] and parsed["valid"]
    total_tokens += (rec.get("usage") or {}).get("input_tokens", 0)
    if args.verbose:
        section(f"Call {i + 1} of {args.repeats}")
        v_request(rec)
        v_meta(rec)
        if rec["ok"]:
            v_response(rec)
            v_parse(parsed, rec.get("body"))
        else:
            sub("Response: raw error body")
            block(rec.get("raw") or "(empty)", style=(RED,))
        if valid:
            v_score(parsed["vector"])
    tag = f"  run {i + 1:>2}/{args.repeats}"
    if valid:
        s, b = score(parsed["vector"])
        print(("\n" if args.verbose else "") +
              f"{tag}  {st('✓', GREEN)}  {rec['latency_s']:>5.2f}s  {rec['usage']['input_tokens']} tok  "
              f"{st(parsed['vector'].removeprefix('CVSS:3.1/'), DIM)}  {band_tag(s, b)}")
        results.append(parsed)
    else:
        why = rec.get("error") if not rec["ok"] else parsed["error"]
        print(f"{tag}  {st('✗', RED)}  {st(why, RED)}")
    if args.raw and not args.verbose:
        print(textwrap.indent(json.dumps(rec.get("body"), indent=2), "      "))

if not results:
    sys.exit(st("\nNo valid responses. Details are in data/runs.jsonl.", RED))

# ---------- per-metric table ----------
n = len(results)
show_alt = WIDTH >= 96
section("Per metric" + (f" (most common answer over {n} runs, mean probability)" if n > 1 else ""))
cols = f"  {'':<3}{'Metric':<21}{'Jev':<18}{'probability':<22}"
if n > 1:
    cols += f"{'runs':<6}"
if show_alt:
    cols += f"{'runner-up':<20}"
print(st(cols + "NVD", DIM))

matches = 0
for m in OPTION_TO_LETTER:
    top, cnt = Counter(p["metrics"][m] for p in results).most_common(1)[0]
    mean = {l: sum(p["probabilities"][m].get(l, 0) for p in results) / n for l in OPTION_TO_LETTER[m].values()}
    alt = max((l for l in mean if l != top), key=mean.get)
    line = (f"  {st(f'{m:<3}', BOLD)}{NAMES[m]:<21}{st(f'{LETTER_TO_OPTION[m][top]:<18}', BOLD)}"
            f"{bar(mean[top])} {mean[top]:>4.0%}  ")
    if n > 1:
        line += st(f"{cnt}/{n}".ljust(6), GREEN if cnt == n else YELLOW)
    if show_alt:
        line += st(f"{LETTER_TO_OPTION[m][alt]} {mean[alt]:.0%}".ljust(20), DIM)
    if m in nvd_letters:
        ok = nvd_letters[m] == top
        matches += ok
        line += st("✓ ", GREEN) + LETTER_TO_OPTION[m][top] if ok else st("✗ " + LETTER_TO_OPTION[m][nvd_letters[m]], RED)
    print(line)

# ---------- verdict ----------
section("Result")
vectors = Counter(p["vector"] for p in results)
modal = vectors.most_common(1)[0][0]
scores = sorted({score(v) for v in vectors})
label = "Jev" if n == 1 else "Jev (most common)"
print(f"  {label:<18}{modal}  {band_tag(*score(modal))}")
if nvd:
    print(f"  {'NVD':<18}{nvd}  {band_tag(*score(nvd))}")
    print(f"  {'Agreement':<18}{matches}/8 metrics match NVD")
else:
    print(f"  {'NVD':<18}{st('no NVD v3.1 primary vector', DIM)}")
if n > 1:
    same = len(vectors) == 1
    print(f"  {'Consistency':<18}" + (st(f"all {n} valid runs gave the same vector", GREEN) if same else
          st(f"{len(vectors)} distinct vectors; scores {scores[0][0]}–{scores[-1][0]}, "
             f"{len({b for _, b in scores})} band(s)", YELLOW)))
failed = args.repeats - n
if failed:
    print(f"  {'Errors':<18}" + st(f"{failed} of {args.repeats} calls failed or were invalid", RED))
if args.verbose:
    print(f"  {'Total cost':<18}${total_tokens * config.JEV_PRICE_IN / 1e6:.7f} "
          f"for {total_tokens} input tokens (price as of {config.JEV_PRICE_AS_OF}, may have changed)")
print(st(f"\n  Saved {args.repeats} record{'s' if args.repeats != 1 else ''} to {config.RUNS_PATH}", DIM))
