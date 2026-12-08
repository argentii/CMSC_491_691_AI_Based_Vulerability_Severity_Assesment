"""Full study: send each study CVE's original description and its 6 variants to Jev,
STUDY_REPEATS times each. Appends one line per call to data/study_runs.jsonl (run 1) or
data/study_runs_runN.jsonl (runs 2 and 3).

Usage: python run_study.py [--run N] [--include-unapproved] [--yes]
  --run N               which set of rewrites to send: 1 (default), 2 or 3. Each has its own log,
                        and each sends the originals again, so it has its own noise baseline.
  --include-unapproved  also run variants not marked "approved": true (default: originals plus
                        approved variants only). Each record keeps variant_approved and
                        variant_source, so unapproved runs can be filtered out later.
  --yes                 skip the confirmation prompt
Already-completed (cve, variant, repeat) triples are skipped, so a rerun resumes after a stop.
If the uncompressed log is missing (e.g. a fresh clone), finished calls are read from the committed
.gz, which is unpacked before anything new is appended.
One log holds one set of variants: the script refuses to run if the log has different text for the
same CVE and variant.
Only the description text is sent; the CVE ID never is.
"""
import argparse
import gzip
import json
import re
import shutil
import sys

import config
import jev_client
import questions
from parse import parse

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
ap = argparse.ArgumentParser()
ap.add_argument("--run", type=int, choices=config.STUDY_RUN_NUMBERS, default=1)
ap.add_argument("--include-unapproved", action="store_true")
ap.add_argument("--yes", action="store_true")
args = ap.parse_args()
include_unapproved = args.include_unapproved
variants_path, runs_path, _ = config.study_paths(args.run)

cves = [json.loads(l) for l in open(config.STUDY_CVES_PATH) if l.strip()]
gen = {}
for l in open(variants_path):
    if l.strip():
        r = json.loads(l)
        gen[r["cve_id"]] = r

# Build the inputs: (cve_id, variant name, text, approved, source)
inputs, skipped_unapproved = [], 0
for c in cves:
    inputs.append((c["cve_id"], "original", c["description"], True, "nvd"))
    rec = gen.get(c["cve_id"])
    if not rec or not rec.get("ok"):
        continue
    for v in rec["parsed"]["variants"]:
        approved = bool(rec.get("approved"))
        if not approved and not include_unapproved:
            skipped_unapproved += 1
            continue
        inputs.append((c["cve_id"], v["variant"], v["text"], approved, rec.get("source", "gemini")))

bad = [(cid, name) for cid, name, text, *_ in inputs if CVE_ID.search(text)]
if bad:
    sys.exit(f"Refusing to run: CVE IDs found in the text of {bad[:5]}")

gz_path = runs_path.with_suffix(".jsonl.gz")
restore = not runs_path.exists() and gz_path.exists()
states = {(cid, name): questions.state(text) for cid, name, text, *_ in inputs}
done, mismatched = set(), set()
if restore or runs_path.exists():
    with (gzip.open(gz_path, "rt") if restore else open(runs_path)) as f:
        for l in f:
            r = json.loads(l)
            if not r.get("ok"):
                continue
            key = (r["cve_id"], r["variant"])
            if key in states and r["request"]["state"] != states[key]:
                mismatched.add(key)
            done.add((*key, r["repeat"]))
if mismatched:
    sys.exit(f"Refusing to run: {gz_path.name if restore else runs_path.name} has different text for "
             f"{len(mismatched)} of these inputs, e.g. {sorted(mismatched)[:3]}.\n"
             f"It doesn't belong to {variants_path.name}.")

todo = [(inp, i) for inp in inputs for i in range(config.STUDY_REPEATS)
        if (inp[0], inp[1], i) not in done]
n_total = len(inputs) * config.STUDY_REPEATS
est_tokens = len(todo) * 1352  # input tokens per call seen in the pilot
print(f"Run {args.run}: {variants_path.name} -> {runs_path.name}")
print(f"{len(cves)} CVEs, {len(inputs)} inputs ({sum(i[1] == 'original' for i in inputs)} originals, "
      f"{sum(i[1] != 'original' for i in inputs)} variants, {sum(not i[3] for i in inputs)} of them unapproved)")
if skipped_unapproved:
    print(f"  {skipped_unapproved} unapproved variants left out (add --include-unapproved to run them)")
print(f"{len(inputs)} inputs x {config.STUDY_REPEATS} repeats = {n_total} calls; "
      f"{n_total - len(todo)} already done, {len(todo)} to run (model {config.JEV_MODEL})")
print(f"Estimated cost: ~{est_tokens / 1e6:.1f}M input tokens = ~${est_tokens / 1e6 * config.JEV_PRICE_IN:.2f} "
      f"(price as of {config.JEV_PRICE_AS_OF}; output is free)")
if not todo:
    sys.exit(0)
if not args.yes and input("Proceed? [y/N] ").strip().lower() != "y":
    sys.exit("aborted")

if restore:  # unpack to a temporary name first, so a stop here can't leave a partial log
    tmp = runs_path.with_suffix(".jsonl.tmp")
    with gzip.open(gz_path, "rb") as src, open(tmp, "wb") as dst:
        shutil.copyfileobj(src, dst)
    tmp.replace(runs_path)
    print(f"Restored {runs_path.name} from {gz_path.name}")

errors = 0
with open(runs_path, "a") as f:
    for n, ((cid, name, text, approved, source), i) in enumerate(todo, 1):
        rec = jev_client.call(text)  # description text only; the ID is never sent
        rec.update(run_type="study", cve_id=cid, variant=name, variant_id=f"{cid}:{name}",
                   repeat=i, variant_approved=approved, variant_source=source,
                   generation_run=args.run)
        rec["parsed"] = parse(rec.get("body"))
        errors += not (rec["ok"] and rec["parsed"]["valid"])
        f.write(json.dumps(rec) + "\n")
        f.flush()
        if n % 200 == 0 or n == len(todo):
            print(f"  {n}/{len(todo)} done, {errors} errors/invalid")
