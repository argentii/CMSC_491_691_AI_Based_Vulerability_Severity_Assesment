"""Full study: send each study CVE's original description and its 6 variants to Jev,
STUDY_REPEATS times each. Appends one line per call to data/study_runs.jsonl.

Usage: python run_study.py [--include-unapproved] [--yes]
  --include-unapproved  also run variants not marked "approved": true (default: originals plus
                        approved variants only). Each record keeps variant_approved and
                        variant_source, so unapproved runs can be filtered out later.
  --yes                 skip the confirmation prompt
Already-completed (cve, variant, repeat) triples are skipped, so a rerun resumes after a stop.
If the uncompressed log is missing (e.g. a fresh clone), finished calls are read from the committed
.gz, which is unpacked before anything new is appended.
One log holds one set of variants: the script refuses to run if the log has different text for the
same CVE and variant. To run another set, change both STUDY_VARIANTS_PATH and STUDY_RUNS_PATH.
Only the description text is sent; the CVE ID never is.
"""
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
include_unapproved = "--include-unapproved" in sys.argv

cves = [json.loads(l) for l in open(config.STUDY_CVES_PATH) if l.strip()]
gen = {}
for l in open(config.STUDY_VARIANTS_PATH):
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

runs_path = config.STUDY_RUNS_PATH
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
             "It belongs to another set of variants. Set STUDY_RUNS_PATH in config.py to a new file.")

todo = [(inp, i) for inp in inputs for i in range(config.STUDY_REPEATS)
        if (inp[0], inp[1], i) not in done]
n_total = len(inputs) * config.STUDY_REPEATS
est_tokens = len(todo) * 1352  # input tokens per call seen in the pilot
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
if "--yes" not in sys.argv and input("Proceed? [y/N] ").strip().lower() != "y":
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
                   repeat=i, variant_approved=approved, variant_source=source)
        rec["parsed"] = parse(rec.get("body"))
        errors += not (rec["ok"] and rec["parsed"]["valid"])
        f.write(json.dumps(rec) + "\n")
        f.flush()
        if n % 200 == 0 or n == len(todo):
            print(f"  {n}/{len(todo)} done, {errors} errors/invalid")
