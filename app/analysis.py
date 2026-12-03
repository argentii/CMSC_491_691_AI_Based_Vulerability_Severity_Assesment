"""Turn saved metric-wise Jev runs into what the app shows. No API calls, no SDK imports.

Input is a list of *normalized* runs (see `normalize`) plus the versions in display order.
The output shape is the same for the saved study data and for live runs made in the app,
so the frontend renders both the same way.

Noise floor: the same severity-index approach as pilot/web.py and summarize.py. Each metric's
options are ordered least -> most severe; a run's index is the probability-weighted position
(0..1). A version's change on a metric counts as "beyond noise" when its mean index moves
further from the original's than the original's own repeats spread (at least MIN_FLOOR).
"""
from collections import Counter

ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
# Least -> most severe option letters per metric (same as pilot/web.py).
SEV = {"AV": "PLAN", "AC": "HL", "PR": "HLN", "UI": "RN", "S": "UC", "C": "NLH", "I": "NLH", "A": "NLH"}
MIN_FLOOR = 0.05
NAMES = {
    "AV": ("Attack vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"N": "None", "L": "Low", "H": "High"}),
    "I": ("Integrity", {"N": "None", "L": "Low", "H": "High"}),
    "A": ("Availability", {"N": "None", "L": "Low", "H": "High"}),
}


def letters(vector):
    """'CVSS:3.1/AV:N/...' -> {'AV': 'N', ...}; None if it isn't a full v3.1 base vector."""
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        return None
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
    except ValueError:
        return None
    if set(parts) != set(ORDER) or any(parts[m] not in SEV[m] for m in ORDER):
        return None
    return parts


def normalize(record, parse_fn):
    """One raw log line -> {variant_id, ok, metrics, probs, vector, score, error}.

    Re-parses the raw response body with `parse_fn` (metricwise.parse) when it is present,
    so a parser fix applies to old runs without new calls.
    """
    parsed = None
    if record.get("ok") and record.get("body") is not None:
        parsed = parse_fn(record["body"])
    elif record.get("ok"):
        parsed = record.get("parsed")
    valid = bool(parsed and parsed.get("valid"))
    return {
        "variant_id": record.get("variant_id"),
        "repeat": record.get("repeat"),
        "ok": valid,
        "metrics": parsed.get("metrics") if valid else None,
        "probs": (parsed.get("metric_probabilities") or parsed.get("probabilities")) if valid else None,
        "vector": parsed.get("vector") if valid else None,
        "score": parsed.get("score") if valid else None,
        "error": None if valid else ((parsed or {}).get("error") or record.get("error") or "API error"),
    }


def _sev(run, m):
    k = len(SEV[m]) - 1
    return sum((run["probs"][m].get(o) or 0) * i / k for i, o in enumerate(SEV[m]))


def _stats(runs, score_fn):
    vectors = Counter(r["vector"] for r in runs)
    (modal, modal_n), *rest = vectors.most_common()
    modal_score, modal_band = score_fn(modal)
    scores = [r["score"] for r in runs]
    metrics = {}
    for m in ORDER:
        cnt = Counter(r["metrics"][m] for r in runs)
        top = cnt.most_common(1)[0][0]
        sev = [_sev(r, m) for r in runs]
        metrics[m] = {
            "modal": top, "agree": cnt[top],
            "mean_p": {o: sum(r["probs"][m].get(o) or 0 for r in runs) / len(runs) for o in SEV[m]},
            "sev": sum(sev) / len(sev), "sev_range": max(sev) - min(sev),
        }
    return {
        "n": len(runs), "modal_vector": modal, "modal_count": modal_n,
        "modal_tie": bool(rest and rest[0][1] == modal_n),
        "distinct_vectors": len(vectors), "modal_score": modal_score, "modal_band": modal_band,
        "score_mean": sum(scores) / len(scores), "score_lo": min(scores), "score_hi": max(scores),
        "metrics": metrics,
    }


def analyze(versions, runs, score_fn, reference_vector=None):
    """versions: [{id, label, text}] with the original first. runs: normalized runs."""
    by_id = {v["id"]: [] for v in versions}
    errors = Counter()
    for r in runs:
        if r["variant_id"] not in by_id:
            continue
        if r["ok"]:
            by_id[r["variant_id"]].append(r)
        else:
            errors[r["variant_id"]] += 1

    out = []
    for v in versions:
        rs = by_id[v["id"]]
        out.append({**v, "errors": errors[v["id"]], "stats": _stats(rs, score_fn) if rs else None})

    base = out[0]["stats"] if out else None
    floor = None
    if base:
        floor = {m: max(base["metrics"][m]["sev_range"], MIN_FLOOR) for m in ORDER}
        for item in out[1:]:
            st = item["stats"]
            if not st:
                continue
            item["delta_score"] = st["score_mean"] - base["score_mean"]
            deltas = {}
            for m in ORDER:
                d = st["metrics"][m]["sev"] - base["metrics"][m]["sev"]
                o, n = base["metrics"][m]["modal"], st["metrics"][m]["modal"]
                deltas[m] = {"delta": d, "beyond": abs(d) > floor[m], "change": None if o == n else [o, n]}
            item["metric_deltas"] = deltas
            item["beyond_any"] = any(x["beyond"] for x in deltas.values())

    ref = None
    ref_letters = letters(reference_vector) if reference_vector else None
    if ref_letters:
        s, b = score_fn(reference_vector)
        ref = {"vector": reference_vector, "letters": ref_letters, "score": s, "band": b}
    return {
        "order": ORDER, "sev_order": SEV,
        "names": {m: {"name": n, "options": o} for m, (n, o) in NAMES.items()},
        "noise_floor": floor, "reference": ref, "versions": out,
    }
