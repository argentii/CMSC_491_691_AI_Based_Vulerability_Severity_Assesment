"""Read-only web dashboard for the pilot data. Python stdlib only — no new dependencies.

Serves a single-page viewer (pilot/web/) plus a JSON bundle built from data/*.jsonl.
Makes NO Jev calls and never reads .env; everything shown comes from saved runs.

Usage: python web.py            # http://127.0.0.1:8034
       python web.py --port 9000 --host 0.0.0.0   (bind wider than localhost: anyone on
       the network can read the data; only do this deliberately)
"""
import argparse
import json
import sys
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config  # noqa: E402
from checks import check_text  # noqa: E402
from parse import ORDER  # noqa: E402
from score import score  # noqa: E402

WEB = Path(__file__).resolve().parent / "web"
KINDS = ["neutral", "alarmist", "downplaying", "verbose"]
GEMINI_VARIANTS_PATH = config.DATA / "gemini_pilot_variants.jsonl"  # approved Gemini variants run on Jev
# Least -> most severe option letters per metric, for the 0..1 severity index (see summarize.py).
SEV = {"AV": "PLAN", "AC": "HL", "PR": "HLN", "UI": "RN", "S": "UC", "C": "NLH", "I": "NLH", "A": "NLH"}
MIN_FLOOR = 0.05  # same noise floor as summarize.py


def load(path):
    return [json.loads(l) for l in open(path) if l.strip()] if path.exists() else []


def ok_runs(rs):
    return [r for r in rs if r.get("ok") and (r.get("parsed") or {}).get("valid")]


def letters(vector):
    return dict(p.split(":") for p in vector.split("/")[1:])


def trim_run(r):
    """Keep only what the UI needs; raw/request stay out of the JSON bundle."""
    p = r.get("parsed") or {}
    out = {
        "timestamp": r.get("timestamp"), "latency_s": r.get("latency_s"),
        "request_id": r.get("request_id"), "model_version": r.get("model_version"),
        "repeat": r.get("repeat"), "ok": r.get("ok"), "valid": p.get("valid"),
        "error": p.get("error") or (None if r.get("ok") else "api error"),
        "input_tokens": (r.get("usage") or {}).get("input_tokens"),
    }
    if p.get("valid"):
        s, b = score(p["vector"])
        out.update(vector=p["vector"], metrics=p["metrics"], probabilities=p["probabilities"],
                   score=s, band=b)
    return out


def sev_values(rs, m):
    k = len(SEV[m]) - 1
    return [sum(r["parsed"]["probabilities"][m].get(o, 0) * i / k for i, o in enumerate(SEV[m])) for r in rs]


def sev_index(rs, m):
    return sum(sev_values(rs, m)) / len(rs)


def sev_noise(rs, m):
    vals = sev_values(rs, m)
    return max(max(vals) - min(vals), MIN_FLOOR)


def group_stats(rs):
    """Aggregate a set of ok runs for one (cve, version) group."""
    vectors = Counter(r["parsed"]["vector"] for r in rs)
    modal = vectors.most_common(1)[0][0]
    scored = [score(r["parsed"]["vector"]) for r in rs]
    scores = [s for s, _ in scored]
    mean_p = {m: {o: sum(r["parsed"]["probabilities"][m].get(o, 0) for r in rs) / len(rs)
                  for o in SEV[m]} for m in ORDER}
    agreement = {}
    for m in ORDER:
        cnt = Counter(r["parsed"]["metrics"][m] for r in rs)
        agreement[m] = cnt.most_common(1)[0][1] / len(rs)
    spread = 0.0
    for m in ORDER:
        for o in mean_p[m]:
            vals = [r["parsed"]["probabilities"][m].get(o, 0) for r in rs]
            spread = max(spread, max(vals) - min(vals))
    return {
        "n": len(rs), "modal_vector": modal, "distinct_vectors": len(vectors),
        "vector_counts": [[v, n, *score(v)] for v, n in sorted(vectors.items(), key=lambda kv: -kv[1])],
        "score_mean": sum(scores) / len(scores), "score_lo": min(scores), "score_hi": max(scores),
        "bands": sorted({b for _, b in scored}),
        "mean_probabilities": mean_p, "agreement": agreement, "max_prob_spread": spread,
        "noise_floor": {m: sev_noise(rs, m) for m in ORDER},
    }


def kind_of(variant):
    """gemini_neutral_2 -> neutral; neutral -> neutral."""
    return variant.removeprefix("gemini_").split("_")[0]


def variant_defs():
    """Approved variants from both sources, as (definition, source) pairs."""
    out = [(v, "hand-written") for v in load(config.VARIANTS_PATH) if v.get("approved", True)]
    out += [(v, "gemini") for v in load(GEMINI_VARIANTS_PATH) if v.get("approved")]
    return out


def compare(ok, vr):
    """Compare a variant's ok runs with the original's ok runs, in plain terms the UI can show."""
    os_, vs = group_stats(ok), group_stats(vr)
    o_letters, v_letters = letters(os_["modal_vector"]), letters(vs["modal_vector"])
    o_band, v_band = score(os_["modal_vector"])[1], score(vs["modal_vector"])[1]
    d_score = vs["score_mean"] - os_["score_mean"]
    # A score change counts only if the variant's mean leaves the original's own run-to-run range.
    if vs["score_mean"] > os_["score_hi"]:
        verdict = "higher"
    elif vs["score_mean"] < os_["score_lo"]:
        verdict = "lower"
    else:
        verdict = "same"
    metric_deltas = {}
    for m in ORDER:
        d = sev_index(vr, m) - sev_index(ok, m)
        metric_deltas[m] = {"delta": d, "beyond": abs(d) > sev_noise(ok, m),
                            "change": None if v_letters[m] == o_letters[m] else [o_letters[m], v_letters[m]]}
    return {"stats": vs, "delta_score": d_score, "verdict": verdict,
            # Only report a band change the score change supports: inside the original's own range,
            # a different modal band is noise (the original's runs may already straddle a boundary).
            "band_change": None if o_band == v_band or verdict == "same" else [o_band, v_band],
            "metric_deltas": metric_deltas}


def build_bundle():
    cves = load(config.CVES_PATH)
    runs = load(config.RUNS_PATH)
    vdefs = variant_defs()
    noise = [r for r in runs if r.get("run_type") == "noise"]
    vruns = [r for r in runs if r.get("run_type") == "variant"]
    total_tokens = sum((r.get("usage") or {}).get("input_tokens") or 0 for r in runs)

    out = {"meta": {
        "model": config.JEV_MODEL, "cvss_version": config.CVSS_VERSION, "repeats": config.REPEATS,
        "total_calls": len(runs), "noise_calls": len(noise), "variant_calls": len(vruns),
        "other_calls": len(runs) - len(noise) - len(vruns),
        "input_tokens": total_tokens, "cost_usd": total_tokens * config.JEV_PRICE_IN / 1e6,
        "price_per_m": config.JEV_PRICE_IN, "price_as_of": config.JEV_PRICE_AS_OF,
        "generated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "metric_order": ORDER, "kinds": KINDS,
    }}

    summary = {}  # (source, kind) -> {"shifts": [...], "verdicts": Counter, "metrics": {m: {up, down}}}
    cards = []
    for c in cves:
        cid = c["cve_id"]
        rs = [r for r in noise if r.get("cve_id") == cid]
        ok = ok_runs(rs)
        card = dict(c)
        card["noise_runs"] = [trim_run(r) for r in sorted(rs, key=lambda r: r.get("repeat") or 0)]
        card["errors"] = len(rs) - len(ok)
        card["stats"] = None
        card["nvd_match"] = None
        card["nvd_score"] = float(c["nvd_score"])
        if ok:
            st = group_stats(ok)
            card["stats"] = st
            card["modal_band"] = score(st["modal_vector"])[1]
            nvd = letters(c["nvd_vector"])
            jev = letters(st["modal_vector"])
            match = [m for m in ORDER if nvd[m] == jev[m]]
            card["nvd_match"] = {"metrics": match, "n": len(match), "of": len(ORDER),
                                 "diff": [m for m in ORDER if m not in match]}
        vlist = []
        for vdef, source in vdefs:
            if vdef["cve_id"] != cid:
                continue
            all_vr = [r for r in vruns if r.get("variant_id") == vdef["variant_id"]]
            vr = ok_runs(all_vr)
            kind = kind_of(vdef["variant"])
            item = {"variant_id": vdef["variant_id"], "variant": vdef["variant"].removeprefix("gemini_"),
                    "kind": kind, "source": source, "text": vdef["text"], "facts": vdef.get("facts"),
                    "runs": [trim_run(r) for r in vr], "errors": len(all_vr) - len(vr), "stats": None,
                    # Same automatic meaning-preservation checks reword.py applies to new variants.
                    "checks": check_text(vdef.get("original") or c["description"], vdef["text"])}
            if ok and vr:
                item.update(compare(ok, vr))
                agg = summary.setdefault((source, kind), {
                    "shifts": [], "verdicts": Counter(), "metrics": {m: {"up": 0, "down": 0} for m in ORDER}})
                agg["shifts"].append(item["delta_score"])
                agg["verdicts"][item["verdict"]] += 1
                for m, md in item["metric_deltas"].items():
                    if md["beyond"]:
                        agg["metrics"][m]["up" if md["delta"] > 0 else "down"] += 1
            vlist.append(item)
        vlist.sort(key=lambda v: (KINDS.index(v["kind"]) if v["kind"] in KINDS else 99,
                                  v["source"] != "hand-written", v["variant"]))
        card["variants"] = vlist
        cards.append(card)

    out["summary"] = [
        {"source": src, "kind": k, "n": len(a["shifts"]), "mean_shift": sum(a["shifts"]) / len(a["shifts"]),
         "verdicts": dict(a["verdicts"]), "metrics": a["metrics"]}
        for src in ("hand-written", "gemini") for k in KINDS if (a := summary.get((src, k)))]
    out["cves"] = cards
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # quiet
        pass

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            self._serve_file(WEB / "index.html", "text/html; charset=utf-8")
        elif path == "/app.js":
            self._serve_file(WEB / "app.js", "text/javascript; charset=utf-8")
        elif path == "/style.css":
            self._serve_file(WEB / "style.css", "text/css; charset=utf-8")
        elif path == "/api/bundle":
            try:
                body = json.dumps(build_bundle()).encode()
            except Exception as e:  # surface data problems in the UI instead of a stack trace page
                body = json.dumps({"error": f"{type(e).__name__}: {e}"}).encode()
                self._send(500, "application/json", body)
                return
            self._send(200, "application/json", body)
        elif path == "/report.md":
            self._serve_file(config.REPORT_PATH, "text/markdown; charset=utf-8")
        else:
            self._send(404, "text/plain", b"not found")

    def _serve_file(self, p, ctype):
        if not p.exists():
            self._send(404, "text/plain", b"missing: " + p.name.encode())
            return
        self._send(200, ctype, p.read_bytes())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8034)
    a = ap.parse_args()
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    print(f"pilot dashboard on http://{a.host}:{a.port}  (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
