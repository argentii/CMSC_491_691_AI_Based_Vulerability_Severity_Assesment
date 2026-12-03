"""Local web app for the Jev framing study. Python stdlib server + the repo's own modules.

Two modes, one screen:
- Study data: browse the 15 saved code_direct CVEs and their metric-wise runs. No API calls.
- New description: paste a description (optionally code) and your own rewordings, then run
  Jev live. The page shows the call count and estimated cost and asks before anything is sent.
  Every raw response is appended to data/app_runs.jsonl; the job itself to data/app_jobs.jsonl.

Usage (from the repo root):
    .venv/bin/python app/server.py              # http://127.0.0.1:8035
    .venv/bin/python app/server.py --open       # also opens it in your browser
    .venv/bin/python app/server.py --port 9000  # another port

Your Jev key stays on this machine: it is read from .env by pilot/jev_client.py and is never
sent to the browser. Live runs are refused unless the server is bound to this machine only.
"""
import argparse
import json
import os
import re
import sys
import threading
import time
import uuid
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "code_direct"))
import _paths  # noqa: E402,F401  (adds pilot/ to the path, as the experiment scripts do)
import analysis  # noqa: E402
from score import score  # noqa: E402

STATIC = HERE / "static"
STUDY = ROOT / "code_direct" / "data"
STUDY_RUNS = {
    "description_only": STUDY / "metricwise_description_only_runs.jsonl",
    "description_plus_code": STUDY / "metricwise_runs.jsonl",
}
STUDY_ORDER = ["original", "neutral_1", "neutral_2", "neutral_3", "alarmist", "downplaying", "verbose"]
APP_RUNS = ROOT / "data" / "app_runs.jsonl"
APP_JOBS = ROOT / "data" / "app_jobs.jsonl"

MAX_REPEATS, MAX_VERSIONS = 20, 10
MAX_TEXT, MAX_CODE, MAX_BODY = 8_000, 40_000, 200_000
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)  # same pattern as code_direct/direct_severity.py
LOOPBACK = {"127.0.0.1", "localhost", "::1"}

_file_lock = threading.Lock()
_jobs = {}            # job_id -> live job state (this server session only)
_jobs_lock = threading.Lock()


# ---------- files ----------

def load_jsonl(path):
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def append_jsonl(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with _file_lock, open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def _parse_fn():
    import metricwise  # imports the Jev SDK's Choice type; only needed once runs are read
    return metricwise.parse


def label_for(variant):
    return "Original" if variant == "original" else variant.replace("_", " ").capitalize()


# ---------- study data ----------

def study_list():
    out = []
    for c in load_jsonl(STUDY / "cves.jsonl"):
        out.append({k: c.get(k) for k in ("cve_id", "nvd_score", "nvd_band", "cwe", "code_language", "code_function")}
                   | {"product": (c.get("product") or "").rstrip("/").split("/")[-1]})
    return out


def study_detail(cve_id, evidence):
    if evidence not in STUDY_RUNS:
        raise ValueError("unknown evidence condition")
    cve = next((c for c in load_jsonl(STUDY / "cves.jsonl") if c["cve_id"] == cve_id), None)
    if not cve:
        raise LookupError("unknown CVE")
    rewrites = {v["variant"]: v for v in load_jsonl(STUDY / "variants.jsonl") if v["cve_id"] == cve_id}
    versions = [{"id": f"{cve_id}:original", "label": "Original", "text": cve["description"]}]
    for name in STUDY_ORDER[1:]:
        if name in rewrites:
            versions.append({"id": rewrites[name]["variant_id"], "label": label_for(name), "text": rewrites[name]["text"]})
    parse = _parse_fn()
    runs = [analysis.normalize(r, parse) for r in load_jsonl(STUDY_RUNS[evidence]) if r.get("cve_id") == cve_id]
    result = analysis.analyze(versions, runs, score, cve.get("nvd_vector"))
    info = {k: cve.get(k) for k in ("cve_id", "description", "nvd_vector", "nvd_score", "nvd_band", "cwe",
                                    "code", "code_language", "code_file", "code_function", "repo_url")}
    return {"cve": info, "evidence": evidence, "analysis": result}


# ---------- live jobs ----------

def key_present():
    try:
        from dotenv import load_dotenv
        load_dotenv(ROOT / ".env")
    except ImportError:
        pass
    return bool(os.environ.get("JEV_API_KEY") or os.environ.get("TYPESAFE_API_KEY"))


def strip_ids(text):
    return CVE_RE.sub("this vulnerability", text)


def validate_job(body):
    """Request JSON -> clean job spec, or ValueError with a message for the page."""
    if not isinstance(body, dict):
        raise ValueError("expected a JSON object")
    desc = str(body.get("description") or "").strip()
    if not desc:
        raise ValueError("Add a description.")
    include_code = bool(body.get("include_code"))
    code = str(body.get("code") or "") if include_code else ""
    language = str(body.get("language") or "").strip()[:40] if include_code else ""
    if include_code and not code.strip():
        raise ValueError("Paste the code, or untick “Include vulnerable source code”.")
    rewordings = []
    for i, r in enumerate(body.get("rewordings") or []):
        text = str((r or {}).get("text") or "").strip()
        if text:
            label = str((r or {}).get("label") or "").strip()[:40] or f"Rewording {i + 1}"
            rewordings.append({"label": label, "text": text})
    try:
        repeats = int(body.get("repeats", 5))
    except (TypeError, ValueError):
        raise ValueError("Repeats must be a whole number.")
    if not 1 <= repeats <= MAX_REPEATS:
        raise ValueError(f"Repeats must be between 1 and {MAX_REPEATS}.")
    if len(rewordings) + 1 > MAX_VERSIONS:
        raise ValueError(f"At most {MAX_VERSIONS - 1} rewordings per run.")
    if any(len(t) > MAX_TEXT for t in [desc] + [r["text"] for r in rewordings]):
        raise ValueError(f"Each description must be under {MAX_TEXT:,} characters.")
    if len(code) > MAX_CODE:
        raise ValueError(f"Code must be under {MAX_CODE:,} characters.")
    ref = str(body.get("reference_vector") or "").strip()
    if ref and not analysis.letters(ref):
        raise ValueError("Reference vector must be a full CVSS:3.1/… base vector, or left empty.")
    versions = [{"label": "Original", "text": desc}] + rewordings
    return {"versions": versions, "include_code": include_code, "code": code, "language": language,
            "repeats": repeats, "reference_vector": ref or None}


def estimate(spec):
    calls = len(spec["versions"]) * spec["repeats"]
    # Calibrated on the saved runs: ~1,160 (desc only) / ~1,700 (with code) tokens of fixed
    # question text, plus the evidence. Rounded up so the estimate errs high.
    base, per_char = (1_450, 1 / 3) if spec["include_code"] else (1_230, 1 / 4)
    code_chars = len(spec["code"]) + len(spec["language"])
    tokens = sum(base + (len(v["text"]) + code_chars) * per_char for v in spec["versions"]) * spec["repeats"]
    import config  # pilot/config.py: hardcoded Jev price and the date it was checked
    return {"calls": calls, "input_tokens": round(tokens), "cost_usd": tokens * config.JEV_PRICE_IN / 1e6,
            "price_per_m": config.JEV_PRICE_IN, "price_as_of": config.JEV_PRICE_AS_OF}


def job_state(spec, text):
    state = {"vulnerability_description": strip_ids(text)}
    if spec["include_code"]:
        state["vulnerable_code"] = strip_ids(spec["code"])
        state["code_language"] = strip_ids(spec["language"]) or "unknown"
    return state


def run_job(job, call_state=None):
    """Runs in a background thread. call_state is injectable for offline tests."""
    if call_state is None:
        import jev_client
        call_state = jev_client.call_state
    import metricwise
    questions = metricwise.CODE_QUESTIONS if job["spec"]["include_code"] else metricwise.DESCRIPTION_QUESTIONS
    evidence = "description_plus_code" if job["spec"]["include_code"] else "description_only"
    try:
        for repeat in range(job["spec"]["repeats"]):
            for v in job["versions"]:
                if job["cancel"].is_set():
                    job["status"] = "cancelled"
                    return
                record = call_state(job_state(job["spec"], v["text"]), questions)
                record["parsed"] = metricwise.parse(record.get("body")) if record.get("ok") else None
                record.update(run_type="app", job_id=job["id"], variant_id=v["id"], variant=v["label"],
                              evidence=evidence, assessment_method="metricwise", repeat=repeat)
                append_jsonl(APP_RUNS, record)
                with _jobs_lock:
                    job["done"] += 1
                    if not (record["parsed"] or {}).get("valid"):
                        job["errors"] += 1
        job["status"] = "finished"
    except Exception as e:  # keep the server alive; show the problem on the page
        job["status"] = "failed"
        job["error"] = f"{type(e).__name__}: {e}"
    finally:
        job["finished_at"] = time.time()


def start_job(spec, call_state=None):
    with _jobs_lock:
        if any(j["status"] == "running" for j in _jobs.values()):
            raise RuntimeError("A run is already in progress. Wait for it or cancel it first.")
        job_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        versions = [{**v, "id": f"{job_id}:{i}"} for i, v in enumerate(spec["versions"])]
        job = {"id": job_id, "spec": spec, "versions": versions, "status": "running", "done": 0,
               "errors": 0, "total": len(versions) * spec["repeats"], "error": None,
               "cancel": threading.Event(), "started_at": time.time()}
        _jobs[job_id] = job
    meta = {"job_id": job_id, "created": datetime.now(timezone.utc).isoformat(), "versions": versions,
            "include_code": spec["include_code"], "code": spec["code"], "language": spec["language"],
            "repeats": spec["repeats"], "reference_vector": spec["reference_vector"], "estimate": estimate(spec)}
    append_jsonl(APP_JOBS, meta)
    threading.Thread(target=run_job, args=(job, call_state), daemon=True).start()
    return job


def job_detail(job_id):
    meta = next((j for j in load_jsonl(APP_JOBS) if j["job_id"] == job_id), None)
    if not meta:
        raise LookupError("unknown run")
    raw = [r for r in load_jsonl(APP_RUNS) if r.get("job_id") == job_id]
    parse = _parse_fn()
    runs = [analysis.normalize(r, parse) for r in raw]
    live = _jobs.get(job_id)
    total = len(meta["versions"]) * meta["repeats"]
    status = live["status"] if live else ("finished" if len(raw) >= total else "incomplete")
    return {
        "job_id": job_id, "created": meta["created"], "status": status,
        "done": len(raw), "total": total, "errors": sum(1 for r in runs if not r["ok"]),
        "error": live["error"] if live else None,
        "input": {k: meta[k] for k in ("versions", "include_code", "code", "language", "repeats", "reference_vector")},
        "analysis": analysis.analyze(meta["versions"], runs, score, meta.get("reference_vector")),
    }


def job_list():
    jobs = load_jsonl(APP_JOBS)
    return [{"job_id": j["job_id"], "created": j["created"], "versions": len(j["versions"]),
             "repeats": j["repeats"], "include_code": j["include_code"],
             "preview": j["versions"][0]["text"][:90]} for j in reversed(jobs)][:30]


# ---------- HTTP ----------

class Handler(BaseHTTPRequestHandler):
    server_version = "JevApp/1"
    allow_live = True       # set False when bound beyond this machine
    allowed_hosts = set()   # Host header values we answer (blocks DNS-rebinding pages)

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, "application/json; charset=utf-8", json.dumps(obj).encode())

    def _host_ok(self):
        return not self.allowed_hosts or (self.headers.get("Host") or "").lower() in self.allowed_hosts

    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "unexpected Host header"})
        url = urlsplit(self.path)
        path, q = url.path, parse_qs(url.query)
        static = {"/": ("index.html", "text/html; charset=utf-8"),
                  "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                  "/style.css": ("style.css", "text/css; charset=utf-8")}
        try:
            if path in static:
                name, ctype = static[path]
                return self._send(200, ctype, (STATIC / name).read_bytes())
            if path == "/api/status":
                live = self.allow_live and key_present()
                reason = None if live else ("Live runs are off because the server is reachable from other machines."
                                            if not self.allow_live else
                                            "No Jev key found. Run ./setup_keys.sh, then restart the app.")
                return self._json(200, {"live": live, "live_reason": reason, "model": _model(),
                                        "max_repeats": MAX_REPEATS, "max_versions": MAX_VERSIONS})
            if path == "/api/study":
                return self._json(200, {"cves": study_list()})
            m = re.fullmatch(r"/api/study/(CVE-\d{4}-\d{4,})", path)
            if m:
                return self._json(200, study_detail(m.group(1), (q.get("evidence") or ["description_only"])[0]))
            if path == "/api/jobs":
                return self._json(200, {"jobs": job_list()})
            m = re.fullmatch(r"/api/jobs/([\w-]{1,64})", path)
            if m:
                return self._json(200, job_detail(m.group(1)))
            return self._json(404, {"error": "not found"})
        except (LookupError, ValueError) as e:
            return self._json(404, {"error": str(e)})
        except Exception as e:
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})

    def do_POST(self):
        # Spending endpoints: same-machine Host, JSON body and a custom header. A page on another
        # site cannot send that header without a CORS preflight, which this server never approves.
        if not self._host_ok():
            return self._json(403, {"error": "unexpected Host header"})
        if self.headers.get("X-Jev-App") != "1" or "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._json(403, {"error": "requests must come from the app page"})
        origin = self.headers.get("Origin")
        if origin and urlsplit(origin).netloc.lower() not in self.allowed_hosts:
            return self._json(403, {"error": "cross-site request refused"})
        if not self.allow_live:
            return self._json(403, {"error": "live runs are off for a network-visible server"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self._json(413, {"error": "request too large"})
            body = json.loads(self.rfile.read(length) or b"{}")
            path = urlsplit(self.path).path
            if path == "/api/estimate":
                return self._json(200, estimate(validate_job(body)))
            if path == "/api/jobs":
                if not key_present():
                    return self._json(400, {"error": "No Jev key found. Run ./setup_keys.sh, then restart."})
                spec = validate_job(body)
                job = start_job(spec)
                return self._json(200, {"job_id": job["id"], **estimate(spec)})
            m = re.fullmatch(r"/api/jobs/([\w-]{1,64})/cancel", path)
            if m and m.group(1) in _jobs:
                _jobs[m.group(1)]["cancel"].set()
                return self._json(200, {"ok": True})
            return self._json(404, {"error": "not found"})
        except ValueError as e:
            return self._json(400, {"error": str(e)})
        except RuntimeError as e:
            return self._json(409, {"error": str(e)})
        except Exception as e:
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})


def _model():
    try:
        import config
        return config.JEV_MODEL
    except Exception:
        return "unknown"


def make_server(host, port):
    Handler.allow_live = host in LOOPBACK
    Handler.allowed_hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost", "[::1]")} if Handler.allow_live else set()
    return ThreadingHTTPServer((host, port), Handler)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host", default="127.0.0.1", help="interface to bind (default: this machine only)")
    ap.add_argument("--port", type=int, default=8035, help="port to listen on (default 8035)")
    ap.add_argument("--open", action="store_true", help="open the app in your default browser")
    args = ap.parse_args()
    httpd = make_server(args.host, args.port)
    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{args.port}"
    print(f"Jev app on {url}  (Ctrl-C to stop)")
    if not Handler.allow_live:
        print("Bound beyond this machine: study data is readable by others; live Jev runs are OFF.")
    if args.open:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
