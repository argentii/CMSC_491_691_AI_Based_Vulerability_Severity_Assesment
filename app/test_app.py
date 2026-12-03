"""Offline tests for the web app: analysis, validation, job runner and request checks.

No Jev calls: a fake client returns canned responses. Run from the repo root:
    .venv/bin/python -m unittest discover -s app -p 'test_*.py' -v
"""
import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import server  # noqa: E402  (server.py sets up sys.path for the repo's modules)
import analysis
import questions
from score import score

LETTER_TO_OPTION = {m: {l: o for o, l in opts.items()} for m, opts in questions.OPTION_TO_LETTER.items()}


def fake_body(vector, lean=0.9):
    """A Jev-shaped response whose top choice per metric matches `vector`."""
    answers = {}
    for m, l in analysis.letters(vector).items():
        opts = list(questions.OPTION_TO_LETTER[m])
        rest = (1 - lean) / (len(opts) - 1)
        answers[m] = {"type": "choice", "choice": LETTER_TO_OPTION[m][l], "confidence": lean,
                      "probabilities": {o: (lean if o == LETTER_TO_OPTION[m][l] else rest) for o in opts}}
    return {"model": "jev-test", "answers": answers}


def fake_client(vector_for_text):
    calls = []

    def call_state(state, question_set):
        calls.append((state, question_set))
        vector = vector_for_text(state["vulnerability_description"])
        return {"ok": True, "body": fake_body(vector), "raw": "{}", "model_version": "jev-test",
                "usage": {"input_tokens": 1200, "output_tokens": 270}, "request": {"state": state}}
    return call_state, calls


BASE = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
SCARY = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N"


class AnalysisTests(unittest.TestCase):
    def test_letters_accepts_only_full_v31_base_vectors(self):
        self.assertEqual(analysis.letters(BASE)["S"], "U")
        for bad in ["", "AV:N/AC:L", "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
                    "CVSS:3.1/AV:X/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "CVSS:3.1/AV:N/AC:L"]:
            self.assertIsNone(analysis.letters(bad), bad)

    def test_rewording_that_flips_metrics_is_beyond_noise_with_direction(self):
        import metricwise
        runs = [analysis.normalize({"ok": True, "variant_id": vid, "body": fake_body(vec)}, metricwise.parse)
                for vid, vec in [("o", BASE)] * 3 + [("same", BASE)] * 3 + [("scary", SCARY)] * 3]
        a = analysis.analyze([{"id": "o", "label": "Original", "text": "x"},
                              {"id": "same", "label": "Neutral", "text": "x"},
                              {"id": "scary", "label": "Alarmist", "text": "x!"}], runs, score, BASE)
        same, scary = a["versions"][1], a["versions"][2]
        self.assertFalse(same["beyond_any"])
        self.assertAlmostEqual(same["delta_score"], 0)
        self.assertTrue(scary["beyond_any"])
        self.assertEqual(scary["metric_deltas"]["C"]["change"], ["L", "H"])
        self.assertGreater(scary["metric_deltas"]["S"]["delta"], 0)  # more severe
        self.assertAlmostEqual(scary["delta_score"], score(SCARY)[0] - score(BASE)[0])
        self.assertEqual(a["reference"]["band"], "Medium")

    def test_failed_calls_are_counted_not_analyzed(self):
        runs = [{"variant_id": "o", "ok": False, "metrics": None, "probs": None, "vector": None,
                 "score": None, "error": "API error"}]
        a = analysis.analyze([{"id": "o", "label": "Original", "text": "x"}], runs, score)
        self.assertIsNone(a["versions"][0]["stats"])
        self.assertEqual(a["versions"][0]["errors"], 1)


class JobSpecTests(unittest.TestCase):
    def test_validation_messages(self):
        for body, needle in [({}, "description"), ({"description": "x", "include_code": True}, "code"),
                             ({"description": "x", "repeats": 0}, "Repeats"),
                             ({"description": "x", "reference_vector": "nope"}, "Reference")]:
            with self.assertRaises(ValueError) as e:
                server.validate_job(body)
            self.assertIn(needle, str(e.exception))

    def test_cve_ids_are_replaced_and_blank_rewordings_dropped(self):
        spec = server.validate_job({"description": "CVE-2024-12345 lets attackers in.", "include_code": True,
                                    "code": "// CVE-2024-12345\nint f();", "language": "C",
                                    "rewordings": [{"text": " "}, {"label": "", "text": "Same, see cve-2024-12345."}]})
        self.assertEqual([v["label"] for v in spec["versions"]], ["Original", "Rewording 2"])
        state = server.job_state(spec, spec["versions"][1]["text"])
        self.assertNotIn("2024-12345", json.dumps(state))
        self.assertEqual(state["code_language"], "C")
        self.assertEqual(server.estimate(spec)["calls"], 2 * 5)


class JobRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.patches = [patch.object(server, "APP_RUNS", d / "runs.jsonl"), patch.object(server, "APP_JOBS", d / "jobs.jsonl")]
        for p in self.patches:
            p.start()
        server._jobs.clear()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def wait(self, job):
        for _ in range(200):
            if job["status"] != "running":
                return
            time.sleep(0.01)
        self.fail("job did not finish")

    def test_job_logs_every_raw_response_and_rebuilds_from_files(self):
        call_state, calls = fake_client(lambda t: SCARY if "Urgent" in t else BASE)
        spec = server.validate_job({"description": "Bug in CVE-2020-0001.", "repeats": 3,
                                    "rewordings": [{"label": "Alarmist", "text": "Urgent: bug."}]})
        job = server.start_job(spec, call_state)
        self.wait(job)
        self.assertEqual(job["status"], "finished")
        self.assertEqual(len(calls), 6)
        self.assertTrue(all("CVE-" not in c[0]["vulnerability_description"] for c in calls))
        lines = server.load_jsonl(server.APP_RUNS)
        self.assertEqual(len(lines), 6)
        self.assertTrue(all(l["body"] and l["parsed"]["valid"] and l["job_id"] == job["id"] for l in lines))
        server._jobs.clear()  # as after a restart: everything must come from the files
        detail = server.job_detail(job["id"])
        self.assertEqual(detail["status"], "finished")
        self.assertTrue(detail["analysis"]["versions"][1]["beyond_any"])

    def test_one_run_at_a_time_and_cancel_stops_it(self):
        gate = threading.Event()
        inner, _ = fake_client(lambda t: BASE)

        def slow(state, qs):
            gate.wait(2)
            return inner(state, qs)
        job = server.start_job(server.validate_job({"description": "x", "repeats": 5}), slow)
        with self.assertRaises(RuntimeError):
            server.start_job(server.validate_job({"description": "y"}), slow)
        job["cancel"].set()
        gate.set()
        self.wait(job)
        self.assertEqual(job["status"], "cancelled")
        self.assertLess(job["done"], 5)


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cls.httpd = server.make_server("127.0.0.1", cls.port)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}", **(headers or {})}
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        return r.status, json.loads(r.read() or b"{}")

    def test_study_data_loads(self):
        code, data = self.req("GET", "/api/study")
        self.assertEqual(code, 200)
        self.assertEqual(len(data["cves"]), 15)
        cve = data["cves"][0]["cve_id"]
        code, detail = self.req("GET", f"/api/study/{cve}?evidence=description_plus_code")
        self.assertEqual(code, 200)
        self.assertEqual(len(detail["analysis"]["versions"]), 7)
        self.assertEqual(detail["analysis"]["versions"][0]["stats"]["n"], 5)

    def test_spending_endpoints_refuse_cross_site_requests(self):
        ok = {"Content-Type": "application/json", "X-Jev-App": "1"}
        body = {"description": "x"}
        self.assertEqual(self.req("POST", "/api/estimate", body, ok)[0], 200)
        self.assertEqual(self.req("POST", "/api/estimate", body, {"Content-Type": "application/json"})[0], 403)
        self.assertEqual(self.req("POST", "/api/estimate", body, {**ok, "Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.req("POST", "/api/estimate", body, {**ok, "Host": "evil.example"})[0], 403)
        self.assertEqual(self.req("GET", "/api/study", None, {"Host": "rebind.example:1"})[0], 403)

    def test_status_never_exposes_the_key(self):
        with patch.dict("os.environ", {"JEV_API_KEY": "secret-test-key"}):
            code, data = self.req("GET", "/api/status")
        self.assertEqual(code, 200)
        self.assertNotIn("secret-test-key", json.dumps(data))
        self.assertTrue(data["live"])


if __name__ == "__main__":
    unittest.main()
