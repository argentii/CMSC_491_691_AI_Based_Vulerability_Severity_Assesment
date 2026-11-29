"""Offline tests for both metric-wise conditions and comparisons against direct scoring."""
import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import _paths
import analyze_jev
import compare_conditions
import compare_methods
import direct_severity
import metricwise
import questions
import run_code_direct as runner
from select_code_cves import load_selected
from summarize_code_direct import build_analysis, build_report

CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
NONE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"


def metric_body(vector=CRITICAL):
    letters = dict(part.split(":") for part in vector.split("/")[1:])
    answers = {}
    for key, mapping in questions.OPTION_TO_LETTER.items():
        choice = next(option for option, letter in mapping.items() if letter == letters[key])
        answers[key] = {"type": "choice", "choice": choice,
                        "probabilities": {option: float(option == choice) for option in mapping}}
    return {"answers": answers}


def direct_body(band="critical"):
    return {"answers": {"severity": {"type": "choice", "choice": band,
            "probabilities": {b: float(b == band) for b in direct_severity.BANDS}}}}


class MetricwiseTests(unittest.TestCase):
    def setUp(self):
        self.c = {**load_selected()[0], "nvd_band": "Critical", "nvd_score": 9.8, "nvd_vector": CRITICAL}
        self.variant = {"cve_id": self.c["cve_id"], "variant_id": "test:alarmist", "variant": "alarmist",
                        "text": self.c["description"] + " Warning.", "original": self.c["description"]}
        self.stimuli = runner.targets([self.c], [self.variant])

    def records(self, method="metricwise", evidence=runner.DEFAULT_EVIDENCE):
        result = []
        for c, state, eid, repeat in runner.pending(self.stimuli, [], 1, evidence, method):
            body = (metric_body(CRITICAL if c["variant"] == "original" else NONE)
                    if method == "metricwise" else direct_body())
            result.append({"cve_id": c["cve_id"], "variant_id": c["variant_id"], "variant": c["variant"],
                           "repeat": repeat, "condition": runner.condition_for(evidence, method),
                           "experiment_id": eid, "ok": True, "raw": json.dumps(body), "body": body,
                           "parsed": runner.parse_response(body, method)})
        return result

    def test_uses_existing_questions_and_definitions_with_evidence_references(self):
        self.assertIs(runner.questions_for("description_only", "metricwise"), questions.METRICS)
        for key, q in questions.METRICS.items():
            adapted = runner.questions_for(runner.DEFAULT_EVIDENCE, "metricwise")[key]
            self.assertEqual(adapted.criteria, q.criteria)
            self.assertIn("vulnerable_code", adapted.instructions)
            self.assertNotIn("vulnerable_code", q.instructions)
        state = runner.input_state(self.c, "description_only")
        self.assertEqual(set(state), {"vulnerability_description"})
        self.assertNotIn(self.c["cve_id"], json.dumps(state))

    def test_vectors_are_scored_with_existing_formula_and_no_band_probability_is_invented(self):
        parsed = metricwise.parse(metric_body())
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["score"], 9.8)
        self.assertEqual(parsed["severity"], "Critical")
        self.assertEqual(parsed["vector"], CRITICAL)
        self.assertEqual(set(parsed["metrics"]), set(questions.METRICS))
        self.assertIsNone(parsed["probabilities"])
        self.assertEqual(parsed["metric_probabilities"]["C"]["H"], 1.0)
        zero = metricwise.parse(metric_body(NONE))
        self.assertEqual((zero["score"], zero["severity"]), (0.0, "None"))

    def test_missing_and_malformed_metric_answers_are_invalid(self):
        invalid = [None, {}, direct_body()]
        missing = metric_body()
        del missing["answers"]["I"]
        invalid.append(missing)
        for value in ([], "unknown"):
            wrong = metric_body()
            wrong["answers"]["AV"]["choice"] = value
            invalid.append(wrong)
        for value in (-0.2, float("nan"), True, 0.4):
            wrong = metric_body()
            wrong["answers"]["AV"]["probabilities"]["network"] = value
            invalid.append(wrong)
        for body in invalid:
            self.assertFalse(metricwise.parse(body)["valid"])

    def test_resumption_does_not_reuse_direct_or_other_evidence_runs(self):
        direct = self.records("direct")
        self.assertEqual(len(runner.pending(self.stimuli, direct, 1, method="metricwise")), 2)
        metric = self.records()
        self.assertEqual(len(runner.pending(self.stimuli, metric, 1, method="metricwise")), 0)
        self.assertEqual(len(runner.pending(self.stimuli, metric, 1, "description_only", "metricwise")), 2)
        failed = copy.deepcopy(metric)
        failed[0]["parsed"]["valid"] = False
        self.assertEqual(len(runner.pending(self.stimuli, failed, 1, method="metricwise")), 1)

    def test_both_cli_conditions_log_one_call_for_eight_questions_and_retry_invalid(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with_path, without_path = root/"with.jsonl", root/"without.jsonl"
            count = 0
            def fake_call(state, question_set):
                nonlocal count
                count += 1
                self.assertEqual(set(question_set), set(questions.METRICS))
                self.assertEqual("vulnerable_code" in state, question_set is metricwise.CODE_QUESTIONS)
                body = {} if count == 1 else metric_body()
                return {"ok": True, "body": body, "raw": json.dumps(body)}
            with (patch.object(runner, "load_selected", return_value=[self.c]),
                  patch.object(runner, "METRICWISE_RUNS_PATH", with_path),
                  patch.object(runner, "METRICWISE_DESCRIPTION_ONLY_RUNS_PATH", without_path),
                  patch.object(runner.jev_client, "_get_client"),
                  patch.object(runner.jev_client, "call_state", side_effect=fake_call), redirect_stdout(io.StringIO())):
                args = ["--method", "metricwise", "--original-only", "--repeats", "2"]
                self.assertEqual(runner.main([*args, "--dry-run"]), 0)
                self.assertEqual(count, 0)
                self.assertEqual(runner.main(args), 1)
                self.assertEqual(runner.main(args), 0)
                self.assertEqual(runner.main(args), 0)
                self.assertEqual(runner.main([*args, "--without-code"]), 0)
            self.assertEqual(count, 5)  # 4 successful assessments + one invalid attempt
            with_records, without_records = runner.load(with_path), runner.load(without_path)
            self.assertEqual(len(with_records), 3)
            self.assertEqual(len(without_records), 2)
            self.assertEqual(with_records[-1]["assessment_method"], "metricwise")
            self.assertEqual(without_records[0]["condition"], "description_only_metricwise")
            self.assertEqual(without_records[0]["parsed"]["score"], 9.8)

    def test_metric_analysis_calculates_band_accuracy_flip_and_metric_agreement(self):
        records = self.records()
        result = build_analysis(self.stimuli, records, method="metricwise")
        self.assertEqual(result["summary"]["nvd_accuracy"], 0.5)
        self.assertEqual(result["summary"]["modal_flip_rate"], 1.0)
        original, variant = result["groups"]
        self.assertEqual(original["nvd_score_mae"], 0.0)
        self.assertEqual(variant["nvd_score_mae"], 9.8)
        self.assertEqual(original["cvss_metrics"]["C"]["accuracy"], 1.0)
        self.assertEqual(variant["cvss_metrics"]["C"]["accuracy"], 0.0)
        self.assertEqual(original["probabilities"], {})
        self.assertEqual(result["wording_comparisons"][0]["probability_shifts"], {})
        report = build_report(self.stimuli, records, method="metricwise")
        self.assertIn("metric-wise CVSS assessment", report)
        self.assertIn("Mean CVSS score shift: -9.80", report)
        self.assertIn("Per-metric NVD agreement", report)

    def test_analyzer_reparses_metrics_and_uses_new_filenames(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            log, variants = root/"metrics.jsonl", root/"variants.jsonl"
            records = self.records(evidence="description_only")
            for r in records:
                r["parsed"] = {"valid": False}  # Must be recomputed from raw.
            log.write_text("".join(json.dumps(r)+"\n" for r in records))
            variants.write_text(json.dumps(self.variant)+"\n")
            with (patch.object(analyze_jev, "metricwise_log", return_value=log),
                  patch.object(analyze_jev, "VARIANTS_PATH", variants),
                  patch.object(analyze_jev, "load_selected", return_value=[self.c]),
                  patch.object(analyze_jev, "ANALYSIS_PATH", root/"analysis.json"),
                  patch.object(analyze_jev, "REPORT", root/"report.md"),
                  patch.object(_paths, "ROOT", root), redirect_stdout(io.StringIO())):
                analyze_jev.main(["--method", "metricwise", "--without-code", "--repeats", "1"])
            result = json.loads((root/"analysis_metricwise_description_only.json").read_text())
            self.assertEqual(result["summary"]["valid_repeats"], 2)
            self.assertEqual(result["assessment_method"], "metricwise")
            self.assertTrue((root/"report_metricwise_description_only.md").exists())
            self.assertFalse((root/"analysis.json").exists())

    def test_metricwise_evidence_comparison_uses_correct_question_hashes(self):
        result = compare_conditions.build_comparison(self.stimuli, self.records(),
                      self.records(evidence="description_only"), 1, "metricwise")
        self.assertEqual(result["coverage"]["matched_repeat_pairs"], 2)
        self.assertEqual(result["overall"]["code_induced_flip_rate"], 0.0)
        self.assertEqual(result["assessment_method"], "metricwise")

    def test_rq3_method_comparison_holds_evidence_fixed(self):
        for evidence in (runner.DEFAULT_EVIDENCE, "description_only"):
            result = compare_methods.build_method_comparison(self.stimuli, self.records("direct", evidence),
                         self.records("metricwise", evidence), evidence, 1)
            self.assertEqual(result["coverage"]["matched_repeat_pairs"], 2)
            self.assertEqual(result["overall"]["direct"]["nvd_accuracy"], 1.0)
            self.assertEqual(result["overall"]["metricwise"]["nvd_accuracy"], 0.5)
            self.assertEqual(result["overall"]["accuracy_delta_pp"], -50.0)
            self.assertEqual(result["overall"]["wording_flip_delta_pp"], 100.0)
            self.assertEqual(result["overall"]["method_induced_flip_rate"], 0.5)
            self.assertNotIn("with_code", result["overall"])
            self.assertIn("Method-induced flips: 1/2", compare_methods.method_report(result))

    def test_method_comparison_cli_reparses_both_methods_into_separate_report(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            direct_path, metric_path, variants = root/"direct.jsonl", root/"metric.jsonl", root/"variants.jsonl"
            direct_path.write_text("".join(json.dumps(r)+"\n" for r in self.records("direct")))
            metric_path.write_text("".join(json.dumps(r)+"\n" for r in self.records()))
            variants.write_text(json.dumps(self.variant)+"\n")
            with (patch.object(compare_methods, "RUNS_PATH", direct_path),
                  patch.object(compare_methods, "metricwise_log", return_value=metric_path),
                  patch.object(compare_methods, "VARIANTS_PATH", variants),
                  patch.object(compare_methods, "load_selected", return_value=[self.c]),
                  patch.object(_paths, "HERE", root), redirect_stdout(io.StringIO())):
                compare_methods.main(["--repeats", "1"])
            result = json.loads((root/"method_comparison.json").read_text())
            self.assertEqual(result["overall"]["accuracy_delta_pp"], -50.0)
            self.assertTrue((root/"method_comparison.md").exists())


if __name__ == "__main__":
    unittest.main()
