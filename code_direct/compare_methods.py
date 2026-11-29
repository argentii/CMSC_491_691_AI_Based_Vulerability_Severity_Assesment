"""RQ3: compare direct and metric-wise severity at fixed evidence, using paired saved calls."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import _paths
from analyze_jev import reparse
from compare_conditions import build_comparison, pp
from run_code_direct import RUNS_PATH, DESCRIPTION_ONLY_RUNS_PATH, DEFAULT_EVIDENCE, VARIANTS_PATH, metricwise_log, load, targets
from select_code_cves import load_selected, subset
from summarize_code_direct import percentage


def build_method_comparison(stimuli, direct_runs, metric_runs, evidence=DEFAULT_EVIDENCE, repeats=None):
    # Reuse the same matched-repeat and common-unique-mode rules as the evidence comparison.
    paired = build_comparison(stimuli, metric_runs, direct_runs, repeats,
                              baseline_spec=(evidence, "direct"), comparison_spec=(evidence, "metricwise"))
    names = {"with_code": "metricwise", "without_code": "direct", "code_induced_flip": "method_induced_flip",
             "code_induced_flips": "method_induced_flips", "code_induced_flip_rate": "method_induced_flip_rate",
             "code_comparable_groups": "method_comparable_groups", "code_comparisons": "method_comparisons"}
    def rename(value):
        if isinstance(value, list):
            return [rename(v) for v in value]
        if not isinstance(value, dict):
            return value
        return {names.get(k, k.replace("without_code_", "direct_").replace("with_code_", "metricwise_")): rename(v)
                for k, v in value.items()}
    result = rename(paired)
    result.pop("assessment_method", None)
    result["evidence"] = evidence
    result["notes"] = (
        "Descriptive RQ3 comparison with evidence fixed. Accuracy compares each predicted/derived band with NVD. "
        "Only shared valid repeat indices for each CVE/version are used. Wording-rate differences require unique "
        "original and rewrite modes in BOTH methods. Method-induced flips compare direct and metric-wise modal bands "
        "for the same description and evidence. Positive deltas mean metric-wise minus direct, in percentage points. "
        "Neutral pools three versions per CVE. Rewrites are not human-verified; no significance tests are performed."
    )
    return result


def method_report(result):
    coverage = result["coverage"]
    lines = ["# Direct versus metric-wise severity", "",
             f"Evidence: `{result['evidence']}`. Model: `{result['model']}`.", "", result["notes"], "",
             f"Matched repeat pairs: {coverage['matched_repeat_pairs']}; expected: {coverage['expected_repeat_pairs']}.",
             f"Groups with matching results: {coverage['groups_with_matched_results']}/{coverage['description_groups']}.",
             f"Unmatched direct calls: {coverage['direct_only_repeats']}; metric-wise: {coverage['metricwise_only_repeats']}.", ""]
    for title, buckets in (("Overall", {"all versions": result["overall"]}),
                           ("By rewrite category", result["by_category"]), ("By individual version", result["by_variant"])):
        lines += [f"## {title}", ""]
        for name, metric in buckets.items():
            lines += [f"### {name}", ""]
            for label, side in (("Direct", "direct"), ("Metric-wise", "metricwise")):
                m = metric[side]
                lines.append(f"- {label}: accuracy {m['nvd_matching_repeats']}/{m['valid_repeats']} ({percentage(m['nvd_accuracy'])}); "
                             f"wording flips {m['wording_flips']}/{m['comparable_pairs']} ({percentage(m['modal_flip_rate'])}).")
            lines += [f"- Accuracy change: {pp(metric['accuracy_delta_pp'])}.",
                      f"- Wording flip-rate change: {pp(metric['wording_flip_delta_pp'])}.",
                      f"- Method-induced flips: {metric['method_induced_flips']}/{metric['method_comparable_groups']} "
                      f"({percentage(metric['method_induced_flip_rate'])}).", ""]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--without-code", action="store_true", help="fix evidence to description only (default: with code)")
    parser.add_argument("--cve-ids", type=Path, help="optional saved subset JSON")
    parser.add_argument("--repeats", type=int, help="include repeat indices below this count")
    args = parser.parse_args(argv)
    if args.repeats is not None and args.repeats < 1:
        parser.error("--repeats must be positive")
    evidence = "description_only" if args.without_code else DEFAULT_EVIDENCE
    direct_path = DESCRIPTION_ONLY_RUNS_PATH if args.without_code else RUNS_PATH
    metric_path = metricwise_log(evidence)
    if not direct_path.exists() or not metric_path.exists():
        parser.error("Collect both direct and metric-wise conditions for this evidence first")
    try:
        cves = subset(load_selected(), args.cve_ids)
    except (ValueError, FileNotFoundError) as error:
        parser.error(str(error))
    ids = {c["cve_id"] for c in cves}
    stimuli = targets(cves, [v for v in load(VARIANTS_PATH) if v.get("cve_id") in ids])
    result = build_method_comparison(stimuli, reparse(load(direct_path)), reparse(load(metric_path), "metricwise"), evidence, args.repeats)
    result["generated_at"] = datetime.now(timezone.utc).isoformat()
    result["selected_cve_ids"] = [c["cve_id"] for c in cves]
    suffix = ("_description_only" if args.without_code else "") + (f"_{len(cves)}cves" if args.cve_ids else "")
    output, report = _paths.HERE / f"method_comparison{suffix}.json", _paths.HERE / f"method_comparison{suffix}.md"
    output.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    report.write_text(method_report(result), encoding="utf-8")
    print(f"Wrote {output} and {report}; no API calls made.")


if __name__ == "__main__":
    main()
