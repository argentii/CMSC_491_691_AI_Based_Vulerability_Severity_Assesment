"""Complete the three missing conditions using a frozen existing 300-CVE rewrite set.

Preserves the existing questions, Jev client, parsers, and comparison functions.
plan/analyze are offline. run makes Jev calls and resumes successful repeats.
"""
import argparse
from collections import defaultdict
from contextlib import contextmanager
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import sys

import _paths
import config
import jev_client
from analyze_jev import reparse
import compare_conditions as evidence_comparison
from compare_methods import build_method_comparison, method_report
from run_code_direct import (condition_for, experiment_id, input_state,
                             parse_response, questions_for, targets, variant_id)
import summarize_code_direct as summary

CONDITIONS = {
    'direct_text': ('description_only', 'direct'),
    'direct_code': ('description_plus_code', 'direct'),
    'metricwise_code': ('description_plus_code', 'metricwise'),
}
BASELINE = 'metricwise_text'
SPECS = {BASELINE: ('description_only', 'metricwise'), **CONDITIONS}
KINDS = {'neutral_1', 'neutral_2', 'neutral_3', 'alarmist', 'downplaying', 'verbose'}
CODE_FIELDS = ('code', 'code_language', 'code_file', 'code_function', 'repo_url', 'fix_commit')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     allow_nan=False).encode()).hexdigest()


def read_records(path):
    """Stream JSONL or gzip. Refuse corruption rather than silently losing calls."""
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rt', encoding='utf-8') as stream:
        for line_no, line in enumerate(stream, 1):
            if line.strip():
                try:
                    yield json.loads(line)
                except ValueError as error:
                    raise ValueError(f'{path}:{line_no}: invalid JSON; restore/repair this log before resuming') from error


def archive_path(path):
    if path.exists():
        return path
    zipped = path.with_suffix(path.suffix + '.gz')
    if zipped.exists():
        return zipped
    raise ValueError(f'Missing source log: {path} or {zipped}')


def load_inputs(rewrite_run):
    cves = list(read_records(config.STUDY_CVES_PATH))
    ids = [c['cve_id'] for c in cves]
    if len(ids) != 300 or len(set(ids)) != 300:
        raise ValueError('Expected the saved selection of 300 unique CVEs')
    csv.field_size_limit(sys.maxsize)
    rows = {}
    with config.DATASET_PATH.open(newline='', encoding='utf-8') as stream:
        for row in csv.DictReader(stream):
            cid = row['cve_id']
            if cid in rows:
                raise ValueError(f'Duplicate dataset CVE: {cid}')
            rows[cid] = row
    joined = []
    for c in cves:
        row = rows.get(c['cve_id'])
        if row is None or not row['code'].strip():
            raise ValueError(f"Missing code for {c['cve_id']}")
        if (row['description'].strip() != c['description'] or
                row['cvss_vector'] != c['nvd_vector'] or
                float(row['cvss_score']) != c['nvd_score'] or
                row['cvss_severity'].title() != c['nvd_band']):
            raise ValueError(f"Description/reference mismatch for {c['cve_id']}")
        joined.append({**c, **{key: row[key] for key in CODE_FIELDS}})
    variants_path, baseline_path, _ = config.study_paths(rewrite_run)
    generations = list(read_records(variants_path))
    if len(generations) != 300 or {r['cve_id'] for r in generations} != set(ids):
        raise ValueError('Rewrite set must contain one record for each selected CVE')
    variants = []
    for record in generations:
        if not record.get('ok') or not record.get('approved'):
            raise ValueError(f"Existing rewrite set is unsuccessful/unapproved: {record['cve_id']}")
        vv = record['parsed']['variants']
        if len(vv) != 6 or {v['variant'] for v in vv} != KINDS:
            raise ValueError(f"Incomplete/duplicate rewrites: {record['cve_id']}")
        original = next(c['description'] for c in joined if c['cve_id'] == record['cve_id'])
        for v in vv:
            variants.append({'cve_id': record['cve_id'], 'original': original,
                             'variant': v['variant'], 'variant_id': f"{record['cve_id']}:{v['variant']}",
                             'text': v['text'], 'source': record.get('source'),
                             'checks': v.get('checks'),
                             'request_hash': record.get('request_hash')})
    stimuli = targets(joined, variants)
    return joined, stimuli, archive_path(baseline_path)


def make_context(rewrite_run, repeats):
    cves, stimuli, baseline_path = load_inputs(rewrite_run)
    expected = {}
    for name, (evidence, method) in SPECS.items():
        q = {k: jev_client._question_payload(v) for k, v in questions_for(evidence, method).items()}
        expected[name] = {}
        for c in stimuli:
            state = input_state(c, evidence)
            key = (c['cve_id'], c['variant'])
            expected[name][key] = {
                'stimulus': c, 'state': state,
                'request': {'model': config.JEV_MODEL, 'state': state, 'questions': q},
                'experiment_id': experiment_id(state, evidence, method),
            }
    manifest = {'schema': 1, 'rewrite_run': rewrite_run, 'repeats': repeats,
                'model': config.JEV_MODEL, 'selected_cve_ids': [c['cve_id'] for c in cves],
                'inputs_sha256': digest(stimuli),
                'requests_sha256': digest({name: [x['request'] for x in group.values()]
                                           for name, group in expected.items()}),
                'rewrite_source': str(config.study_paths(rewrite_run)[0].relative_to(_paths.ROOT)),
                'baseline_source': str(baseline_path.relative_to(_paths.ROOT)),
                'prompt_policy': 'Existing prompts unchanged; direct and metric-wise prompts differ.'}
    return {'cves': cves, 'stimuli': stimuli, 'expected': expected,
            'baseline_path': baseline_path, 'manifest': manifest, 'repeats': repeats}


def checked_records(ctx, name, path, imported=False):
    """Reparse raw output and verify exact evidence/questions/model before reuse."""
    if not path.exists():
        return []
    evidence, method = SPECS[name]
    records = []
    for r in read_records(path):
        key = (r.get('cve_id'), r.get('variant'))
        item = ctx['expected'][name].get(key)
        if item is None or r.get('request') != item['request']:
            raise ValueError(f'{path}: foreign/changed request for {key}; refusing mixed experiments')
        repeat = r.get('repeat')
        if type(repeat) is not int or repeat < 0:
            raise ValueError(f'{path}: invalid repeat for {key}')
        if repeat >= ctx['repeats']:
            continue
        if r.get('ok') and r.get('model_version') != config.JEV_MODEL:
            raise ValueError(f'{path}: returned model differs from pinned model for {key}')
        if not imported and (r.get('experiment_id') != item['experiment_id'] or
                             r.get('condition') != condition_for(evidence, method)):
            raise ValueError(f'{path}: incorrect condition/identity for {key}')
        adapted = dict(r)
        adapted.update(condition=condition_for(evidence, method),
                       assessment_method=method, evidence=evidence,
                       experiment_id=item['experiment_id'])
        if imported:
            adapted['imported_from'] = str(path.relative_to(_paths.ROOT))
        adapted = reparse([adapted], method)[0]
        records.append(adapted)
    return records


def completed(records):
    return {(r['cve_id'], r['variant'], r['repeat']) for r in records
            if r.get('ok') and r['parsed']['valid']}


def pending(ctx, name, records):
    done = completed(records)
    return [(item, repeat) for key, item in ctx['expected'][name].items()
            for repeat in range(ctx['repeats']) if (*key, repeat) not in done]


def output_dir(args):
    return (args.output or (_paths.HERE / 'study300' / f'run{args.rewrite_run}')).resolve()


def check_manifest(ctx, out, write=False):
    path = out / 'manifest.json'
    if path.exists():
        if json.loads(path.read_text()) != ctx['manifest']:
            raise ValueError('Frozen inputs/prompts/model/repeats changed; use a separate output directory')
    elif any(out.glob('*_runs.jsonl')):
        raise ValueError('Existing logs have no manifest; refusing to adopt unidentified results')
    elif write:
        out.mkdir(parents=True, exist_ok=True)
        atomic_json(path, ctx['manifest'])
        atomic_json(out / 'inputs.json', ctx['stimuli'])


def atomic_json(path, value):
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(value, indent=2, allow_nan=False) + '\n', encoding='utf-8')
    tmp.replace(path)


@contextmanager
def collection_lock(out):
    out.mkdir(parents=True, exist_ok=True)
    path = out / '.collector.lock'
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as error:
        raise ValueError(f'Collector lock exists: {path}. If the previous process stopped, remove that stale lock before resuming.') from error
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(str(os.getpid()))
        yield
    finally:
        path.unlink()


def load_all(ctx, out):
    result = {BASELINE: checked_records(ctx, BASELINE, ctx['baseline_path'], imported=True)}
    missing = pending(ctx, BASELINE, result[BASELINE])
    if missing:
        raise ValueError(f'Archived metric-wise/text baseline lacks {len(missing)} valid repeats; no new calls made')
    for name in CONDITIONS:
        result[name] = checked_records(ctx, name, out / f'{name}_runs.jsonl')
    return result


def plan(ctx, records):
    total = 0
    print(f"Rewrite set {ctx['manifest']['rewrite_run']}: 300 CVEs x 7 descriptions x {ctx['repeats']} repeats.")
    print('Prompts unchanged. Rewrites reused; no generation calls.')
    for name in SPECS:
        count = len(pending(ctx, name, records[name]))
        print(f'{name}: {len(completed(records[name])):,} valid completed; {count:,} pending' +
              (' (archived baseline, no calls)' if name == BASELINE else ''))
        if name != BASELINE:
            total += count
    print(f'Total pending Jev assessments: {total:,}; SDK retries may add attempts.')
    return total


def collect(ctx, out, records, names, max_calls=None):
    todo = [(name, item, repeat) for name in names for item, repeat in pending(ctx, name, records[name])]
    if max_calls is not None:
        todo = todo[:max_calls]
    if not todo:
        return
    jev_client._get_client()  # Fail before writing logs if no key is configured.
    errors = consecutive_errors = 0
    for i, (name, item, repeat) in enumerate(todo, 1):
        evidence, method = SPECS[name]
        c = item['stimulus']
        r = jev_client.call_state(item['state'], questions_for(evidence, method))
        r.update(run_type='study300', condition=condition_for(evidence, method),
                 assessment_method=method, evidence=evidence,
                 cve_id=c['cve_id'], variant=c['variant'], variant_id=variant_id(c),
                 variant_source=c.get('variant_source'), rewrite_checks=c.get('rewrite_checks'),
                 repeat=repeat, experiment_id=item['experiment_id'],
                 generation_run=ctx['manifest']['rewrite_run'], nvd_band=c['nvd_band'],
                 code_provenance={k: c[k] for k in CODE_FIELDS if k != 'code'})
        r = reparse([r], method)[0]
        if r.get('ok') and r.get('model_version') != config.JEV_MODEL:
            r['ok'] = False
            r['error_type'] = 'ModelVersionMismatch'
        bad = not (r.get('ok') and r['parsed']['valid'])
        errors += bad
        consecutive_errors = consecutive_errors + 1 if bad else 0
        path = out / f'{name}_runs.jsonl'
        # Ensure an otherwise valid last JSON object without a newline cannot be concatenated.
        if path.exists() and path.stat().st_size:
            with path.open('rb') as stream:
                stream.seek(-1, 2)
                needs_newline = stream.read(1) != b'\n'
        else:
            needs_newline = False
        with path.open('a', encoding='utf-8') as stream:
            stream.write(('\n' if needs_newline else '') + json.dumps(r, allow_nan=False) + '\n')
            stream.flush()
        if i % 100 == 0 or i == len(todo):
            print(f'{i:,}/{len(todo):,} attempted; {errors} failed/invalid', flush=True)
        if r.get('error_type') == 'ModelVersionMismatch':
            raise ValueError('Provider returned a different model version; collection stopped')
        if r.get('status') in (401, 402, 403):
            raise ValueError('API authentication/billing/access error; collection stopped; see saved log')
        if consecutive_errors >= 10:
            raise ValueError('Ten consecutive failed/invalid assessments; stopped. Resolve provider errors and rerun to resume.')


@contextmanager
def indexed_analysis():
    """Use the original statistics with indexed lookup rather than repeated full-log scans."""
    old_summary = summary.group_results
    old_comparison = evidence_comparison.group_results
    indices = {}
    identities = {}
    def group(c, records, evidence='description_plus_code', method='direct'):
        rid = id(records)
        if rid not in indices:
            index = defaultdict(list)
            for r in records:
                index[(r.get('condition'), r.get('cve_id'), r.get('experiment_id'), variant_id(r))].append(r)
            indices[rid] = (records, index)  # Retain list so Python cannot reuse its id.
        ck = (id(c), evidence, method)
        if ck not in identities:
            identities[ck] = experiment_id(input_state(c, evidence), evidence, method)
        rows = indices[rid][1].get((condition_for(evidence, method), c['cve_id'],
                                    identities[ck], variant_id(c)), [])
        return old_summary(c, rows, evidence, method)
    summary.group_results = evidence_comparison.group_results = group
    try:
        yield
    finally:
        summary.group_results = old_summary
        evidence_comparison.group_results = old_comparison


def analyze(ctx, out, records):
    reports = out / 'analysis'
    reports.mkdir(parents=True, exist_ok=True)
    results = {}
    with indexed_analysis():
        for name, (evidence, method) in SPECS.items():
            result = summary.build_analysis(ctx['stimuli'], records[name], evidence, method)
            result['coverage_complete'] = not pending(ctx, name, records[name])
            result['expected_valid_repeats'] = len(ctx['stimuli']) * ctx['repeats']
            result['rewrite_run'] = ctx['manifest']['rewrite_run']
            result['repeat_limit'] = ctx['repeats']
            results[name] = result
            atomic_json(reports / f'{name}.json', result)
            lines = [f'# {name}', '', f"Complete: {result['coverage_complete']}",
                     f"Valid repeats: {result['summary']['valid_repeats']}/{result['expected_valid_repeats']}", '',
                     'Existing prompts unchanged. Accuracy is per valid call; wording flips use unique modal bands.',
                     'Partial groups are exploratory; require complete coverage for final conclusions.', '',
                     '## By category', '']
            lines += [summary.metrics_text(n, m) for n, m in result['by_category'].items()]
            lines += ['', '## By version', '']
            lines += [summary.metrics_text(n, m) for n, m in result['by_variant'].items()]
            (reports / f'{name}.md').write_text('\n'.join(lines) + '\n')
        for method in ('direct', 'metricwise'):
            result = evidence_comparison.build_comparison(
                ctx['stimuli'], records[f'{method}_code'], records[f'{method}_text'],
                ctx['repeats'], method)
            atomic_json(reports / f'code_effect_{method}.json', result)
            (reports / f'code_effect_{method}.md').write_text(evidence_comparison.comparison_report(result))
        for suffix, evidence in [('text', 'description_only'), ('code', 'description_plus_code')]:
            result = build_method_comparison(ctx['stimuli'], records[f'direct_{suffix}'],
                                            records[f'metricwise_{suffix}'], evidence, ctx['repeats'])
            atomic_json(reports / f'method_effect_{suffix}.json', result)
            (reports / f'method_effect_{suffix}.md').write_text(method_report(result))
    complete = all(r['coverage_complete'] for r in results.values())
    overview = ['# 300-CVE four-condition results', '',
                f'Overall coverage: {"COMPLETE" if complete else "PARTIAL - do not treat as final"}', '',
                f"Rewrite set: {ctx['manifest']['rewrite_run']}; repeats: {ctx['repeats']}; model: {config.JEV_MODEL}.",
                'Baseline is imported from the original study after exact request and raw-response validation.',
                'Direct/metric-wise prompt differences are retained. Rewrites are offline substitutes, not new Gemini responses.',
                'Comparisons are descriptive, use shared valid repeat indices, and exclude tied modes from flip denominators.', '']
    for name, result in results.items():
        s = result['summary']
        overview += [f'## {name}', '', f"Valid calls: {s['valid_repeats']}/{result['expected_valid_repeats']}; "
                     f"accuracy: {summary.percentage(s['nvd_accuracy'])}; wording flips: "
                     f"{sum(x['modal_flip'] is True for x in result['wording_comparisons'])}/{s['comparable_pairs']} "
                     f"({summary.percentage(s['modal_flip_rate'])}).", '']
    overview += ['## Paired comparisons', '',
                 '- code_effect_direct.md: code effect for direct severity (RQ2).',
                 '- code_effect_metricwise.md: code effect for metric-wise scoring (RQ2).',
                 '- method_effect_text.md: method effect without code (RQ3).',
                 '- method_effect_code.md: method effect with code (RQ3).', '',
                 'Category/version breakdowns address RQ1; JSON files include per-CVE details and coverage.',
                 'Standalone and paired flip denominators may differ. Repeated calls are not independent CVEs.']
    (reports / 'overview.md').write_text('\n'.join(overview) + '\n')
    print(f'Analysis written to {reports}; coverage {"COMPLETE" if complete else "PARTIAL"}. No analysis API calls.')
    return complete


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('plan', 'run', 'analyze'))
    parser.add_argument('--rewrite-run', type=int, choices=(1, 2, 3), default=1)
    parser.add_argument('--repeats', type=int, choices=range(1, 9), default=8)
    parser.add_argument('--output', type=Path, help='separate frozen output directory; default code_direct/study300/runN')
    parser.add_argument('--conditions', nargs='+', choices=tuple(CONDITIONS), default=list(CONDITIONS),
                        help='conditions to collect; defaults to all three missing conditions')
    parser.add_argument('--max-calls', type=int, help='limit new calls for a smoke run; resume without this option')
    args = parser.parse_args(argv)
    if args.max_calls is not None and args.max_calls < 1:
        parser.error('--max-calls must be positive')
    if len(set(args.conditions)) != len(args.conditions):
        parser.error('duplicate conditions')
    try:
        ctx = make_context(args.rewrite_run, args.repeats)
        out = output_dir(args)
        if args.command == 'run':
            with collection_lock(out):
                check_manifest(ctx, out, write=True)
                records = load_all(ctx, out)
                plan(ctx, records)
                collect(ctx, out, records, args.conditions, args.max_calls)
                records = load_all(ctx, out)
                complete = analyze(ctx, out, records)
                if not complete:
                    print('Rerun the same command without --max-calls to retry missing/failed calls.')
                return 0 if complete else 2
        check_manifest(ctx, out)
        records = load_all(ctx, out)
        plan(ctx, records)
        if args.command == 'plan':
            return 0
        if not (out / 'manifest.json').exists():
            raise ValueError('Run collection once to freeze the manifest before writing analysis')
        return 0 if analyze(ctx, out, records) else 2
    except (ValueError, OSError, KeyError, RuntimeError) as error:
        print(f'Error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
