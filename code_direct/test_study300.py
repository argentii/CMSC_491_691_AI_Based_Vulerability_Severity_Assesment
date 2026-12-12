"""Offline integration checks: no real Jev calls, including collection and resume."""
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import _paths
import config
import direct_severity
import questions
from select_code_cves import load_selected
import study300 as study


def metric_body():
    letters = dict(AV='N', AC='L', PR='N', UI='N', S='U', C='H', I='H', A='H')
    return {'answers': {key: {'type': 'choice',
            'choice': next(option for option, letter in mapping.items() if letter == letters[key]),
            'probabilities': {option: float(letter == letters[key]) for option, letter in mapping.items()}}
            for key, mapping in questions.OPTION_TO_LETTER.items()}}


def direct_body(band='high'):
    return {'answers': {'severity': {'type': 'choice', 'choice': band,
            'probabilities': {b: float(b == band) for b in direct_severity.BANDS}}}}


class StudyTests(unittest.TestCase):
    def setUp(self):
        self.c = load_selected()[0]
        variants = [{'cve_id': self.c['cve_id'], 'original': self.c['description'],
                     'variant': kind, 'variant_id': f"{self.c['cve_id']}:{kind}",
                     'text': self.c['description'] + ' ' + kind} for kind in sorted(study.KINDS)]
        stimuli = study.targets([self.c], variants)
        baseline = study.archive_path(config.study_paths(1)[1])
        with patch.object(study, 'load_inputs', return_value=([self.c], stimuli, baseline)):
            self.ctx = study.make_context(1, 2)

    def record(self, name, item, repeat, body=None):
        evidence, method = study.SPECS[name]
        body = body if body is not None else (metric_body() if method == 'metricwise' else direct_body())
        c = item['stimulus']
        return {'cve_id': c['cve_id'], 'variant': c['variant'], 'variant_id': c['variant_id'],
                'repeat': repeat, 'request': item['request'], 'experiment_id': item['experiment_id'],
                'condition': study.condition_for(evidence, method), 'ok': True,
                'model_version': config.JEV_MODEL, 'raw': json.dumps(body),
                'body': body, 'parsed': study.parse_response(body, method)}

    def all_records(self):
        return {name: [self.record(name, item, repeat)
                       for item, repeat in study.pending(self.ctx, name, [])] for name in study.SPECS}

    def test_import_reparses_and_rejects_changed_request(self):
        name = study.BASELINE
        item = next(iter(self.ctx['expected'][name].values()))
        record = self.record(name, item, 0)
        record['parsed'] = {'valid': False}  # Cached parser cannot invalidate real output.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'archive.jsonl'
            path.write_text(json.dumps(record) + '\n')
            with patch.object(study._paths, 'ROOT', Path(folder)):
                got = study.checked_records(self.ctx, name, path, imported=True)
                self.assertTrue(got[0]['parsed']['valid'])
                self.assertEqual(got[0]['parsed']['score'], 9.8)
                record['request'] = copy.deepcopy(record['request'])
                record['request']['state']['vulnerability_description'] += ' changed'
                path.write_text(json.dumps(record) + '\n')
                with self.assertRaisesRegex(ValueError, 'changed request'):
                    study.checked_records(self.ctx, name, path, imported=True)

    def test_fake_collection_resume_and_invalid_retry(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            study.check_manifest(self.ctx, out, write=True)
            records = {name: [] for name in study.SPECS}
            count = 0
            def fake_call(state, question_set):
                nonlocal count
                count += 1
                body = {} if count == 1 else (metric_body() if 'AV' in question_set else direct_body())
                return {'ok': True, 'model_version': config.JEV_MODEL,
                        'request': {'model': config.JEV_MODEL, 'state': state,
                                    'questions': {k: study.jev_client._question_payload(v) for k, v in question_set.items()}},
                        'raw': json.dumps(body), 'body': body}
            with patch.object(study.jev_client, '_get_client'), patch.object(study.jev_client, 'call_state', side_effect=fake_call), redirect_stdout(io.StringIO()):
                study.collect(self.ctx, out, records, list(study.CONDITIONS))
                self.assertEqual(count, 42)
                for name in study.CONDITIONS:
                    records[name] = study.checked_records(self.ctx, name, out / f'{name}_runs.jsonl')
                self.assertEqual(len(study.pending(self.ctx, 'direct_text', records['direct_text'])), 1)
                study.collect(self.ctx, out, records, list(study.CONDITIONS))
                self.assertEqual(count, 43)
                for name in study.CONDITIONS:
                    records[name] = study.checked_records(self.ctx, name, out / f'{name}_runs.jsonl')
                    self.assertEqual(len(study.pending(self.ctx, name, records[name])), 0)
                study.collect(self.ctx, out, records, list(study.CONDITIONS))
                self.assertEqual(count, 43)

    def test_manifest_freeze_and_collector_exclusion(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            study.check_manifest(self.ctx, out, write=True)
            altered = copy.deepcopy(self.ctx)
            altered['manifest']['inputs_sha256'] = 'changed'
            with self.assertRaisesRegex(ValueError, 'Frozen'):
                study.check_manifest(altered, out)
            with study.collection_lock(out):
                with self.assertRaisesRegex(ValueError, 'lock exists'):
                    with study.collection_lock(out):
                        pass
            self.assertFalse((out / '.collector.lock').exists())

    def test_duplicate_repeats_ties_partial_coverage_and_index_parity(self):
        records = self.all_records()
        rows = records['direct_code']
        # Two repeats of the original disagree: no unique mode.
        rows[1] = self.record('direct_code', self.ctx['expected']['direct_code'][(self.c['cve_id'], 'original')], 1, direct_body('low'))
        rows.append(copy.deepcopy(rows[0]))
        normal = study.summary.build_analysis(self.ctx['stimuli'], rows)
        with study.indexed_analysis():
            fast = study.summary.build_analysis(self.ctx['stimuli'], rows)
        self.assertEqual(normal, fast)
        self.assertEqual(normal['summary']['valid_repeats'], 14)
        self.assertEqual(normal['summary']['comparable_pairs'], 0)
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            out = Path(folder)
            self.assertTrue(study.analyze(self.ctx, out, records))
            for name in ['overview.md', 'code_effect_direct.json', 'code_effect_metricwise.json', 'method_effect_text.json', 'method_effect_code.json']:
                self.assertTrue((out / 'analysis' / name).exists())
            records['metricwise_code'] = records['metricwise_code'][:-1]
            self.assertFalse(study.analyze(self.ctx, out, records))
            self.assertIn('PARTIAL', (out / 'analysis' / 'overview.md').read_text())

    def test_real_300_inputs_and_archived_baseline_require_no_calls(self):
        with patch.object(study.jev_client, 'call_state') as api:
            ctx = study.make_context(1, 8)
            records = study.checked_records(ctx, study.BASELINE, ctx['baseline_path'], imported=True)
            self.assertEqual(len(ctx['cves']), 300)
            self.assertEqual(len(ctx['stimuli']), 2100)
            self.assertEqual(len(study.completed(records)), 16800)
            self.assertEqual(study.pending(ctx, study.BASELINE, records), [])
            self.assertEqual(sum(len(study.pending(ctx, n, [])) for n in study.CONDITIONS), 50400)
            api.assert_not_called()


if __name__ == '__main__':
    unittest.main()
