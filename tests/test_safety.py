import hashlib
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import artifacts
import clash
import preview
import rebuild
import update
from safety import Policy, UnsafeRules, parse


class RepositoryCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        return target

    def policy(self, lists, excluded='DOMAIN-SUFFIX,ad.invalid\n'):
        def item(path, text):
            p = self.write(path, text)
            return {'path': path, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest(),
                    'count': len(parse(text))}
        config = {'version': 1, 'minimum_retained_fraction': 0.9,
                  'excluded': item('safety/excluded.list', excluded), 'lists': {}}
        for name, lines in lists.items():
            config['lists'][name] = item(f'safety/approved/{name}.list', lines)
        self.write('safety/policy.json', json.dumps(config))
        return Policy(self.root)


class TrustedUpstreamTests(RepositoryCase):
    URL = 'https://raw.githubusercontent.com/Example/Rules/Master/China.list'
    BASE = ''.join(f'DOMAIN-SUFFIX,site{i}.invalid\n' for i in range(1200))

    def trusted_policy(self, **overrides):
        never = self.write('safety/never-direct.list', 'google.com\nopenai.com\n')
        cfg = {'url': self.URL, 'types': ['DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'],
               'min_rules': 1000, 'max_rules': 2000, 'max_drop_fraction': 0.1,
               'never_direct': {'path': 'safety/never-direct.list',
                                'sha256': hashlib.sha256(never.read_bytes()).hexdigest(), 'count': 2}}
        cfg.update(overrides)
        self.policy({'China': 'DOMAIN-SUFFIX,old.invalid\n'})
        config = json.loads((self.root / 'safety/policy.json').read_text())
        config['lists']['China']['trusted_upstream'] = cfg
        self.write('safety/policy.json', json.dumps(config))
        return Policy(self.root)

    def test_accepts_unreviewed_domains_and_removes_known_exclusions(self):
        policy = self.trusted_policy()
        text = '# NAME: x\n# UPDATED: 2026.12.01 00:40:22\n' + self.BASE + 'DOMAIN-SUFFIX,ad.invalid\nDOMAIN-KEYWORD,pokemon\n'
        clean, report = policy.clean_trusted('China', text)
        self.assertEqual(report['accepted_rules'], 1201)
        self.assertEqual(report['quarantined_rules'], ['DOMAIN-SUFFIX,ad.invalid'])
        self.assertNotIn('ad.invalid', clean)
        self.assertIn('# UPDATED: 2026-12-01 00:40:22\n', clean)
        self.assertIn('# DOMAIN-SUFFIX: 1200\n', clean)
        self.assertIn(f'# REPO: {self.URL}\n', clean)

    def test_per_list_approval_overrides_global_exclusion(self):
        policy = self.trusted_policy()
        config = json.loads((self.root / 'safety/policy.json').read_text())
        approved = self.write('safety/approved/China.list', 'DOMAIN-SUFFIX,ad.invalid\n')
        config['lists']['China'].update(sha256=hashlib.sha256(approved.read_bytes()).hexdigest(), count=1)
        self.write('safety/policy.json', json.dumps(config))
        clean, report = Policy(self.root).clean_trusted('China', self.BASE + 'DOMAIN-SUFFIX,ad.invalid\n')
        self.assertIn('DOMAIN-SUFFIX,ad.invalid', clean)
        self.assertEqual(report['quarantined_rules'], [])

    def test_non_domain_rule_types_block_the_list(self):
        policy = self.trusted_policy()
        for extra in ('IP-CIDR,10.0.0.0/8,no-resolve', 'USER-AGENT,Example*', 'PROCESS-NAME,example'):
            with self.subTest(extra=extra), self.assertRaises(UnsafeRules) as result:
                policy.clean_trusted('China', self.BASE + extra + '\n')
            self.assertEqual(len(result.exception.unknown), 1)

    def test_rule_sending_a_never_direct_host_direct_blocks_the_list(self):
        policy = self.trusted_policy()
        for extra in ('DOMAIN-SUFFIX,google.com', 'DOMAIN-SUFFIX,com', 'DOMAIN,openai.com', 'DOMAIN-KEYWORD,googl'):
            with self.subTest(extra=extra), self.assertRaises(UnsafeRules) as result:
                policy.clean_trusted('China', self.BASE + extra + '\n')
            self.assertEqual(result.exception.unknown, [extra])
        # A narrower rule that cannot match the guarded host itself is fine.
        policy.clean_trusted('China', self.BASE + 'DOMAIN,ads.google.com\n')

    def test_count_bounds_and_per_run_drop_block_the_list(self):
        policy = self.trusted_policy()
        with self.assertRaises(UnsafeRules):
            policy.clean_trusted('China', ''.join(self.BASE.splitlines(True)[:999]))
        with self.assertRaises(UnsafeRules):
            policy.clean_trusted('China', self.BASE + ''.join(f'DOMAIN,more{i}.invalid\n' for i in range(801)))
        with self.assertRaises(UnsafeRules):
            policy.clean_trusted('China', ''.join(self.BASE.splitlines(True)[:1079]), previous=1200)
        policy.clean_trusted('China', ''.join(self.BASE.splitlines(True)[:1080]), previous=1200)

    def test_invalid_trusted_configuration_fails_closed(self):
        bad = ({'url': 'https://example.com/China.list'}, {'url': self.URL + '?x=1'},
               {'url': 'http://raw.githubusercontent.com/Example/Rules/Master/China.list'},
               {'types': ['DOMAIN', 'IP-CIDR']}, {'types': []}, {'max_drop_fraction': 0.2},
               {'min_rules': 10}, {'max_rules': 1000})
        for overrides in bad:
            with self.subTest(overrides=overrides), self.assertRaises(UnsafeRules):
                self.trusted_policy(**overrides)
        with self.assertRaises(UnsafeRules):
            self.trusted_policy(never_direct={'path': 'safety/never-direct.list', 'sha256': '0' * 64, 'count': 2})

    def test_trusted_fetcher_only_accepts_raw_github_urls(self):
        for url in ('https://evil.invalid/China.list', 'http://raw.githubusercontent.com/a/b/c.list',
                    'https://raw.githubusercontent.com/a/b/c.list?x=1', 'https://user@raw.githubusercontent.com/a.list'):
            with self.subTest(url=url), self.assertRaises(UnsafeRules):
                update.fetch_trusted(url)

    def pipeline_config(self, policy_overrides=None):
        self.trusted_policy(**(policy_overrides or {}))
        self.write('rules/China.list', self.BASE)
        config = {'index': 'https://magicrule.pages.dev/data/index.json',
                  'rules': [{'name': 'China', 'output': 'rules/China.list', 'artifact': 'rules', 'clash': False,
                             'min_rules': 1000, 'must_contain': ['DOMAIN-SUFFIX,site1.invalid']}]}
        return config, {self.URL: self.BASE.encode()}

    def test_pipeline_publishes_trusted_list_without_the_index(self):
        config, network = self.pipeline_config()
        code = update.run(config, 'fake', self.root / 'report.json', root=self.root, fetcher=network.__getitem__)
        report = json.loads((self.root / 'report.json').read_text())
        self.assertEqual(code, 0, report)
        self.assertFalse(report['index_available'])
        self.assertEqual(report['lists']['China']['integrity_verification'], 'trusted-upstream')
        self.assertEqual(len(parse((self.root / 'rules/China.list').read_text())), 1200)
        preview_report = preview.preview(config, root=self.root, fetcher=network.__getitem__)
        self.assertEqual(preview_report['lists']['China']['status'], 'same')

    def test_pipeline_keeps_old_output_when_a_guard_fails(self):
        config, network = self.pipeline_config()
        network[self.URL] = (self.BASE + 'DOMAIN-SUFFIX,google.com\n').encode()
        code = update.run(config, 'fake', self.root / 'report.json', root=self.root, fetcher=network.__getitem__)
        report = json.loads((self.root / 'report.json').read_text())
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['China']['unknown_rules'], ['DOMAIN-SUFFIX,google.com'])
        self.assertEqual((self.root / 'rules/China.list').read_text(), self.BASE)

    def test_trusted_list_cannot_also_use_magicrule_options(self):
        for key, value in (('artifact_url', 'https://magicrule.pages.dev/data/_shared/artifacts/China_rules_0123456789abcdef.list'),
                           ('drop_bare_suffix', True)):
            with self.subTest(key=key):
                config, network = self.pipeline_config()
                config['rules'][0][key] = value
                code = update.run(config, 'fake', self.root / 'report.json', root=self.root, fetcher=network.__getitem__)
                self.assertEqual(code, 1)
                self.assertIn('trusted_upstream', json.loads((self.root / 'report.json').read_text())['fatal_error'])
                self.assertEqual((self.root / 'rules/China.list').read_text(), self.BASE)


class PolicyTests(RepositoryCase):
    def test_single_unknown_is_blocked_and_reported(self):
        policy = self.policy({'One': 'DOMAIN-SUFFIX,good.invalid\n'})
        with self.assertRaises(UnsafeRules) as result:
            policy.clean('One', 'DOMAIN-SUFFIX,good.invalid\nDOMAIN,novel-ad.invalid\nDOMAIN-SUFFIX,ad.invalid\n')
        self.assertEqual(result.exception.unknown, ['DOMAIN,novel-ad.invalid'])
        self.assertEqual(result.exception.quarantined, ['DOMAIN-SUFFIX,ad.invalid'])

    def test_known_pollution_is_removed_and_counts_rebuilt(self):
        policy = self.policy({'One': 'DOMAIN-SUFFIX,good.invalid\n'})
        clean, report = policy.clean('One', '# DOMAIN-SUFFIX: 1000\nDOMAIN-SUFFIX,good.invalid\nDOMAIN-SUFFIX,ad.invalid\n')
        self.assertNotIn('ad.invalid', clean)
        self.assertIn('# DOMAIN-SUFFIX: 1\n', clean)
        self.assertEqual(report['filtered_rules'], 1)
        self.assertEqual(report['quarantined_rules'], ['DOMAIN-SUFFIX,ad.invalid'])

    def test_approval_is_per_list_not_global(self):
        policy = self.policy({'One': 'DOMAIN,shared.invalid\n', 'Two': 'DOMAIN,other.invalid\n'},
                             'DOMAIN,shared.invalid\n')
        self.assertIn('DOMAIN,shared.invalid', policy.clean('One', 'DOMAIN,shared.invalid')[0])
        self.assertNotIn('shared.invalid', policy.clean('Two', 'DOMAIN,other.invalid\nDOMAIN,shared.invalid')[0])

    def test_list_exclusion_is_scoped_and_checksum_verified(self):
        self.policy({'One': 'DOMAIN,one.invalid\n', 'Two': 'DOMAIN,two.invalid\n'})
        rule = 'DOMAIN,shared.invalid'
        excluded = self.write('safety/quarantine/One.list', rule + '\n')
        path = self.root / 'safety/policy.json'
        config = json.loads(path.read_text())
        config['lists']['One']['excluded'] = {
            'path': 'safety/quarantine/One.list',
            'sha256': hashlib.sha256(excluded.read_bytes()).hexdigest(),
            'count': 1,
        }
        path.write_text(json.dumps(config))
        policy = Policy(self.root)
        _, report = policy.clean('One', 'DOMAIN,one.invalid\n' + rule)
        self.assertEqual(report['quarantined_rules'], [rule])
        with self.assertRaises(UnsafeRules) as failure:
            policy.clean('Two', 'DOMAIN,two.invalid\n' + rule)
        self.assertEqual(failure.exception.unknown, [rule])
        excluded.write_text('DOMAIN,other.invalid\n')
        with self.assertRaisesRegex(UnsafeRules, '校验和'):
            Policy(self.root)

    def test_modified_allowlist_cannot_self_approve(self):
        self.policy({'One': 'DOMAIN,good.invalid\n'})
        self.write('safety/approved/One.list', 'DOMAIN,ad.invalid\n')
        with self.assertRaisesRegex(UnsafeRules, '校验和'):
            Policy(self.root)

    def test_missing_policy_fails_closed(self):
        with self.assertRaises(FileNotFoundError):
            Policy(self.root)

    def test_extra_rule_argument_rejected(self):
        for text in ['DOMAIN,good.invalid,DIRECT', 'IP-CIDR,10.0.0.0/8,Proxy', '<html>error</html>']:
            with self.subTest(text=text), self.assertRaises(UnsafeRules):
                parse(text)

    def test_missing_no_resolve_is_not_same_approval(self):
        p = self.policy({'One': 'IP-CIDR,10.0.0.0/8,no-resolve\n'})
        with self.assertRaises(UnsafeRules):
            p.clean('One', 'IP-CIDR,10.0.0.0/8')

    def test_duplicates_cannot_hide_mass_deletion(self):
        lines = ''.join(f'DOMAIN,h{i}.invalid\n' for i in range(10))
        p = self.policy({'One': lines})
        with self.assertRaisesRegex(UnsafeRules, '清理后'):
            p.clean('One', 'DOMAIN,h0.invalid\n' * 100)

    def test_scope_never_broadens_from_full_domain_to_suffix(self):
        p = self.policy({'One': 'DOMAIN,good.invalid\n'})
        with self.assertRaises(UnsafeRules):
            p.clean('One', 'DOMAIN-SUFFIX,good.invalid')

    def test_case_and_spaces_normalized_before_check(self):
        p = self.policy({'One': 'DOMAIN,good.invalid\n'})
        self.assertEqual(parse(p.clean('One', 'domain, GOOD.INVALID')[0]), ['DOMAIN,good.invalid'])

    def test_new_list_needs_separate_approval(self):
        p = self.policy({'One': 'DOMAIN,good.invalid\n'})
        with self.assertRaises(UnsafeRules):
            p.clean('Two', 'DOMAIN,good.invalid')

    def test_minimum_retention_cannot_be_weakened(self):
        self.policy({'One': 'DOMAIN,good.invalid\n'})
        path = self.root / 'safety/policy.json'
        p = json.loads(path.read_text()); p['minimum_retained_fraction'] = 0.1
        path.write_text(json.dumps(p))
        with self.assertRaises(UnsafeRules):
            Policy(self.root)


class PipelineTests(RepositoryCase):
    def setup_remote(self, approved, incoming):
        self.policy(approved)
        config = {'index': 'https://magicrule.pages.dev/data/index.json', 'rules': []}
        rows, network = [], {}
        for name, text in incoming.items():
            manifest_url = f'https://magicrule.pages.dev/data/{name}/manifest.json'
            artifact_url = f'https://magicrule.pages.dev/data/{name}.list'
            config['rules'].append({'name': name, 'output': f'rules/{name}.list', 'artifact': 'rules'})
            rows.append({'name': name, 'manifest': manifest_url})
            network[artifact_url] = text.encode()
            network[manifest_url] = json.dumps({'rule': name, 'client': 'Surge', 'artifacts': [{
                'key': 'rules', 'url': artifact_url,
                'dedupe': {'bytes_sha256': hashlib.sha256(text.encode()).hexdigest()}}]}).encode()
            self.write(f'rules/{name}.list', 'OLD SURGE')
            for suffix in ('.mrs', '-IP.mrs', '-Extra.list'):
                self.write(f'clash/{name}{suffix}', 'OLD CLASH')
        network[config['index']] = json.dumps({'rules': rows}).encode()
        return config, network

    def execute(self, config, network, converter=None):
        def convert(mihomo, behavior, lines, out):
            out.write_bytes((behavior + '\n' + '\n'.join(lines)).encode())
        with patch.object(clash, 'convert', side_effect=converter or convert):
            code = update.run(config, 'fake', self.root / 'report.json',
                              root=self.root, fetcher=network.__getitem__)
        return code, json.loads((self.root / 'report.json').read_text())

    def snapshot(self):
        return {str(p.relative_to(self.root)): p.read_bytes()
                for folder in ['rules', 'clash'] for p in (self.root / folder).glob('*')}

    def normalized_remote(self, network, name, body):
        header = (f'# NAME: {name}\n# AUTHOR: MagicRule\n# REPO: https://magicrule.pages.dev\n'
                  '# UPDATED: 2026-11-15 09:50:07\n')
        received = (header + body).encode()
        original = (header.replace('09:50:07', '09:50:08') + body).encode()
        url = f'https://magicrule.pages.dev/data/{name}/manifest.json'
        manifest = json.loads(network[url])
        artifact = manifest['artifacts'][0]
        artifact['binary'] = False
        artifact['dedupe'] = {'mode': 'standard_header_normalized', 'normalized_header_lines': 4,
                              'bytes_sha256': hashlib.sha256(original).hexdigest(),
                              'semantic_sha256': hashlib.sha256(body.encode()).hexdigest()}
        network[artifact['url']] = received
        network[url] = json.dumps(manifest).encode()

    def test_valid_body_digest_still_filters_known_pollution(self):
        body = 'DOMAIN,good.invalid\nDOMAIN-SUFFIX,ad.invalid\n'
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': body})
        self.normalized_remote(n, 'One', body)
        code, report = self.execute(c, n)
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['integrity_verification'], 'semantic_sha256')
        self.assertEqual(report['lists']['One']['filtered_rules'], 1)
        self.assertNotIn('ad.invalid', (self.root / 'rules/One.list').read_text())
        self.assertNotIn(b'ad.invalid', (self.root / 'clash/One.mrs').read_bytes())

    def test_valid_body_digest_cannot_approve_unknown_rules(self):
        body = 'DOMAIN,good.invalid\nDOMAIN,new.invalid\n'
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': body})
        self.normalized_remote(n, 'One', body)
        before = self.snapshot()
        code, report = self.execute(c, n)
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['One']['integrity_verification'], 'semantic_sha256')
        self.assertEqual(report['lists']['One']['unknown_rules'], ['DOMAIN,new.invalid'])
        self.assertEqual(before, self.snapshot())

    def test_cleaning_known_pollution_updates_surge_and_clash(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'},
                                 {'One': 'DOMAIN,good.invalid\nDOMAIN-SUFFIX,ad.invalid\n'})
        code, report = self.execute(c, n)
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['filtered_rules'], 1)
        self.assertEqual(parse((self.root / 'rules/One.list').read_text()), ['DOMAIN,good.invalid'])
        self.assertIn(b'good.invalid', (self.root / 'clash/One.mrs').read_bytes())
        self.assertFalse((self.root / 'clash/One-IP.mrs').exists())

    def test_clash_disabled_list_publishes_surge_only_and_removes_clash(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\nDOMAIN-KEYWORD,good\n',
                                  'Two': 'DOMAIN,other.invalid\n'},
                                 {'One': 'DOMAIN,good.invalid\nDOMAIN-KEYWORD,good\n',
                                  'Two': 'DOMAIN,other.invalid\n'})
        c['rules'][0]['clash'] = False
        code, report = self.execute(c, n)
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['status'], 'updated')
        self.assertEqual(parse((self.root / 'rules/One.list').read_text()),
                         ['DOMAIN,good.invalid', 'DOMAIN-KEYWORD,good'])
        for suffix in ('.mrs', '-IP.mrs', '-Extra.list'):
            self.assertFalse((self.root / f'clash/One{suffix}').exists(), suffix)
        self.assertIn(b'other.invalid', (self.root / 'clash/Two.mrs').read_bytes())

    def test_non_boolean_clash_switch_fails_before_writes(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        c['rules'][0]['clash'] = 'false'
        before = self.snapshot()
        code, report = self.execute(c, n)
        self.assertEqual(code, 1)
        self.assertIn('clash', report['fatal_error'])
        self.assertEqual(before, self.snapshot())

    def test_exclude_lists_removes_rules_approved_in_other_list(self):
        c, n = self.setup_remote(
            {'One': 'DOMAIN,good.invalid\nDOMAIN-KEYWORD,shared\n',
             'Two': 'DOMAIN-KEYWORD,shared\nDOMAIN,newtwo.invalid\n'},
            {'One': 'DOMAIN,good.invalid\nDOMAIN-KEYWORD,shared\nDOMAIN,NewTwo.invalid\n',
             'Two': 'DOMAIN-KEYWORD,shared\nDOMAIN,newtwo.invalid\n'})
        c['rules'][0]['exclude_lists'] = ['Two']
        code, report = self.execute(c, n)
        self.assertEqual(code, 0)
        # newtwo.invalid is unknown to One but approved in Two: excluded, not blocked.
        self.assertEqual(report['lists']['One']['excluded_by_config'],
                         ['DOMAIN,newtwo.invalid', 'DOMAIN-KEYWORD,shared'])
        self.assertEqual(parse((self.root / 'rules/One.list').read_text()), ['DOMAIN,good.invalid'])
        self.assertEqual(parse((self.root / 'rules/Two.list').read_text()),
                         ['DOMAIN-KEYWORD,shared', 'DOMAIN,newtwo.invalid'])

    def test_invalid_exclude_lists_fails_before_writes(self):
        for value in (['One'], ['Missing'], 'Two', ['Two', 'Two']):
            with self.subTest(value=value):
                c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'},
                                         {'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'})
                c['rules'][0]['exclude_lists'] = value
                before = self.snapshot()
                code, report = self.execute(c, n)
                self.assertEqual(code, 1)
                self.assertIn('exclude_lists', report['fatal_error'])
                self.assertEqual(before, self.snapshot())

    FIXED = 'https://magicrule.pages.dev/data/_shared/artifacts/{}_rules_0123456789abcdef.list'
    HEADER = '# NAME: One\n# AUTHOR: MagicRule\n# REPO: https://magicrule.pages.dev\n# UPDATED: 2026-11-28 10:00:00\n'

    def recording(self, network):
        calls = []
        def fetcher(url):
            calls.append(url)
            return network[url]
        return fetcher, calls

    def execute_with(self, config, fetcher):
        def convert(mihomo, behavior, lines, out):
            out.write_bytes((behavior + '\n' + '\n'.join(lines)).encode())
        with patch.object(clash, 'convert', side_effect=convert):
            code = update.run(config, 'fake', self.root / 'report.json', root=self.root, fetcher=fetcher)
        return code, json.loads((self.root / 'report.json').read_text())

    def test_fixed_artifact_skips_index_and_manifest_and_still_filters(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        direct = self.FIXED.format('One')
        c['rules'][0]['artifact_url'] = direct
        n[direct] = (self.HEADER + 'DOMAIN,good.invalid\nDOMAIN-SUFFIX,ad.invalid\n').encode()
        fetcher, calls = self.recording(n)
        code, report = self.execute_with(c, fetcher)
        self.assertEqual(code, 0)
        # The index is only read for stale hints; no manifest is ever requested.
        self.assertEqual(calls, [c['index'], direct])
        self.assertEqual(report['lists']['One']['integrity_verification'], 'fixed-artifact')
        self.assertEqual(report['lists']['One']['source'], direct)
        self.assertEqual(report['lists']['One']['quarantined_rules'], ['DOMAIN-SUFFIX,ad.invalid'])
        self.assertEqual(parse((self.root / 'rules/One.list').read_text()), ['DOMAIN,good.invalid'])

    def test_unavailable_index_does_not_block_fixed_artifacts(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        direct = self.FIXED.format('One')
        c['rules'][0]['artifact_url'] = direct
        n[direct] = (self.HEADER + 'DOMAIN,good.invalid\n').encode()
        del n[c['index']]
        code, report = self.execute(c, n)
        self.assertEqual(code, 0)
        self.assertFalse(report['index_available'])
        self.assertEqual(report['lists']['One']['status'], 'updated')

    def test_unavailable_index_still_fails_lists_that_need_a_manifest(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        del n[c['index']]
        before = self.snapshot()
        code, report = self.execute(c, n)
        self.assertEqual(code, 1)
        self.assertIsNotNone(report['fatal_error'])
        self.assertEqual(before, self.snapshot())

    def test_stale_hint_is_reported_but_never_blocks(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        direct = self.FIXED.format('One')
        c['rules'][0]['artifact_url'] = direct
        n[direct] = (self.HEADER + 'DOMAIN,good.invalid\n').encode()  # UPDATED 10:00 China = 02:00 UTC
        rows = json.loads(n[c['index']])['rules']
        rows[0].update(source_rule_updated_at='2026-11-28T05:00:00+00:00', total_line_count=2)
        n[c['index']] = json.dumps({'rules': rows}).encode()
        code, report = self.execute(c, n)
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['status'], 'updated')
        self.assertIn('artifact_url', report['lists']['One']['stale_hint'])

    def test_stale_hint_rules(self):
        text = self.HEADER + 'DOMAIN,good.invalid\n# comment\n'
        row = lambda when, total: {'source_rule_updated_at': when, 'total_line_count': total}
        self.assertIsNotNone(update.stale_hint(text, row('2026-11-28T05:00:00+00:00', 2)))
        # Source not newer than the file (10:00 China = 02:00 UTC, plus one hour of slack).
        self.assertIsNone(update.stale_hint(text, row('2026-11-28T02:30:00+00:00', 2)))
        # Newer source with the same count: no hint.
        self.assertIsNone(update.stale_hint(text, row('2026-11-28T05:00:00+00:00', 1)))
        # Malformed or missing metadata never produces a hint or an error.
        for bad in (None, {}, row('yesterday', 2), row('2026-11-28T05:00:00', 2), row('2026-11-28T05:00:00+00:00', '2')):
            self.assertIsNone(update.stale_hint(text, bad))
        self.assertIsNone(update.stale_hint('DOMAIN,good.invalid\n', row('2026-11-28T05:00:00+00:00', 2)))

    def test_preview_reports_same_changed_and_blocked_without_writing(self):
        approved = {'One': 'DOMAIN,good.invalid\nDOMAIN,next.invalid\n', 'Two': 'DOMAIN,other.invalid\n',
                    'Three': 'DOMAIN,three.invalid\n'}
        c, n = self.setup_remote(approved, {'One': 'DOMAIN,good.invalid\nDOMAIN,next.invalid\n',
                                            'Two': 'DOMAIN,other.invalid\nDOMAIN,new.invalid\n',
                                            'Three': 'DOMAIN,three.invalid\n'})
        self.write('rules/One.list', 'DOMAIN,good.invalid\n')
        self.write('rules/Two.list', 'DOMAIN,other.invalid\n')
        self.write('rules/Three.list', 'DOMAIN,three.invalid\n')
        before = self.snapshot()
        report = preview.preview(c, root=self.root, fetcher=n.__getitem__)
        self.assertEqual(before, self.snapshot())
        lists = report['lists']
        self.assertEqual((lists['One']['status'], lists['One']['added'], lists['One']['removed']),
                         ('changed', ['DOMAIN,next.invalid'], []))
        self.assertEqual((lists['Two']['status'], lists['Two']['unknown_rules']), ('blocked', ['DOMAIN,new.invalid']))
        self.assertEqual(lists['Two']['integrity_verification'], 'bytes_sha256')
        self.assertEqual(lists['Three']['status'], 'same')

    def test_fixed_artifact_cannot_approve_unknown_rules(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        direct = self.FIXED.format('One')
        c['rules'][0]['artifact_url'] = direct
        n[direct] = (self.HEADER + 'DOMAIN,good.invalid\nDOMAIN,new.invalid\n').encode()
        before = self.snapshot()
        code, report = self.execute(c, n)
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['One']['unknown_rules'], ['DOMAIN,new.invalid'])
        self.assertEqual(before, self.snapshot())

    def test_fixed_artifact_requires_standard_header_for_this_list(self):
        for body in (self.HEADER.replace('# NAME: One', '# NAME: Two') + 'DOMAIN,good.invalid\n',
                     'DOMAIN,good.invalid\n',
                     self.HEADER.replace('2026-11-28 10:00:00', 'yesterday') + 'DOMAIN,good.invalid\n'):
            with self.subTest(body=body[:24]):
                c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
                direct = self.FIXED.format('One')
                c['rules'][0]['artifact_url'] = direct
                n[direct] = body.encode()
                before = self.snapshot()
                code, report = self.execute(c, n)
                self.assertEqual(code, 1)
                self.assertEqual(report['lists']['One']['status'], 'failed')
                self.assertEqual(before, self.snapshot())

    def test_list_without_fixed_artifact_still_uses_manifest(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'},
                                 {'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'})
        direct = self.FIXED.format('One')
        c['rules'][0]['artifact_url'] = direct
        n[direct] = (self.HEADER + 'DOMAIN,good.invalid\n').encode()
        fetcher, calls = self.recording(n)
        code, report = self.execute_with(c, fetcher)
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['integrity_verification'], 'fixed-artifact')
        self.assertEqual(report['lists']['Two']['integrity_verification'], 'bytes_sha256')
        self.assertIn(c['index'], calls)
        self.assertNotIn('https://magicrule.pages.dev/data/One/manifest.json', calls)

    def test_invalid_artifact_url_fails_before_writes(self):
        base = 'https://magicrule.pages.dev/data/_shared/artifacts/'
        for value in (base + 'Two_rules_0123456789abcdef.list', 'https://evil.invalid/data/_shared/artifacts/One_rules_0123456789abcdef.list',
                      base + 'One_rules_0123456789abcdef.list?x=1', base + 'One_rules_short.list', 7):
            with self.subTest(value=value):
                c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
                c['rules'][0]['artifact_url'] = value
                before = self.snapshot()
                code, report = self.execute(c, n)
                self.assertEqual(code, 1)
                self.assertIsNotNone(report['fatal_error'])
                self.assertEqual(before, self.snapshot())

    def test_unknown_blocks_entire_group_but_other_list_updates(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'},
                                 {'One': 'DOMAIN,good.invalid\nDOMAIN,new.invalid\nDOMAIN-SUFFIX,ad.invalid\n', 'Two': 'DOMAIN,other.invalid\n'})
        code, report = self.execute(c, n)
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['One']['unknown_rules'], ['DOMAIN,new.invalid'])
        self.assertEqual(report['lists']['One']['quarantined_rules'], ['DOMAIN-SUFFIX,ad.invalid'])
        self.assertEqual((self.root / 'rules/One.list').read_text(), 'OLD SURGE')
        self.assertEqual((self.root / 'clash/One.mrs').read_text(), 'OLD CLASH')
        self.assertEqual(report['lists']['Two']['status'], 'updated')

    def test_ip_conversion_failure_keeps_all_previous_parts(self):
        text = 'DOMAIN,good.invalid\nIP-CIDR,10.0.0.0/8,no-resolve\n'
        c, n = self.setup_remote({'One': text}, {'One': text})
        before = self.snapshot()

        def converter(mihomo, behavior, lines, out):
            if behavior == 'ipcidr':
                raise RuntimeError('conversion failed')
            out.write_bytes(b'NEW DOMAIN MRS')

        code, _ = self.execute(c, n, converter)
        self.assertEqual(code, 1)
        self.assertEqual(before, self.snapshot())

    def test_sha_mismatch_keeps_previous_group(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        before = self.snapshot()
        n['https://magicrule.pages.dev/data/One.list'] = b'DOMAIN,changed.invalid\n'
        code, report = self.execute(c, n)
        self.assertEqual(code, 1)
        self.assertIn('SHA-256', report['lists']['One']['error'])
        self.assertEqual(before, self.snapshot())

    def refusing(self, network, refused, error=None):
        from urllib.error import HTTPError
        def fetcher(url):
            if url in refused:
                raise error or HTTPError(url, 404, 'Not Found', None, None)
            return network[url]
        return fetcher

    def test_refused_download_is_a_warning_not_a_failure(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'},
                                 {'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'})
        old_one = (self.root / 'rules/One.list').read_bytes()
        summary = self.root / 'summary.md'
        with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary)}):
            code, report = self.execute_with(c, self.refusing(n, {'https://magicrule.pages.dev/data/One.list'}))
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['status'], 'unavailable')
        self.assertEqual(report['upstream_unavailable'], ['One'])
        self.assertEqual(report['lists']['Two']['status'], 'updated')
        self.assertEqual((self.root / 'rules/One.list').read_bytes(), old_one)
        text = summary.read_text(encoding='utf-8')
        self.assertIn('上游不可用，保留旧版', text)
        self.assertIn('One', text)

    def test_refused_download_does_not_hide_a_blocked_list(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'},
                                 {'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\nDOMAIN,new.invalid\n'})
        code, report = self.execute_with(c, self.refusing(n, {'https://magicrule.pages.dev/data/One.list'}))
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['One']['status'], 'unavailable')
        self.assertEqual(report['lists']['Two']['unknown_rules'], ['DOMAIN,new.invalid'])

    def test_tls_failure_is_never_treated_as_unavailable(self):
        import ssl
        from urllib.error import URLError
        tls = URLError(ssl.SSLCertVerificationError('certificate verify failed'))
        self.assertFalse(update.upstream_unavailable(tls))
        self.assertFalse(update.upstream_unavailable(ssl.SSLError('bad')))
        self.assertFalse(update.upstream_unavailable(UnsafeRules('x')))
        self.assertFalse(update.upstream_unavailable(KeyError('x')))
        self.assertTrue(update.upstream_unavailable(URLError('refused')))
        self.assertTrue(update.upstream_unavailable(TimeoutError()))
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        code, report = self.execute_with(c, self.refusing(n, {'https://magicrule.pages.dev/data/One.list'}, tls))
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['One']['status'], 'failed')

    def test_preview_labels_refused_downloads(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        self.write('rules/One.list', 'DOMAIN,good.invalid\n')
        report = preview.preview(c, root=self.root, fetcher=self.refusing(n, {'https://magicrule.pages.dev/data/One.list'}))
        self.assertEqual(report['lists']['One']['status'], 'unavailable')

    def test_network_failure_keeps_previous_group(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        before = self.snapshot()
        del n['https://magicrule.pages.dev/data/One.list']
        self.assertEqual(self.execute(c, n)[0], 1)
        self.assertEqual(before, self.snapshot())

    def test_ambiguous_index_keeps_previous_group(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        index = json.loads(n[c['index']])
        index['rules'] *= 2
        n[c['index']] = json.dumps(index).encode()
        before = self.snapshot()
        self.assertEqual(self.execute(c, n)[0], 1)
        self.assertEqual(before, self.snapshot())

    def test_mismatched_manifest_identity_rejected(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        url = 'https://magicrule.pages.dev/data/One/manifest.json'
        m = json.loads(n[url]); m['rule'] = 'Advertising'; n[url] = json.dumps(m).encode()
        before = self.snapshot()
        self.assertEqual(self.execute(c, n)[0], 1)
        self.assertEqual(before, self.snapshot())

    def test_configuration_cannot_escape_checkout(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        c['rules'][0]['output'] = '../outside.list'
        before = self.snapshot()
        code, report = self.execute(c, n)
        self.assertEqual(code, 1)
        self.assertIsNotNone(report['fatal_error'])
        self.assertEqual(before, self.snapshot())

    def test_missing_manifest_checksum_fails_closed(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        url = 'https://magicrule.pages.dev/data/One/manifest.json'
        m = json.loads(n[url]); del m['artifacts'][0]['dedupe']; n[url] = json.dumps(m).encode()
        before = self.snapshot()
        self.assertEqual(self.execute(c, n)[0], 1)
        self.assertEqual(before, self.snapshot())

    def test_custom_name_collision_fails_before_writes(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        self.write('custom/One.list', 'DOMAIN,custom.invalid\n')
        before = self.snapshot()
        self.assertEqual(self.execute(c, n)[0], 1)
        self.assertEqual(before, self.snapshot())

    def test_success_never_changes_approval_data(self):
        c, n = self.setup_remote({'One': 'DOMAIN,good.invalid\n'}, {'One': 'DOMAIN,good.invalid\n'})
        before = {str(p): p.read_bytes() for p in (self.root / 'safety').rglob('*') if p.is_file()}
        self.assertEqual(self.execute(c, n)[0], 0)
        self.assertEqual(before, {str(p): p.read_bytes() for p in (self.root / 'safety').rglob('*') if p.is_file()})


class RebuildTests(RepositoryCase):
    GH = 'https://raw.githubusercontent.com/Example/Rules/master/'
    V2 = 'https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/'
    REJECT = [GH + 'domainset/reject.conf', GH + 'non_ip/reject.conf']

    def setup_rebuild(self, approved, published, sources, *, providers_extra=None, reviews=None, entries=None):
        """Lists in `sources` rebuild from one fake source file each; returns (config, network)."""
        self.policy(approved)
        lists = {name: {'sources': [self.GH + f'{name}.list']} for name in sources}
        for name, extra in (providers_extra or {}).items():
            lists[name].update(extra)
        providers = {'version': 1, 'v2fly_base': self.V2, 'reject_sources': self.REJECT,
                     'overlap_ignored_lists': [n for n in approved if n == 'Global'], 'lists': lists}
        data = self.write('safety/providers.json', json.dumps(providers))
        config = json.loads((self.root / 'safety/policy.json').read_text())
        config['providers'] = {'path': 'safety/providers.json',
                               'sha256': hashlib.sha256(data.read_bytes()).hexdigest(), 'count': len(lists)}
        if reviews is not None:
            review = self.write('safety/reviews/r.json', json.dumps(reviews))
            config['reviews'] = [{'path': 'safety/reviews/r.json',
                                  'sha256': hashlib.sha256(review.read_bytes()).hexdigest()}]
        self.write('safety/policy.json', json.dumps(config))
        network = {self.REJECT[0]: b'# reject\n.adserver.invalid\n',
                   self.REJECT[1]: b'DOMAIN,tracker.invalid\n'}
        rules = []
        for name in approved:
            self.write(f'rules/{name}.list', published.get(name, approved[name]))
            entry = {'name': name, 'output': f'rules/{name}.list', 'artifact': 'rules'}
            if name in sources:
                entry['rebuild'] = True
                network[self.GH + f'{name}.list'] = sources[name].encode()
            else:
                entry['artifact_url'] = PipelineTests.FIXED.format(name)
                network[entry['artifact_url']] = (PipelineTests.HEADER.replace('# NAME: One', f'# NAME: {name}') + approved[name]).encode()
            entry.update((entries or {}).get(name, {}))
            rules.append(entry)
        return {'index': 'https://magicrule.pages.dev/data/index.json', 'rules': rules}, network

    def execute(self, config, network):
        def convert(mihomo, behavior, lines, out):
            out.write_bytes((behavior + '\n' + '\n'.join(lines)).encode())
        with patch.object(clash, 'convert', side_effect=convert):
            code = update.run(config, 'fake', self.root / 'report.json', root=self.root, fetcher=network.__getitem__)
        return code, json.loads((self.root / 'report.json').read_text())

    def published(self, name):
        return set(parse((self.root / f'rules/{name}.list').read_text()))

    def test_parse_source_reads_every_supported_format(self):
        text = ('payload:\n  - DOMAIN-SUFFIX,a.invalid\n  - "+.b.invalid"\n  - \'c.invalid\'\n'
                'host-suffix, d.invalid, Proxy\nHOST-KEYWORD,Key,Proxy\nIP-CIDR,1.2.3.0/24\n'
                '10.0.0.0/8\nUSER-AGENT,App*\nGEOIP,CN\nDOMAIN,bad host\n# comment\n')
        self.assertEqual(rebuild.parse_source(text, self.GH + 'x.yaml'), {
            'DOMAIN-SUFFIX,a.invalid', 'DOMAIN-SUFFIX,b.invalid', 'DOMAIN,c.invalid', 'DOMAIN-SUFFIX,d.invalid',
            'DOMAIN-KEYWORD,Key', 'IP-CIDR,1.2.3.0/24,no-resolve', 'IP-CIDR,10.0.0.0/8,no-resolve', 'USER-AGENT,App*'})
        self.assertEqual(rebuild.parse_source('.a.invalid\nb.invalid\n', self.GH + 'List/domainset/x.conf'),
                         {'DOMAIN-SUFFIX,a.invalid', 'DOMAIN,b.invalid'})

    def test_v2fly_follows_includes_and_skips_regexp(self):
        network = {self.V2 + 'top': b'include:sub @cn\nfull:a.invalid\nkeyword:Key\nregexp:^x$\nb.invalid @ads # c\n',
                   self.V2 + 'sub': b'domain:c.invalid\ninclude:top\n'}
        context = rebuild.RebuildContext({'v2fly_base': self.V2}, [], fetcher=network.__getitem__)
        self.assertEqual(context.v2fly('top'), {'DOMAIN,a.invalid', 'DOMAIN-KEYWORD,Key',
                                                'DOMAIN-SUFFIX,b.invalid', 'DOMAIN-SUFFIX,c.invalid'})

    def test_source_urls_must_be_raw_github_without_redirects(self):
        for url in ['https://example.com/x.list', 'http://raw.githubusercontent.com/x', 'https://raw.githubusercontent.com:8443/x',
                    'https://raw.githubusercontent.com/x?y=1']:
            with self.subTest(url=url), self.assertRaises(UnsafeRules):
                rebuild.checked_source_url(url)
        with self.assertRaises(UnsafeRules):
            rebuild.NoRedirect().redirect_request(None, None, 302, 'Found', {}, 'https://raw.githubusercontent.com/y')

    def test_source_backed_domains_are_published_without_review(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {}, {
            'One': 'DOMAIN,old.invalid\nDOMAIN,new.invalid\nDOMAIN-SUFFIX,sub.example.invalid\n'})
        code, report = self.execute(config, network)
        self.assertEqual(code, 0)
        self.assertEqual(self.published('One'), {'DOMAIN,old.invalid', 'DOMAIN,new.invalid',
                                                 'DOMAIN-SUFFIX,sub.example.invalid'})
        self.assertEqual(report['lists']['One']['auto_approved_rules'],
                         ['DOMAIN,new.invalid', 'DOMAIN-SUFFIX,sub.example.invalid'])
        self.assertTrue((self.root / 'clash/One.mrs').exists())
        # Stable header: an unchanged rebuild produces the same bytes.
        before = (self.root / 'rules/One.list').read_bytes()
        self.execute(config, network)
        self.assertEqual((self.root / 'rules/One.list').read_bytes(), before)
        self.assertNotIn(b'UPDATED', before)

    def test_other_new_rule_types_block_the_list_for_review(self):
        for rule in ['DOMAIN-KEYWORD,new', 'DOMAIN-SUFFIX,tld', 'IP-CIDR,1.2.3.0/24,no-resolve',
                     'PROCESS-NAME,App', 'USER-AGENT,App*']:
            with self.subTest(rule=rule):
                config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {},
                                                     {'One': f'DOMAIN,old.invalid\n{rule}\n'})
                code, report = self.execute(config, network)
                self.assertEqual(code, 1)
                self.assertEqual(report['lists']['One']['unknown_rules'], [parse(rule)[0]])
                self.assertEqual(report['lists']['One']['held_reasons'], {parse(rule)[0]: '类型需人工审核'})
                self.assertEqual((self.root / 'rules/One.list').read_text(), 'DOMAIN,old.invalid\n')

    def test_reject_list_and_other_list_hits_are_held(self):
        approved = {'One': 'DOMAIN,old.invalid\n', 'Two': 'DOMAIN-SUFFIX,two.invalid\n',
                    'Global': 'DOMAIN-SUFFIX,global.invalid\n'}
        cases = {'DOMAIN,x.adserver.invalid': '命中 Sukka 拒绝列表', 'DOMAIN,tracker.invalid': '命中 Sukka 拒绝列表',
                 'DOMAIN,a.two.invalid': '已被其他列表覆盖：Two'}
        for rule, reason in cases.items():
            with self.subTest(rule=rule):
                config, network = self.setup_rebuild(approved, {}, {'One': f'DOMAIN,old.invalid\n{rule}\n'})
                code, report = self.execute(config, network)
                self.assertEqual(report['lists']['One']['held_reasons'], {rule: reason})
        # Overlap with the catch-all Global list is expected and does not hold a rule.
        config, network = self.setup_rebuild(approved, {}, {'One': 'DOMAIN,old.invalid\nDOMAIN,a.global.invalid\n'})
        code, report = self.execute(config, network)
        self.assertEqual(report['lists']['One']['status'], 'updated')
        self.assertIn('DOMAIN,a.global.invalid', self.published('One'))

    def test_missing_rules_drop_except_reviewed_approvals(self):
        approved = ''.join(f'DOMAIN,r{i}.invalid\n' for i in range(20))
        reviews = {'decisions': [{'list': 'One', 'rule': 'DOMAIN,r0.invalid', 'decision': 'user-approved'},
                                 {'list': 'Two', 'rule': 'DOMAIN,r1.invalid', 'decision': 'approved'}]}
        source = ''.join(f'DOMAIN,r{i}.invalid\n' for i in range(2, 20))
        config, network = self.setup_rebuild({'One': approved, 'Two': 'DOMAIN,two.invalid\n'}, {},
                                             {'One': source}, reviews=reviews)
        code, report = self.execute(config, network)
        self.assertEqual(code, 0)
        self.assertIn('DOMAIN,r0.invalid', self.published('One'))
        self.assertNotIn('DOMAIN,r1.invalid', self.published('One'))
        self.assertEqual(report['lists']['One']['protected_rules_kept'], ['DOMAIN,r0.invalid'])
        self.assertEqual(report['lists']['One']['dropped_rules'], ['DOMAIN,r1.invalid'])

    def test_retention_floor_still_applies(self):
        approved = ''.join(f'DOMAIN,r{i}.invalid\n' for i in range(20))
        config, network = self.setup_rebuild({'One': approved}, {}, {'One': 'DOMAIN,r0.invalid\nDOMAIN,new.invalid\n'})
        code, report = self.execute(config, network)
        self.assertEqual(code, 1)
        self.assertIn('疑似来源不完整', report['lists']['One']['error'])
        self.assertEqual((self.root / 'rules/One.list').read_text(), approved)

    def test_known_exclusions_are_quarantined(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {},
                                             {'One': 'DOMAIN,old.invalid\nDOMAIN-SUFFIX,ad.invalid\n'})
        code, report = self.execute(config, network)
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['quarantined_rules'], ['DOMAIN-SUFFIX,ad.invalid'])
        self.assertEqual(self.published('One'), {'DOMAIN,old.invalid'})

    def test_configured_exclusions_do_not_count_for_retention(self):
        shared = ''.join(f'DOMAIN,s{i}.invalid\n' for i in range(5))
        approved = {'Big': shared + 'DOMAIN,big.invalid\n', 'Small': shared}
        config, network = self.setup_rebuild(
            approved, {}, {'Big': shared + 'DOMAIN,big.invalid\n', 'Small': shared},
            providers_extra={'Big': {'exclude_rebuilt': ['Small']}})
        code, report = self.execute(config, network)
        self.assertEqual(code, 0, report)
        self.assertEqual(self.published('Big'), {'DOMAIN,big.invalid'})
        self.assertEqual(len(report['lists']['Big']['excluded_by_config']), 5)

    def test_covered_by_exclusion_uses_the_published_list(self):
        config, network = self.setup_rebuild(
            {'One': 'DOMAIN,old.invalid\nDOMAIN,x.cn.invalid\n', 'China': 'DOMAIN-SUFFIX,cn.invalid\n'}, {},
            {'One': 'DOMAIN,old.invalid\nDOMAIN,x.cn.invalid\nDOMAIN,y.cn.invalid\n'},
            providers_extra={'One': {'exclude_covered_by': ['China']}})
        code, report = self.execute(config, network)
        self.assertEqual(code, 0, report)
        self.assertEqual(self.published('One'), {'DOMAIN,old.invalid'})

    def test_rebuild_requires_valid_switch_and_pinned_sources(self):
        for extra, message in [({'rebuild': 'yes'}, 'rebuild 开关'),
                               ({'artifact_url': PipelineTests.FIXED.format('One')}, '不能同时配置')]:
            with self.subTest(extra=extra):
                config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {},
                                                     {'One': 'DOMAIN,old.invalid\n'}, entries={'One': extra})
                code, report = self.execute(config, network)
                self.assertEqual(code, 1)
                self.assertIn(message, report['fatal_error'])
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {}, {'One': 'DOMAIN,old.invalid\n'})
        data = json.loads((self.root / 'safety/providers.json').read_text())
        data['lists']['One']['sources'] = ['https://example.com/One.list']
        (self.root / 'safety/providers.json').write_text(json.dumps(data))
        code, report = self.execute(config, network)
        self.assertIn('校验和不符', report['fatal_error'])

    def test_unpinned_foreign_source_is_rejected_even_when_pinned(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {}, {'One': 'DOMAIN,old.invalid\n'},
                                             providers_extra={'One': {'sources': ['https://example.com/One.list']}})
        code, report = self.execute(config, network)
        self.assertEqual(code, 1)
        self.assertIn('拒绝非预期的原始来源地址', report['fatal_error'])

    def test_download_failure_is_unavailable_and_keeps_old_output(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {}, {'One': 'DOMAIN,old.invalid\n'})
        def fetcher(url):
            if url == self.GH + 'One.list':
                raise urllib.error.HTTPError(url, 404, 'Not Found', {}, None)
            return network[url]
        def convert(mihomo, behavior, lines, out):
            out.write_bytes(b'x')
        with patch.object(clash, 'convert', side_effect=convert):
            code = update.run(config, 'fake', self.root / 'report.json', root=self.root, fetcher=fetcher)
        report = json.loads((self.root / 'report.json').read_text())
        self.assertEqual((code, report['lists']['One']['status']), (0, 'unavailable'))
        self.assertEqual((self.root / 'rules/One.list').read_text(), 'DOMAIN,old.invalid\n')

    def test_global_skip_options_leave_out_new_covered_and_rejected_rules(self):
        approved = {'Global': 'DOMAIN-SUFFIX,old.invalid\n', 'Two': 'DOMAIN-SUFFIX,two.invalid\n'}
        source = ('DOMAIN-SUFFIX,old.invalid\nDOMAIN,a.two.invalid\nDOMAIN,x.adserver.invalid\n'
                  'DOMAIN,new.invalid\nDOMAIN-KEYWORD,held\n')
        config, network = self.setup_rebuild(approved, {}, {'Global': source},
                                             providers_extra={'Global': {'skip_new_covered': True, 'skip_new_rejected': True}})
        code, report = self.execute(config, network)
        # The keyword still needs a person; skipped rules never block or publish.
        self.assertEqual(report['lists']['Global']['held_reasons'], {'DOMAIN-KEYWORD,held': '类型需人工审核'})
        network[self.GH + 'Global.list'] = source.replace('DOMAIN-KEYWORD,held\n', '').encode()
        code, report = self.execute(config, network)
        self.assertEqual(code, 0, report)
        self.assertEqual(self.published('Global'), {'DOMAIN-SUFFIX,old.invalid', 'DOMAIN,new.invalid'})
        self.assertEqual(set(report['lists']['Global']['skipped_new_rules']),
                         {'DOMAIN,a.two.invalid', 'DOMAIN,x.adserver.invalid'})

    def test_skip_options_must_be_boolean(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {}, {'One': 'DOMAIN,old.invalid\n'},
                                             providers_extra={'One': {'skip_new_covered': 'yes'}})
        code, report = self.execute(config, network)
        self.assertIn('skip_new_covered 必须是 true 或 false', report['fatal_error'])

    def test_job_summary_lists_rules_waiting_for_review(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {},
                                             {'One': 'DOMAIN,old.invalid\nDOMAIN-KEYWORD,new\n'})
        summary = self.root / 'summary.md'
        with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary)}):
            self.execute(config, network)
        text = summary.read_text()
        self.assertIn('### One：', text)
        self.assertIn('- `DOMAIN-KEYWORD,new`（类型需人工审核）', text)

    def test_preview_shows_held_rules_with_reasons(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {},
                                             {'One': 'DOMAIN,old.invalid\nDOMAIN-KEYWORD,new\nDOMAIN,add.invalid\n'})
        report = preview.preview(config, root=self.root, fetcher=network.__getitem__)
        self.assertEqual(report['lists']['One']['status'], 'blocked')
        self.assertEqual(report['lists']['One']['held_reasons'], {'DOMAIN-KEYWORD,new': '类型需人工审核'})


class ArtifactTests(RepositoryCase):
    def test_publish_rolls_back_replacement_failure(self):
        a, b = self.write('a', 'old a'), self.write('b', 'old b')
        original_replace = os.replace
        calls = 0

        def failing_replace(src, dst):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError('disk failure')
            return original_replace(src, dst)

        with patch.object(artifacts.os, 'replace', side_effect=failing_replace):
            with self.assertRaises(OSError):
                artifacts.publish({a: b'new a', b: b'new b'})
        self.assertEqual(a.read_text(), 'old a')
        self.assertEqual(b.read_text(), 'old b')
        self.assertFalse(list(self.root.glob('.rules-stage-*')))

    def test_deletion_is_rolled_back_with_other_parts(self):
        a, b = self.write('a', 'old a'), self.write('b', 'old b')
        original_replace = os.replace
        count = 0

        def fail_once(src, dst):
            nonlocal count
            count += 1
            if count == 1:
                raise OSError('disk failure')
            return original_replace(src, dst)

        with patch.object(artifacts.os, 'replace', side_effect=fail_once), self.assertRaises(OSError):
            artifacts.publish({a: None, b: b'new b'})
        self.assertEqual(a.read_text(), 'old a')
        self.assertEqual(b.read_text(), 'old b')


class DownloadTests(unittest.TestCase):
    def test_foreign_or_non_https_urls_rejected(self):
        for url in ['http://magicrule.pages.dev/data/x', 'https://evil.invalid/data/x',
                    'https://user@magicrule.pages.dev/data/x', 'https://magicrule.pages.dev/other/x']:
            with self.subTest(url=url), self.assertRaises(UnsafeRules):
                update.checked_url(url)

    def test_published_secondary_host_is_explicitly_allowed(self):
        url = 'https://rule-26r.pages.dev/data/Bybit.list'
        self.assertEqual(update.checked_url(url), url)


class ReviewedRepositoryTests(unittest.TestCase):
    def test_published_lists_are_all_reviewed(self):
        root = Path(__file__).resolve().parents[1]
        policy = Policy(root)
        config = json.loads((root / 'sources.json').read_text())
        self.assertEqual({e['name'] for e in config['rules']}, set(policy.approved))
        for e in config['rules']:
            with self.subTest(name=e['name']):
                text = (root / e['output']).read_text()
                if e['name'] in policy.trusted:
                    # Unreviewed by design: the published file must still pass every structural guard.
                    clean, _ = policy.clean_trusted(e['name'], text)
                    self.assertEqual(set(parse(clean)), set(parse(text)))
                    continue
                if e.get('rebuild'):
                    # Rebuilt lists may add source-backed hosts; nothing else unreviewed, nothing excluded.
                    self.assertIn('# AUTHOR: rebuilt from original sources', text)
                    extra = set(parse(text)) - policy.approved[e['name']]
                    self.assertTrue(all(Policy.auto_approvable(r) for r in extra), extra)
                    known_bad = policy.excluded | policy.list_excluded.get(e['name'], set())
                    self.assertFalse(extra & known_bad)
                    continue
                self.assertLessEqual(set(parse(text)), policy.approved[e['name']])
                excluded = update.excluded_rules(e, policy, [x['name'] for x in config['rules']])
                policy.clean(e['name'], text, excluded_by_config=excluded)
                for other in e.get('exclude_lists', []):
                    self.assertFalse(set(parse(text)) & policy.approved[other], other)

    def test_pinned_providers_cover_every_list_except_china(self):
        root = Path(__file__).resolve().parents[1]
        policy = Policy(root)
        providers = rebuild.load_providers(policy)
        self.assertEqual(set(providers['lists']), set(policy.approved) - set(policy.trusted))
        # The silent skips exist for the catch-all Global list only.
        skipping = {n for n, c in providers['lists'].items() if c.get('skip_new_covered') or c.get('skip_new_rejected')}
        self.assertEqual(skipping, {'Global'})
        config = json.loads((root / 'sources.json').read_text())
        entries, _ = update.validated_entries(config, policy, root)
        self.assertTrue(all(update.rebuild_enabled(e) <= (e['name'] in providers['lists']) for e in entries))

    def test_known_ad_examples_absent_from_five_cleaned_lists(self):
        root = Path(__file__).resolve().parents[1]
        markers = {'creenborsht.cfd', 'ibsbjipbonaxj.site', '8fjklyd4os.com',
                   'adorableorchid.com', 'agkmngwhtwtni.site'}
        for name in update.RECOVERY_LISTS:
            for line in parse((root / 'rules' / f'{name}.list').read_text()):
                self.assertFalse(markers.intersection(line.split(',')), (name, line))


if __name__ == '__main__':
    unittest.main()
