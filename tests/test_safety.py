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
import check_custom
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
        config = {'rules': [{'name': 'China', 'output': 'rules/China.list', 'clash': False,
                             'min_rules': 1000, 'must_contain': ['DOMAIN-SUFFIX,site1.invalid']}]}
        return config, {self.URL: self.BASE.encode()}

    def test_pipeline_publishes_trusted_list(self):
        config, network = self.pipeline_config()
        code = update.run(config, 'fake', self.root / 'report.json', root=self.root, fetcher=network.__getitem__)
        report = json.loads((self.root / 'report.json').read_text())
        self.assertEqual(code, 0, report)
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

    def test_trusted_list_cannot_also_use_rebuild_options(self):
        for key, value in (('rebuild', True), ('drop_bare_suffix', True), ('exclude_lists', [])):
            with self.subTest(key=key):
                config, network = self.pipeline_config()
                config['rules'][0][key] = value
                code = update.run(config, 'fake', self.root / 'report.json', root=self.root, fetcher=network.__getitem__)
                self.assertEqual(code, 1)
                self.assertIn('trusted_upstream', json.loads((self.root / 'report.json').read_text())['fatal_error'])
                self.assertEqual((self.root / 'rules/China.list').read_text(), self.BASE)


class PolicyTests(RepositoryCase):
    def rebuilt(self, policy, name, text, *, published=None, covered=None):
        """clean_rebuilt with no reject data and no other lists, unless `covered` names some."""
        return policy.clean_rebuilt(
            name, set(parse(text)), published=policy.approved[name] if published is None else published,
            reject_match=lambda rule: False, covering_lists=lambda rule: set(),
            covered_lists=lambda rule: set(covered or ()))

    def test_single_unknown_is_blocked_and_reported(self):
        policy = self.policy({'One': 'DOMAIN-SUFFIX,good.invalid\n'})
        with self.assertRaises(UnsafeRules) as result:
            self.rebuilt(policy, 'One', 'DOMAIN-SUFFIX,good.invalid\nDOMAIN-KEYWORD,novel\nDOMAIN-SUFFIX,ad.invalid\n')
        self.assertEqual(result.exception.unknown, ['DOMAIN-KEYWORD,novel'])
        self.assertEqual(result.exception.quarantined, ['DOMAIN-SUFFIX,ad.invalid'])

    def test_known_pollution_is_removed_and_counts_rebuilt(self):
        policy = self.policy({'One': 'DOMAIN-SUFFIX,good.invalid\n'})
        clean, report = self.rebuilt(policy, 'One', 'DOMAIN-SUFFIX,good.invalid\nDOMAIN-SUFFIX,ad.invalid\n')
        self.assertNotIn('ad.invalid', clean)
        self.assertIn('# DOMAIN-SUFFIX: 1\n', clean)
        self.assertEqual(report['filtered_rules'], 1)
        self.assertEqual(report['quarantined_rules'], ['DOMAIN-SUFFIX,ad.invalid'])

    def test_approval_is_per_list_not_global(self):
        policy = self.policy({'One': 'DOMAIN,shared.invalid\n', 'Two': 'DOMAIN,other.invalid\n'},
                             'DOMAIN,shared.invalid\n')
        self.assertIn('DOMAIN,shared.invalid', self.rebuilt(policy, 'One', 'DOMAIN,shared.invalid')[0])
        clean, report = self.rebuilt(policy, 'Two', 'DOMAIN,other.invalid\nDOMAIN,shared.invalid')
        self.assertNotIn('shared.invalid', clean)
        self.assertEqual(report['quarantined_rules'], ['DOMAIN,shared.invalid'])

    def test_list_exclusion_is_scoped_and_checksum_verified(self):
        self.policy({'One': 'DOMAIN,one.invalid\n', 'Two': 'DOMAIN,two.invalid\n'})
        rule = 'DOMAIN-KEYWORD,shared'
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
        _, report = self.rebuilt(policy, 'One', 'DOMAIN,one.invalid\n' + rule)
        self.assertEqual(report['quarantined_rules'], [rule])
        with self.assertRaises(UnsafeRules) as failure:
            self.rebuilt(policy, 'Two', 'DOMAIN,two.invalid\n' + rule)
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
        policy = self.policy({'One': 'IP-CIDR,10.0.0.0/8,no-resolve\n'})
        with self.assertRaises(UnsafeRules) as result:
            self.rebuilt(policy, 'One', 'IP-CIDR,10.0.0.0/8')
        self.assertEqual(result.exception.unknown, ['IP-CIDR,10.0.0.0/8'])

    def test_duplicates_cannot_hide_mass_deletion(self):
        policy = self.policy({'One': ''.join(f'DOMAIN,h{i}.invalid\n' for i in range(10))})
        with self.assertRaisesRegex(UnsafeRules, '重建后只保留了'):
            self.rebuilt(policy, 'One', 'DOMAIN,h0.invalid\n' * 100)

    def test_suffix_that_would_take_another_lists_hosts_is_held(self):
        policy = self.policy({'One': 'DOMAIN,good.invalid\n'})
        with self.assertRaises(UnsafeRules) as result:
            self.rebuilt(policy, 'One', 'DOMAIN,good.invalid\nDOMAIN-SUFFIX,good.invalid', covered={'Two'})
        self.assertEqual(result.exception.held_reasons, {'DOMAIN-SUFFIX,good.invalid': '会覆盖其他列表的规则：Two'})

    def test_case_and_spaces_normalized_before_check(self):
        self.assertEqual(parse('domain, GOOD.INVALID'), ['DOMAIN,good.invalid'])

    def test_new_list_needs_separate_approval(self):
        policy = self.policy({'One': 'DOMAIN,good.invalid\n'})
        with self.assertRaisesRegex(UnsafeRules, '缺少独立审核白名单'):
            policy.clean_rebuilt('Two', {'DOMAIN,good.invalid'}, published=set(),
                                 reject_match=lambda rule: False, covering_lists=lambda rule: set())

    def test_minimum_retention_cannot_be_weakened(self):
        self.policy({'One': 'DOMAIN,good.invalid\n'})
        path = self.root / 'safety/policy.json'
        p = json.loads(path.read_text()); p['minimum_retained_fraction'] = 0.1
        path.write_text(json.dumps(p))
        with self.assertRaises(UnsafeRules):
            Policy(self.root)


class PipelineTests(RepositoryCase):
    GH = 'https://raw.githubusercontent.com/Example/Rules/master/'
    V2 = 'https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/'
    REJECT = [GH + 'domainset/reject.conf', GH + 'non_ip/reject.conf']

    def setup_rebuild(self, approved, published, sources, *, providers_extra=None, reviews=None, entries=None):
        """Every list rebuilds from one fake source file (its allowlist unless `sources` says otherwise).

        Returns (config, network). Each list starts published as `published` or its allowlist,
        with old Clash parts in place.
        """
        self.policy(approved)
        lists = {name: {'sources': [self.GH + f'{name}.list']} for name in approved}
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
            for suffix in ('.mrs', '-IP.mrs', '-Extra.list'):
                self.write(f'clash/{name}{suffix}', 'OLD CLASH')
            network[self.GH + f'{name}.list'] = sources.get(name, approved[name]).encode()
            entry = {'name': name, 'output': f'rules/{name}.list', 'rebuild': True}
            entry.update((entries or {}).get(name, {}))
            rules.append(entry)
        return {'rules': rules}, network

    def execute(self, config, network, converter=None, fetcher=None):
        def convert(mihomo, behavior, lines, out):
            out.write_bytes((behavior + '\n' + '\n'.join(lines)).encode())
        with patch.object(clash, 'convert', side_effect=converter or convert):
            code = update.run(config, 'fake', self.root / 'report.json', root=self.root,
                              fetcher=fetcher or network.__getitem__)
        return code, json.loads((self.root / 'report.json').read_text())

    def published(self, name):
        return set(parse((self.root / f'rules/{name}.list').read_text()))

    def snapshot(self):
        return {str(p.relative_to(self.root)): p.read_bytes()
                for folder in ['rules', 'clash'] for p in (self.root / folder).glob('*')}

    def refusing(self, network, refused, error=None):
        def fetcher(url):
            if url in refused:
                raise error or urllib.error.HTTPError(url, 503, 'Service Unavailable', None, None)
            return network[url]
        return fetcher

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

    def test_known_exclusions_are_quarantined_in_surge_and_clash(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,old.invalid\n'}, {},
                                             {'One': 'DOMAIN,old.invalid\nDOMAIN-SUFFIX,ad.invalid\n'})
        code, report = self.execute(config, network)
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['quarantined_rules'], ['DOMAIN-SUFFIX,ad.invalid'])
        self.assertEqual(report['lists']['One']['filtered_rules'], 1)
        self.assertEqual(self.published('One'), {'DOMAIN,old.invalid'})
        self.assertIn(b'old.invalid', (self.root / 'clash/One.mrs').read_bytes())
        self.assertNotIn(b'ad.invalid', (self.root / 'clash/One.mrs').read_bytes())
        # Old parts with nothing left to hold are removed together with the update.
        self.assertFalse((self.root / 'clash/One-IP.mrs').exists())

    def test_quarantined_rules_do_not_count_for_retention(self):
        # The source drops 9 of 20 published rules. Quarantining those 9 for the
        # list lets it update; dropping 9 unquarantined rules is still held.
        kept = ''.join(f'DOMAIN,k{i}.invalid\n' for i in range(11))
        gone = ''.join(f'DOMAIN,g{i}.invalid\n' for i in range(9))
        config, network = self.setup_rebuild({'One': kept}, {'One': kept + gone}, {'One': kept})
        policy = json.loads((self.root / 'safety/policy.json').read_text())
        quarantine = self.write('safety/quarantine/One.list', gone)
        policy['lists']['One']['excluded'] = {'path': 'safety/quarantine/One.list', 'count': 9,
                                              'sha256': hashlib.sha256(quarantine.read_bytes()).hexdigest()}
        self.write('safety/policy.json', json.dumps(policy))
        code, report = self.execute(config, network)
        self.assertEqual(code, 0, report)
        self.assertEqual(self.published('One'), set(parse(kept)))

        config, network = self.setup_rebuild({'One': kept}, {'One': kept + gone}, {'One': kept})
        code, report = self.execute(config, network)
        self.assertEqual(code, 1)
        self.assertIn('疑似来源不完整', report['lists']['One']['error'])
        self.assertEqual((self.root / 'rules/One.list').read_text(), kept + gone)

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
                               ({'artifact_url': 'https://magicrule.pages.dev/data/x.list'}, '不支持的配置项')]:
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
                raise urllib.error.HTTPError(url, 429, 'Too Many Requests', {}, None)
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


    def test_clash_disabled_list_publishes_surge_only_and_removes_clash(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\nDOMAIN-KEYWORD,good\n',
                                              'Two': 'DOMAIN,other.invalid\n'}, {}, {},
                                             entries={'One': {'clash': False}})
        code, report = self.execute(config, network)
        self.assertEqual(code, 0, report)
        self.assertEqual(self.published('One'), {'DOMAIN,good.invalid', 'DOMAIN-KEYWORD,good'})
        for suffix in ('.mrs', '-IP.mrs', '-Extra.list'):
            self.assertFalse((self.root / f'clash/One{suffix}').exists(), suffix)
        self.assertIn(b'other.invalid', (self.root / 'clash/Two.mrs').read_bytes())

    def test_invalid_configuration_fails_before_writes(self):
        cases = [({'clash': 'false'}, 'clash'), ({'output': '../outside.list'}, '输出路径'),
                 ({'rebuild': False}, '必须配置 "rebuild": true'), ({'artifact': 'rules'}, '不支持的配置项')]
        for value in (['One'], ['Missing'], 'Two', ['Two', 'Two']):
            cases.append(({'exclude_lists': value}, 'exclude_lists'))
        for extra, message in cases:
            with self.subTest(extra=extra):
                config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'},
                                                     {}, {}, entries={'One': extra})
                before = self.snapshot()
                code, report = self.execute(config, network)
                self.assertEqual(code, 1)
                self.assertIn(message, report['fatal_error'])
                self.assertEqual(before, self.snapshot())
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n'}, {}, {})
        config['index'] = 'https://magicrule.pages.dev/data/index/Surge.json'
        code, report = self.execute(config, network)
        self.assertIn('只能包含 rules', report['fatal_error'])

    def test_exclude_lists_removes_rules_approved_in_other_list(self):
        config, network = self.setup_rebuild(
            {'One': 'DOMAIN,good.invalid\nDOMAIN-KEYWORD,shared\n', 'Two': 'DOMAIN-KEYWORD,shared\nDOMAIN,newtwo.invalid\n'},
            {}, {'One': 'DOMAIN,good.invalid\nDOMAIN-KEYWORD,shared\nDOMAIN,NewTwo.invalid\n'},
            entries={'One': {'exclude_lists': ['Two']}})
        code, report = self.execute(config, network)
        self.assertEqual(code, 0, report)
        # newtwo.invalid is new to One but approved in Two: excluded, never held or counted as lost.
        self.assertEqual(report['lists']['One']['excluded_by_config'], ['DOMAIN,newtwo.invalid', 'DOMAIN-KEYWORD,shared'])
        self.assertEqual(self.published('One'), {'DOMAIN,good.invalid'})
        self.assertEqual(self.published('Two'), {'DOMAIN-KEYWORD,shared', 'DOMAIN,newtwo.invalid'})

    def test_suffix_that_would_take_another_lists_hosts_is_held(self):
        approved = {'One': 'DOMAIN,old.invalid\n', 'Two': 'DOMAIN,mail.example.invalid\n',
                    'Global': 'DOMAIN-SUFFIX,global.invalid\n'}
        config, network = self.setup_rebuild(approved, {}, {'One': 'DOMAIN,old.invalid\nDOMAIN-SUFFIX,example.invalid\n',
                                                            'Global': 'DOMAIN-SUFFIX,global.invalid\nDOMAIN-SUFFIX,example.invalid\n'},
                                             providers_extra={'Global': {'skip_new_covered': True}})
        code, report = self.execute(config, network)
        self.assertEqual(report['lists']['One']['held_reasons'],
                         {'DOMAIN-SUFFIX,example.invalid': '会覆盖其他列表的规则：Two'})
        # Global skips it instead; overlap with Global itself never counts.
        self.assertEqual(report['lists']['Global']['status'], 'updated')
        self.assertIn('DOMAIN-SUFFIX,example.invalid', report['lists']['Global']['skipped_new_rules'])

    def test_preview_reports_same_changed_and_blocked_without_writing(self):
        approved = {'One': 'DOMAIN,good.invalid\nDOMAIN,next.invalid\n', 'Two': 'DOMAIN,other.invalid\n',
                    'Three': 'DOMAIN,three.invalid\n'}
        config, network = self.setup_rebuild(approved, {'One': 'DOMAIN,good.invalid\n'},
                                             {'Two': 'DOMAIN,other.invalid\nDOMAIN-KEYWORD,new\n'})
        before = self.snapshot()
        report = preview.preview(config, root=self.root, fetcher=network.__getitem__)
        self.assertEqual(before, self.snapshot())
        lists = report['lists']
        self.assertEqual((lists['One']['status'], lists['One']['added'], lists['One']['removed']),
                         ('changed', ['DOMAIN,next.invalid'], []))
        self.assertEqual((lists['Two']['status'], lists['Two']['unknown_rules']), ('blocked', ['DOMAIN-KEYWORD,new']))
        self.assertEqual(lists['Three']['status'], 'same')

    def test_unknown_blocks_entire_group_but_other_list_updates(self):
        config, network = self.setup_rebuild(
            {'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'}, {},
            {'One': 'DOMAIN,good.invalid\nDOMAIN-KEYWORD,new\nDOMAIN-SUFFIX,ad.invalid\n'})
        code, report = self.execute(config, network)
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['One']['unknown_rules'], ['DOMAIN-KEYWORD,new'])
        self.assertEqual(report['lists']['One']['quarantined_rules'], ['DOMAIN-SUFFIX,ad.invalid'])
        self.assertEqual((self.root / 'rules/One.list').read_text(), 'DOMAIN,good.invalid\n')
        self.assertEqual((self.root / 'clash/One.mrs').read_text(), 'OLD CLASH')
        self.assertEqual(report['lists']['Two']['status'], 'updated')

    def test_ip_conversion_failure_keeps_all_previous_parts(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\nIP-CIDR,10.0.0.0/8,no-resolve\n'}, {}, {})
        before = self.snapshot()

        def converter(mihomo, behavior, lines, out):
            if behavior == 'ipcidr':
                raise RuntimeError('conversion failed')
            out.write_bytes(b'NEW DOMAIN MRS')

        code, _ = self.execute(config, network, converter)
        self.assertEqual(code, 1)
        self.assertEqual(before, self.snapshot())

    def test_refused_download_is_a_warning_not_a_failure(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'}, {}, {})
        old_one = (self.root / 'rules/One.list').read_bytes()
        summary = self.root / 'summary.md'
        with patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary)}):
            code, report = self.execute(config, network, fetcher=self.refusing(network, {self.GH + 'One.list'}))
        self.assertEqual(code, 0)
        self.assertEqual(report['lists']['One']['status'], 'unavailable')
        self.assertEqual(report['upstream_unavailable'], ['One'])
        self.assertEqual(report['lists']['Two']['status'], 'updated')
        self.assertEqual((self.root / 'rules/One.list').read_bytes(), old_one)
        text = summary.read_text(encoding='utf-8')
        self.assertIn('上游不可用，保留旧版', text)
        self.assertIn('One', text)

    def test_refused_download_does_not_hide_a_blocked_list(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n', 'Two': 'DOMAIN,other.invalid\n'}, {},
                                             {'Two': 'DOMAIN,other.invalid\nDOMAIN-KEYWORD,new\n'})
        code, report = self.execute(config, network, fetcher=self.refusing(network, {self.GH + 'One.list'}))
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['One']['status'], 'unavailable')
        self.assertEqual(report['lists']['Two']['unknown_rules'], ['DOMAIN-KEYWORD,new'])

    def test_tls_failure_is_never_treated_as_unavailable(self):
        import ssl
        tls = urllib.error.URLError(ssl.SSLCertVerificationError('certificate verify failed'))
        self.assertFalse(update.upstream_unavailable(tls))
        self.assertFalse(update.upstream_unavailable(ssl.SSLError('bad')))
        self.assertFalse(update.upstream_unavailable(UnsafeRules('x')))
        self.assertFalse(update.upstream_unavailable(KeyError('x')))
        self.assertTrue(update.upstream_unavailable(urllib.error.URLError('refused')))
        self.assertTrue(update.upstream_unavailable(TimeoutError()))
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n'}, {}, {})
        code, report = self.execute(config, network, fetcher=self.refusing(network, {self.GH + 'One.list'}, tls))
        self.assertEqual(code, 1)
        self.assertEqual(report['lists']['One']['status'], 'failed')

    def test_removed_source_file_turns_the_run_red(self):
        # 404/410 mean the pinned file was removed or moved: a person must update providers.json.
        for code_ in (404, 410):
            with self.subTest(code=code_):
                config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n'}, {}, {})
                gone = urllib.error.HTTPError(self.GH + 'One.list', code_, 'Gone', None, None)
                code, report = self.execute(config, network, fetcher=self.refusing(network, {self.GH + 'One.list'}, gone))
                self.assertEqual((code, report['lists']['One']['status']), (1, 'failed'))
                self.assertEqual((self.root / 'rules/One.list').read_text(), 'DOMAIN,good.invalid\n')
        for code_ in (403, 429, 500, 502, 503, 504):
            self.assertTrue(update.upstream_unavailable(urllib.error.HTTPError('u', code_, 'x', None, None)), code_)

    def test_failed_download_is_not_requested_again_in_the_same_run(self):
        calls = []
        def fetcher(url):
            calls.append(url)
            raise urllib.error.HTTPError(url, 503, 'Service Unavailable', None, None)
        context = rebuild.RebuildContext({'v2fly_base': self.V2}, [], fetcher=fetcher)
        for _ in range(3):
            with self.assertRaises(urllib.error.HTTPError):
                context.text(self.GH + 'shared.list')
        self.assertEqual(calls, [self.GH + 'shared.list'])

    def test_preview_labels_refused_downloads(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n'}, {}, {})
        report = preview.preview(config, root=self.root, fetcher=self.refusing(network, {self.GH + 'One.list'}))
        self.assertEqual(report['lists']['One']['status'], 'unavailable')

    def test_custom_name_collision_fails_before_writes(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n'}, {}, {})
        self.write('custom/One.list', 'DOMAIN,custom.invalid\n')
        before = self.snapshot()
        self.assertEqual(self.execute(config, network)[0], 1)
        self.assertEqual(before, self.snapshot())

    def test_success_never_changes_approval_data(self):
        config, network = self.setup_rebuild({'One': 'DOMAIN,good.invalid\n'}, {},
                                             {'One': 'DOMAIN,good.invalid\nDOMAIN,new.invalid\n'})
        before = {str(p): p.read_bytes() for p in (self.root / 'safety').rglob('*') if p.is_file()}
        code, report = self.execute(config, network)
        self.assertEqual((code, report['lists']['One']['auto_approved_rules']), (0, ['DOMAIN,new.invalid']))
        self.assertEqual(before, {str(p): p.read_bytes() for p in (self.root / 'safety').rglob('*') if p.is_file()})


class DownloadRetryTests(unittest.TestCase):
    URL = 'https://raw.githubusercontent.com/Example/Rules/master/x.list'

    def attempt(self, outcomes):
        """Run rebuild.fetch_source against scripted outcomes; return (result or exception, sleeps, attempts)."""
        sleeps, attempts = [], []

        class Response:
            def __init__(self, data): self.data = data
            def __enter__(self): return self
            def __exit__(self, *exc): return False
            def read(self, limit): return self.data

        class Opener:
            def open(self, req, timeout):
                attempts.append(req.full_url)
                outcome = outcomes[len(attempts) - 1]
                if isinstance(outcome, Exception):
                    raise outcome
                return Response(outcome)

        with patch.object(rebuild.urllib.request, 'build_opener', return_value=Opener()), \
                patch.object(rebuild, 'sleep', side_effect=sleeps.append):
            try:
                result = rebuild.fetch_source(self.URL)
            except Exception as exc:
                result = exc
        return result, sleeps, len(attempts)

    def http(self, code, retry_after=None):
        headers = {'Retry-After': retry_after} if retry_after is not None else {}
        return urllib.error.HTTPError(self.URL, code, 'x', headers, None)

    def test_transient_failures_are_retried_twice_with_backoff(self):
        result, sleeps, attempts = self.attempt([self.http(429), TimeoutError(), b'DOMAIN,a.invalid\n'])
        self.assertEqual((result, sleeps, attempts), (b'DOMAIN,a.invalid\n', [5, 20], 3))
        result, sleeps, attempts = self.attempt([self.http(503)] * 3)
        self.assertIsInstance(result, urllib.error.HTTPError)
        self.assertEqual((sleeps, attempts), ([5, 20], 3))

    def test_retry_after_is_honoured_but_capped(self):
        self.assertEqual(self.attempt([self.http(429, '30'), b'x'])[1], [30])
        self.assertEqual(self.attempt([self.http(429, '3600'), b'x'])[1], [60])
        self.assertEqual(self.attempt([self.http(429, 'soon'), b'x'])[1], [5])

    def test_permanent_and_tls_failures_are_not_retried(self):
        import ssl
        for error in (self.http(404), self.http(403), urllib.error.URLError(ssl.SSLCertVerificationError('bad')),
                      UnsafeRules('原始来源不允许重定向')):
            with self.subTest(error=error):
                result, sleeps, attempts = self.attempt([error, b'x'])
                self.assertIs(result, error)
                self.assertEqual((sleeps, attempts), ([], 1))


class CheckCustomTests(RepositoryCase):
    def test_reports_uncovered_reference_rules_and_dead_domains(self):
        self.write('custom/Oracle.list', 'DOMAIN-SUFFIX,oracle.com\nDOMAIN,old.invalid\nDOMAIN-SUFFIX,java\n')
        self.write('custom/Other.list', 'DOMAIN,other.invalid\n')
        network = {check_custom.V2FLY + 'oracle': b'oracle.com\nfull:cloud.oracle.com\nvirtualbox.org\n',
                   check_custom.BM7 + 'Oracle/Oracle.list': b'DOMAIN-SUFFIX,oracle.com\nDOMAIN-KEYWORD,oracle\n'}
        report = check_custom.check(root=self.root, fetcher=network.__getitem__,
                                    dns=lambda host: {'old.invalid': True, 'oracle.com': False}.get(host))
        refs = report['Oracle']['references']
        self.assertEqual(refs['v2fly:oracle']['missing'], ['DOMAIN-SUFFIX,virtualbox.org'])
        self.assertEqual(refs[check_custom.BM7 + 'Oracle/Oracle.list']['missing'], ['DOMAIN-KEYWORD,oracle'])
        self.assertEqual(report['Oracle']['dead'], ['DOMAIN,old.invalid'])
        self.assertEqual(report['Other']['references'], {})
        # Rules the user already decided against are not suggested again.
        with patch.dict(check_custom.IGNORED, {'Oracle': {'DOMAIN-SUFFIX,virtualbox.org'}}):
            report = check_custom.check(root=self.root, fetcher=network.__getitem__)
        self.assertEqual(report['Oracle']['references']['v2fly:oracle']['missing'], [])
        # Read-only: the custom files are untouched.
        self.assertEqual((self.root / 'custom/Oracle.list').read_text(),
                         'DOMAIN-SUFFIX,oracle.com\nDOMAIN,old.invalid\nDOMAIN-SUFFIX,java\n')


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
                # Rebuilt lists may add source-backed hosts; nothing else unreviewed, nothing excluded.
                self.assertTrue(e.get('rebuild'))
                self.assertIn('# AUTHOR: rebuilt from original sources', text)
                extra = set(parse(text)) - policy.approved[e['name']]
                self.assertTrue(all(Policy.auto_approvable(r) for r in extra), extra)
                known_bad = policy.excluded | policy.list_excluded.get(e['name'], set())
                self.assertFalse(set(parse(text)) & (known_bad - policy.approved[e['name']]))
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
        update.validated_entries(config, policy, root)

    def test_known_ad_examples_absent_from_five_cleaned_lists(self):
        # The 2026-11 incident: ads appended upstream to these five lists.
        root = Path(__file__).resolve().parents[1]
        markers = {'creenborsht.cfd', 'ibsbjipbonaxj.site', '8fjklyd4os.com',
                   'adorableorchid.com', 'agkmngwhtwtni.site'}
        for name in ('Apple', 'Lan', 'Telegram', 'GlobalMedia', 'Speedtest'):
            for line in parse((root / 'rules' / f'{name}.list').read_text()):
                self.assertFalse(markers.intersection(line.split(',')), (name, line))


if __name__ == '__main__':
    unittest.main()
