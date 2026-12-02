#!/usr/bin/env python3
"""只读检查自维护的 custom/*.list：对照参考来源列出可能需要补充的域名，可选检查失效域名。

不修改任何文件，也不参与每天的同步。结果只是建议，增删由用户决定后手工修改 custom/。

用法：python3 -B scripts/check_custom.py [--dns]
  --dns  通过公共 DNS（dns.google）检查每条规则的域名是否还存在（NXDOMAIN 视为失效）
"""

import argparse
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import rebuild
from safety import parse

ROOT = Path(__file__).resolve().parent.parent
V2FLY = 'https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/'
BM7 = 'https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/'

# 每个自维护列表的参考来源：('v2fly', 类别) 或 ('url', raw.githubusercontent.com 地址)。
REFERENCES = {
    'Oracle': [('v2fly', 'oracle'), ('url', BM7 + 'Oracle/Oracle.list')],
    'TMobile': [],  # 目前没有已知的公开来源
}

# 用户已决定不收录的规则：参考来源里仍有，但不再提示。
IGNORED = {
    # 2026-12-02 删除：公共 DNS 返回 NXDOMAIN，已失效（blackmatrix7 仍保留）
    'Oracle': {'DOMAIN-SUFFIX,a1cbafa5ea9a6480cb8e9ffba46cbad9-466059813.us-west-2.elb.amazonaws.com'},
}


def covered(rule, rules):
    """True when `rules` already match this rule's host (or contain the rule itself)."""
    kind, value = rule.split(',')[:2]
    if kind not in ('DOMAIN', 'DOMAIN-SUFFIX'):
        return rule in rules
    exact = {r.split(',')[1] for r in rules if r.startswith('DOMAIN,')}
    suffixes = {r.split(',')[1] for r in rules if r.startswith('DOMAIN-SUFFIX,')}
    labels = value.split('.')
    return (kind == 'DOMAIN' and value in exact) or any('.'.join(labels[i:]) in suffixes for i in range(len(labels)))


def missing_from(mine, reference):
    return sorted(r for r in reference if not covered(r, mine))


def nxdomain(host):
    """True when public DNS says the name does not exist; None when the lookup failed."""
    url = 'https://dns.google/resolve?' + urllib.parse.urlencode({'name': host, 'type': 'A'})
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            return json.load(resp).get('Status') == 3
    except Exception:
        return None


def check(root=ROOT, fetcher=rebuild.fetch_source, dns=None):
    context = rebuild.RebuildContext({'v2fly_base': V2FLY}, [], fetcher=fetcher)
    report = {}
    for path in sorted((root / 'custom').glob('*.list')):
        name = path.stem
        mine = set(parse(path.read_text(encoding='utf-8')))
        item = {'rules': len(mine), 'references': {}, 'dead': [], 'dns_failed': []}
        for kind, ref in REFERENCES.get(name, []):
            label = f'v2fly:{ref}' if kind == 'v2fly' else ref
            try:
                rules = context.v2fly(ref) if kind == 'v2fly' else rebuild.parse_source(context.text(ref), ref)
            except Exception as exc:
                item['references'][label] = {'error': str(exc)}
                continue
            missing = [r for r in missing_from(mine, rules) if r not in IGNORED.get(name, set())]
            item['references'][label] = {'rules': len(rules), 'missing': missing}
        if dns:
            for rule in sorted(mine):
                kind, value = rule.split(',')[:2]
                if kind in ('DOMAIN', 'DOMAIN-SUFFIX') and '.' in value:
                    state = dns(value)
                    if state:
                        item['dead'].append(rule)
                    elif state is None:
                        item['dns_failed'].append(rule)
        report[name] = item
    return report


def show(report):
    for name, item in report.items():
        print(f'== {name}（{item["rules"]} 条）')
        if name not in REFERENCES:
            print('    没有配置参考来源（可在 scripts/check_custom.py 的 REFERENCES 中添加）')
        elif not REFERENCES[name]:
            print('    没有已知的公开参考来源')
        for label, ref in item['references'].items():
            if 'error' in ref:
                print(f'    {label}: 下载失败 {ref["error"]}')
            elif ref['missing']:
                print(f'    {label}: {ref["rules"]} 条，其中 {len(ref["missing"])} 条未覆盖：')
                for rule in ref['missing']:
                    print(f'      可补充  {rule}')
            else:
                print(f'    {label}: {ref["rules"]} 条，已全部覆盖')
        for rule in item['dead']:
            print(f'    可能失效  {rule}（公共 DNS 返回 NXDOMAIN）')
        for rule in item['dns_failed']:
            print(f'    DNS 查询失败  {rule}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--dns', action='store_true', help='检查域名是否还存在')
    args = parser.parse_args()
    show(check(dns=nxdomain if args.dns else None))
    return 0


if __name__ == '__main__':
    sys.exit(main())
