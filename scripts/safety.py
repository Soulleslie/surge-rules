"""Fail-closed, per-list reviewed rules. Network input cannot grant approval."""

import hashlib
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

TYPES = {'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6',
         'IP-ASN', 'PROCESS-NAME', 'USER-AGENT', 'URL-REGEX'}
IP_TYPES = {'IP-CIDR', 'IP-CIDR6', 'IP-ASN'}


class UnsafeRules(ValueError):
    def __init__(self, message, *, unknown=(), quarantined=()):
        super().__init__(message)
        self.unknown = sorted(unknown)
        self.quarantined = sorted(quarantined)


def parse(text: str) -> list[str]:
    """Keep flags in the approval identity; reject policies/unknown rule syntax."""
    output = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if any(ord(c) < 32 or ord(c) == 127 for c in line):
            raise UnsafeRules('规则含控制字符')
        fields = [x.strip() for x in line.split(',')]
        kind = fields[0].upper()
        if kind not in TYPES or len(fields) < 2 or not fields[1]:
            raise UnsafeRules(f'不支持的规则语法: {line[:160]}')
        if kind in IP_TYPES:
            if len(fields) not in (2, 3) or len(fields) == 3 and fields[2].lower() != 'no-resolve':
                raise UnsafeRules(f'IP 规则含非预期参数: {line[:160]}')
            if kind == 'IP-ASN':
                if not fields[1].isdigit():
                    raise UnsafeRules('IP-ASN 不是数字')
            else:
                network = ipaddress.ip_network(fields[1], strict=False)
                if network.version != (4 if kind == 'IP-CIDR' else 6):
                    raise UnsafeRules('IP 规则地址族不符')
            fields[2:] = [x.lower() for x in fields[2:]]
        elif len(fields) != 2:
            raise UnsafeRules(f'规则含非预期参数: {line[:160]}')
        if kind in {'DOMAIN', 'DOMAIN-SUFFIX'}:
            if not re.fullmatch(r'[A-Za-z0-9_.-]+', fields[1]):
                raise UnsafeRules(f'域名格式不支持: {line[:160]}')
            fields[1] = fields[1].lower()
        fields[0] = kind
        output.append(','.join(fields))
    if not output:
        raise UnsafeRules('没有有效规则')
    return list(dict.fromkeys(output))


class Policy:
    def __init__(self, root: Path):
        self.root = root
        self.config = json.loads((root / 'safety/policy.json').read_text())
        if self.config.get('version') != 1:
            raise UnsafeRules('不支持的审核策略版本')
        if not 0.9 <= self.config.get('minimum_retained_fraction', 0) <= 1:
            raise UnsafeRules('最低保留比例不能低于 90%')
        self.excluded = set(parse(self.read_verified(self.config['excluded'])))
        self.approved = {}
        self.list_excluded = {}
        for name, item in self.config['lists'].items():
            if not re.fullmatch(r'[A-Za-z0-9]+', name):
                raise UnsafeRules('审核列表名称不合法')
            lines = set(parse(self.read_verified(item)))
            if len(lines) != item['count']:
                raise UnsafeRules(f'{name}: 审核条数与记录不符')
            self.approved[name] = lines
            if 'excluded' in item:
                excluded = item['excluded']
                rules = set(parse(self.read_verified(excluded)))
                if len(rules) != excluded['count']:
                    raise UnsafeRules(f'{name}: 隔离条数与记录不符')
                self.list_excluded[name] = rules
        self.protected = self._protected_rules()
        self.trusted = {}
        for name, item in self.config['lists'].items():
            if 'trusted_upstream' in item:
                self.trusted[name] = self._trusted_config(name, item['trusted_upstream'])

    TRUSTED_TYPES = frozenset({'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'})

    def _trusted_config(self, name, cfg):
        """A list whose domain rules come unreviewed from one pinned upstream URL.

        The decision lives here, under the checksum-pinned safety/ data, so CI can
        never enable or widen it. Only domain rule types are accepted.
        """
        url = cfg.get('url')
        parts = urlsplit(url) if isinstance(url, str) else None
        if (parts is None or parts.scheme != 'https' or parts.hostname != 'raw.githubusercontent.com'
                or parts.port is not None or parts.username or parts.password or parts.query or parts.fragment
                or not parts.path.endswith('.list')):
            raise UnsafeRules(f'{name}: trusted_upstream 地址必须是固定的 raw.githubusercontent.com .list 文件')
        types = cfg.get('types')
        if not isinstance(types, list) or not types or not set(types) <= self.TRUSTED_TYPES:
            raise UnsafeRules(f'{name}: trusted_upstream 只允许域名类规则')
        low, high, drop = cfg.get('min_rules'), cfg.get('max_rules'), cfg.get('max_drop_fraction')
        if (type(low) is not int or type(high) is not int or not 1000 <= low < high
                or not isinstance(drop, (int, float)) or not 0 < drop <= 0.1):
            raise UnsafeRules(f'{name}: trusted_upstream 的条数范围或最大降幅设置不合法')
        hosts = [h.strip().lower() for h in self.read_verified(cfg['never_direct']).splitlines()
                 if h.strip() and not h.startswith('#')]
        if (len(hosts) != cfg['never_direct']['count'] or len(set(hosts)) != len(hosts)
                or not all(re.fullmatch(r'[a-z0-9.-]+', h) for h in hosts)):
            raise UnsafeRules(f'{name}: never_direct 列表条数或格式与记录不符')
        return {'url': url, 'types': frozenset(types), 'min_rules': low, 'max_rules': high,
                'max_drop_fraction': float(drop), 'never_direct': tuple(hosts)}

    @staticmethod
    def _matches(rule, host):
        kind, value = rule.split(',', 2)[:2]
        if kind == 'DOMAIN':
            return host == value
        if kind == 'DOMAIN-SUFFIX':
            return host == value or host.endswith('.' + value)
        return value in host  # DOMAIN-KEYWORD

    def clean_trusted(self, name: str, text: str, *, previous=None) -> tuple[str, dict]:
        """Publish an unreviewed upstream domain list behind fixed structural guards.

        Any guard failure keeps the previous output. `previous` is the rule count
        currently published, used for the per-run drop limit.
        """
        cfg = self.trusted.get(name)
        if cfg is None:
            raise UnsafeRules(f'{name}: 没有 trusted_upstream 配置')
        lines = parse(text)
        disallowed = [line for line in lines if line.split(',', 1)[0] not in cfg['types']]
        if disallowed:
            raise UnsafeRules(f'上游出现 {len(disallowed)} 条不允许的规则类型，保留旧版', unknown=disallowed)
        # As in clean(): a per-list approval overrides the global exclusion list.
        excluded = (self.excluded | self.list_excluded.get(name, set())) - self.approved.get(name, set())
        quarantined = sorted(set(lines) & excluded)
        kept = [line for line in lines if line not in excluded]
        direct_hits = sorted({line for line in kept for host in cfg['never_direct'] if self._matches(line, host)})
        if direct_hits:
            raise UnsafeRules(f'{len(direct_hits)} 条规则会让禁止直连的域名直连，保留旧版',
                              unknown=direct_hits, quarantined=quarantined)
        if not cfg['min_rules'] <= len(kept) <= cfg['max_rules']:
            raise UnsafeRules(f'清理后 {len(kept)} 条，超出 {cfg["min_rules"]}–{cfg["max_rules"]} 的允许范围',
                              quarantined=quarantined)
        if previous and len(kept) < previous * (1 - cfg['max_drop_fraction']):
            raise UnsafeRules(f'条数从 {previous} 降到 {len(kept)}，超过 {cfg["max_drop_fraction"]:.0%} 的单次降幅',
                              quarantined=quarantined)
        updated = 'unknown'
        for line in text.splitlines():
            match = re.fullmatch(r'# UPDATED: (\d{4})[-.](\d\d)[-.](\d\d) (\d\d:\d\d:\d\d)', line.strip())
            if match:
                updated = f'{match[1]}-{match[2]}-{match[3]} {match[4]}'
                break
        counts = Counter(line.split(',', 1)[0] for line in kept)
        header = [f'# NAME: {name}', '# AUTHOR: trusted upstream (structure-checked, not per-rule reviewed)',
                  f'# REPO: {cfg["url"]}', f'# UPDATED: {updated}',
                  '# SAFETY: domain types only; count bounds; never-direct guard; known exclusions removed']
        header += [f'# {kind}: {count}' for kind, count in sorted(counts.items())]
        return '\n'.join(header + [''] + kept) + '\n', {
            'upstream_rules': len(lines), 'accepted_rules': len(kept),
            'filtered_rules': len(lines) - len(kept), 'updated': updated,
            'quarantined_rules': quarantined, 'excluded_by_config': [], 'trusted_upstream': True,
        }

    def _protected_rules(self):
        """{list: rules} approved by name for that list in a pinned review file."""
        protected = {}
        for item in self.config.get('reviews', []):
            record = json.loads(self.read_verified(item))
            decisions = record.get('decisions')
            if not isinstance(decisions, list):
                continue
            for decision in decisions:
                if not isinstance(decision, dict) or not str(decision.get('decision', '')).endswith('approved'):
                    continue
                name, rule = decision.get('list') or record.get('list'), decision.get('rule')
                if isinstance(name, str) and isinstance(rule, str):
                    protected.setdefault(name, set()).update(parse(rule))
        return protected

    AUTO_TYPES = frozenset({'DOMAIN', 'DOMAIN-SUFFIX'})

    @classmethod
    def auto_approvable(cls, rule):
        """Only exact hosts and multi-label suffixes; keywords, TLDs, IPs and the rest need a person."""
        kind, value = rule.split(',', 2)[:2]
        return kind == 'DOMAIN' or (kind == 'DOMAIN-SUFFIX' and '.' in value)

    def clean_rebuilt(self, name, candidate, *, published, excluded_by_config=frozenset(),
                      reject_match, covering_lists, overlap_ignored=frozenset(),
                      skip_new_covered=False, skip_new_rejected=False):
        """Publish a list rebuilt from its pinned original sources (safety/providers.json).

        - Rules in the reviewed allowlist, or already published in this list, pass.
        - A new DOMAIN or multi-label DOMAIN-SUFFIX passes when no Sukka reject list
          matches it and no other published list (except `overlap_ignored`) covers it.
        - Any other new rule blocks the list for review, like clean().
        - Known exclusions are quarantined; rules missing from the sources are dropped,
          except rules approved for this list by name in a pinned review file.
        - At least the retention fraction of the published list must stay.

        `skip_new_covered` / `skip_new_rejected` (providers.json, Global only) leave
        such new domain rules out silently instead of blocking the list. They only
        ever drop new rules, never admit one.
        """
        if name not in self.approved:
            raise UnsafeRules(f'{name}: 缺少独立审核白名单')
        approved = self.approved[name]
        excluded_by_config = set(excluded_by_config)
        rules = set(candidate) - excluded_by_config
        known_bad = (self.excluded | self.list_excluded.get(name, set())) - approved
        quarantined = sorted(rules & known_bad)
        rules -= known_bad
        held = {}
        skipped = {}
        auto = set()
        for rule in rules - approved - published:
            others = covering_lists(rule) - {name} - set(overlap_ignored) if self.auto_approvable(rule) else set()
            if not self.auto_approvable(rule):
                held[rule] = '类型需人工审核'
            elif reject_match(rule):
                (skipped if skip_new_rejected else held)[rule] = '命中 Sukka 拒绝列表'
            elif others:
                (skipped if skip_new_covered else held)[rule] = '已被其他列表覆盖：' + '、'.join(sorted(others))
            else:
                auto.add(rule)
        rules -= set(skipped)
        if held:
            exc = UnsafeRules(f'{len(held)} 条原始来源新增需要人工审核，保留旧版', unknown=held, quarantined=quarantined)
            exc.held_reasons = dict(sorted(held.items()))
            raise exc
        kept_protected = (published - rules - excluded_by_config) & self.protected.get(name, set()) & approved
        final = rules | kept_protected
        base = published - excluded_by_config
        retained = len(base & final)
        if retained < len(base) * self.config['minimum_retained_fraction']:
            raise UnsafeRules(f'重建后只保留了 {retained}/{len(base)} 条已发布规则，疑似来源不完整',
                              quarantined=quarantined)
        if not final:
            raise UnsafeRules('重建后规则为空')
        kept = sorted(final)
        counts = Counter(line.split(',', 1)[0] for line in kept)
        header = [f'# NAME: {name}', '# AUTHOR: rebuilt from original sources (source-checked)',
                  '# REPO: https://github.com/Soulleslie/surge-rules/blob/main/safety/providers.json',
                  '# SAFETY: reviewed allowlist plus source-backed DOMAIN/DOMAIN-SUFFIX; other new rules require review']
        header += [f'# {kind}: {count}' for kind, count in sorted(counts.items())]
        return '\n'.join(header + [''] + kept) + '\n', {
            'upstream_rules': len(candidate), 'accepted_rules': len(kept),
            'filtered_rules': len(quarantined), 'quarantined_rules': quarantined,
            'excluded_by_config': sorted(set(candidate) & excluded_by_config),
            'auto_approved_rules': sorted(auto), 'protected_rules_kept': sorted(kept_protected),
            'skipped_new_rules': dict(sorted(skipped.items())),
            'dropped_rules': sorted(base - final), 'rebuilt': True,
        }

    def read_verified(self, item):
        path = Path(item['path'])
        if path.is_absolute() or '..' in path.parts or path.parts[0] != 'safety':
            raise UnsafeRules('审核路径必须位于 safety/ 中')
        if not (self.root / path).resolve().is_relative_to((self.root / 'safety').resolve()):
            raise UnsafeRules('审核文件不能通过链接逃逸 safety/')
        data = (self.root / path).read_bytes()
        if hashlib.sha256(data).hexdigest() != item['sha256']:
            raise UnsafeRules(f'审核文件校验和不符: {path}')
        return data.decode('utf-8')

    def clean(self, name: str, text: str, *, excluded_by_config=frozenset()) -> tuple[str, dict]:
        """`excluded_by_config` are rules removed on purpose (sources.json exclude_lists).

        They can only shrink the output, and they do not count as missing for the
        retention floor.
        """
        if name not in self.approved:
            raise UnsafeRules(f'{name}: 缺少独立审核白名单')
        parsed = parse(text)
        lines = [line for line in parsed if line not in excluded_by_config]
        excluded_here = sorted(set(parsed) - set(lines))
        approved = self.approved[name] - set(excluded_by_config)
        unapproved = set(lines) - approved
        excluded = self.excluded | self.list_excluded.get(name, set())
        unknown = unapproved - excluded
        quarantined = sorted(unapproved & excluded)
        # Never silently bless an unknown rule, even a single rule or a small growth.
        if unknown:
            raise UnsafeRules(f'{len(unknown)} 条未经审核的新规则，保留旧版', unknown=unknown, quarantined=quarantined)
        kept = [line for line in lines if line in approved]
        if len(kept) < len(approved) * self.config['minimum_retained_fraction']:
            raise UnsafeRules(f'清理后只剩 {len(kept)}/{len(approved)} 条，疑似不完整', quarantined=quarantined)
        if not kept:
            raise UnsafeRules('清理后规则为空')
        counts = Counter(line.split(',', 1)[0] for line in kept)
        updated = next((line.removeprefix('# UPDATED: ') for line in text.splitlines()
                        if re.fullmatch(r'# UPDATED: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d', line)), 'unknown')
        header = [f'# NAME: {name}', '# AUTHOR: MagicRule (review-filtered)',
                  '# REPO: https://magicrule.pages.dev', f'# UPDATED: {updated}',
                  '# SAFETY: exact per-list reviewed allowlist; unknown additions require review']
        header += [f'# {kind}: {count}' for kind, count in sorted(counts.items())]
        return '\n'.join(header + [''] + kept) + '\n', {
            'upstream_rules': len(lines), 'accepted_rules': len(kept),
            'filtered_rules': len(lines) - len(kept), 'updated': updated,
            'quarantined_rules': quarantined, 'excluded_by_config': excluded_here,
        }
