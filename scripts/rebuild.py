"""Rebuild lists from their original sources (the providers MagicRule used to aggregate).

`safety/providers.json` (pinned by checksum in `safety/policy.json`) names each
list's sources. This module only downloads, parses and filters them into a
candidate rule set; `Policy.clean_rebuilt` decides what may be published.
"""

import http.client
import ipaddress
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import sync
from safety import UnsafeRules, parse

MAX_BYTES = 16 * 1024 * 1024
RETRY_DELAYS = (5, 20)        # seconds before the 2nd and 3rd attempt
MAX_RETRY_AFTER = 60          # cap on a server-requested wait
RETRY_STATUS = {429, 500, 502, 503, 504}
sleep = time.sleep            # replaced in tests
MAX_V2FLY_FILES = 300
QX_TYPES = {'host': 'DOMAIN', 'host-suffix': 'DOMAIN-SUFFIX', 'host-keyword': 'DOMAIN-KEYWORD',
            'ip-cidr': 'IP-CIDR', 'ip6-cidr': 'IP-CIDR6', 'ip-asn': 'IP-ASN', 'user-agent': 'USER-AGENT'}
RULE_TYPES = {'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6', 'IP-ASN',
              'PROCESS-NAME', 'USER-AGENT', 'URL-REGEX'}
IP_TYPES = {'IP-CIDR', 'IP-CIDR6', 'IP-ASN'}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise UnsafeRules('原始来源不允许重定向')


def checked_source_url(url):
    p = urlsplit(url)
    if (p.scheme != 'https' or p.hostname != 'raw.githubusercontent.com' or p.port is not None
            or p.username or p.password or p.query or p.fragment):
        raise UnsafeRules(f'拒绝非预期的原始来源地址: {url}')
    return url


def transient(exc):
    """Worth another try: rate limits, server errors, timeouts, dropped connections. Never TLS failures."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in RETRY_STATUS
    if isinstance(exc, ssl.SSLError) or isinstance(getattr(exc, 'reason', None), ssl.SSLError):
        return False
    return isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException))


def retry_delay(exc, attempt):
    """Our own backoff, or the server's Retry-After (in seconds) when larger, capped."""
    delay = RETRY_DELAYS[attempt]
    headers = getattr(exc, 'headers', None)
    value = headers.get('Retry-After') if headers is not None else None
    if value is not None and str(value).strip().isdigit():
        delay = max(delay, min(int(value), MAX_RETRY_AFTER))
    return delay


def download(url, redirect_handler, limit=MAX_BYTES, label='原始来源'):
    """GET one URL without redirects, retrying transient failures twice."""
    req = urllib.request.Request(url, headers={'User-Agent': 'surge-rules-updater', 'Cache-Control': 'no-cache'})
    for attempt in range(len(RETRY_DELAYS) + 1):
        try:
            with urllib.request.build_opener(redirect_handler).open(req, timeout=60) as resp:
                data = resp.read(limit + 1)
            break
        except Exception as exc:
            if attempt == len(RETRY_DELAYS) or not transient(exc):
                raise
            sleep(retry_delay(exc, attempt))
    if len(data) > limit:
        raise UnsafeRules(f'{label}超过 {limit // (1024 * 1024)} MiB 上限')
    return data


def fetch_source(url):
    checked_source_url(url)
    return download(url, NoRedirect())


def _norm(rule):
    try:
        return parse(rule)[0]
    except UnsafeRules:
        return None  # Unsupported syntax in a source line is skipped, never published.


def _ip_rule(value):
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    return f"{'IP-CIDR' if net.version == 4 else 'IP-CIDR6'},{value},no-resolve"


def parse_source(text, url):
    """Surge/Clash classical, Clash domain/ipcidr payloads, Quantumult X and Sukka domainsets."""
    rules = set()
    domainset = '/domainset/' in url
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', '//', ';', 'payload')):
            continue
        line = line.lstrip('-').strip().strip('\'"').strip()
        if not line:
            continue
        if domainset:
            rule = f'DOMAIN-SUFFIX,{line[1:]}' if line.startswith('.') else f'DOMAIN,{line}'
        elif ',' not in line:
            rule = _ip_rule(line) or (f'DOMAIN-SUFFIX,{line[2:]}' if line.startswith('+.')
                                      else f'DOMAIN-SUFFIX,{line[1:]}' if line.startswith('.') else f'DOMAIN,{line}')
        else:
            fields = [f.strip() for f in line.split(',')]
            kind = QX_TYPES.get(fields[0].lower(), fields[0].upper())
            if kind not in RULE_TYPES or len(fields) < 2:
                continue
            # Every IP rule is published with no-resolve, as in the existing lists.
            rule = f'{kind},{fields[1]},no-resolve' if kind in IP_TYPES else f'{kind},{fields[1]}'
        normalized = _norm(rule)
        if normalized:
            rules.add(normalized)
    return rules


class RebuildContext:
    """One sync run: caches downloads and rebuilt lists, holds reject data and published lists."""

    def __init__(self, providers, entries, fetcher=fetch_source, root=None):
        self.providers = providers
        self.entries = {e['name']: e for e in entries}
        self.fetcher = fetcher
        self.root = Path(root) if root else None
        self._files = {}
        self._failed = {}
        self._v2fly = {}
        self._built = {}
        self._reject = None
        self._published_index = None
        self._parent_index = None

    def text(self, url):
        if url in self._failed:
            raise self._failed[url]  # Already failed in this run: don't ask the server again.
        if url not in self._files:
            checked_source_url(url)
            try:
                self._files[url] = self.fetcher(url).decode('utf-8', errors='replace')
            except Exception as exc:
                self._failed[url] = exc
                raise
        return self._files[url]

    def v2fly(self, name):
        """Rules of one v2fly data file, following include: lines (attributes ignored)."""
        if name in self._v2fly:
            return self._v2fly[name]
        base = self.providers['v2fly_base']
        rules, seen, stack = set(), set(), [name]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            if len(seen) > MAX_V2FLY_FILES:
                raise UnsafeRules('v2fly include 层级过多')
            for raw in self.text(base + urllib.parse.quote(current)).splitlines():
                line = raw.split('#', 1)[0].strip()
                if not line:
                    continue
                token = line.split()[0]
                if token.startswith('include:'):
                    stack.append(token[8:].split('@', 1)[0])
                    continue
                if token.startswith('regexp:'):
                    continue
                if token.startswith('full:'):
                    rule = 'DOMAIN,' + token[5:]
                elif token.startswith('keyword:'):
                    rule = 'DOMAIN-KEYWORD,' + token[8:]
                else:
                    rule = 'DOMAIN-SUFFIX,' + (token[7:] if token.startswith('domain:') else token)
                normalized = _norm(rule.split('@', 1)[0])
                if normalized:
                    rules.add(normalized)
        self._v2fly[name] = rules
        return rules

    def build(self, name):
        """Candidate rules for one list: union of its sources, then the fixed filters."""
        if name in self._built:
            return self._built[name]
        entry = self.entries[name]
        cfg = self.providers['lists'][name]
        rules = set()
        for url in cfg.get('sources', []):
            rules |= parse_source(self.text(url), url)
        if cfg.get('v2fly'):
            rules |= self.v2fly(cfg['v2fly'])
        # Sukka watermark hostnames under skk.moe are never real service domains.
        rules = {r for r in rules if not r.split(',')[1].lower().endswith('skk.moe')}
        # Keyword matching ignores case; lower-case it so duplicates collapse.
        rules = {(r.split(',', 1)[0] + ',' + r.split(',', 1)[1].lower()) if r.startswith('DOMAIN-KEYWORD,') else r
                 for r in rules}
        if entry.get('drop_bare_suffix') and rules:
            rules = set(parse(sync.drop_bare_suffix('\n'.join(sorted(rules)) + '\n', set(entry.get('keep_bare', [])))))
        self._built[name] = rules
        return rules

    def reject_match(self):
        """A predicate: True when a rule matches Sukka's reject lists (pinned URLs)."""
        if self._reject is None:
            exact, suffix, nets = set(), set(), []
            for url in self.providers['reject_sources']:
                text = self.text(url)
                if '/domainset/' in url:
                    for raw in text.splitlines():
                        s = raw.strip().lower()
                        if s and not s.startswith('#'):
                            (suffix.add(s[1:]) if s.startswith('.') else exact.add(s))
                    continue
                for raw in text.splitlines():
                    f = [x.strip() for x in raw.split(',')]
                    if len(f) < 2 or raw.lstrip().startswith('#'):
                        continue
                    if f[0] == 'DOMAIN':
                        exact.add(f[1].lower())
                    elif f[0] == 'DOMAIN-SUFFIX':
                        suffix.add(f[1].lower())
                    elif f[0] in ('IP-CIDR', 'IP-CIDR6'):
                        try:
                            nets.append(ipaddress.ip_network(f[1], strict=False))
                        except ValueError:
                            pass
            self._reject = (exact, suffix, nets)
        exact, suffix, nets = self._reject

        def match(rule):
            kind, value = rule.split(',')[:2]
            if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
                labels = value.split('.')
                return value in exact or any('.'.join(labels[i:]) in suffix for i in range(len(labels)))
            if kind in ('IP-CIDR', 'IP-CIDR6'):
                net = ipaddress.ip_network(value, strict=False)
                return any(net.version == r.version and net.overlaps(r) for r in nets)
            return False
        return match

    def published_index(self):
        """{(type, value): {list names}} over the currently published Surge lists."""
        if self._published_index is None:
            index = {}
            for path in sorted((self.root / 'rules').glob('*.list')):
                for rule in parse(path.read_text(encoding='utf-8')):
                    kind, value = rule.split(',')[:2]
                    if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
                        index.setdefault((kind, value), set()).add(path.stem)
            self._published_index = index
        return self._published_index

    def covering_lists(self, rule):
        """Published lists whose DOMAIN/DOMAIN-SUFFIX rules already match this rule's host."""
        kind, value = rule.split(',')[:2]
        if kind not in ('DOMAIN', 'DOMAIN-SUFFIX'):
            return set()
        index = self.published_index()
        labels = value.split('.')
        hits = set(index.get(('DOMAIN', value), set())) if kind == 'DOMAIN' else set()
        for i in range(len(labels)):
            hits |= index.get(('DOMAIN-SUFFIX', '.'.join(labels[i:])), set())
        return hits

    def overlap_ignored(self):
        return frozenset(self.providers.get('overlap_ignored_lists', []))

    def skip_options(self, name):
        cfg = self.providers['lists'][name]
        return {'skip_new_covered': cfg.get('skip_new_covered') is True,
                'skip_new_rejected': cfg.get('skip_new_rejected') is True}

    def covered_lists(self, rule):
        """Published lists with a DOMAIN/DOMAIN-SUFFIX rule under this new suffix (it would take their hosts)."""
        kind, value = rule.split(',')[:2]
        if kind != 'DOMAIN-SUFFIX':
            return set()
        if self._parent_index is None:
            parents = {}
            for (_, host), lists in self.published_index().items():
                labels = host.split('.')
                for i in range(len(labels)):
                    parents.setdefault('.'.join(labels[i:]), set()).update(lists)
            self._parent_index = parents
        return set(self._parent_index.get(value, set()))

    def config_exclusions(self, name):
        """Rules removed on purpose by providers.json: other rebuilt lists and lists that cover them."""
        cfg = self.providers['lists'][name]
        excluded = set()
        for other in cfg.get('exclude_rebuilt', []):
            excluded |= self.build(other)
        covered_by = set(cfg.get('exclude_covered_by', []))
        if covered_by:
            excluded |= {r for r in self.build(name) if self.covering_lists(r) & covered_by}
        return excluded


def load_providers(policy):
    """The pinned providers.json, validated against the configured lists."""
    item = policy.config.get('providers')
    if not item:
        return None
    data = json.loads(policy.read_verified(item))
    if data.get('version') != 1 or not isinstance(data.get('lists'), dict):
        raise UnsafeRules('providers.json 格式不受支持')
    if len(data['lists']) != item.get('count'):
        raise UnsafeRules('providers.json 列表数量与记录不符')
    checked_source_url(data['v2fly_base'] + 'x')
    if not data.get('reject_sources'):
        raise UnsafeRules('providers.json 缺少 reject_sources')
    for url in data['reject_sources']:
        checked_source_url(url)
    if not set(data.get('overlap_ignored_lists', [])) <= set(policy.approved):
        raise UnsafeRules('overlap_ignored_lists 只能引用已配置的列表')
    for name, cfg in data['lists'].items():
        if name not in policy.approved:
            raise UnsafeRules(f'providers.json 包含未审核的列表 {name}')
        for url in cfg.get('sources', []):
            checked_source_url(url)
        for other in cfg.get('exclude_rebuilt', []):
            if other not in data['lists'] or other == name:
                raise UnsafeRules(f'{name}: exclude_rebuilt 只能引用其他可重建的列表')
        for other in cfg.get('exclude_covered_by', []):
            if other not in policy.approved or other == name:
                raise UnsafeRules(f'{name}: exclude_covered_by 只能引用其他已配置的列表')
        if not cfg.get('sources') and not cfg.get('v2fly'):
            raise UnsafeRules(f'{name}: 没有任何原始来源')
        for key in ('skip_new_covered', 'skip_new_rejected'):
            if key in cfg and type(cfg[key]) is not bool:
                raise UnsafeRules(f'{name}: {key} 必须是 true 或 false')
    return data
