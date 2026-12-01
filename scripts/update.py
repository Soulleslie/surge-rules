"""Build, review, convert and publish each Surge/Clash group together.

Every list is either rebuilt from its pinned original sources (safety/providers.json,
`"rebuild": true`) or, for China only, taken from a trusted upstream behind
structural guards (`trusted_upstream` in safety/policy.json).
"""

import argparse
import http.client
import json
import os
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import clash
import rebuild
import sync
from artifacts import publish
from safety import Policy, UnsafeRules, parse

ROOT = Path(__file__).resolve().parent.parent
ENTRY_KEYS = {'name', 'output', 'rebuild', 'clash', 'exclude_lists', 'drop_bare_suffix', 'keep_bare',
              'min_rules', 'must_contain'}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise UnsafeRules('trusted_upstream 不允许重定向')


def fetch_trusted(url):
    """Fetch the exact trusted_upstream URL pinned in safety/policy.json, without redirects."""
    p = urlsplit(url)
    if (p.scheme != 'https' or p.hostname != 'raw.githubusercontent.com' or p.port is not None
            or p.username or p.password or p.query or p.fragment):
        raise UnsafeRules('拒绝非预期的 trusted_upstream 地址')
    return rebuild.download(url, NoRedirect(), label='下载')


def clash_enabled(entry):
    """`"clash": false` in sources.json publishes Surge only and removes old Clash parts."""
    value = entry.get('clash', True)
    if type(value) is not bool:
        raise UnsafeRules('配置的 clash 开关必须是 true 或 false')
    return value


def excluded_rules(entry, policy, names):
    """Rules approved in the lists named by `"exclude_lists"`, to keep out of this list.

    Uses the pinned allowlists only, so it can remove rules but never admit one.
    """
    value = entry.get('exclude_lists', [])
    if (type(value) is not list or not all(isinstance(x, str) for x in value)
            or len(set(value)) != len(value) or entry['name'] in value or not set(value) <= set(names)):
        raise UnsafeRules('配置的 exclude_lists 必须是其他已配置列表名称的数组')
    return frozenset().union(*(policy.approved[n] for n in value))


def install(root, name, clean, mihomo, *, with_clash=True):
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        source = stage / 'rules' / f'{name}.list'
        source.parent.mkdir(parents=True)
        source.write_text(clean, encoding='utf-8')
        if with_clash:
            clash.build(mihomo, source, root=stage, out_dir=stage / 'clash')
        updates = {root / 'rules' / f'{name}.list': source.read_bytes()}
        for suffix in ('.mrs', '-IP.mrs', '-Extra.list'):
            part = Path('clash') / f'{name}{suffix}'
            path = stage / part
            updates[root / part] = path.read_bytes() if path.exists() else None
        publish(updates)


def rebuild_enabled(entry):
    """`"rebuild": true` in sources.json builds the list from safety/providers.json sources."""
    value = entry.get('rebuild', False)
    if type(value) is not bool:
        raise UnsafeRules('配置的 rebuild 开关必须是 true 或 false')
    return value


def rebuild_context(policy, entries, fetcher, root):
    """The run's source cache, or None when no list rebuilds. Validates providers.json first."""
    providers = rebuild.load_providers(policy)
    wanted = [e['name'] for e in entries if rebuild_enabled(e)]
    if not wanted:
        return None
    if providers is None:
        raise UnsafeRules('配置了 rebuild 的列表，但 policy.json 中没有固定 providers.json')
    missing = [n for n in wanted if n not in providers['lists']]
    if missing:
        raise UnsafeRules(f'providers.json 中没有这些列表的原始来源: {missing}')
    context = rebuild.RebuildContext(providers, entries, fetcher=fetcher, root=root)
    context.published_index()  # Snapshot before any list of this run is installed.
    return context


def validated_entries(config, policy, root):
    if set(config) != {'rules'}:
        raise UnsafeRules('sources.json 只能包含 rules')
    entries = config['rules']
    names = [e['name'] for e in entries]
    if len(names) != len(set(names)) or set(names) != set(policy.approved):
        raise UnsafeRules('配置必须与独立审核的列表集合完全一致')
    if any(p.stem in names for p in (root / 'custom').glob('*.list')):
        raise UnsafeRules('custom/ 名称与上游列表冲突，可能覆盖已审核产物')
    for entry in entries:
        name = entry['name']
        if not re.fullmatch(r'[A-Za-z0-9]+', name) or entry.get('output') != f'rules/{name}.list':
            raise UnsafeRules('配置包含非预期输出路径')
        unexpected = set(entry) - ENTRY_KEYS
        if unexpected:
            raise UnsafeRules(f'{name}: 不支持的配置项 {sorted(unexpected)}')
        clash_enabled(entry)
        excluded_rules(entry, policy, names)
        if name in policy.trusted:
            if any(k in entry for k in ('rebuild', 'exclude_lists', 'drop_bare_suffix')):
                raise UnsafeRules(f'{name}: trusted_upstream 列表不能同时配置 rebuild、exclude_lists 或 drop_bare_suffix')
        elif not rebuild_enabled(entry):
            raise UnsafeRules(f'{name}: 列表必须配置 "rebuild": true，或在 policy.json 中设为 trusted_upstream')
    return entries, names


def prepare_trusted(entry, policy, trusted_fetcher, root):
    """Download the pinned trusted_upstream list and apply its structural guards."""
    name = entry['name']
    url = policy.trusted[name]['url']
    detail = {'source': url, 'integrity_verification': 'trusted-upstream'}
    try:
        text = trusted_fetcher(url).decode('utf-8')
        published = root / entry['output']
        previous = len(parse(published.read_text(encoding='utf-8'))) if published.exists() else None
        clean, counts = policy.clean_trusted(name, text, previous=previous)
        detail.update(counts)
        with tempfile.TemporaryDirectory() as tmp:
            sync.check(entry, clean, Path(tmp) / 'not-written')
    except Exception as exc:
        exc.detail = detail
        raise
    return clean, detail


def prepare_rebuilt(entry, policy, names, context, root):
    """Build one list from its pinned original sources and apply clean_rebuilt."""
    name = entry['name']
    detail = {'source': 'safety/providers.json', 'integrity_verification': 'rebuilt-from-sources'}
    try:
        candidate = context.build(name)
        excluded = set(context.config_exclusions(name)) | excluded_rules(entry, policy, names)
        published = root / entry['output']
        previous = set(parse(published.read_text(encoding='utf-8'))) if published.exists() else set()
        clean, counts = policy.clean_rebuilt(
            name, candidate, published=previous, excluded_by_config=excluded,
            reject_match=context.reject_match(), covering_lists=context.covering_lists,
            covered_lists=context.covered_lists,
            overlap_ignored=context.overlap_ignored(), **context.skip_options(name))
        detail.update(counts)
        with tempfile.TemporaryDirectory() as tmp:
            sync.check(entry, clean, Path(tmp) / 'not-written')
    except Exception as exc:
        if getattr(exc, 'held_reasons', None):
            detail['held_reasons'] = exc.held_reasons
        exc.detail = detail
        raise
    return clean, detail


def prepare(entry, policy, names, *, root=ROOT, trusted_fetcher=None, rebuild_ctx=None):
    """Download, verify and clean one list. Writes nothing."""
    name = entry['name']
    if name in policy.trusted:
        return prepare_trusted(entry, policy, trusted_fetcher or fetch_trusted, root)
    if rebuild_ctx is None:
        raise UnsafeRules(f'{name}: 缺少原始来源重建上下文')
    return prepare_rebuilt(entry, policy, names, rebuild_ctx, root)


GONE = {404, 410}


def upstream_unavailable(exc) -> bool:
    """True when the download itself failed: HTTP errors, refused or lost connections, timeouts.

    These keep the old output like any failure, but are reported as warnings so the
    daily run is not red because a source was briefly unreachable (rebuild.download
    has already retried the transient ones). Not counted, so the run turns red:
    TLS verification failures, which may mean the connection was tampered with, and
    404/410, which mean a pinned source file was removed or moved and
    safety/providers.json (or the trusted URL) needs a person.
    """
    if isinstance(exc, urllib.error.HTTPError) and exc.code in GONE:
        return False
    if isinstance(exc, urllib.error.URLError) and isinstance(getattr(exc, 'reason', None), ssl.SSLError):
        return False
    if isinstance(exc, ssl.SSLError):
        return False
    return isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionError, http.client.HTTPException))


def fetchers(fetcher, trusted_fetcher):
    """Production fetchers, or one fake fetcher for everything (tests)."""
    return fetcher or rebuild.fetch_source, trusted_fetcher or (fetcher or fetch_trusted)


def run(config, mihomo, report_path, *, root=ROOT, fetcher=None, trusted_fetcher=None):
    report = {'lists': {}, 'fatal_error': None}
    failed = False
    source_fetcher, trusted_fetcher = fetchers(fetcher, trusted_fetcher)
    try:
        policy = Policy(root)
        entries, names = validated_entries(config, policy, root)
        rebuild_ctx = rebuild_context(policy, entries, source_fetcher, root)
        for entry in entries:
            name = entry['name']
            detail = {'status': 'failed'}
            report['lists'][name] = detail
            try:
                clean, prepared = prepare(entry, policy, names, root=root,
                                          trusted_fetcher=trusted_fetcher, rebuild_ctx=rebuild_ctx)
                detail.update(prepared)
                install(root, name, clean, mihomo, with_clash=clash_enabled(entry))
                detail['status'] = 'updated'
                print(f'OK {name}: {detail["accepted_rules"]} accepted, {detail["filtered_rules"]} quarantined'
                      + (f', {len(detail["auto_approved_rules"])} source-approved' if detail.get('rebuilt') else ''))
            except Exception as exc:
                detail.update(getattr(exc, 'detail', {}))
                detail['error'] = str(exc)
                detail['unknown_rules'] = getattr(exc, 'unknown', [])
                detail.setdefault('quarantined_rules', getattr(exc, 'quarantined', []))
                if upstream_unavailable(exc):
                    # Old output kept; a warning, not a failure (a source refused or was unreachable).
                    detail['status'] = 'unavailable'
                    report.setdefault('upstream_unavailable', []).append(name)
                    print(f'::warning title={name} upstream unavailable::{exc}（保留旧版）')
                else:
                    failed = True
                    print(f'FAIL {name}: {exc}', file=sys.stderr)
        # custom/ is locally maintained, never fetched or modified by this updater.
        for source in sorted((root / 'custom').glob('*.list')):
            try:
                clash.build(mihomo, source, root=root, out_dir=root / 'clash')
            except Exception as exc:
                failed = True
                report['lists'][f'custom/{source.stem}'] = {'status': 'failed', 'error': str(exc)}
    except Exception as exc:
        failed = True
        report['fatal_error'] = str(exc)
        print(f'FAIL setup: {exc}', file=sys.stderr)
    finally:
        publish({Path(report_path): (json.dumps(report, ensure_ascii=False, indent=2) + '\n').encode()})
        write_summary(report)
    return 1 if failed else 0


def write_summary(report):
    """Append a short Markdown summary to the GitHub Actions job page, when running there."""
    path = os.environ.get('GITHUB_STEP_SUMMARY')
    if not path:
        return
    groups = {}
    for name, detail in report['lists'].items():
        groups.setdefault(detail.get('status', 'failed'), []).append(name)
    lines = ['## 规则同步结果', '']
    for status, label in (('updated', '已更新'), ('unavailable', '上游不可用，保留旧版'), ('failed', '被拦截或出错，保留旧版')):
        if groups.get(status):
            lines.append(f'- **{label}**（{len(groups[status])}）：{"、".join(groups[status])}')
    if report.get('fatal_error'):
        lines.append(f'- **整体失败**：{report["fatal_error"]}')
    # Rules waiting for review, listed on the run page so nobody has to download the report.
    for name, detail in report['lists'].items():
        if detail.get('status') != 'failed':
            continue
        lines += ['', f'### {name}：{detail.get("error", "")}']
        reasons = detail.get('held_reasons', {})
        unknown = detail.get('unknown_rules', [])
        for rule in unknown[:100]:
            lines.append(f'- `{rule}`' + (f'（{reasons[rule]}）' if rule in reasons else ''))
        if len(unknown) > 100:
            lines.append(f'- ……另有 {len(unknown) - 100} 条，见 sync-review 报告')
    try:
        with open(path, 'a', encoding='utf-8') as stream:
            stream.write('\n'.join(lines) + '\n')
    except OSError:
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mihomo', required=True)
    parser.add_argument('--report', required=True)
    args = parser.parse_args()
    return run(json.loads((ROOT / 'sources.json').read_text(encoding='utf-8')), args.mihomo, args.report)
