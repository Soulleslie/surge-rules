# AGENTS.md

This file provides guidance to AI coding agents, such as Claude Code, when working with code in this repository.

## What this repository is

A fail-closed builder of 31 Surge rule lists, published as `rules/<Name>.list` (Surge) plus `clash/<Name>.mrs`, `<Name>-IP.mrs` and `<Name>-Extra.list` (mihomo).

- 30 lists are rebuilt from the original sources that [MagicRule](https://magicrule.pages.dev/) used to aggregate (v2fly, Sukka, Loyalsoldier, blackmatrix7, ACL4SSR and others).
- China comes from a trusted GitHub upstream behind structural guards.

Everything is downloaded from raw.githubusercontent.com. MagicRule itself is no longer used (it blocked GitHub Actions in 2026-11), and its download code was removed on 2026-12-01.

The user and the README write in Chinese; keep user-facing text in Chinese.

## Commands

Python 3 standard library only; nothing to install except the pinned mihomo binary for Clash output.

```bash
python3 -B -m unittest discover -s tests -v                      # all offline tests (CI runs this on every PR)
python3 -B -m unittest tests.test_safety.PipelineTests.test_unknown_blocks_entire_group_but_other_list_updates   # one test
python3 -B scripts/preview.py                                     # read-only: rebuild everything and compare with published lists
python3 -B scripts/check_custom.py --dns                          # read-only: suggest additions to custom/*.list, flag dead domains
python3 -B scripts/sync.py --mihomo /path/to/mihomo --report /tmp/sync-report.json   # real sync (writes rules/ and clash/)
python3 -B tests/smoke_mihomo.py --mihomo /path/to/mihomo         # load every .mrs in a real mihomo
```

Use mihomo v1.19.33. The SHA-256 of the release archive is `132f6f3edf9a65e62f04853aed3358472e0b2b7666daa8419edfa2ddf5bb6323`, pinned in `.github/workflows/sync.yml`. `preview.py` exits 1 when any list would be blocked or could not be downloaded, and needs no mihomo. Always pass `-B`, or delete `scripts/__pycache__` before committing. One full run downloads about 230 files; several runs in a row from one machine can hit HTTP 429.

## Architecture

The pipeline lives in `scripts/update.py`. `scripts/sync.py` is only the CLI entry point and holds `check()` and the bare-suffix helpers.

1. `validated_entries` validates `sources.json`:
   - The only top-level key is `rules`.
   - The list names must equal the lists in `safety/policy.json`.
   - Each entry may only use `ENTRY_KEYS`.
   - Every list is either `trusted_upstream` (China) or has `"rebuild": true`.
2. `rebuild_context` validates the pinned `safety/providers.json` and snapshots the published lists before anything is installed.
3. `prepare`, shared by sync and preview, runs per list: `prepare_trusted` for China, `prepare_rebuilt` otherwise. Both end with `sync.check` (`min_rules`, `must_contain`, bare suffixes).
4. `install` writes the Surge file and the mihomo conversion (`scripts/clash.py`) together through `artifacts.publish`, which stages the files and rolls them back on failure.

A failure in one list keeps all of its old outputs, and the other lists still update. `write_summary` lists every blocked list's rules and `held_reasons` on the Actions job page.

`scripts/rebuild.py` downloads and parses sources:

- `fetch_source` accepts only raw.githubusercontent.com and refuses redirects. `download` (also used by `update.fetch_trusted`) retries transient failures (429, 5xx, timeouts, dropped connections; never TLS or other 4xx) after 5 s and 20 s, or the server's `Retry-After` capped at 60 s. `rebuild.sleep` is patched in tests.
- `RebuildContext.text` caches downloads and failures for the run, so a shared file that failed is not requested again.
- `RebuildContext.build` parses Surge/classical, Clash payload, Quantumult X and Sukka domainset files and v2fly data. For v2fly it follows `include:`, ignores `@attr` and skips `regexp:`. It also drops `*.skk.moe` and lower-cases keywords.
- `covering_lists` gives the published lists that already match a rule's host. `covered_lists` gives the published lists that a new suffix would take hosts from.
- `config_exclusions` applies `exclude_rebuilt` and `exclude_covered_by`.

`scripts/safety.py` `Policy` is the security core:

- It loads `safety/policy.json`, which pins the SHA-256 and count of every `safety/approved/<Name>.list`, of the global `safety/excluded.list`, of each per-list `safety/quarantine/<Name>.list`, of `safety/providers.json` and of each review file.
- `clean_rebuilt()` decides what a rebuilt list publishes:
  - Allowlisted rules and rules already published in that list pass.
  - A new `DOMAIN` or multi-label `DOMAIN-SUFFIX` is published without review (`auto_approved_rules`, never written to an allowlist) when all of these hold:
    - no Sukka reject list matches it;
    - no other published list except `overlap_ignored_lists` (Global) covers it;
    - for a suffix, it would not take hosts that another list lists.
  - Any other new rule raises `UnsafeRules` with `held_reasons`, which blocks the whole list.
  - Lists with `skip_new_covered` / `skip_new_rejected` (Global only) leave such new domain rules out (`skipped_new_rules`) instead of blocking.
  - Known exclusions are quarantined.
  - Rules missing from the sources are dropped, unless a pinned review approved them for that list by name (`protected`).
  - At least 90% of the published list, minus config exclusions and quarantined rules, must remain (`minimum_retained_fraction`). Quarantining a rule is how the user deliberately removes it when the source drops it.
  - The header has no timestamp, so an unchanged list produces no commit.
- Rule identity includes the type and `no-resolve`. Approval is per list.
- `clean_trusted()` handles a list with `trusted_upstream` in `policy.json`. Currently that is only China, authorized by the user on 2026-12-01; see `safety/reviews/2026-12-01-china-trusted-upstream.json`.
  - It requires domain rule types only, a count within `min_rules`–`max_rules`, a per-run drop of at most `max_drop_fraction`, and no rule that would match a host in the checksum-pinned `safety/never-direct.list`.
  - Global and per-list exclusions still apply, except to rules approved for that list.
  - `update.fetch_trusted` accepts only that exact `raw.githubusercontent.com` URL and refuses redirects.
  - Never add `trusted_upstream` to another list, or widen its guards, without the user asking for it.

`safety/providers.json` covers every list except China:

- `exclude_rebuilt`: Google drops YouTube and YouTubeMusic; Apple drops TestFlight.
- `exclude_covered_by`: GlobalAI drops what the published China list covers.
- Global uses its 8 indexed MagicRule providers plus ACL4SSR `ProxyGFWlist.list`, with both skip options. The user's FINAL goes through the proxy.

Per-list options in `sources.json` (stored as single-line compact JSON; anything else is rejected):

- `name`, `output` (`rules/<Name>.list`).
- `rebuild: true`: required for every list except China.
- `clash: false`: publish Surge only and delete existing Clash parts. Currently set for Apple and TestFlight.
- `exclude_lists`: drop rules approved in other lists, using the pinned allowlists only. Excluded rules don't count toward the retention floor. Apple excludes TestFlight.
- `drop_bare_suffix` / `keep_bare` (Google), `min_rules`, `must_contain`.

`custom/*.list` files (Oracle, TMobile) are maintained by hand. The pipeline converts them to Clash and never fetches or rewrites them. `scripts/check_custom.py` compares them with the reference sources in its `REFERENCES` (v2fly `oracle`, blackmatrix7 Oracle; none known for T-Mobile), skipping rules the user decided against (`IGNORED`), and, with `--dns`, flags rules whose domain is NXDOMAIN on dns.google. It only prints suggestions.

## Reviewing held rules

CI must never change `safety/`, and nothing may widen an allowlist automatically. Never widen the auto-approval rule, `overlap_ignored_lists`, the skip options or the providers without the user asking. To approve or quarantine rules:

1. Get `unknown_rules` and `held_reasons` from the Actions job summary, the `sync-review-*` report, or `scripts/preview.py`.
2. Gather evidence: which provider files contain the rule, whether it matches a Sukka reject list, whether another list covers it, and RDAP for IPs. Earlier decisions in `safety/reviews/*.json` show the standard; the user decides each review.
3. Add each approved rule to `safety/approved/<Name>.list` (keep the file sorted). Add each rejected rule to `safety/quarantine/<Name>.list`, and record it under the list's `excluded` entry.
4. Recompute `sha256` and `count` in `policy.json`, written with `indent=2, ensure_ascii=False`.
5. Write a review file in `safety/reviews/` with source URLs, source SHA-256s and per-rule decisions. Append it with its SHA-256 to `policy.json` `reviews`. Approved decisions there also protect the rule from being dropped later.
6. Run the tests, then the real sync, and commit the review data together with the regenerated outputs in a PR.

Standing request from the user (2026-12-02): whenever they ask to review new rules and sync ("审核新增规则并同步"), also run `python3 -B scripts/check_custom.py --dns` and report any domains worth adding to or removing from `custom/*.list`. Edit those files only after the user agrees, then regenerate Clash with the real sync.

A new list needs a `sources.json` entry, an allowlist, a `policy.json` entry, a `providers.json` entry (re-pin it) and an existing `rules/<Name>.list`.

## Current operational constraints (as of 2026-12-01)

- **Schedule.** `sync.yml` runs daily at 15:43 UTC (23:43 China time) and again at 03:27 UTC (11:27) as a backup, both off the hour, because GitHub delays scheduled runs by hours or drops them (none ran from 2026-11-30 to 2026-12-03), and on merges that touch `scripts/`, `safety/`, `tests/`, `custom/` or `sources.json`. A PR with only `rules/` and `clash/` changes does not trigger it.
- **Failure classes.** After the retries, `update.upstream_unavailable()` treats HTTP errors, refused or lost connections and timeouts as `unavailable`: old output kept, a `::warning::` and a job-summary line, exit code unaffected. HTTP 404/410 (a pinned source file was removed or moved) and TLS verification failures are not `unavailable`. They, and everything else (held rules, guard or checksum failures, conversion errors), exit 1 and turn the run red. `preview.py` exits 1 for both.
- **Dependabot.** `.github/dependabot.yml` opens weekly PRs for the GitHub Actions used in the workflows. Those PRs touch only `.github/`, run the tests and don't trigger `sync.yml`; merge only when the user asks.
- **Don't route around blocking.** No other User-Agents, no proxies, no hosts other than the pinned raw.githubusercontent.com URLs.
