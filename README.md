# surge-rules

每天北京时间 0:00 同步经过本地审核的 Surge 规则，并生成 Clash 产物。除 China 外的 30 个列表从 [MagicRule](https://magicrule.pages.dev/) 当初汇总的原始来源重建（见下文“原始来源重建”），China 来自 Rabbit-Spec；所有列表都从 GitHub 下载，不再依赖 MagicRule，每天在 GitHub Actions 中自动更新。GitHub Actions 调度可能延迟（整点最拥挤，常延后几分钟到几十分钟），也可在 Actions → Sync rules → Run workflow 手动运行。

> 自 2026-11-28 起，MagicRule 拒绝 GitHub Actions 运行环境的下载请求（先是 HTTP 403，2026-12-01 起为 404），并要求人机验证，因此 2026-12-01 起所有列表都改从 GitHub 下载。下载失败（HTTP 错误、无法连接、超时）时该列表保留旧版，记为“上游不可用”警告并写入运行页面的摘要，不把整个任务标红。下文关于 MagicRule 下载、`artifact_url`、manifest 和过期提示的说明只适用于仍配置 `artifact_url` 的列表，目前没有这样的列表，相关代码将在下一步移除。

PR 会自动运行离线单元测试（`.github/workflows/test.yml`），不下载上游，也不提交文件。

上游曾把广告规则追加到 Apple、Lan、Telegram、GlobalMedia、Speedtest；连 11 月 7 日的冻结旧版也有残留。因此现在所有 31 个列表都使用 `safety/approved/` 中独立、固定的逐条白名单。五个受影响列表已对照各自原始来源重审，记录在 `safety/review.json`。

- 已审核规则才允许发布，规则类型和 `no-resolve` 参数也是审核身份的一部分。
- 已知未批准条目由 `safety/excluded.list` 或目标列表的 `safety/quarantine/` 文件隔离。
- 出现任何其他未经审核的新条目，即使只有一条，也暂停更新该列表并保留 Surge 和 Clash 旧版。
- 从原始上游下载开始验证 TLS、发布地址、manifest 身份和 SHA-256。优先核对整文件指纹。上游明确声明支持的头部标准化格式时，校验规定的元数据行后可核对其余完整字节的 `semantic_sha256`。
- 上游自 2026-11-28 起对 `magicrule.pages.dev` 的 manifest 要求人机验证（403，`x-magicrule-block-reason: turnstile-required`），因此仍从 MagicRule 下载的列表都在 `sources.json` 中配置了固定的 `artifact_url`。配置了这个地址的列表直接下载它，不再请求索引和 manifest；地址必须是该列表自己的 `rules` 产物，文件头必须是标准的 NAME、AUTHOR、REPO、UPDATED 四行。这种方式不核对上游指纹，报告中记为 `fixed-artifact`；逐条白名单、隔离和保留比例检查照常执行。没有配置 `artifact_url` 的列表仍按上述 manifest 流程校验。上游更换产物地址时，需要更新对应的 `artifact_url`。
- 清理后剩余条数不能低于固定白名单的 90%，防止逐次减少绕过检查。
- 网络任务只提交 `rules/` 和 `clash/`，不能自动修改或扩大审核白名单。

这是一种保守的自动同步：允许已批准内容的更新和小范围删除；新的域名、IP 或匹配类型必须先人工审核。唯一的例外是下文启用了“原始来源重建”的列表：原始来源中新出现的普通域名（DOMAIN 和多级 DOMAIN-SUFFIX）在通过检查后可以直接发布，但同样不会写入白名单。不能保证每个历史条目的业务归属永远正确，也不能保证上游永不出错。任何新增项都不会因为上游重新生成而自动获得信任。

每次运行把隔离数量、完整的 `quarantined_rules` 域名/IP 清单、`unknown_rules` 待审核新增条目和失败原因上传为 Actions 的 `sync-review-*` artifact；被拦下的列表及其待审规则（含原因，每个列表最多 100 条）还会直接列在运行页面的“规则同步结果”摘要中；有列表被拦截（出现未审核新增、校验或转换失败）时任务标红；只是上游拒绝访问或无法连接时记为警告，不标红；其余成功列表都可正常提交。TLS 证书校验失败不算“上游不可用”，仍会标红。同步必须通过测试、白名单校验和 Clash 转换，才一起替换单个列表的 Surge/Clash 产物。

要同步哪些规则，在 `sources.json` 里配置：

- `rules/<名称>.list`：通过本地审核白名单过滤后的规则，注释里的类型计数会重新生成。
- [GlobalAI.list](https://raw.githubusercontent.com/Soulleslie/surge-rules/refs/heads/main/rules/GlobalAI.list) 用于 GlobalAI 分流，Clash 使用同名的域名、IP 和经典规则文件。Gemini 跳转的 `URL-REGEX` 仅在 Surge 产物中保留。
- `rules/China.list`：China 规则。自 2026-12-01 起，按用户的决定改用 [Rabbit-Spec/Surge 的 China.list](https://raw.githubusercontent.com/Rabbit-Spec/Surge/Master/Rules/China.list)，即 Loyalsoldier `direct.txt` 加上其维护者手动补充的规则，约 11 万条域名规则。**这个列表不再逐条审核**（`safety/policy.json` 中 China 的 `trusted_upstream`），改为结构检查：
  - 只接受 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD，出现其他类型即拦截；
  - 条数须在 8 万到 20 万之间，单次减少不得超过 10%，并且必须包含 `qq.com`、`jd.com`、`baidu.com`；
  - `safety/never-direct.list` 中的主机（OpenAI、Google、Telegram、GitHub 等）一旦会被这份直连列表匹配，即拦截；
  - 全局排除和 China 隔离条目照常移除，但已为 China 单独批准的规则保留。

  旧的 IP 和 USER-AGENT 规则已移除，国内 IP 由配置中随后的 `GEOIP,CN,DIRECT` 处理，Clash 也不再提供 `China-IP.mrs`。上游托管在 GitHub 上，GitHub Actions 能直接下载，因此 China 每天自动更新。部分国内 CDN 规则（如 Apple、Google、Microsoft 的国内节点）会与服务分组重叠，请把 China 放在各服务规则集之后。旧白名单 `safety/approved/China.list` 保留，删除 `trusted_upstream` 即可回到逐条审核。用法：

```
[Rule]
RULE-SET,https://raw.githubusercontent.com/Soulleslie/surge-rules/refs/heads/main/rules/China.list,DIRECT
GEOIP,CN,DIRECT

[Host]
RULE-SET:https://raw.githubusercontent.com/Soulleslie/surge-rules/refs/heads/main/rules/China.list = server:system
```

列表约 3 MB、11 万条，用于 `[Host]` DNS 映射时负担比原来大得多；如设备性能有限，可只在 `[Rule]` 中使用。

## 原始来源重建

按用户 2026-12-01 的决定，除 China 外的列表不再经过 MagicRule，改为直接从 MagicRule 当初汇总的原始来源重建，以便 GitHub Actions 每天自动更新，同时尽量保持现有分流不变。

- 来源清单是 `safety/providers.json`，列出 30 个列表各自的来源文件（Sukka、Loyalsoldier、blackmatrix7、ACL4SSR 等共 118 个文件，另有 24 个列表使用 v2fly 的对应类别），由 `safety/policy.json` 固定校验和。来源取自 MagicRule 索引 2026-11-27 的 `providers` 字段；Sukka 的来源改用内容相同的 GitHub 镜像 SukkaLab/ruleset.skk.moe，Telegram 官方 CIDR 地址因已被其他来源完整包含而不再使用，TestFlight 使用 blackmatrix7。
- 只从 `raw.githubusercontent.com` 下载，不允许重定向，单个文件不超过 16 MiB。GitHub Actions 可以正常访问。
- 在 `sources.json` 中给列表加上 `"rebuild": true` 即改用重建，此时不能再配置 `artifact_url`。**除 China 外的 30 个列表都已启用。** 分三步切换：
  - 先切换无需审核、也不删除规则的 15 个列表（Bybit、Cloudflare、Cryptocurrency、Discord、Epic、Facebook、Nintendo、PayPal、Reddit、Sony、Spotify、Twitch、Twitter、YouTube、YouTubeMusic）；
  - 再由用户一次性审核其余 14 个列表中暂扣的 145 条，批准 131 条、隔离 14 条（记录在 `safety/reviews/2026-12-01-rebuild-held-review.json`），然后切换这 14 个列表。来源中已没有、且没有其他规则覆盖的 12 条规则，按用户决定删除；
  - 最后切换 Global，见下文。

  下一步移除对 MagicRule 的依赖（相关代码和说明）。

重建时，每条规则按以下方式处理：

- 已在白名单中，或该列表已经发布过的规则：照常发布。
- 原始来源新增的 DOMAIN、多级 DOMAIN-SUFFIX（如 `example.com`，不含 `com` 这类单级后缀）：不在 Sukka 的拒绝（广告）列表中，并且没有被其他已发布列表覆盖（判断其他列表时不算 Global）时，**自动发布**，报告中记为 `auto_approved_rules`。这是用户授权的自动批准，不写入白名单。
- 其他新增规则：DOMAIN-KEYWORD、单级后缀、IP、IP-ASN、PROCESS-NAME、USER-AGENT 等，以及命中拒绝列表或已被其他列表覆盖的域名。出现任何一条，该列表就暂停更新、保留旧版，报告和预检中列出每条规则及原因（`held_reasons`），等待人工审核。
- 已知排除项照常隔离。来源中已经没有的规则会被删除，但在历次审核记录（`safety/reviews/*.json`）中为该列表明确批准过的规则保留。
- 删除后仍须至少保留已发布规则的 90%，否则视为来源不完整，保留旧版。
- 配置排除（不计入保留比例）：Google 去掉 YouTube、YouTubeMusic 的重建规则；Apple 去掉 TestFlight 的重建规则（`exclude_lists` 照常生效）；GlobalAI 去掉 China 列表已覆盖的国内 AI 域名。

Global 是兜底前的大列表（用户的兜底规则 FINAL 走代理），规则略有不同：

- 来源是 MagicRule 索引记录的 8 个来源，加上 ACL4SSR 的 `ProxyGFWlist.list`。索引里漏记了这个来源，现有 Global 中 2,092 条规则只能在它里面找到。
- Global 的来源每天变化大。新出现的规则如果已被其他列表（含 China）覆盖或命中广告拒绝列表，直接跳过、不发布，报告中记为 `skipped_new_rules`，不会拦下 Global；这两个开关（`skip_new_covered`、`skip_new_rejected`）只用于 Global。其他类型的新增照常暂停等审核。
- 2026-12-01 切换时，自动新增 8,210 条（其中 3,231 条是新的匹配），跳过 2,470 条；暂扣的 98 条由用户审核，批准 79 条单级后缀（如 `hk`、`jp`、`google`），隔离 16 条 IP 段和 3 个关键词（`safety/reviews/2026-12-01-global-rebuild-review.json`）。来源中已没有、也不被其他列表覆盖的 28 条被删除，它们会由走代理的兜底规则处理。

重建产物的文件头不含运行时间，规则不变时不会产生提交。切换前已在仓库副本上对各列表强制重建：结果与事先的模拟逐条一致，连续运行两次结果不变；切换后的产物也与“模拟结果加上审核批准的规则”逐条一致。

一次同步要从 `raw.githubusercontent.com` 下载约 150 个文件。同一环境短时间内多次运行可能被 GitHub 限流（HTTP 429），这时相关列表记为“上游不可用”、保留旧版，下次同步再更新。

同步前可以先只读预检：按正式同步的同一流程下载、校验和清理每个列表，再与已发布的 Surge 规则比对。它列出新增、删除、待审核的条目（重建列表会附带暂扣原因）和过期提示，不修改仓库，也不需要 mihomo；有列表会被拦截时退出码为 1。

```bash
python3 -B scripts/preview.py
```

过期提示的判断方法：上游索引显示来源的更新时间晚于固定产物头部的 `UPDATED`（北京时间），且条数不同。遇到提示时，到网站上看该列表的规则文件链接：如果仍是同一链接，说明上游自己的统计已更新、但还没发布新文件，无需处理（2026-11-28 的 Google、Speedtest 就是这种情况）；如果网站已换链接，请更新 `artifact_url`。提示只是提醒，从不拦截同步；索引不可用时跳过这项检查。同步时同样会把提示写入报告的 `stale_hint`，并在 Actions 中显示为 warning。

本地手动同步（一般不需要，要求先安装 CI 中固定版本的 mihomo）：

```bash
python3 -B -m unittest discover -s tests -v
python3 -B scripts/sync.py --mihomo /path/to/mihomo --report /tmp/sync-report.json
python3 -B tests/smoke_mihomo.py --mihomo /path/to/mihomo
```

此命令同时生成 Surge 与 Clash。旧的无参数 `python3 scripts/sync.py` 不再允许只覆盖 Surge 文件。每个列表下载失败、校验不符、出现未审核新增或转换失败时保留旧版，其他列表照常处理。出现校验不符、未审核新增或转换失败时退出码为 1；仅因上游拒绝访问或无法连接而下载失败的列表记为 `unavailable` 并打印警告，不影响退出码。请检查报告和 Git 差异后再提交。

## Clash（mihomo）

安全同步器用 mihomo 把上述规则转换到临时目录，成功后一起发布。`custom/` 为本地人工维护规则，仅生成对应 Clash 文件。每个规则拆成：

- `clash/<名称>.mrs`：DOMAIN / DOMAIN-SUFFIX，`behavior: domain`
- `clash/<名称>-IP.mrs`：IP-CIDR / IP-CIDR6，`behavior: ipcidr`
- `clash/<名称>-Extra.list`：DOMAIN-KEYWORD / IP-ASN / PROCESS-NAME，`behavior: classical`

mihomo 不支持的 USER-AGENT、URL-REGEX 会被丢弃；没有内容的部分不生成文件。

在 `sources.json` 中给列表加上 `"clash": false`，该列表就只发布 Surge 产物；同步时不生成 Clash 文件，并删除已有的 Clash 文件。目前 Apple 和 TestFlight 只用于 Apple 设备上的 Surge，不提供 Clash 版本。

在 `sources.json` 中给列表加上 `"exclude_lists": ["<其他列表>"]`，同步时会从该列表中去掉其他列表白名单已批准的规则。这些规则不计入保留比例，也不会因为是新增条目而拦截该列表；排除只依据固定的审核白名单，只能减少规则，不会放入新规则。目前 Apple 排除 TestFlight，TestFlight 以后新批准的规则也会自动从 Apple 中去掉。

```yaml
rule-providers:
  Google:
    type: http
    behavior: domain
    format: mrs
    url: https://raw.githubusercontent.com/Soulleslie/surge-rules/refs/heads/main/clash/Google.mrs
    path: ./rules/Google.mrs
    interval: 86400

rules:
  - RULE-SET,Google,Google
  - RULE-SET,Google-IP,Google,no-resolve
```

转换失败时该列表的 Surge、domain、IP 和 Extra 产物均保留旧版。写入中途出现可捕获的文件系统异常会回滚该组；多文件替换不承诺断电级事务，Git 提交才是对外发布边界。

更新白名单、初始事故清理方法和能力边界见 [safety/README.md](safety/README.md)。
