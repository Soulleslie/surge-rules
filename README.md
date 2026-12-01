# surge-rules

每天北京时间 0:00 在 GitHub Actions 中自动同步 31 个 Surge 规则列表，并同时生成 Clash（mihomo）产物：

- 除 China 外的 30 个列表从原始来源重建：即 [MagicRule](https://magicrule.pages.dev/) 当初汇总的 v2fly、Sukka、Loyalsoldier、blackmatrix7、ACL4SSR 等来源，见下文“原始来源重建”。
- China 来自 Rabbit-Spec，见下文。
- 所有来源都从 GitHub 下载，不再依赖 MagicRule。

GitHub Actions 调度可能延迟，整点最拥挤，常延后几分钟到几十分钟。也可以在 Actions → Sync rules → Run workflow 手动运行。

> 2026-11-28 起，MagicRule 拒绝 GitHub Actions 的下载请求，并要求人机验证。因此 2026-12-01 起改为从原始来源重建，MagicRule 的下载和校验代码已经移除。

PR 会自动运行离线单元测试（`.github/workflows/test.yml`），不下载任何来源，也不提交文件。Dependabot（`.github/dependabot.yml`）每周检查工作流用到的 GitHub Actions 是否有新版本，有则开 PR，需要你确认后合并。

## 安全设计

上游曾把广告规则追加到 Apple、Lan、Telegram、GlobalMedia、Speedtest，所以每个列表都有 `safety/approved/` 中独立、固定的逐条白名单。五个受影响列表已对照各自原始来源重审，记录在 `safety/review.json`。

- `safety/` 中的白名单、隔离文件、来源清单和审核记录都在 `safety/policy.json` 中固定了 SHA-256。同步任务只提交 `rules/` 和 `clash/`，不能修改或扩大白名单。
- 规则类型和 `no-resolve` 参数也是审核身份的一部分，审核结果只对指定的列表有效。
- 已知不该发布的条目由 `safety/excluded.list` 或该列表的 `safety/quarantine/` 文件隔离。
- 每个列表必须保留至少 90% 的已发布规则，防止来源残缺时被大量删除。
- 下载遇到临时故障（GitHub 限流 429、服务器 5xx、超时、连接中断）时，会等 5 秒、20 秒各重试一次；服务器要求等待时按它的要求等，最多 60 秒。同一次运行里已经失败的文件不会再重复请求。
- 重试后仍下载失败时，该列表保留旧版，记为“上游不可用”警告，并写入运行页面摘要，不让整个任务标红。
- 以下两种情况不算“上游不可用”，会标红提醒处理：
  - 来源文件返回 404/410：通常是来源仓库删除或移动了文件，需要修改 `safety/providers.json`；
  - TLS 证书校验失败：可能是连接被篡改。
- 任何列表被拦截（出现待审规则、检查不通过、Clash 转换失败）时，该列表的 Surge 和 Clash 产物都保留旧版，其他列表照常更新，整个任务标红。

每次运行都会把完整报告上传为 Actions 的 `sync-review-*` artifact，保存 14 天。报告包括隔离的 `quarantined_rules`、待审核的 `unknown_rules` 及原因 `held_reasons`、自动批准的 `auto_approved_rules`、Global 跳过的 `skipped_new_rules` 和失败原因。被拦下的列表及其待审规则（含原因，每个列表最多 100 条）还会直接列在运行页面的“规则同步结果”摘要中。

## 规则列表

列表在 `sources.json` 中配置，发布为 `rules/<名称>.list`；注释里的类型计数每次重新生成。

- [GlobalAI.list](https://raw.githubusercontent.com/Soulleslie/surge-rules/refs/heads/main/rules/GlobalAI.list) 用于 GlobalAI 分流，Clash 使用同名的域名、IP 和经典规则文件。Gemini 跳转的 `URL-REGEX` 仅在 Surge 产物中保留。
- `rules/China.list`：China 规则。自 2026-12-01 起，按用户的决定改用 [Rabbit-Spec/Surge 的 China.list](https://raw.githubusercontent.com/Rabbit-Spec/Surge/Master/Rules/China.list)，即 Loyalsoldier `direct.txt` 加上其维护者手动补充的规则，约 11 万条域名规则。**这个列表不逐条审核**（`safety/policy.json` 中 China 的 `trusted_upstream`），改为结构检查：
  - 只接受 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD，出现其他类型即拦截；
  - 条数须在 8 万到 20 万之间，单次减少不得超过 10%，并且必须包含 `qq.com`、`jd.com`、`baidu.com`；
  - `safety/never-direct.list` 中的主机（OpenAI、Google、Telegram、GitHub 等）一旦会被这份直连列表匹配，即拦截；
  - 全局排除和 China 隔离条目照常移除，但已为 China 单独批准的规则保留。

  旧的 IP 和 USER-AGENT 规则已移除，国内 IP 由配置中随后的 `GEOIP,CN,DIRECT` 处理，Clash 也不再提供 `China-IP.mrs`。部分国内 CDN 规则（如 Apple、Google、Microsoft 的国内节点）会与服务分组重叠，请把 China 放在各服务规则集之后。旧白名单 `safety/approved/China.list` 保留，删除 `trusted_upstream` 即可回到逐条审核。用法：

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

- 来源清单是 `safety/providers.json`，由 `safety/policy.json` 固定校验和。
  - 共列出 30 个列表的 118 个来源文件（Sukka、Loyalsoldier、blackmatrix7、ACL4SSR 等），其中 24 个列表另外使用 v2fly 的对应类别。
  - 来源取自 MagicRule 索引 2026-11-27 的 `providers` 字段。Sukka 的来源改用内容相同的 GitHub 镜像 SukkaLab/ruleset.skk.moe；Telegram 官方 CIDR 地址已被其他来源完整包含，不再使用；TestFlight 使用 blackmatrix7。
- 只从 `raw.githubusercontent.com` 下载，不允许重定向，单个文件不超过 16 MiB。
- 在 `sources.json` 中，除 China 外的每个列表都必须配置 `"rebuild": true`，并且只能使用下文列出的配置项。
- 切换分四步完成，每一步都单独开 PR，由用户确认后合并：
  - 先切换无需审核、也不删除规则的 15 个列表（Bybit、Cloudflare、Cryptocurrency、Discord、Epic、Facebook、Nintendo、PayPal、Reddit、Sony、Spotify、Twitch、Twitter、YouTube、YouTubeMusic）；
  - 再由用户一次性审核其余 14 个列表中暂扣的 145 条，批准 131 条、隔离 14 条（`safety/reviews/2026-12-01-rebuild-held-review.json`），然后切换这 14 个列表。来源中已没有、且没有其他规则覆盖的 12 条规则，按用户决定删除；
  - 然后切换 Global，见下文；
  - 最后移除 MagicRule 的下载代码和说明。

重建时，每条规则按以下方式处理：

- **照常发布：** 已在白名单中，或该列表已经发布过的规则。
- **自动发布：** 原始来源新增的 DOMAIN、多级 DOMAIN-SUFFIX（如 `example.com`，不含 `com` 这类单级后缀），同时满足下列条件时自动发布，报告中记为 `auto_approved_rules`。这是用户授权的自动批准，不写入白名单。
  - 不在 Sukka 的拒绝（广告）列表中；
  - 没有被其他已发布列表覆盖；
  - 如果是后缀，不会把其他列表已有的域名一并吸走（例如另一个列表有 `DOMAIN,mail.example.com` 时，新增的 `DOMAIN-SUFFIX,example.com` 不会自动发布）；
  - 判断其他列表时不算 Global。
- **暂停等审核：** 其他新增规则，包括 DOMAIN-KEYWORD、单级后缀、IP、IP-ASN、PROCESS-NAME、USER-AGENT 等，以及不满足上述条件的域名。出现任何一条，该列表就暂停更新、保留旧版；报告、运行页面摘要和预检都会列出每条规则及原因（`held_reasons`）。
- **删除：** 来源中已经没有的规则会被删除，但在历次审核记录（`safety/reviews/*.json`）中为该列表明确批准过的规则保留。已知排除项照常隔离。
- **保留比例：** 删除后仍须至少保留已发布规则的 90%，否则视为来源不完整，保留旧版。
- **配置排除（不计入保留比例）：** Google 去掉 YouTube、YouTubeMusic 的重建规则；Apple 去掉 TestFlight 的重建规则（`exclude_lists` 同样生效）；GlobalAI 去掉 China 列表已覆盖的国内 AI 域名。

Global 是兜底前的大列表（用户的兜底规则 FINAL 走代理），规则略有不同：

- **来源：** MagicRule 索引记录的 8 个来源，加上 ACL4SSR 的 `ProxyGFWlist.list`。索引里漏记了这个来源，现有 Global 中 2,092 条规则只能在它里面找到。
- **跳过而不拦截：** Global 的来源每天变化大。新出现的规则如果已被其他列表（含 China）覆盖、会吸走其他列表的域名，或命中广告拒绝列表，就直接跳过、不发布，不会拦下 Global；报告中记为 `skipped_new_rules`。这两个开关（`skip_new_covered`、`skip_new_rejected`）只用于 Global。其他类型的新增照常暂停等审核。
- **切换时的结果（2026-12-01）：**
  - 自动新增 8,210 条，其中 3,231 条是新的匹配；跳过 2,470 条。
  - 暂扣的 98 条由用户审核：批准 79 条单级后缀（如 `hk`、`jp`、`google`），隔离 16 条 IP 段和 3 个关键词（`safety/reviews/2026-12-01-global-rebuild-review.json`）。
  - 来源中已没有、也不被其他列表覆盖的 28 条被删除，它们会由走代理的兜底规则处理。

重建产物的文件头不含运行时间，规则不变时不会产生提交。切换前已在仓库副本上对各列表强制重建：结果与事先的模拟逐条一致，连续运行两次结果不变；切换后的产物也与“模拟结果加上审核批准的规则”逐条一致。

一次同步要从 `raw.githubusercontent.com` 下载约 230 个文件（包括 v2fly 类别递归引用的约 110 个文件）。同一环境短时间内多次运行可能被 GitHub 限流（HTTP 429）；重试后仍失败的列表记为“上游不可用”、保留旧版，下次同步再更新。

## 审核新增规则

出现待审规则时，当天的同步任务会标红，GitHub 会发出任务失败通知；运行页面的“规则同步结果”摘要会列出每条待审规则及原因。审核流程见 [safety/README.md](safety/README.md)。

也可以先只读预检：按正式同步的同一流程下载、重建和检查每个列表，再与已发布的 Surge 规则比对。它列出新增、删除和待审核的条目（附暂扣原因），不修改仓库，也不需要 mihomo；有列表会被拦截或无法下载时退出码为 1。

```bash
python3 -B scripts/preview.py
```

本地手动同步（一般不需要，要求先安装 CI 中固定版本的 mihomo）：

```bash
python3 -B -m unittest discover -s tests -v
python3 -B scripts/sync.py --mihomo /path/to/mihomo --report /tmp/sync-report.json
python3 -B tests/smoke_mihomo.py --mihomo /path/to/mihomo
```

此命令同时生成 Surge 与 Clash。每个列表下载失败、出现待审规则、检查不通过或转换失败时保留旧版，其他列表照常处理。除“上游不可用”外，任何失败都会让退出码为 1；仅因来源拒绝访问或无法连接而下载失败的列表记为 `unavailable` 并打印警告，不影响退出码。请检查报告和 Git 差异后再提交。

## Clash（mihomo）

同步器用 mihomo 把上述规则转换到临时目录，成功后一起发布。`custom/` 为本地人工维护规则，仅生成对应 Clash 文件。每个规则拆成：

- `clash/<名称>.mrs`：DOMAIN / DOMAIN-SUFFIX，`behavior: domain`
- `clash/<名称>-IP.mrs`：IP-CIDR / IP-CIDR6，`behavior: ipcidr`
- `clash/<名称>-Extra.list`：DOMAIN-KEYWORD / IP-ASN / PROCESS-NAME，`behavior: classical`（不带 `no-resolve`，由 Clash 配置中的 RULE-SET 统一指定）

mihomo 不支持的 USER-AGENT、URL-REGEX 会被丢弃；没有内容的部分不生成文件。

在 `sources.json` 中给列表加上 `"clash": false`，该列表就只发布 Surge 产物；同步时不生成 Clash 文件，并删除已有的 Clash 文件。目前 Apple 和 TestFlight 只用于 Apple 设备上的 Surge，不提供 Clash 版本。

在 `sources.json` 中给列表加上 `"exclude_lists": ["<其他列表>"]`，同步时会从该列表中去掉其他列表白名单已批准的规则。这些规则不计入保留比例，也不会因为是新增条目而拦截该列表；排除只依据固定的审核白名单，只能减少规则，不会放入新规则。目前 Apple 排除 TestFlight。

`sources.json` 中每个列表可用的配置项：`name`、`output`、`rebuild`、`clash`、`exclude_lists`、`drop_bare_suffix` / `keep_bare`（去掉单级后缀，`keep_bare` 中的除外，目前只用于 Google）、`min_rules`、`must_contain`。出现其他配置项时同步直接失败。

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

更新白名单的方法、初始事故的清理过程和能力边界见 [safety/README.md](safety/README.md)。
