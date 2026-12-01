# 审核策略

`policy.json` 固定每个白名单的 SHA-256、条数和最低保留比例；`approved/*.list` 是逐条批准数据，`excluded.list` 是此前对照中未获批准的已知条目。该文件名不表示其中每个条目在所有用途下都恶意。同一条规则可以在一个列表被批准，在另一个列表被隔离；批准仅对指定列表生效。

只适用于单个分类的隔离项放在 `quarantine/<名称>.list`，并通过 `lists.<名称>.excluded` 固定 SHA-256 和条数。

同步任务不能修改 `safety/`：CI 只提交 `rules/` 与 `clash/`，`safety/` 只能通过 PR 由人工审核后更新。自动发布的规则（见下文）也不会写入白名单。

## 原始来源重建

`providers.json` 在 `policy.json` 的 `providers` 中固定了 SHA-256 和列表数，内容包括：
- 除 China 外每个列表的原始来源，只允许 `raw.githubusercontent.com`；
- Sukka 拒绝列表；
- 可忽略重叠的列表（Global）；
- 各列表的配置排除。

除 China 外的 30 个列表都在 `sources.json` 中设置 `"rebuild": true`，由 `Policy.clean_rebuilt` 判定：

- 白名单中的规则和该列表已发布的规则照常发布。
- 新增的 DOMAIN、多级 DOMAIN-SUFFIX 满足以下条件时自动发布。这是用户 2026-12-01 授权的例外，自动发布的规则不写入白名单。
  - 不命中拒绝列表；
  - 不被其他已发布列表（Global 除外）覆盖；
  - 后缀不会吸走其他列表已有的域名。
- 其他新增条目会暂停该列表，等待按下文流程人工审核。
- 只有 Global 设置了 `skip_new_covered`、`skip_new_rejected`：它的新增规则若与其他列表重叠或命中拒绝列表，直接跳过、不发布，也不暂停列表。
- 已知排除项隔离。来源中已没有的规则删除，但 `reviews/*.json` 中为该列表批准过的规则保留。保留比例下限照常适用。

China 使用 `trusted_upstream`（`reviews/2026-12-01-china-trusted-upstream.json`），只做结构检查，详见 README。

修改 `providers.json` 后须重新计算 `policy.json` 中的 SHA-256；增加来源、放宽自动批准范围或给其他列表开启跳过开关，都须经用户同意。

## 历史：2026-11 的事故审核

MagicRule 曾把广告规则追加到 Apple、Lan、Telegram、GlobalMedia、Speedtest。当时的处理：

- 原工作区基于 `policy.json` 的 `baseline_commit`。
- 其余 23 个列表以此前已检查过的仓库版本作为固定基线，未宣称对它们每个历史条目的业务用途做了独立完整认证。
- Apple、Lan、Telegram、GlobalMedia、Speedtest 不信任旧基线：仅保留在实际分类源文件中有凭据的规则。来源包括 ACL4SSR、GeQ1an、Loyalsoldier、dler-io、sve1r、LM-Firefly、Telegram 官方地址，以及 Sukka 的具体分类文件、v2fly 的具体类别及其递归 include。
- 对已经存在的域名，可用原始来源中的精确相同规则，或覆盖该域名的 `DOMAIN-SUFFIX` 证明；这只用于那次离线审核。
- 新增条目必须有原始来源中的精确类型和值证据；那次仅批准了 Speedtest 的 22 条新测速服务器。
- 原始来源中不支持的表达式（例如 host-wildcard、属性过滤 include、regexp）不作为放行凭据，记录在 `review.json`。无法核实不等同于确认恶意，但不会冒险发布。
- 五个列表当时从这份经过来源对照的批准快照恢复。恢复命令和 MagicRule 的 manifest、指纹校验代码已在 2026-12-01 改为原始来源重建后移除。

`review.json` 保存那次实际取证的 URL、下载内容 SHA-256、解析条数、未采用的语法、旧版剔除项和明确批准的新增项。审核日期在 `policy.json`。

原始数据本身也可能出错。固定白名单和上述检查能保证自动任务只发布规则允许的内容，不能证明全部已有业务分类绝对正确。

## 以后审核新规则

后续逐次审核记录保存在 `reviews/*.json`，包括逐条批准／隔离结论和依据；索引及摘要保存在 `policy.json` 的 `reviews` 中。

1. 从 Actions 运行页面的“规则同步结果”摘要、`sync-review-*` 报告或 `scripts/preview.py` 取得被拦截的新增条目及暂扣原因 `held_reasons`。
2. 对照对应列表的原始来源、规则含义和是否会与其他列表重叠；不能仅凭名字像服务域名就放行。
3. 批准的条目加入目标 `approved/<名称>.list`，拒绝的条目加入 `quarantine/<名称>.list`，并重新计算相应 SHA-256 与 count。不要用全量来源覆盖白名单。
4. 在 `reviews/` 中保存本次审核证据，并登记到 `policy.json` 的 `reviews`。
5. 运行全部测试、同步和真实 mihomo 转换，检查差异，再一起提交审核数据与产物。CI 不代替这个审批过程。

如遇误删正常条目，可从 Git 历史回溯，但不能将未经核实的旧版本再次当作全量可信基线。
