# 审核策略与恢复

`policy.json` 固定每个白名单的 SHA-256、条数和最低保留比例；`approved/*.list` 是逐条批准数据，`excluded.list` 是此次对照中未获批准的已知条目。该文件名不表示其中每个条目在所有用途下都恶意。同一条规则可以在一个列表被批准，在另一个列表被隔离；批准仅对指定列表生效。

只适用于单个分类的隔离项放在 `quarantine/<名称>.list`，并通过 `lists.<名称>.excluded` 固定 SHA-256 和条数。

所有网络下载的新增项都不能自动成为批准数据。CI 只提交 `rules/` 与 `clash/`；`safety/` 必须通过独立代码审核更新。即使某次上游彻底修复，也不能自动从当前产物反推和扩大白名单。

## 原始来源重建

`providers.json` 列出除 China 外每个列表的原始来源（只允许 `raw.githubusercontent.com`）、Sukka 拒绝列表、可忽略重叠的列表（Global）和各列表的配置排除；它在 `policy.json` 的 `providers` 中固定 SHA-256 和列表数。在 `sources.json` 中设置 `"rebuild": true` 的列表改由 `Policy.clean_rebuilt` 判定（目前除 China 外的 30 个列表都已启用）：

- 白名单中的规则和该列表已发布的规则照常发布；
- 新增的 DOMAIN、多级 DOMAIN-SUFFIX 在不命中拒绝列表、且不被其他已发布列表（Global 除外）覆盖时自动发布——这是用户 2026-12-01 授权的例外，自动发布的规则不写入白名单；
- 其他新增条目暂停该列表，等待按下文流程人工审核；
- 只有 Global 设置了 `skip_new_covered`、`skip_new_rejected`：它的新增规则若已被其他列表覆盖或命中拒绝列表，直接跳过、不发布，也不暂停列表；
- 已知排除项隔离；来源中已没有的规则删除，但 `reviews/*.json` 中为该列表批准过的规则保留；保留比例下限照常适用。

修改 `providers.json` 后须重新计算 `policy.json` 中的 SHA-256；增加来源或放宽自动批准范围须经用户同意。

## 本次来源审核

- 原工作区基于 `policy.json` 的 `baseline_commit`。
- 其余 23 个列表以此前已检查过的仓库版本作为固定基线，未宣称对它们每个历史条目的业务用途做了独立完整认证。
- Apple、Lan、Telegram、GlobalMedia、Speedtest 不信任旧基线：仅保留在实际分类源文件中有凭据的规则。来源包括配置中已经存在的 ACL4SSR、GeQ1an、Loyalsoldier、dler-io、sve1r、LM-Firefly、Telegram 官方地址，以及 Sukka 的具体分类文件、v2fly 的具体类别及其递归 include。
- 对已经存在的域名，可用原始来源中的精确相同规则，或覆盖该域名的 `DOMAIN-SUFFIX` 证明；这只用于本次离线审核，不是以后自动放行任何子域名的规则。
- 新增条目必须有原始来源中的精确类型和值证据；本次仅批准了 Speedtest 的 22 条新测速服务器。
- 原始来源中不支持的表达式（例如 host-wildcard、属性过滤 include、regexp）不作为放行凭据，记录在 `review.json`。无法核实不等同于确认恶意，但不会冒险发布。
- 原始数据本身也可能出错。固定白名单能保证今后的自动任务不放入未审核新条目，不能证明全部已有业务分类绝对正确。

`review.json` 保存实际取证 URL、下载内容 SHA-256、解析条数、未采用的语法、旧版剔除项和明确批准的新增项。审核日期在 `policy.json`。

后续逐次审核记录保存在 `reviews/*.json`，包括逐条批准／隔离结论和依据；索引及摘要保存在 `policy.json` 的 `reviews` 中。每次同步的 Actions 报告还会逐列表列出完整的 `quarantined_rules` 和待审 `unknown_rules`，便于查看没有同步的具体域名和 IP。

## 初始恢复与日常同步

事故清理时，五个列表直接从经过来源对照且有本地校验和的批准快照重建，再使用真实 mihomo 生成 Clash。命令是明确的本地恢复操作，不会在日常 CI 自动执行：

```bash
python3 -B scripts/sync.py --mihomo /path/to/mihomo --report /tmp/recovery.json \
  --recover-reviewed Apple Lan Telegram GlobalMedia Speedtest
```

正常同步优先验证 manifest 的 `bytes_sha256`。已实测 Google、Steam、China、Global、Speedtest 的完整文件差异仅为 `UPDATED` 注释相差 1–2 秒：只替换该注释的时间就精确匹配声明的完整文件指纹，其余所有字节同时匹配声明的正文指纹。

仅当非二进制 `rules` 明确声明 `dedupe.mode=standard_header_normalized` 且 `normalized_header_lines` 为整数 4 或 5 时，才允许在完整文件指纹不符后校验 `semantic_sha256`。两种格式的前四行依次是 NAME、AUTHOR、REPO、UPDATED，NAME 必须与目标列表完全相同。GlobalAI 使用的五行格式还要求在首段连续注释中有且只有一行有效的 DESC 注释。计算正文指纹时移除声明的这四行或五行，保留所有其他原始字节，包括计数注释、其他注释、空行、顺序和末尾换行。

不支持的模式、异常头部、缺失指纹和正文指纹不符均保留旧产物并报错；不改写任何期望校验和，也不使用本地恢复模式掩盖失败。报告中的 `integrity_verification` 记录使用的是整文件指纹还是正文指纹。后续逐条白名单、隔离和转换检查不变。只允许索引当前实际使用的两个固定 HTTPS 发布域名：`magicrule.pages.dev`、`rule-26r.pages.dev`，不会自动接纳其他域名或外站重定向。

## 以后审核新规则

1. 从 Actions 的 `sync-review-*` 报告（或 `scripts/preview.py`）取得被拦截的新增条目；重建列表还附有暂扣原因 `held_reasons`。
2. 对照对应列表的独立原始来源、规则含义和此次串表特征；不能仅凭名字像服务域名就放行。
3. 只在目标 `approved/<名称>.list` 中加入人工批准的精确条目，并重新计算相应 SHA-256 与 count；保存本次审核证据。不要用全量上游覆盖白名单。
4. 运行全部测试、安全同步和真实 mihomo 转换，检查差异，再提交审核数据与产物。CI 不代替这个审批过程。

如遇误删正常条目，可从 Git 历史回溯，但不能将未经核实的旧版本再次当作全量可信基线。
