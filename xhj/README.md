# Shadowrocket 配置

一份无策略组的 Shadowrocket 配置:国内直连,国外和交易所走代理,规则全部引用远程规则集。

## 使用方法

1. Shadowrocket > 配置 > 本地文件 > 新建,粘贴 `shadowrocket.conf`,保存。
2. 点击该配置,设为当前使用(带 ✔)。
3. 首页添加节点或订阅,选一个可用节点,全局路由选"配置"。
4. 首次启动提示"安装 VPN 配置文件"时,点"好"和"允许"。

规则集下载失败时,先把全局路由临时切到"代理"再更新配置,更新完切回"配置"。

## 分流顺序

规则从上到下匹配,命中即停:

1. `Lan`:局域网直连
2. `Crypto`:交易所走代理
3. AI、YouTube、Telegram、GitHub、Google 等国外服务走代理
4. Apple、哔哩哔哩、微信、抖音等国内服务直连
5. `Global` 走代理,`China` 直连
6. `GEOIP,CN` 直连,其余 `FINAL` 走代理

微软和游戏平台默认走代理,国内使用觉得慢可以改成 `DIRECT`。

## 规则库说明

规则来自 [SynlenceRule](https://github.com/SynlenceLab/SynlenceRule),本配置使用其 [Shadowrocket 目录](https://github.com/SynlenceLab/SynlenceRule/tree/main/Rules/Shadowrocket)。

- 按服务分文件,经过合并去重,每日自动重建一次,仅在内容实际变化时才提交。
- 引用格式固定,`main` 分支更新后链接不变:`https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/<服务>/<服务>.list`
- 默认 `.list` 中的 IP/ASN 规则带 `no-resolve`,不触发 DNS 解析;需要本地解析时改用同名 `_Resolve.list`。
- 仓库为约 1,800 个服务生成规则,涵盖 Shadowrocket、Surge、Loon、Clash、Sing-box 等多个平台。
- 完整服务列表见仓库 `Rules/` 目录下的索引。
- 许可证为 GPL-3.0,数据来源及各自许可证见其 README。
- 上游 blackmatrix7/ios_rule_script 已于 2026-11-28 归档,SynlenceRule 在其 fork 基础上持续维护。

## 注意事项

- 配置中的 URL 必须是纯文本,不能带 Markdown 链接格式。
- 本配置不含节点、HTTPS 解密(MITM)和 URL 重写。
- `Crypto.list` 是否存在及收录范围,以仓库当前内容为准,导入后在连接日志中确认交易所域名走了 `PROXY`。
