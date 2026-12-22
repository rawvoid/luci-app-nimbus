# Dataplane & sing-box Specification

本文档是 `nft_builder.uc`、`fw4_diag.uc`、`nft_manager.uc`、`route_manager.uc`、`config_composer.uc`、`config_builder.uc`、`network.uc`、`dns_manager.uc`、`access_config.uc`、`access_manager.uc`、`list_updater.uc`、`profile_updater.uc`、`core_manager.uc` 与 `supervisor.uc` 的底层实现契约。所有防火墙规则、策略路由、配置合成、监督轮转与版本兼容逻辑必须严格按本规范实现。

---

## 1. 全局常量与标记分配

### 1.1 防火墙与路由常量

| 常量名 | 来源 / 固定值 | 用途 |
| :--- | :--- | :--- |
| `TABLE_NAME` | `inet nimbus` | 独立 `nftables` 表名（固定） |
| `NIMBUS_GROUP` | `nimbus`（动态解析 `/etc/group` 数值 GID `> 0`） | 本机代理第二道进程身份防环路（`procd_set_param group nimbus` 保持 `UID=0`，`output` 链匹配 `meta skgid <gid> return`） |
| `OUTBOUND_MARK` | UCI `proxy.outbound_mark`（默认 `0xff`） | 防环路标记，对应 `sing-box` 的 `route.default_mark` |
| `PROXY_MARK` | UCI `proxy.proxy_mark`（默认 `0x1`） | UDP TPROXY 策略路由 `fwmark` |
| `CT_BYPASS_BIT` | `0x10`（掩码 `0x30`） | Conntrack 首包直连裁决缓存值（写入前先清掩码 `ct mark & 0xffffffcf | 0x10`，不覆盖其他工具的高低位标记） |
| `CT_PROXY_BIT` | `0x20`（掩码 `0x30`） | Conntrack 首包送入代理裁决缓存值（写入前先清掩码 `ct mark & 0xffffffcf | 0x20`） |
| `CT_BLOCK_BITS` | `0x30`（掩码 `0x30`） | Conntrack 首包阻断裁决缓存值（`0x10 | 0x20`，零额外比特开销；在 `forward_acl` 触发即时 `reject`） |
| `DOM_SET_TIMEOUT` | `2h` | `dnsmasq` `nftset` 驱动的动态域名哈希集合元素过期时间（内核自动回收过期 CDN IP） |
| `ROUTE_TABLE` | UCI `proxy.route_table`（默认 `100`） | IPv4/IPv6 策略路由表 ID |
| `RULE_PRIO_PROXY` | `1000` | `ip -4/-6 rule` 优先级 |

### 1.2 自动补齐入站保留 Tag

当用户配置文件缺少所需入站时，使用以下固定 `tag`：

| 场景 | 自动注入 Tag |
| :--- | :--- |
| 自动补齐 TCP `redirect` 入站 | `nimbus-redirect-in` |
| 自动补齐 UDP `tproxy` 入站 | `nimbus-tproxy-in` |
| 自动补齐本地 DNS `direct` 入站 | `nimbus-dns-in` |

### 1.3 内置系统保留地址段

以下 CIDR 固定写入 `reserved_v4` / `reserved_v6` Set（注意：**不包含** `198.18.0.0/15`；IPv6 的 Fake-IP 网段如 `fc00::/18` 虽处于 `fc00::/7` 内部，但因 Fake-IP Set 优先级高于 `reserved_v6`，不会被误绕行）：

- **`reserved_v4`**：
  `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`
- **`reserved_v6`**：
  `::/128`, `::1/128`, `::ffff:0:0/96`, `64:ff9b::/96`, `100::/64`, `2001::/32`, `2001:db8::/32`, `fc00::/7`, `fe80::/10`, `ff00::/8`

---

## 2. `table inet nimbus` 防火墙与访问控制规范 (`nft_manager.uc` / `nft_builder.uc` / `fw4_diag.uc`)

### 2.1 生成铁律（防 `nft -f` 语法错误与内核边界故障）

1. **空集合禁写 `elements`**：`nftables` 不允许 `elements = { }` 语法。当某 Set 为空时，必须省略 `elements = { ... }` 行，仅声明集合定义。
2. **原子替换主表、未变更快速跳过与动态状态（域名 IP + 具名计数器）无损保留**：
   - 每次全量加载 `/var/run/nimbus/rules.nft` 时，文件顶部固定使用 `table inet nimbus` + `delete table inet nimbus` 两行幂等原子重建事务。`/var/run/nimbus/rules.nft` 始终持久化不含运行态动态元素与计数值的规范化结构脚本（供等价性比对与 `hotplug` `replay_rules_file` 自愈使用），且执行稿与结构提交稿均在执行 `nft -f` 之前预先落盘至同目录临时文件，`nft -f` 成功后仅执行零块分配的同目录原子 `rename()` 提交，避免内核表已切换但落盘失败导致状态撕裂；停机/放行删表（`delete_table`）直接以参数数组执行 `nft 'add table inet nimbus; delete table inet nimbus'`（失败回退 `nft 'flush table inet nimbus'`），并在 `/tmp` 写满时绕过临时输出文件直接 `system()` 执行；静态护栏加载（`apply_static_guard`）在暂存落盘失败时同样自动回退参数数组直刷内核，确保 `tmpfs` 满时仍守住干净卸载与 Fail-Closed 底线。
   - **未变更快速跳过（No-Op Skip）**：`apply_rules` 先生成规范化结构脚本并与上一次提交的 `rules.nft` 比对；若完全一致且内核中 `table inet nimbus` 已存在（同时未指定 `force_apply`、`reset_counters`、`exclude_dom_sets` 或显式快照覆盖），直接跳过 `nft -f` 重建。
   - **防客户端 DNS 缓存期漏匹配（Terse 预筛选快照）**：在执行删表重建前，`snapshot_dynamic_dom_sets` 先通过轻量级 `nft -j -t list sets table inet nimbus`（`terse` 模式，零元素导出，绝不导出大型静态区间集合）预筛选当前表中实际存在的 `dom_<rule_id>_v4/v6` 集合名，再仅对目标 `dom_*` 集合逐个执行 `nft -j list set inet nimbus <name>` 导出尚未过期的元素及剩余 `expires` 秒数，并在新表声明中以 `<ip> timeout 2h expires <N>s` 原地回填。
   - **具名计数器跨重载保留**：重建已有表前（除非新启动或重启服务传入 `reset_counters: true`），`nft_manager.uc` 先快照非零表级具名计数器（`tcp_proxied`、`udp_proxied`、`acl_blocked`），并在新表加载脚本中以 `counter <name> { packets <P> bytes <B> }` 原地恢复（`tcp_proxied` 仅保留连接数 `bytes 0`），避免规则热重载清零累计计数统计。
3. **前置 `prerouting_acl` 首包裁决链 + 后置 `prerouting_tproxy` + 2-bit 状态机 + 按协议族分链架构（避开 `nf_nat_inet_fn()` `-100` 合流陷阱）**：
   - **按协议族拆分子链**：`acl_traffic_eval`、`output_tcp` 与 `output_udp` 均按地址族拆分为 `*_v4` / `*_v6` 子链，入口用 2 条内联 `meta nfproto ipv4/ipv6 goto ...` 分发（2–4 项小分支严禁使用 `vmap`，因为 Linux 6.12 内联 `nft_cmp_fast_eval` 严格快于构造匿名哈希 Set `__map%d` 的 `vmap` 查找），将首包异族错配开销降至零。
   - **省略无业务需求的空 Hook 链**：无对应业务路径时不注册对应基础 Hook 链（如 `short_circuit_bypass` 时省略 `prerouting_acl`/`prerouting_dns`/`prerouting_tcp`/`forward_acl`，即使 `has_output_udp` 为真也仅保留 `prerouting_tproxy` 承载 `lo` 回流；`!need_traffic_eval` 时省略 `prerouting_dns`；无 LAN 代理路径时省略 `prerouting_tcp`；仅 `has_lan_proxy || has_output_udp` 时生成 `prerouting_tproxy`，且仅 `has_output_udp` 时另行生成 3 行共享子链 `acl_proxy_udp`，无本机 UDP 代理时直接内联至 `prerouting_tproxy` 链尾），但始终保留 `lan_ifaces`/`lan_v4`/`lan_v6`（主路由含 `wan_v4`/`wan_v6`）、活跃非 `block` 域名规则的 `dom_<id>_v4/v6` 及 3 个主表具名计数器，保障 `hotplug` `reload_iface_sets()`、`dnsmasq` `nftset=`、`table_exists()` 与 `get_counters()` 始终正常。
   - **`prerouting_acl`（`type filter hook prerouting priority dstnat - 10`，`-110`）** 为局域网流量的**唯一访问控制求值链**（仅 `!short_circuit_bypass` 时生成），严格早于 `nf_nat_register_fn()` 注册 `-100` `nf_nat_inet_fn()` 调度器与 `fw4::dstnat`（`-100`）；在无活跃设备规则且 `lan_device_mode == 'default_proxy'` 时，将 4 态缓存 `ct mark` 放行规则直接前置到 `ct direction reply return` 之后、`meta mark $OUTBOUND_MARK return` 与 `ct state invalid,untracked return` 之前，使全部已标流（`0x10`/`0x20`/`0x30`）在链首提前返回（`ct == NULL` 经 `NFT_BREAK` 落入紧随其后的 `ct state invalid,untracked return`，避免无有效 conntrack 时跌入全表线性扫描 `acl_traffic_eval`）；链尾统一完成设备规则（若有）、Fake-IP 保护、保留段/LAN/WAN 绕行、用户有序 `access_rule` 与 `access.default_policy` 求值，并将裁决**内联**写入 `ct mark` 掩码 `0x30`（`0x10`=直连、`0x20`=代理、`0x30`=阻断，不触发 UDP TPROXY）。
   - `prerouting_dns`（可选，仅 `hijack_lan_dns == '1' && need_traffic_eval` 时生成）位于 `dstnat + 1`（`-99`，在 `-100` `nf_nat_inet_fn()` 内位于 `fw4::dstnat` 之后、`prerouting_tcp` 之前）；链首先以 `meta l4proto != { tcp, udp } return` -> `th dport != 53 return` -> `iifname != @lan_ifaces return` 快速过滤 95%+ 非 DNS 新连接；因属 `type nat` 链，前置 NAT 链建立绑定后内核 `nf_nat_inet_fn()` 直接跳过本链，故省略不可达的 `ct status dnat return`；一旦匹配外部 `:53` 并重定向至路由器 `:53`，即建立 NAT 绑定并自动短路后续 `prerouting_tcp` 与 `prerouting_tproxy`。
   - **`prerouting_tcp`（`type nat hook prerouting priority dstnat + 3`，`-97`）** 仅在 `has_lan_proxy` 时生成，在 `-100` `nf_nat_inet_fn()` 内紧随 `fw4::dstnat`（`-100`）与 `prerouting_dns`（`-99`）执行，先以 `ct mark & 0x30 != 0x20 return` 早退非代理新建 TCP 流，再校验 `iifname != @lan_ifaces return`（`type nat` 链由内核 `nf_nat_inet_fn()` 跳过已 DNAT 流，省略不可达的 `ct status dnat return`），最后以单条双栈规则 `meta l4proto tcp counter name "tcp_proxied" redirect to :$REDIRECT_PORT` 完成重定向。
   - **`prerouting_tproxy`（`type filter hook prerouting priority dstnat + 4`，`-96`）** 仅在 `has_lan_proxy || has_output_udp` 时生成（运行于 `-100` NAT 合流及 `fw4::dstnat`/`prerouting_dns` 之后，因此首包 `ct status dnat` 已可靠置位）：链首第一条即执行 `meta l4proto != udp return` 单指令跳过全部 TCP/ICMP，随后按需承载 `lo` 本机 UDP 回流（`meta mark $PROXY_MARK iifname "lo" goto acl_proxy_udp`），再对 `has_lan_proxy` 流量依次校验 `ct mark & 0x30 != 0x20 return`（让非代理 WAN/LAN UDP 免做 `@lan_ifaces` 查找）、`ct state invalid,untracked return`（防 `ct == NULL` / `invalid` 经 `NFT_BREAK` 穿透）、`iifname != @lan_ifaces`、`ct status dnat`、`ct direction reply`、`meta mark $OUTBOUND_MARK`、`fib`、`@lan_v4`/`@lan_v6`（保留 `fib`/`@lan_*` 保护以防 PPPoE 重连期间持久 UDP 流黑洞），最后在 `has_output_udp` 时以 `goto acl_proxy_udp` 复用 3 行共享子链，在 `!has_output_udp` 时直接内联 3 行 IPv4/IPv6 `tproxy` + `drop` 序列（不生成额外子链）。
   - **`forward_acl`（`type filter hook forward priority filter - 1`）** 利用 `0x00`/`0x10` 与 `0x20`/`0x30` 的 2-bit 位特性实现 1 条内联位测试早退（普通直连 `0x10` 与未标 `0x00` 转发包单条指令退出），并在 `ct mark` 早退之后立即执行 `ct state invalid,untracked return` 防止 `raw notrack`/`ct == NULL` 与 `invalid` 包跌穿 `NFT_BREAK` 误触发拒绝：
     - 同时存在代理与阻断路径时：链首执行 `ct mark & 0x20 == 0 return` + `ct state invalid,untracked return` + `ct mark & 0x10 != 0 goto forward_acl_block`，再在 `0x20` 防泄漏段首行执行 `ct status dnat return`，后接无冗余前缀的 `0x20` 防泄漏规则；
     - 仅有代理路径时：链首执行 `ct mark & 0x30 != 0x20 return` + `ct state invalid,untracked return` + `ct status dnat return`，后接 `0x20` 防泄漏规则；
     - 仅有阻断路径时：链首执行 `ct mark & 0x30 != 0x30 return` + `ct state invalid,untracked return`，后接 `acl_blocked` 两条 `reject`；
     - 两者均无时：省略 `forward_acl`。
     - 其中 `ct status dnat return` 严格置于 `forward_acl_block`（`0x30`）**之后**、`0x20` 防泄漏规则**之前**：既确保 `fw4::dstnat` 端口转发流量即使在 `-110` 的 `prerouting_acl` 首包被标为 `0x20` 也不会在 `forward_acl` 被误杀，又杜绝 `policy='block'` 设备借助外部 DNAT 绕过阻断。`0x20` 防泄漏规则按序承担：① `ct direction original ct state related drop` 静默丢弃 LAN 侧关联 ICMP/ICMPv6 差错报文（放行 `ct direction reply` 保障 `ping`/`mtr`）；② 仅当 `fakeip_v4`/`fakeip_v6` 非空时对命中 `@fakeip_v4`/`@fakeip_v6` 的报文执行 `reject with icmpx type admin-prohibited`；③ `meta l4proto tcp reject with tcp reset` 重置未命中 NAT `redirect` 的存量预建立 TCP 流；④ `meta l4proto != { icmp, ipv6-icmp } reject with icmpx type admin-prohibited` 放行真实 IP `ICMP`/`ICMPv6` 探测并拦截漏入转发链的非 TCP 代理流；⑤ `forward_acl_block` 对 `0x30` 阻断流量计入 `acl_blocked` 并即时 `reject`（TCP 发 `tcp reset`、其余发 `icmpx type admin-prohibited`）。
   - `output_tcp`（`type nat hook output priority -98`）与 `output_udp`（`type route hook output priority mangle`）仅在 `global.proxy_local == '1'` 且对应传输层协议与地址族实际存在本机代理目标（`default_policy != 'bypass'`、对应族非空 `fakeip_*` 或存在适用该协议/族的 `proxy` 规则）时按需生成，**仅参考目标 IP/域名的直连与代理规则，不应用局域网设备控制、端口过滤与 `block` 阻断规则**（`acl_direct_dns` 统一复用 `network.validate_upstream_dns_ip()` 校验，若已落入 `reserved_v4`/`reserved_v6` 覆盖范围则省略不可达的 `:53` 豁免行）；`output_tcp` 属 `type nat` 链，省略不可达的 `ct status dnat return`；`output_udp` 将两条 `ct mark` 缓存快路径前置到 `ct direction reply return` 之后、紧接 `ct state invalid,untracked return`（防 `ct == NULL`/invalid/untracked 包经 `NFT_BREAK` 穿透至 FIB 与评估链全表扫描，并纵深防止误标绕 `lo`）并位于 `fib daddr type` 之前，避免本机已建立 UDP 流每包重复执行 `ct state` 与 FIB 查找；仅启用单地址族时在链首紧跟 `meta l4proto != tcp/udp return` 之后立即插入 `meta nfproto != ipv4/ipv6 return`（同时省略异族子链与异族 DHCP 放行行，彻底阻断热重载后异族存量 `0x20` UDP 流被误劫持并跳过非活跃族全部检查）；生成 `output_udp` 时始终包含 `ct mark & 0x30 == 0x10 return` 与 `ct mark & 0x30 == 0x20 meta mark set $PROXY_MARK accept` 快路径（覆盖 `default_policy='bypass'` + Fake-IP 场景）。
4. **`inet` 表中的 `redirect` / `tproxy` 与统一协议/端口匹配语法**：
   - 每条含 `redirect` 的规则显式携带 `meta l4proto tcp`（`prerouting_tcp` 与 `output_tcp_eval_v4/v6` 均采用单条双栈规则，无需冗余 `meta nfproto ipv4/ipv6` 前缀）；UDP TPROXY 统一使用 3 行隔离序列（IPv4 `tproxy ip ... accept`、IPv6 `tproxy ip6 ... accept`、尾随无条件 `drop`），在 `has_output_udp` 时放入共享子链 `acl_proxy_udp`，否则直接内联于 `prerouting_tproxy` 链尾，彻底隔断透明套接字缺失时的 `NFT_BREAK` 穿透。
   - `proto == 'tcp_udp'` 统一以单条规则表达：IP/列表规则使用 `meta l4proto { tcp, udp }` 前缀，端口/IP+端口规则使用 `meta l4proto { tcp, udp } th dport <expr>`（`tcp` / `udp` 单协议使用 `tcp dport` / `udp dport`）；单端口或单区间（`length(ports) == 1`）直接内联至规则（省略 `rule_<id>_ports` Set），多离散端口使用 `flags constant` 哈希查找，含区间（`-`）的多端口 Set 使用 `flags interval; auto-merge;`。
5. **按流量频率排布、4 态缓存 `ct mark` 前置快路径与热重载残留 `ct mark` 闭环**：
   - `prerouting_acl` 链首按真实吞吐频率排布：`iifname != @lan_ifaces return` -> `ct status dnat return` -> `ct direction reply return` -> （无活跃设备规则且 `default_proxy` 时的 4 态缓存 `ct mark` 返回规则） -> `meta mark $OUTBOUND_MARK return` -> `ct state invalid,untracked return`；`prerouting_tproxy` 链首第一条即以 `meta l4proto != udp return` 跳过全量 TCP/ICMP，随后仅在 `has_output_udp` 时以 `meta mark $PROXY_MARK iifname "lo" goto acl_proxy_udp` 承接本机 UDP 回流（单次 4 字节整数 `cmp` 直接跳过普通 WAN/LAN UDP 流量）。
   - **无活跃 `lan_device` 规则且 `lan_device_mode == 'default_proxy'` 时**：将 4 态缓存 `ct mark` 返回规则整体前置到 `ct direction reply return` 之后、`meta mark $OUTBOUND_MARK return` 与 `ct state invalid,untracked return` 之前，并在 `icmpv6` 之后直接以单条无条件 `goto acl_traffic_eval` 收尾（不生成 `acl_lan_proxy` 子链）；已标直连/代理/阻断流在链首单步返回，免去每包 `meta mark`/`ct state`/`fib_lookup` 与 `@lan_*` 区间树查找（`prerouting_acl` 仅标记不劫持，且 `prerouting_tproxy` 保留完整 `fib`/`@lan_*`/`meta mark` 保护、`prerouting_tcp` 仅处理新建连接、`ct == NULL` 经 `NFT_BREAK` 落入 `ct state invalid,untracked return`）。存在活跃 `lan_device` 规则或 `default_bypass` 时，保持 `meta mark $OUTBOUND_MARK` -> `ct state invalid,untracked` -> `fib -> @lan_* -> icmp* -> lan_device -> goto acl_lan_proxy` 顺序（相邻同动作 `lan_device` 的多个 MAC 与纯主机 IP 去重后合并为匿名集合 `{ ... }`，CIDR 保持独立行防无 `auto-merge` 重叠报错；`acl_lan_proxy` 复用同一 4 态缓存返回规则 + 无条件 `goto acl_traffic_eval`），确保修改设备策略为 `block`/`proxy` 重载后对存量长连接即时生效，且路由器 SSH/LuCI/DHCP/DNS 与局域网内部互访 100% 畅通。
   - **热重载残留 `ct mark` 闭环**：缓存标记返回规则由 `build_cached_mark_returns(has_lan_proxy, has_traffic_block)` 按 `(has_lan_proxy, has_traffic_block)` 精确生成 4 态（注意 `has_traffic_block` 仅含流量级阻断、不含 `lan_device` 设备级阻断，确保解封单台设备时即使仍有其他被阻断设备，其存量 `0x30` 流也能立刻重入 `acl_traffic_eval` 评估）：
     - `has_lan_proxy && has_traffic_block`：`ct mark & 0x30 != 0 return`（单条放行 `0x10`/`0x20`/`0x30`）；
     - `has_lan_proxy && !has_traffic_block`：`ct mark & 0x30 == 0x10 return` + `ct mark & 0x30 == 0x20 return`（残留 `0x30` 落入重评）；
     - `!has_lan_proxy && has_traffic_block`：`ct mark & 0x10 != 0 return`（单条放行 `0x10`/`0x30`，残留 `0x20` 落入重评）；
     - `!has_lan_proxy && !has_traffic_block`：`ct mark & 0x30 == 0x10 return`（残留 `0x20`/`0x30` 均落入重评）。
6. **Set 按生命周期精准裁剪与反超网投毒边界**：
   - **动态接口集合**：`lan_ifaces`、`lan_v4`、`lan_v6` 始终声明（`lan_interfaces` 留空时自动取 `fw4` `lan` Zone 接口，并聚合 `@<lan>` 或共享同一 `l3_device` 的别名接口如 `lan6` 填充 `lan_v4`/`lan_v6`）；`wan_v4`、`wan_v6` 仅自动识别为 `topology == 'main'` 时声明与匹配（供主路由拨号后 `hotplug` 热刷；旁路由恒空且 `reload_iface_sets` 已跳过，彻底省略）。主路由扫描由 `network.uc` 自动发现的 `wan_interfaces`（默认路由接口按 `metric` 排序 + `<wname>_6` + 同设备/`@<wan>` 启用中兄弟接口 + `fw4` 中 `name == 'wan'` 或「LAN 转发目标且 `masq='1'`」的非 LAN Zone；冷启动回退常规 UCI WAN 接口）并在填充 `wan_v6` 时过滤链路本地 `fe80::/10` 地址/前缀（`@wan_v4` 与其余前缀原样保留）。
   - **静态按需集合（先建链记录 `used_sets` 再精确声明）**：`reserved_v4` / `reserved_v6` 仅对应族存在实际链引用时声明；`fakeip_v4` / `fakeip_v6` 永不热刷，仅对应族非空且存在实际链引用时声明。
   - **IP 列表源与规则集合（`src_<id>_v4/v6`、`rule_<id>_v4/v6`、`rule_<id>_ports`）**：严格按实际被生成链引用（`used_sets`）声明，并由 `nft_builder.get_declared_src_sets()`（直接复用 `build_rules_plan(...).used_sets`）与 `access_manager.uc` 共享同一结构级事实源（`short_circuit_bypass`、纯设备阻断或仅单族/单协议 `output_*` 模式下彻底省略无引用集合且 `ip_sets_only` 零误刷）；IP 集合使用 `type ipv4_addr/ipv6_addr; flags interval; auto-merge;`；单端口/单区间规则直接内联而不声明 `rule_<id>_ports`，多端口集合按是否含区间（`-`）分别声明 `flags interval; auto-merge;` 或纯离散 `flags constant;`。远程与本地 `list_source` 强制最小前缀长度（IPv4 `>= 8`、IPv6 `>= 16`）与保留段/Fake-IP 双向重叠拦截；单条 `access_rule` 手填 IP/CIDR 禁止 `/0` 默认路由并清零主机位。同一 `list_source` 仅按其 `family`（`ipv4` 仅声明 `_v4`、`ipv6` 仅声明 `_v6`、`auto` 声明双族）实例化，零恒空异族集合且多规则引用零内存重复。
   - **动态域名集合（`dom_<id>_v4/v6`）**：为所有已启用的非 `block` `domain`/`domain_list` 规则始终声明双栈集合（与 `dnsmasq` `99-nimbus-acl.conf` 的 `nftset=` 严格对齐，避免 `dnsmasq` 触发 `ENOENT` 日志刷屏）；**严禁声明 `flags interval`**，固定使用纯内核哈希表 `type ipv4_addr/ipv6_addr; flags timeout; timeout 2h;`，实现 $O(1)$ 查找与内核自动过期回收。

### 2.2 公共 Set 与具名计数器定义（`tproxy_redirect` 主表）

```nft
    # 始终声明（保障 hotplug reload_iface_sets 与表探测/计数器兼容）
    set lan_ifaces  { type ifname; elements = { "br-lan" } }
    set lan_v4      { type ipv4_addr; flags interval; auto-merge; }
    set lan_v6      { type ipv6_addr; flags interval; auto-merge; }

    # 仅自动识别为 topology == 'main' 时声明（旁路由恒空且 reload_iface_sets 跳过，彻底省略）
    # set wan_v4    { type ipv4_addr; flags interval; auto-merge; }
    # set wan_v6    { type ipv6_addr; flags interval; auto-merge; }

    # 按引用需求声明（仅对应族存在 LAN 求值链或本机代理链时生成）
    # set reserved_v4 { type ipv4_addr; flags interval; auto-merge; elements = { ... } }
    # set reserved_v6 { type ipv6_addr; flags interval; auto-merge; elements = { ... } }

    # 仅对应族存在引用且 Fake-IP 非空时声明（绝不热刷，空族彻底省略）
    # set fakeip_v4 { type ipv4_addr; flags interval; auto-merge; elements = { ... } }
    # set fakeip_v6 { type ipv6_addr; flags interval; auto-merge; elements = { ... } }

    # 按实际被生成链引用的已启用 IP 列表源及 list_source.family 按需生成（ipv4 仅 _v4，ipv6 仅 _v6，auto 双族）：
    # set src_<list_id>_v4 { type ipv4_addr; flags interval; auto-merge; elements = { ... } }
    # set src_<list_id>_v6 { type ipv6_addr; flags interval; auto-merge; elements = { ... } }

    # 按实际被生成链引用（used_sets）按需生成（dom_* 为所有启用非 block 域名规则始终声明以匹配 dnsmasq nftset=）：
    # set rule_<id>_v4    { type ipv4_addr; flags interval; auto-merge; elements = { ... } }
    # set rule_<id>_v6    { type ipv6_addr; flags interval; auto-merge; elements = { ... } }
    # # rule_<id>_ports 仅在 length(ports) > 1 时生成（单端口/单区间直接内联）：
    # #   含区间 '-' -> flags interval; auto-merge;
    # #   纯离散端口 -> flags constant;
    # set rule_<id>_ports { type inet_service; flags constant; elements = { ... } }
    # set dom_<id>_v4     { type ipv4_addr; flags timeout; timeout 2h; }
    # set dom_<id>_v6     { type ipv6_addr; flags timeout; timeout 2h; }

    counter tcp_proxied {}
    counter udp_proxied {}
    counter acl_blocked {}
```

### 2.3 状态一：`tproxy_redirect` 模式规则骨架

```nft
table inet nimbus
delete table inet nimbus

table inet nimbus {
    # [插入 2.2 节公共 Set、按需规则 Set 与具名计数器定义]

    # 仅在 has_output_udp 为真时生成 3 行共享 TPROXY 子链（无本机 UDP 代理时直接内联至 prerouting_tproxy 链尾）
    chain acl_proxy_udp {
        meta nfproto ipv4 meta l4proto udp tproxy ip to :$TPROXY_PORT meta mark set $PROXY_MARK counter name "udp_proxied" accept
        meta nfproto ipv6 meta l4proto udp tproxy ip6 to :$TPROXY_PORT meta mark set $PROXY_MARK counter name "udp_proxied" accept
        drop
    }

    # 访问控制目标流量按协议族求值子链（自上而下 First-Match Wins，由统一构建器 emit_family_eval_rules 生成）
    chain acl_traffic_eval_v4 {
        # 1. Fake-IP 优先保护通道（仅 fakeip_v4 非空时生成）
        # ip daddr @fakeip_v4 ct mark set ct mark & 0xffffffcf | 0x20 return

        # 2. 内置保留段与主路由 WAN 公网地址绕行（@wan_v4 仅自动识别为 topology == 'main' 时生成）
        ip daddr @reserved_v4 ct mark set ct mark & 0xffffffcf | 0x10 return
        # ip daddr @wan_v4 ct mark set ct mark & 0xffffffcf | 0x10 return

        # 3. 当 access.enabled == '1' 时，按 UCI .index 顺序逐条展开命中 IPv4 的启用 access_rule：
        #    - policy='bypass' -> ct mark set ct mark & 0xffffffcf | 0x10 return
        #    - policy='proxy'  -> ct mark set ct mark & 0xffffffcf | 0x20 return
        #    - policy='block'  -> ct mark set ct mark & 0xffffffcf | 0x30 return
        #    （ip_list 仅匹配 list_source.family 对应的单族集合；domain block 已由 dnsmasq NXDOMAIN 拦截）

        # 4. 未命中流量默认兜底策略（access.default_policy：proxy / bypass / block）
        ct mark set ct mark & 0xffffffcf | 0x20 return
    }
    chain acl_traffic_eval_v6 {
        # 同 acl_traffic_eval_v4，仅包含 IPv6 集合与规则
        ip6 daddr @reserved_v6 ct mark set ct mark & 0xffffffcf | 0x10 return
        ct mark set ct mark & 0xffffffcf | 0x20 return
    }
    chain acl_traffic_eval {
        meta nfproto ipv4 goto acl_traffic_eval_v4
        meta nfproto ipv6 goto acl_traffic_eval_v6
    }

    # 可选链：仅当 dns.hijack_lan_dns == '1' && need_traffic_eval 时生成
    chain prerouting_dns {
        type nat hook prerouting priority dstnat + 1; policy accept;
        meta l4proto != { tcp, udp } return
        th dport != 53 return
        iifname != @lan_ifaces return
        meta mark $OUTBOUND_MARK return
        fib daddr type { local, broadcast, multicast, anycast } return
        ip daddr @lan_v4 return
        ip daddr @reserved_v4 return
        ip6 daddr @lan_v6 return
        ip6 daddr @reserved_v6 return
        # [设备过滤：bypass/block -> return；proxy -> 劫持 :53；未命中按 lan_device_mode 兜底]
        meta l4proto tcp redirect to :53
        meta l4proto udp redirect to :53
    }

    # 可选子链：仅当存在活跃 lan_device 规则或 lan_device_mode == 'default_bypass'（被引用）时生成；
    # 无活跃设备规则且 default_proxy 时，4 态缓存标记返回规则前置至 prerouting_acl 链首并省略本子链
    chain acl_lan_proxy {
        # 4 态缓存 ct mark 返回（仅看流量级阻断 has_traffic_block，不含设备级阻断）：
        #   - has_lan_proxy && has_traffic_block  -> ct mark & 0x30 != 0 return
        #   - has_lan_proxy && !has_traffic_block -> ct mark & 0x30 == 0x10 return; ct mark & 0x30 == 0x20 return
        #   - !has_lan_proxy && has_traffic_block -> ct mark & 0x10 != 0 return
        #   - !has_lan_proxy && !has_traffic_block -> ct mark & 0x30 == 0x10 return
        ct mark & 0x30 == 0x10 return
        ct mark & 0x30 == 0x20 return
        goto acl_traffic_eval
    }

    # 可选主链：仅 !short_circuit_bypass 时生成（dstnat - 10 严格早于 -100 nf_nat_inet_fn 与 fw4::dstnat）
    chain prerouting_acl {
        type filter hook prerouting priority dstnat - 10; policy accept;

        iifname != @lan_ifaces return
        ct status dnat return
        ct direction reply return
        # [情况 A：无活跃 lan_device 且 default_proxy] 前置 4 态缓存 ct mark 返回（省略 acl_lan_proxy）：
        #   ct mark & 0x30 != 0 return  (或其余 3 态对应返回行)
        meta mark $OUTBOUND_MARK return
        ct state invalid,untracked return
        fib daddr type { local, broadcast, multicast, anycast } return
        ip daddr @lan_v4 return
        meta l4proto icmp icmp type { 3, 11, 12 } return
        ip6 daddr @lan_v6 return
        meta l4proto icmpv6 icmpv6 type { 1, 2, 3, 4, 133, 134, 135, 136, 137 } return

        # [情况 A：无活跃 lan_device 且 default_proxy] 单条无条件收尾：
        #   goto acl_traffic_eval
        #
        # [情况 B：存在活跃 lan_device 或 default_bypass] 按序执行设备规则：
        #   policy='bypass' -> ct mark set ct mark & 0xffffffcf | 0x10 return
        #   policy='block'  -> ct mark set ct mark & 0xffffffcf | 0x30 return
        #   policy='proxy'  -> goto acl_lan_proxy
        #   未命中回退 access.lan_device_mode（default_bypass 标 0x10；default_proxy 进 acl_lan_proxy）
    }

    # 可选链：仅 has_lan_proxy 时生成（在 -100 nf_nat_inet_fn 内运行于 fw4::dstnat 与 prerouting_dns 之后）
    chain prerouting_tcp {
        type nat hook prerouting priority dstnat + 3; policy accept;
        meta l4proto != tcp return
        ct mark & 0x30 != 0x20 return
        iifname != @lan_ifaces return
        meta l4proto tcp counter name "tcp_proxied" redirect to :$REDIRECT_PORT
    }

    # 可选链：仅 has_lan_proxy || has_output_udp 时生成（dstnat + 4 运行于 -100 NAT 合流之后）
    chain prerouting_tproxy {
        type filter hook prerouting priority dstnat + 4; policy accept;
        meta l4proto != udp return
        # 仅 has_output_udp 时承接本机 UDP TPROXY 回流：
        # meta mark $PROXY_MARK iifname "lo" goto acl_proxy_udp
        # 以下仅 has_lan_proxy 时生成（先用 != 0x20 快速跳过非代理流，ct == NULL 经 NFT_BREAK 由 invalid,untracked 收口）：
        ct mark & 0x30 != 0x20 return
        ct state invalid,untracked return
        iifname != @lan_ifaces return
        ct status dnat return
        ct direction reply return
        meta mark $OUTBOUND_MARK return
        fib daddr type { local, broadcast, multicast, anycast } return
        ip daddr @lan_v4 return
        ip6 daddr @lan_v6 return
        # has_output_udp 时复用 goto acl_proxy_udp；否则直接内联以下 3 行：
        meta nfproto ipv4 meta l4proto udp tproxy ip to :$TPROXY_PORT meta mark set $PROXY_MARK counter name "udp_proxied" accept
        meta nfproto ipv6 meta l4proto udp tproxy ip6 to :$TPROXY_PORT meta mark set $PROXY_MARK counter name "udp_proxied" accept
        drop
    }

    # 可选链：按 (has_lan_proxy, has_any_block) 4 态生成（双假时省略 forward_acl）
    # 下列示例为双态均真形态；单态时链首直接用 ct mark & 0x30 != 0x20/0x30 return + ct state invalid,untracked return
    chain forward_acl_block {
        meta l4proto tcp counter name "acl_blocked" reject with tcp reset
        counter name "acl_blocked" reject with icmpx type admin-prohibited
    }
    chain forward_acl {
        type filter hook forward priority filter - 1; policy accept;
        ct mark & 0x20 == 0 return
        ct state invalid,untracked return
        ct mark & 0x10 != 0 goto forward_acl_block
        ct status dnat return
        ct direction original ct state related drop
        # 仅 fakeip_v4 / fakeip_v6 非空时生成对应 reject 行：
        # ip daddr @fakeip_v4 reject with icmpx type admin-prohibited
        # ip6 daddr @fakeip_v6 reject with icmpx type admin-prohibited
        meta l4proto tcp reject with tcp reset
        meta l4proto != { icmp, ipv6-icmp } reject with icmpx type admin-prohibited
    }

    # 可选链：仅当 global.proxy_local == '1' 且对应协议/地址族存在本机代理目标时按需生成
    # 按协议族拆为 output_tcp_eval_v4/v6 与 output_udp_eval_v4/v6 子链；单族启用时在链首 meta l4proto 之后插入 meta nfproto != ipv4/ipv6 return，省略异族子链与异族 DHCP 规则，链尾直接 goto 对应单族子链
    # output_tcp_eval_v4/v6 默认重定向行使用单条 meta l4proto tcp ... redirect（default_policy=='bypass' 时省略尾部 return 自然落出）
    # output_udp 始终包含 ct mark & 0x30 == 0x10 return 与 ct mark & 0x30 == 0x20 meta mark set $PROXY_MARK accept
    chain output_tcp_eval_v4 { ... }
    chain output_tcp_eval_v6 { ... }
    chain output_tcp {
        type nat hook output priority -98; policy accept;
        meta l4proto != tcp return
        # 仅单族启用时插入：meta nfproto != ipv4 return (或 ipv6)
        meta mark $OUTBOUND_MARK return
        meta skgid $NIMBUS_GID return
        oifname "lo" return
        fib daddr type { local, broadcast, multicast, anycast } return
        meta nfproto ipv4 goto output_tcp_eval_v4
        meta nfproto ipv6 goto output_tcp_eval_v6
    }
    chain output_udp_eval_v4 { ... }
    chain output_udp_eval_v6 { ... }
    chain output_udp {
        type route hook output priority mangle; policy accept;
        meta l4proto != udp return
        # 仅单族启用时插入：meta nfproto != ipv4 return (或 ipv6)，阻断热重载后异族残留 0x20 误劫持
        meta mark $OUTBOUND_MARK return
        meta skgid $NIMBUS_GID return
        oifname "lo" return
        ct status dnat return
        ct direction reply return
        ct mark & 0x30 == 0x10 return
        ct mark & 0x30 == 0x20 meta mark set $PROXY_MARK accept
        ct state invalid,untracked return
        fib daddr type { local, broadcast, multicast, anycast } return
        meta nfproto ipv4 udp sport 68 udp dport 67 return    # 仅启用 IPv4 时生成
        meta nfproto ipv6 udp sport 546 udp dport 547 return  # 仅启用 IPv6 时生成
        udp dport 123 return
        meta nfproto ipv4 goto output_udp_eval_v4
        meta nfproto ipv6 goto output_udp_eval_v6
    }

    # 可选链：仅当自动识别为 topology == 'side' 时生成
    chain output_side_v6 {
        type filter hook output priority filter; policy accept;
        icmpv6 type nd-redirect oifname @lan_ifaces drop
    }
}
```

### 2.4 状态二：极简静态护栏骨架（`static_guard`，开机空档 / `waiting` / 启动失败）

运行期 `sing-box` 崩溃耗尽重试时，因为 `tproxy_redirect` 主表本身已具备天然 Fail-Closed 特性（TCP 重定向无监听端口即刻回 `RST`、UDP `tproxy` 无透明 socket 落入末尾 `drop`、其余协议由 `forward_acl` 拦截、且 `output_tcp`/`output_udp` 同步保护 `proxy_local='1'`），因此**原地保留运行态 `table inet nimbus`、`table 100` 路由与 `dnsmasq` 不变（`static_guard=false`）**，不再生成第二套复杂 ACL 规则表。

仅当尚无健康运行表且 `fail_open == '0'`（`S18` 开机前置空档、`waiting` 等待上游 DNS、非运行态启动失败、或主表意外缺失且重放失败）时，原子加载以下零外部依赖的极简静态护栏（`static_guard=true`）：
- **`input_guard_dns`**：仅拦截非回环（`iifname != "lo"`）且非回包（`ct direction != reply`）的 `TCP/UDP 53` DNS 查询，彻底杜绝 LAN 经 `dnsmasq` 泄漏 DNS 至运营商；同时始终放行路由器 SSH/LuCI/DHCP 管理流量与本机 `lo` 解析（使路由器自身可在线下载内核/订阅自救，无需篡改 `/etc/config/dhcp`）。
- **`forward_guard`**：放行回包/DNAT、ICMPv6 NDP/基础差错后，先拒止所有经转发链路由的 `TCP/UDP 53` DNS（一并阻断双层 NAT 下 LAN 手工指向上级光猫/主路由私网 IP 的 DNS 泄漏），再放行私网段（IPv6 仅放行 `fd00::/8` ULA，排除 `fc00::/18` Fake-IP），其余公网转发全部立即 `reject`（TCP 发 `tcp reset`，其余发 `icmpx type admin-prohibited`）。

```nft
table inet nimbus
delete table inet nimbus

table inet nimbus {
    counter lockdown_dropped {}

    chain input_guard_dns {
        type filter hook input priority filter - 1; policy accept;
        iifname "lo" return
        ct direction reply return
        meta l4proto tcp th dport 53 counter name "lockdown_dropped" reject with tcp reset
        meta l4proto udp th dport 53 counter name "lockdown_dropped" reject with icmpx type admin-prohibited
    }

    chain forward_guard {
        type filter hook forward priority filter - 1; policy accept;
        ct status dnat return
        ct direction reply return
        meta l4proto icmpv6 icmpv6 type { 1, 2, 3, 4, 133, 134, 135, 136, 137 } return
        meta l4proto tcp th dport 53 counter name "lockdown_dropped" reject with tcp reset
        meta l4proto udp th dport 53 counter name "lockdown_dropped" reject with icmpx type admin-prohibited
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return
        ip6 daddr { fd00::/8, fe80::/10, ff00::/8 } return
        meta l4proto tcp counter name "lockdown_dropped" reject with tcp reset
        counter name "lockdown_dropped" reject with icmpx type admin-prohibited
    }
}
```

### 2.5 Set 原子热更新事务格式

#### IP 列表源热更新 (`/var/run/nimbus/list_sets.nft`)
当远程或本地 `format='ip'` 的 `list_source` 内容更新而规则结构与源元数据（`family`/`format`）未变时，`access_manager.uc` 按 `state.json` 中当前已加载主表的运行态 `topology` 与 `effective.proxy_local` 调用 `nft_builder.get_declared_src_sets()` 获取主表实际声明的 `@src_<id>_v4` / `@src_<id>_v6` 集合名（直接派生自 `build_rules_plan(...).used_sets`，天然与 `list_source.family`、`short_circuit_bypass` 及本机出站裁剪保持单一事实来源，且在运行态主表尚未随拓扑变更或 `proxy_local` 修改重载前不会与当前运行态主表漂移），仅对实际存在的集合执行单事务 `flush set` + `add element` 热刷新，**不删表、不丢动态域名缓存、不触碰 `dnsmasq`、不重启 `sing-box`**：
```nft
flush set inet nimbus src_cn_ipv4_v4
add element inet nimbus src_cn_ipv4_v4 { 1.0.1.0/24, 1.0.2.0/23 }
```
> 当存量源（`prev_meta.family != null`）的 `family` 发生漂移（或 `format` 变化触发域名重载）时跳过 `ip_sets_only` 直接全表重建，首次下载（`prev_meta == null`）保持 `ip_sets_only` 快速路径；若 `ip_sets_only` 因表/集合缺失回退全量重载，须先以 `ip_sets_only: false` 重新收集域名条目后再编译 `dnsmasq` 规则，防止回退误清 `domain_list`。

#### 接口集合热更新 (`/var/run/nimbus/wan_sets.nft`)
由 `hotplug.d/iface/90-nimbus` 触发：静态护栏态（`static_guard == true`）仅检查主表缺失并重放/重建静态护栏；`running` 与原地保表 `lockdown`（`static_guard != true`）按 `state.json` 中当前已加载主表的运行态 `topology` 原子刷新 `lan_ifaces`、`lan_v4`、`lan_v6` 与主路由下的 `wan_v4`、`wan_v6`（即使在省略空 Hook 链的 `short_circuit_bypass` 模式下接口集合也始终保留，且在检测到拓扑变化触发重载完成前不会误刷不匹配的 `wan_*`）；`running` 态下若非 `ifdown` 事件中重新识别的拓扑与运行态 `state.topology` 不一致，自动触发 `/etc/init.d/nimbus reload`。表缺失时重放 `rules.nft`（及 `list_sets.nft`）自愈，重放仍失败则按 `fail_open` 降级加载极简静态护栏或清表。

### 2.6 计数器读取规范（供 `rpcd` 状态页）
仅执行轻量级 `nft -j list counters table inet nimbus` 直接解析表级具名计数器（`running` 主表声明 `tcp_proxied` / `udp_proxied` / `acl_blocked`；静态护栏声明 `lockdown_dropped`），不回退扫描 `list table` 规则内联计数器。因 `tcp_proxied` 挂于 `type nat` 链（`prerouting_tcp` / `output_tcp`），内核仅对每条新建 TCP 连接的首包求值，解析层与 RPC 契约将其 `packets` 明确映射为 `tcp_connections`（新建 TCP 代理连接数，跨重载按 `packets <N> bytes 0` 保留，不输出无意义的 SYN 字节数）；`udp_proxied` 统计进入 TPROXY 的上行 UDP 包数与字节数，`acl_blocked` 统计 `forward_acl` 阻断包数与字节数。

### 2.7 `fw4` / `dnsmasq` 边界只读诊断 (`fw4_diag.uc`: `check_system_policies`)
`nimbus` 严禁向 `table inet fw4` 注入代理链或访问控制 Set，也严禁修改 `/etc/config/firewall` 或 `/etc/config/dhcp`（除 6.1 节明确声明的受管 `dnsmasq` 上游接管外）。以下场景在启动/重载时执行只读检测并写入 `state.json` 的 `warnings`：
- **LAN Zone `input` 策略**：跳过 `enabled='0'` 的 Zone，按 `sec.network` 与已解析物理 `sec.device` 双维度匹配，Zone 未声明 `option input` 时正确继承 `defaults.input`；若策略非 `ACCEPT` 或未归属任何 Zone 且 `defaults.input != 'ACCEPT'`，输出拦截提示。
- **`fw4::syn_flood` 限速提示**：若 `defaults.syn_flood == '1'`，读取实际 `synflood_rate`/`synflood_burst`（缺省 `25/s` / `50`），提示高并发 LAN TCP REDIRECT 流量经 `INPUT` 链可能触发限速丢包。
- **旁路由 `drop_invalid` 冲突提示**：自动识别为 `topology == 'side'` 下若 `defaults.drop_invalid == '1'` 且 `lan` Zone 未开 `masq='1'`，提示非对称直连 TCP 首包之后会被判 `ct state invalid` 丢弃。
- **`dnsmasq` `dns_redirect='1'` 优先级冲突提示**：遍历所有未禁用（`disabled != '1'`）的 `dhcp.@dnsmasq[*]` Section，若 `dns_redirect == '1'`，提示系统生成的 `type nat` `table inet dnsmasq`（`hook prerouting priority dstnat + 5`，位于 `-100` `nf_nat_inet_fn()` 调度器内）运行于 `prerouting_tcp`（`dstnat + 3`）之后、且早于 `type filter` 的 `prerouting_tproxy`（`dstnat + 4`），会导致代理设备出现 TCP:53 走 `sing-box` 而 UDP:53 被 `dnsmasq` 劫持的分裂行为并越权覆盖 `bypass`/`block` 设备 DNS 隔离，建议关闭 `dnsmasq` 的 `dns_redirect` 并统一使用 `nimbus.dns.hijack_lan_dns`。
- **IPv6 DNS 劫持与 `dnsmasq --local-service` 冲突提示**：`hijack_lan_dns == '1'` 且内核启用 IPv6、`lan_v6` 为空、且实际服务受管 `lan_interfaces` 的未禁用 DNS 实例（跳过 `port='0'` 纯 DHCP 实例，并遵循 `notinterface` 优先于 `interface`）存在 `localservice != '0'` 时，提示非本机前缀的 IPv6 GUA DNS 劫持包将被 `dnsmasq` 静默丢弃（忽略仅绑定其他接口的独立 `dnsmasq` 实例）。

---

## 3. 策略路由与内核参数规范 (`route_manager.uc`)

### 3.1 `tproxy_redirect` 模式路由

启动顺序铁律：**先配策略路由（`route.setup_routes()`），再加载 `table inet nimbus`（`nft.apply_rules()`）**；单族配置内部**先 `ip route replace local ... table $ROUTE_TABLE`，再维护 `ip rule add fwmark $PROXY_MARK lookup $ROUTE_TABLE pref 1000`**（重载时已有同参数规则不先删再加，消除无路由间隙导致的 UDP 漏包窗口）：

- **IPv4**（始终启用）：
  ```sh
  ip -4 route replace local 0.0.0.0/0 dev lo table $ROUTE_TABLE
  ip -4 rule add fwmark $PROXY_MARK lookup $ROUTE_TABLE pref 1000
  ```
- **IPv6**（自动检测 `/proc/net/if_inet6` 与 `/proc/sys/net/ipv6/conf/lo/disable_ipv6`，内核启用 IPv6 时生效；禁用 IPv6 的内核自动跳过）：
  ```sh
  ip -6 route replace local ::/0 dev lo table $ROUTE_TABLE
  ip -6 rule add fwmark $PROXY_MARK lookup $ROUTE_TABLE pref 1000
  ```

### 3.2 内核 `sysctl` 调优

执行均为尽力而为（写入失败记录警告但不阻塞启动）：

- **UDP 缓冲区优化**（通用）：仅在当前值小于 `4194304` 时提升 `net.core.rmem_max=4194304` 与 `net.core.wmem_max=4194304`。
- **旁路由模式**（自动识别为 `topology == 'side'`）：
  - 设置 `net.ipv4.conf.all.send_redirects=0` 与各 LAN 物理设备 `net.ipv4.conf.<dev>.send_redirects=0`；
  - **绝不修改 `net.ipv4.conf.all.rp_filter`**（防止削弱 WAN/VPN 严格 RPF）；仅当检测到 `all.rp_filter == '1'` 或 `<dev>.rp_filter == '1'` 时，利用 Linux `max(all, dev) = max(1, 2) = 2` 机制为对应 LAN 设备设置 `net.ipv4.conf.<dev>.rp_filter=2`（宽松模式兼容多 VLAN 旁路由），OpenWrt 默认 `0` 时保持不动；
  - 备份快照 `/var/run/nimbus/sysctl_backup.json` 支持重载/热插拔新增 LAN 接口时增量追加落盘，停用、切回 `main` 及包卸载 `prerm` 时完整还原。

### 3.3 清理、换表防孤儿与自愈

- **换表防孤儿与幂等清理**：将最近一次应用的 `route_table` 持久化于 `/var/run/nimbus/route_state.json`。修改 `proxy.route_table` 重载、手动停止或卸载时，连同旧表与当前表一并循环执行 `ip -4/-6 rule del lookup <T>` 与 `ip -4/-6 route flush table <T>`。
- **热插拔自愈**：`hotplug.d/iface/90-nimbus` 触发时，若 `state.json` 处于 `running` 态或原地保表 `lockdown`（`static_guard != true`），校验 `ip -4/-6 rule show` 中是否存在 `fwmark $PROXY_MARK` + `lookup $ROUTE_TABLE` 以及对应 `local` 路由（IPv6 在 `ip -6 route show table <T>` 为空时自动回退检 `ip -6 route show table all` 匹配 `local ... table <T>`，同时兼容 `ip-full` 与 BusyBox `ip`），缺失则自动补回。

---

## 4. `sing-box` 配置合成与双 API 探测规范 (`config_composer.uc` / `config_builder.uc`)

### 4.0 统一活动配置解析与两阶段编排规范 (`config_composer.uc`)

1. **活动配置解析**：由 `common.resolve_active_target(uci_cfg, opts)` 统一解析 `global.active_profile`：
   - 指向 `config composer` Section -> `kind = 'composer'`，加载 `/etc/nimbus/composers/<filename>` 走 Stage A + Stage B；
   - 指向 `config profile` Section 且 `as_config == '1'` -> `kind = 'profile'`，加载 `/etc/nimbus/profiles/<filename>` 直接走 Stage B；
   - 未设置、不存在或 `profile.as_config != '1'` 时返回明确错误码。
2. **`/etc/nimbus/composers/<filename>`（权限 `0600`）Schema（`schema_version: 1`）**：
   - **`node_sets`**：有序数组，用户手工添加的订阅节点集提取规则（允许基于同一 UCI `profile` 拆分出多条独立节点集），每项为：
     - `{ id, enabled, name, profile_id, tag_prefix, include_regex, exclude_regex, exclude_types, strip_fields, node_override }`
     - `exclude_types`（array，默认 `["selector", "urltest", "direct", "block", "dns"]`）
     - `strip_fields`（array，默认 `["domain_resolver", "routing_mark"]`）
     - `node_override`（object，通过 RFC 7396 Merge Patch 合并至该节点集每个提取节点）
   - **`inbounds`**：数组，每项为最小信封 `{ id, enabled, type, tag, remark, config }`；编译为 `{ ...config, type, tag }`。
   - **`outbound_groups`**：数组，每项为 `{ id, enabled, type, tag, remark, outbounds: [...], standalone_proxies: [...], node_sets: [...], config }`（`type` 为 `"selector"` 或 `"urltest"`；`standalone_proxies` 为引用的 `outbounds[].id` 字符串数组、默认 `[]`，含 `"*"` 时按 `outbounds` 顺序自动包含全部已启用且 `type` 不在 `["selector", "urltest", "direct", "block", "dns"]` 中的独立代理节点，指定具体 ID 时按顺序引入对应已启用独立代理节点并自动跳过禁用项、忽略并告警非代理类型或失效 ID；`node_sets` 为引用的 `node_sets[].id` 字符串数组，含 `"*"` 时自动包含全部已启用节点集；组成员按 `outbounds`（指定出站）→ `standalone_proxies`（独立出站代理节点）→ `node_sets`（订阅节点集）顺序展开并去重）。
   - **`outbounds`**：有序数组，每项为独立出站 `{ id, enabled, type, tag, remark, config }`（如 `direct`、自建节点等；`id` 须唯一且不得为 `"*"` 或含空白/逗号）。
   - **`dns`**：对象 `{ final, strategy, extra, servers: [{ id, enabled, type, tag, remark, config }], rules: [{ id, enabled, remark, action, server, config }] }`。遵循新版 `sing-box` 规范：DNS 规则 `action` 对齐标准枚举（`route`、`evaluate`、`respond`、`route-options`、`reject`、`predefined`）。
   - **`rule_sets`**：数组，每项为 `{ id, type, tag, format, remark, config }`（`tag` 须唯一，全部条目直接写入最终配置的 `route.rule_set`）。`type == "inline"` 时省略 `format`；`type == "remote"` 时使用 `http_client`。
   - **`route`**：对象 `{ final, default_domain_resolver, extra, rules: [{ id, enabled, remark, action, outbound, config }] }`。路由规则 `action` 对齐标准枚举（`route`、`route-options`、`bypass`、`reject`、`hijack-dns`、`sniff`、`resolve`）。
   - **`override`**：顶层自由 JSON 对象（用于 `services` 含 `api` 与 `hysteria-realm`、`experimental`、`endpoints`、`http_clients`、`ntp`、`certificate`、`certificate_providers`、`network_namespaces` 等）。在 Stage A 末尾、Stage B 之前按 **RFC 7396 JSON Merge Patch** 递归深度合并（`null` 值显式删除对应键，数组整体替换）。
3. **多订阅出站提取与路由器防崩护栏**：
   - **输入兼容**：从共享 `/etc/nimbus/profiles/<filename>` 读取源 JSON，支持完整配置 `{ "outbounds": [...] }` 或纯出站数组 `[...]`（`endpoints` 不纳入订阅提取，由 `override` 管理）。
   - **黑名单过滤**：排除 `type` 命中 `exclude_types` 的条目，保证未来新协议自动提取。
   - **正则与错误边界**：所有正则过滤统一由后端 `ucode` `regexp(pat, 'i')`（POSIX ERE 不区分大小写）执行，匹配源节点的 `original_tag`；非法正则直接中止并返回 `E_VALIDATE_FAILED`。
   - **前缀、链式 `detour` 与同订阅重叠拆分去重**：应用 `tag_prefix` 时若同源节点存在指向同源另一已提取节点的 `detour`，同步重映射其 `detour` 引用；当同一订阅被拆分出多个重叠节点集时，若最终 `tag` 相同且出站配置结构完全一致，直接复用已生成的同一出站对象（不重复克隆、不追加 `#2`）；仅当与保留 `tag`（出站组/手动出站）冲突或与已有提取节点配置不同时，自动追加 `" #2"`、`" #3"` 后缀并写入 `warnings`。
   - **脏字段清洗与出站排序**：对提取节点删除 `strip_fields`（默认剥离 `domain_resolver` 与 `routing_mark`）并应用 `node_override`；最终 `cfg.outbounds` 按 `[启用 outbound_groups, 启用手动 outbounds, 按 node_sets 顺序提取并去重后的订阅节点]` 排列。
   - **空组校验与失效 `default` 保护**：若某启用中的出站组展开后成员为空，直接返回 `E_VALIDATE_FAILED` 明确错误（不做隐式直连兜底，避免订阅异常或节点清空时静默直连泄漏）；若 `selector` 的 `config.default` 不在最终成员列表中，自动移除 `default` 并写入 `warning`。

### 4.1 输入与输出

- **输入**：
  - 独立配置（`active_kind == 'profile'`，`as_config == '1'`）：只读原始配置 `/etc/nimbus/profiles/<filename>`、当前 UCI 配置、`sing-box` 二进制路径。
  - 编排配置（`active_kind == 'composer'`）：先由 `config_composer.uc`（Stage A）基于 `/etc/nimbus/composers/<filename>` 与共享 `/etc/nimbus/profiles/*.json` 合成标准 `sing-box` JSON，再交由 `config_builder.uc`（Stage B）执行透明代理、DNS 防环路、Fake-IP 与 API 探测流水线。
- **输出**：
  - 经 `sing-box check` 校验通过后原子替换的 `/var/run/nimbus/config.json`（权限 `0600`）；
  - 返回供 `nft_manager.uc`、`route_manager.uc`、`dns_manager.uc` 及 `/var/run/nimbus/state.json` 使用的构建上下文对象（编排配置额外附带 `active_kind: "composer"` 与 `composer` 摘要；`effective_outbound_mark` 在上下文内部为整数如 `255`，落盘 `state.json` 与返回 `status` 时格式化为十六进制字符串如 `"0xff"`；且 `state.json` 中 `apis` 严禁写入明文 `secret`，仅保留 `has_secret`）：
    ```json
    {
      "active_kind": "composer",
      "core_version": "1.14.4",
      "effective_outbound_mark": 255,
      "effective_proxy_mark": 1,
      "effective_route_table": 100,
      "effective_redirect_port": 7891,
      "effective_tproxy_port": 7892,
      "effective_dns_port": 5353,
      "inbound_sources": { "redirect": "auto", "tproxy": "user" },
      "fakeip": { "ipv4": ["198.18.0.0/15"], "ipv6": ["fc00::/18"] },
      "apis": {
        "singbox_api": { ... },
        "clash_api": { ... }
      },
      "composer": {
        "initialized": true,
        "node_sets": 1,
        "extracted_nodes": 12,
        "groups": 3,
        "manual_outbounds": 1,
        "inbounds": 0,
        "dns_servers": 3,
        "route_rules": 6,
        "rule_sets": 2
      },
      "warnings": []
    }
    ```

### 4.2 确定性合成流水线（按序执行）

#### Step 1：探测内核版本与解析源 JSON
执行 `<bin_path> version`，解析首行 `sing-box version <version>` 完整提取真实版本号（原样保留 `-alpha.N` / `-beta.N` / `-rc.N` 等预发布及构建后缀，仅规范化可选前导 `v`，严禁仅截断 `major.minor.patch`），并提取可选 `Environment` / `Revision` 信息；读取源 JSON 并校验顶层为合法对象。

#### Step 2：日志与防环路标记
- **日志覆写**：设置 `cfg.log = { ...(cfg.log || {}), disabled: false, level: uci.global.log_level, output: "/var/log/nimbus.log", timestamp: true }`（显式确保 `disabled: false`）。
- **防环路标记与全配置 `routing_mark` 静态安全审查**：
  - 使用 `ucode` 内置函数 `int(uci.proxy.outbound_mark, 16)` 解析 UCI `outbound_mark` 与 `proxy_mark`（严禁使用不存在的 `parseInt()`，并校验 `!common.isnan(...)`），并校验 `proxy.route_table` 处于合法范围 `1–252`（非法值立即返回 `E_VALIDATE_FAILED`）；实际生效的 `proxy_mark` 与 `route_table` 随 `outbound_mark`/`redirect_port`/`tproxy_port` 一并持久化至 `state.json.effective`，供访问控制热重载与 `hotplug` 路由自愈严格复用运行态值，杜绝未生效 UCI 变更导致策略路由与防火墙标记漂移。
  - 若 `cfg.route.default_mark` 已有非零整数值，校验其不得等于 `proxy_mark`（碰撞时立即中止并报校验错）；否则尊重原值作为 `effective_outbound_mark` 同步给 `nft_manager.uc`；若未设则写入 `cfg.route.default_mark = int(uci.proxy.outbound_mark, 16)`。
  - 遍历 `cfg.outbounds`、`cfg.endpoints`、`cfg.dns.servers`、`cfg.http_clients`、`cfg.ntp` 与 `cfg.certificate_providers` 中显式设置的 `routing_mark`：
    - 若任意对象设置 `routing_mark == proxy_mark`（即使开启 `meta skgid` 仍会命中内核 `ip rule fwmark $PROXY_MARK lookup $ROUTE_TABLE` 触发策略路由硬自环），立即中止合成并返回 `E_VALIDATE_FAILED`；
    - 当 `global.proxy_local == '1'` 且任意对象设置非零且不等于 `effective_outbound_mark` 的 `routing_mark` 时，写入诊断 `warning`。
  - 当 `global.proxy_local == '1'` 且 `cfg.dns.servers` 为空，同时存在以域名作为 `server` 的非直连出站或 `endpoint` 时，写入诊断 `warning`（提示 Go 退回系统解析器查 `dnsmasq` 存在冷启动互锁风险）。
  - 当检测到 Fake-IP 与 `dns.mode == 'dnsmasq_singbox'` 共存且 `global.proxy_local == '0'` 时，写入诊断 `warning`（提示路由器本机直接访问 Fake-IP 域名会进入不可路由黑洞，如需本机访问请使用本地代理入站或开启 `proxy_local`）。

#### Step 3：透明代理入站复用、补齐与冲突隔离（`tproxy_redirect`）
确保 `cfg.inbounds` 为数组。自动检测内核 IPv6 支持（`/proc/net/if_inet6` 且 `/proc/sys/net/ipv6/conf/lo/disable_ipv6 != 1`），定义通配监听地址 `default_listen = has_kernel_ipv6 ? "::" : "0.0.0.0"`（防止无 IPv6 内核时绑定 `::` 失败）。

1. **剥离冲突 `tun`**：移除 `inbounds` 中所有 `type == "tun"` 的项，将其 `tag` 收集至 `stripped_tags`。
2. **处理 `redirect` 入站**：
   - 查找首个 `type == "redirect"` 入站：
     - 若存在：复用之，读取 `listen_port`；若 `listen` 仅绑定 `127.0.0.1` 或 `::1`，在运行期改为 `default_listen` 并记录 warning；若内核启用 IPv6 且用户仅配置 `"0.0.0.0"`（且无独立 IPv6 `redirect` 入站），写入明确 warning 提示而保留用户原意；标记来源为 `"user"`。
     - 若不存在：校验 `uci.proxy.redirect_port` 未被已有入站占用后，追加 `{ "type": "redirect", "tag": "nimbus-redirect-in", "listen": default_listen, "listen_port": <uci.proxy.redirect_port> }`，标记来源为 `"auto"`。
3. **处理 `tproxy` 入站**：
   - 查找首个 `type == "tproxy"` 且承载 UDP（未设 `network`，或 `network == "udp"`，或数组含 `"udp"`）的入站：
     - 若存在：复用之，读取 `listen_port`（同上检查回环绑定并记录 `0.0.0.0` 双栈 warning）；标记来源为 `"user"`。
     - 若不存在：校验 `uci.proxy.tproxy_port` 未被已有入站占用后，追加 `{ "type": "tproxy", "tag": "nimbus-tproxy-in", "listen": default_listen, "listen_port": <uci.proxy.tproxy_port>, "network": "udp" }`，标记来源为 `"auto"`。
4. **Tag 重映射**：若 `stripped_tags` 非空，**递归遍历** `cfg.route.rules` 与 `cfg.dns.rules`（包含嵌套在 `type == "logical"` 规则 `rules` 子数组内的规则），将 `inbound` 字段（支持字符串或字符串数组）内命中的旧 `tun` tag 替换为当前生效的 `[redirect_tag, tproxy_tag]` 并去重。

#### Step 4：本地 DNS 入站与上游 DNS 自动识别（全 `dns.mode` 统一处理 `type: "local"`）
1. **仅当 `dns.mode == 'dnsmasq_singbox'` 时**：校验 `cfg.dns.servers` 非空，并查找是否已有可通过 IPv4 回环访问（`listen` 为 `127.0.0.1` / `0.0.0.0` / `::`）、支持 UDP（未设 `network`、`network == "udp"` 或含 `"udp"`）且在 `route.rules` 中被 `action: "hijack-dns"` 引用的 `type == "direct"` 入站：
   - 若存在：复用其 `listen_port` 作为 `effective_dns_port`。
   - 若不存在：校验 `uci.dns.singbox_dns_port` 未与已有入站端口冲突后，追加 `{ "type": "direct", "tag": "nimbus-dns-in", "listen": "127.0.0.1", "listen_port": <uci.dns.singbox_dns_port> }`，并在 `cfg.route.rules` 最前端插入 `{ "inbound": ["nimbus-dns-in"], "action": "hijack-dns" }`。
2. **`type: "local"` 上游 DNS 自动识别与防环路（所有 `dns.mode` 统一生效）**：
   - 检查 `cfg.dns.servers` 中是否包含 `type == "local"`（或旧格式 `address == "local"`）条目。统一通过 `resolve_wan_upstream_dns()` 自动探测 OpenWrt 上游 DNS：
     - 读取 `ubus network.interface.dump` 中 `up === true` 的自动发现 `wan_interfaces` 的 `dns-server`（按默认路由 `metric` 排序），再扫描其他非回环 `up === true` 接口（`topology == 'main'` 时跳过受管 `lan_interfaces` 及其别名接口如 `lan6`，`topology == 'side'` 时优先读取 LAN 及其别名接口上游），最后读取 `/tmp/resolv.conf.d/resolv.conf.auto`；
     - 严格过滤回环（`127.0.0.0/8`、`::1`）、未指定（`0.0.0.0`、`::`）、链路本地、多播、路由器自身全部接口 IP 以及无 IPv6 内核时的 IPv6 地址，优先选用首个安全 IPv4（否则安全 IPv6），同时记录来源接口名 `server_interface`；
     - **已探测到安全上游 DNS**：将 `local` 条目运行期改写为 `{ "type": "udp", "server": <ip> }`（保留原 `tag`/`detour` 等字段，剥离 `prefer_go`/`address`/`address_resolver`/`strategy`），记录 `local_dns_source = 'wan'`、`local_dns_server = <ip>`、`local_dns_interface = <iface>`，**不产生误导性 Warning**；若自动识别为 `topology == 'side'` 且选中的上游 DNS 位于当前 LAN 子网内，写入防主旁路由成环 `warning` 提示；
     - **暂未探测到安全上游 DNS**：
       - **离线校验/预览（`validate_only == true`）**：保留原生 `type: "local"` 原样通过 `sing-box check`，记录 `local_dns_source = 'pending'`、`waiting_upstream = true` 并附加只读提示，不阻断离线编辑与保存；
       - **实际启动/重载（`validate_only != true`）**：先以保留 `type: "local"` 的配置执行 `sing-box check` 确认配置本身无语法或结构错误（若配置有误则立即报错进入 Fail Handler）；校验通过后返回 `code: "E_WAIT_UPSTREAM"`、`waiting_upstream: true`，由 `supervisor.uc` 切入事件驱动 `waiting` 状态（退出码 `12`），待 `hotplug` 检测到上游 DNS 就绪后自动拉起。

#### Step 5：Fake-IP 网段探测与 `cache_file` 路径规范化
- 遍历 `cfg.dns.servers`（现代 `sing-box` 1.12+ 规范格式），筛选 `type == "fakeip"` 的条目，收集 `inet4_range` 与 `inet6_range`，校验格式合法后输出至 `fakeip.ipv4` / `fakeip.ipv6`，交由 `nft_builder.uc` 写入 `fakeip_v4` / `fakeip_v6` Set。
- 当 `cfg.experimental.cache_file.enabled === true` 时：若 `path` 未设置或为非绝对路径，统一规范化为 `"cache.db"`（对应 `-D /var/run/nimbus` 下的 `/var/run/nimbus/cache.db`；原相对路径非空且不为 `"cache.db"` 时写入 `warning`）；若用户显式指定绝对路径（以 `/` 开头），仅裁剪首尾空白并原样保留。

#### Step 6：双 API 与 Dashboard 自动探测
1. **原生 sing-box API**：遍历顶层 `cfg.services`（数组），筛选 `type == "api"` 的条目：
   - 解析 `listen`、`listen_port`、`secret`、`tls`（`tls && tls.enabled === true` 则 `scheme = "https"`，否则 `"http"`）。
   - 解析 `dashboard` 三种官方合法形态：
     - `dashboard === true` -> `dashboard_enabled = true`, `dashboard_path = "/dashboard/"`
     - `type(dashboard) == "string" && length(dashboard) > 0` -> `dashboard_enabled = true`, `dashboard_path = "/dashboard/"`
     - `type(dashboard) == "object" && dashboard.enabled === true` -> `dashboard_enabled = true`, `dashboard_path = "/dashboard/"`（对象形态下 `enabled` 缺省值为 `false`）
     - 其他 -> `dashboard_enabled = false`
   - 安全与可达性标注：
     - `listen` 为 `127.0.0.1` 或 `::1` 时标记 `loopback_only: true`；
     - 非回环监听且 `secret` 为空时标记 `no_secret: true`。
2. **Clash API**：检查 `cfg.experimental.clash_api`：
   - 若存在且 `external_controller` 非空，兼容解析 `:9090`、`0.0.0.0:9090`、`[::]:9090`、`127.0.0.1:9090`、`[::1]:9090` 等格式提取 `listen` 与 `port`，解析 `secret`、`external_ui` 是否配置，并同步标注 `loopback_only` 与 `no_secret`。
   - **密钥隔离**：返回上下文可携带 `has_secret` 及仅供校验的摘要；写入 `/var/run/nimbus/state.json` 时剥离明文 `secret`，前端仅在用户点击复制控制面板配置时通过写权限 `api_secret` RPC 按需从 `/var/run/nimbus/config.json`（`0600`）读取。

#### Step 7：配置预校验与原子发布
1. 序列化写入 `/var/run/nimbus/config.json.tmp`（权限 `0600`）。
2. 执行 `<bin_path> check -c /var/run/nimbus/config.json.tmp -D /tmp/nimbus-check-dir`（使用独立临时工作目录，避免触碰在线运行进程持锁的 `/var/run/nimbus/cache.db`）并捕获标准错误输出。
3. 退出码为 `0` 时 `rename()` 原子替换 `/var/run/nimbus/config.json`（保持 `0600`）；非 `0` 时清理临时文件并保留错误文本供上层 Fail Handler 处理及记录至 `state.json`。

---

## 5. 列表源解析与访问控制热更新规范 (`access_config.uc` / `access_manager.uc` / `list_updater.uc`)

### 5.1 强类型文本解析器（`format == 'ip'` 与 `format == 'domain'`）

逐行去除 `\r`、裁剪空白、剥离 `#`/`//`/`;` 注释并跳过空行后，严格按 `list_source.format` 校验（禁止 HTML 内容）：

1. **`format == 'ip'`**：
   - **IPv4**：合法 IPv4 地址或 CIDR（前缀 `8–32`，严禁 `/0` 及 `< /8` 超网），清零主机位，且单主机前缀 `/32` 自动规范化为裸主机 IP（如 `1.1.1.1/32` -> `1.1.1.1`）以统一去重。
   - **IPv6**：合法 IPv6 地址或 CIDR（前缀 `16–128`，严禁 `/0` 及 `< /16` 超网），清零主机位，且单主机前缀 `/128` 自动规范化为裸主机 IP（如 `2400:3200::1/128` -> `2400:3200::1`）以统一去重。
   - **保留段/Fake-IP 双向重叠拦截**：与系统保留段或 `198.18.0.0/15` 重叠的条目一律拒收。
   - 按 `list_source.family`（`auto` / `ipv4` / `ipv6`）分拣至 `v4` 与 `v6`。
2. **`format == 'domain'`**：
   - 支持纯域名行、单/多别名标准 `/etc/hosts` 行（如 `0.0.0.0 a.example.com b.example.com`，逐个提取同行全部有效别名并忽略 `localhost` 等系统保留主机名）及 Adblock `||domain^` 整域语法（忽略 `!`、`[`、`@@` 元数据与白名单例外行；对 `$options` 修饰符实施安全过滤：仅接受安全的整域无条件修饰，凡含 `$badfilter`、`$dnstype=`、`$dnsrewrite=`、`$ctag=` 等撤销/记录类型限定/重写/客户端标签修饰符的规则一律忽略跳过，严禁误作整域黑洞处理）；剥离可选前导前缀 `+.`、`*.`、`.`、`domain:`、`full:` 及可选尾部 `.`，统一转小写。
   - 校验为合法多级域名（总长 `1–253`，每段标签 `1–63` 满足 `^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$`，顶级域长 `2–63` 且满足纯字母 `[a-z]+` 或 Punycode `xn--[a-z0-9-]+`（总长 `>= 6`），拒绝纯 IP 与通配符内嵌）。
3. **错误处理**：
   - 本地列表保存：校验不通过立即拒绝保存并返回前 10 条错误行详情，不覆盖原文件。
   - 远程列表拉取：要求有效条目数 `>= 1`；校验失败丢弃临时文件，保留原缓存与运行态规则不变。

### 5.2 远程拉取、差异化热更新与 `crond` 同步

1. 对每个已启用的 `type='url'` 源：使用 `curl -fsSL -z <cache>` 增量下载至 `/tmp`，经 5.1 严格校验且 `SHA256` 变化时原子替换 `/etc/nimbus/lists/cache/<id>.txt`。
2. **差异化无感热更新**：
   - 仅 `format == 'ip'` 列表源内容变化（且存量源的 `family`/`format` 未发生漂移）时：生成 `/var/run/nimbus/list_sets.nft`，严格按 `list_source.family` 仅对主表中实际存在的 `@src_<id>_v4` / `@src_<id>_v6` 执行 `flush set + add element` 事务热刷（不删表、不重启 `dnsmasq`、不重启 `sing-box`）；若存量源的 `family` 或 `format` 发生变更则跳过 `ip_sets_only` 直接全表重建。
   - 规则结构、设备策略或 `format == 'domain'` 列表源变化时：先原子刷新 `table inet nimbus`（迁移保留存量动态域名 Set 元素），再按配置文本内容直接比对按需同步 `dnsmasq` `99-nimbus-acl.conf`（内容未变时零操作跳过，同样不重启 `sing-box`）。
3. **定时同步管理**：根据 `access.auto_update` 与 `access.update_cron` 原子同步 `/etc/crontabs/root` 中带 `# nimbus-list-sync` 标记的定时项。

---

## 6. `dnsmasq` 托管与访问控制域名编译规范 (`dns_manager.uc`)

1. **UCI 上游接管与快照（`/etc/nimbus/dns_backup.json`）**：
   - 首次接管（`dns.mode` 为 `'dnsmasq_singbox'` 或 `'dnsmasq_custom'`）时备份所匹配 `dhcp.@dnsmasq` 节的 `_section` 标识及原始字段（`noresolv`、`resolvfile`、`server`、`cachesize`、`dnssec`、`rebind_protection`），已有快照绝不覆写（快照损坏时显式报错中止）。
   - `'dnsmasq_singbox'` 模式写入 `127.0.0.1#<port>`、`noresolv='1'`、`cachesize='0'`、`dnssec='0'`，按需关闭 `rebind_protection`；`'dnsmasq_custom'` 模式写入 `custom_servers`。
2. **访问控制动态域名规则编译（`99-nimbus-acl.conf` 位于 `dnsmasq` 受管 `tmpfs` `confdir`）**：
   - **能力探测**：执行 `dnsmasq --version` 精确检测编译特性是否包含独立词 `nftset`（排除 `no-nftset`）。若不支持 `nftset`，跳过全部 `nftset=` 与关联直连 `server=` 输出，仅保留 `block` 规则的 `local=/.../`，并在 `warnings` 中提示安装 `dnsmasq-full`。
   - **自上而下后缀遮蔽编译（Top-Down Suffix Shadowing）**：
     - 按 `access_rule` 顺序自上而下遍历所有域名条目（去重并执行父子后缀遮蔽：若父域已被前排规则认领，后排子域自动剔除；总有效域名上限 `50,000` 条）。
     - **`policy == 'block'`**：生成 `local=/d1/d2/.../`（直接返回 `NXDOMAIN`，不写入 IP 黑名单以杜绝共享 CDN IP 连坐误伤）。
     - **`policy == 'bypass'`**：生成 `nftset=/d1/.../4#inet#nimbus#dom_<id>_v4,6#inet#nimbus#dom_<id>_v6`；当 `dns.mode == 'dnsmasq_singbox'` 时同步生成 `server=/d1/.../<direct_dns_ip>`（复用 OpenWrt 探测到的安全上游 DNS），防止 `sing-box` 返回 Fake-IP 导致直连黑洞。
     - **`policy == 'proxy'`**：生成 `nftset=/d1/.../4#inet#nimbus#dom_<id>_v4,6#inet#nimbus#dom_<id>_v6`；若某子域名存在排在后排的父域名 `bypass`/`block` 规则，同步补发 `server=/sub.domain/#` 强制该子域回退走默认上游 DNS。
     - 单行严格控制在 `<= 512` 字节以内，杜绝触发 `dnsmasq` 1024 字节行缓冲截断。
   - **预检与按需重启（消除 `SIGHUP` 不重读 `confdir` 陷阱）**：
     - 比对新生成内容与在用 `99-nimbus-acl.conf` 文本是否一致：若 UCI 未变且文本一致，跳过 `dnsmasq` 操作（0 开销）。
     - 若 `99-nimbus-acl.conf` 发生变化，先写入临时文件并执行 `dnsmasq --test -C <tmp>` 语法预检；通过后原子 `rename()` 并执行 `/etc/init.d/dnsmasq restart` 使新 `confdir` 规则立即生效。
3. **无损还原（服务停止、`fail_open='1'` 回落直连或包卸载 `prerm`）**：
   - 删除受管 `confdir` 下的 `99-nimbus-acl.conf`；若 `/etc/nimbus/dns_backup.json` 存在则优先按 `_section` 完整恢复原 `dhcp.@dnsmasq` 节并删除快照；随后重启/重载 `dnsmasq`。

---

## 7. `sing-box` 内核管理与架构映射规范 (`core_manager.uc`)

### 7.1 OpenWrt 架构精准映射表

读取 `/etc/openwrt_release` 的 `DISTRIB_ARCH`（回退结合 `uname -m`）并检测 `/lib/ld-musl-*.so.1` 判定 `libc` 与浮点 ABI：
- 对 32 位 ARM（`armv7`/`armv6`/`armv5`），前置检测 `/lib/ld-musl-armhf.so.1` 是否存在：若存在（硬浮点）优先匹配 `-musl.tar.gz`，若为软浮点（仅 `/lib/ld-musl-arm.so.1`）则直接选用纯 Go 静态非 `-musl` 资产 `sing-box-<ver>-linux-<target>.tar.gz`；
- 其余架构在检测到 `musl` 时优先匹配 `sing-box-<ver>-linux-<target>-musl.tar.gz`，若目标仓库资产无 `-musl` 后缀则回退匹配 `sing-box-<ver>-linux-<target>.tar.gz`（安装前均须通过可执行测试验证）。

| OpenWrt `DISTRIB_ARCH` 匹配前缀 | `sing-box` Release `<target>` |
| :--- | :--- |
| `x86_64` | `amd64` |
| `i386_*` | `386` |
| `aarch64_*` | `arm64` |
| `arm_cortex-a7*`, `arm_cortex-a9*`, `arm_cortex-a15*`, `arm_cortex-a5*`, `arm_cortex-a8*` | `armv7` |
| `arm_arm1176*`, `arm_mpcore*` | `armv6` |
| `arm_arm926*`, `arm_xscale*` | `armv5` |
| `mipsel_*` | `mipsle-softfloat` |
| `mips_*` | `mips-softfloat` |
| `mips64el_*` | `mips64le` |
| `mips64_*` | `mips64` |
| `riscv64_*` | `riscv64` |
| `loongarch64*` | `loong64` |

### 7.2 托管双槽位、系统内核自动发现与安全切换流水线

1. **统一单字段激活模型（`core.active_bin`）与严格 Fail-Fast**：
   - 托管目录 `core.bin_dir`（默认 `/etc/nimbus/bin`）下独立维护 `<bin_dir>/sing-box-stable`（托管正式版）与 `<bin_dir>/sing-box-prerelease`（托管预发布版）两个槽位；当前生效二进制由唯一 UCI 字段 `core.active_bin` 指定。
   - **首次安装初始化（`uci-defaults/99-nimbus`）**：仅在包初始化阶段，若 `core.active_bin` 为空且 `<bin_dir>/sing-box-stable` 与 `<bin_dir>/sing-box-prerelease` 均不存在，扫描标准系统目录并自动将首个有效的规范路径（`realpath`）写入 `core.active_bin`。
   - **运行期严格 Fail-Fast**：`resolve_active_core_bin()` 仅信任 `core.active_bin`，**严禁隐式回退**到系统内核或其他槽位；当 `active_bin` 为空或指向不存在/不可执行文件时直接报错并引导用户前往 Core 页面选择或安装内核。
2. **系统预装 `sing-box` 自动发现与只读保护**：
   - 自动扫描标准目录（`/usr/bin`、`/usr/sbin`、`/usr/local/bin`、`/bin`）及环境变量 `$PATH` 中的目录查找 `sing-box`（不做全盘递归扫描）；
   - 跟随符号链接做 `stat` 校验（须为存在的普通文件且具备可执行权限，自动过滤断链）；经 `realpath` 规范化后，排除所有位于 `realpath(core.bin_dir)` 内部的文件（含指向托管目录的符号链接）；
   - 按 `realpath` 与 `(dev, ino)` 双维度去重，以规范化绝对路径展示所有不同的系统 `sing-box` 实例；
   - **严格只读边界**：`core_install`、`core_remove` 与 `core_check_update` 仅作用于 `core.bin_dir/sing-box-{stable,prerelease}`，严禁修改、覆盖或删除任何系统预装或外部路径的二进制文件。
3. **版本发布类型分类（`release_type`）**：
   - `probe_core_version()` 解析 `<bin> version` 首行完整版本串后统一分类：纯 SemVer `^[0-9]+\.[0-9]+\.[0-9]+(\+[0-9A-Za-z.-]+)?$` 归类为 `'stable'`；带预发布后缀 `^[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.-]+(\+[0-9A-Za-z.-]+)?$` 归类为 `'prerelease'`；无法识别的自定义版本串归类为 `'unknown'`。
4. **版本查询**：
   - API 请求统一携带 `Accept: application/vnd.github+json`，并在本机存在 `gzip` 时携带 `Accept-Encoding: gzip` 后按魔数（`0x1f 0x8b`）自动通过 `gzip -dc` 解压（不依赖 `libcurl` 的 `zlib` 编译选项），大幅缩减 `sing-box` 多资产 Release JSON 的传输体积与解析开销；版本查询使用有界超时（单次 `--connect-timeout 6 --max-time 12`，`core_check_update` 总预算 `15s`），确保始终在 LuCI 默认 `20s` `rpctimeout` 内返回明确 `E_NETWORK` 错误而不触发浏览器 `XHR request timed out`（后台 `core_install` 下载大体积二进制仍保持 `15s`/`180s` 超时）。
   - `channel == 'all'`：单次请求 `GET https://api.github.com/repos/<repo>/releases?per_page=6` 并一次性解析提取最新 `stable`（`draft == false && prerelease == false`）与最新 `prerelease`（`draft == false && prerelease == true`）；仅当首页 6 条中缺失某一通道且剩余时间预算充裕时，分别按需回退请求 `releases/latest` 或 `releases?per_page=6&page=2`。
   - `channel == 'stable'`：`GET https://api.github.com/repos/<repo>/releases/latest`（且要求 `draft == false && prerelease == false`）。
   - `channel == 'prerelease'`：`GET https://api.github.com/repos/<repo>/releases?per_page=6`（首页无预发布条目且预算充裕时回退 `page=2`），严格选取首条 `draft == false && prerelease == true` 的预发布版本（专职追踪 `alpha`/`beta`/`rc`，不被旧分支正式版补丁覆盖）。
   - 若 `core.download_via_proxy == '1'` 且本地代理入站可用，版本查询与资产下载均附加 `--proxy`；若配置了 `core.mirror_prefix`，对资产下载 URL 拼接镜像前缀。API 失败时直接返回明确 `E_NETWORK` 错误。
5. **三阶段真实体积空间检查（严格原子替换 + 3 MiB 安全余量，零估算倍率）**：
   - 统一保留最小安全余量 `SPACE_RESERVE_BYTES = 3 MiB`，不依赖经验解压倍率。
   - **下载前预检**：GitHub 安装按压缩包真实大小 `asset_size` 校验下界：`/tmp` 与目标目录 `core.bin_dir` 均需 `>= asset_size + 3 MiB`（`same_fs == true` 时仅校验 `asset_size + 3 MiB`，缺失 `asset_size` 时仅校验 `3 MiB` 余量）。
   - **解压前精确预检**：GitHub 下载或本地上传得到 `.tar.gz` 后，直接读取 Gzip 末尾 4 字节（RFC 1952 `ISIZE`）获取精确解压体积（截断或 `ISIZE <= 0` 立即 `E_VALIDATE_FAILED` fail-fast），校验 `/tmp` 与目标目录均满足 `>= ISIZE + 3 MiB`（`same_fs == true` 仅校验 `ISIZE + 3 MiB`）；裸二进制上传通过同文件系统 `rename()` 零拷贝暂存。
   - **解压后落盘复检**：解压出 `sing-box` 裸二进制并通过 `<tmp_bin> version` 校验后，立即清理原始压缩包释放 `/tmp` 空间，随后按实际二进制体积 `bin_size` 复检目标目录可用空间：`same_fs == true` 仅需 `>= 3 MiB` 余量（随后直接同文件系统零拷贝 `rename()` 原子替换），跨文件系统要求 `>= bin_size + 3 MiB`。任一阶段不足均立即中止并返回 `E_DISK_SPACE`（以 `MiB` 展示需求与可用空间）。
6. **下载、本地上传自动分槽与可执行验证**：
   - 下载至独立临时目录 `/tmp/nimbus-core-dl/`（本地上传同样支持 `.tar.gz` 压缩包或裸二进制）。
   - 若 Release 资产包含校验文件（如 `SHA256SUMS` / `checksums.txt` / `.sha256`）或 GitHub API 资产对象提供 `digest`（`sha256:...`），强制校验压缩包 `SHA256`，不匹配立即中止。
   - 解压提取 `sing-box` 可执行文件，赋予 `0755` 权限，执行 `<tmp_bin> version` 验证退出码为 `0` 且输出首行包含 `sing-box version <version>`。
   - **本地上传自动识别槽位**：`source == 'upload'` 时无需指定 `channel`（省略时由后端基于 `<tmp_bin> version` 探测出的 `release_type` 自动路由：`'prerelease'` 落入 `<bin_dir>/sing-box-prerelease`，`'stable'` 或 `'unknown'` 落入 `<bin_dir>/sing-box-stable`）。
7. **严格原子替换、按需重载、停服释放空间与安全切换**：
   - **严格原子替换**：确保 `core.bin_dir` 存在；当临时文件与 `core.bin_dir` 位于同一文件系统时直接 `chmod(0755)` 后 `rename()` 零拷贝原子替换 `<slot_bin>`；跨文件系统时先复制至同目录临时文件 `<slot_bin>.new.<pid>.<seq>` 并 `chmod(0755)`，再 `rename()` 原子替换 `<slot_bin>`，绝不先删旧文件再拷贝，完成后清理 `/tmp/nimbus-core-dl/`。
   - **低 ROM 停服删旧释放空间**：当服务未运行（`state.json` 非 `preparing`/`waiting`/`running`/`lockdown` 且 `sing-box.pid` 无存活进程）时，允许通过 `core_remove` 删除当前激活的托管槽位二进制，并同步清空 `core.active_bin` 与 `state.json.core`，便于单槽位低 ROM 设备先停服释放空间再安装新内核；服务运行期间仍强制拒绝删除激活槽位（返回 `E_CONFLICT`）。
   - **分开更新互不干扰**：仅当被更新/安装的托管槽位路径正是当前 `core.active_bin` 且服务处于 `running` 态时，自动触发服务平滑重载；更新非激活槽位（或当前激活的是系统内核时安装/更新托管槽位）不触发服务重载、不断流。
   - **防断网切换预检（`core_switch`）**：按目标 `bin_path` 切换 `core.active_bin`（仅允许受管槽位路径或已发现的系统内核规范路径）。若服务处于 `running`、`lockdown` 或 `waiting` 态且已配置活动 Profile/Composer，先使用目标二进制在隔离目录 `/tmp/nimbus-check-dir` 执行完整合成与 `sing-box check` 预校验；校验不通过立即返回 `E_VALIDATE_FAILED` 并保持原内核继续在线运行，防止不兼容配置触发 Lockdown。

---

## 8. 订阅配置管理与定时同步规范 (`profile_updater.uc`)

负责处理所有 `type == 'subscription'` 的 `config profile` 远程拉取、预校验与定时更新：

1. **拉取与预校验（按 `as_config` 与当前活动配置自适应）**：
   - 使用 `curl -fsSL --proto =http,https --proto-redir =http,https --max-filesize 10485760 --connect-timeout 15 --max-time 60 -A <profile.user_agent>` 下载至唯一临时文件（`/tmp/nimbus-sub-<id>.tmp.<pid>.<seq>`）；当 `profile.via_proxy == '1'` 且本地代理入站可用时附加 `--proxy`。
   - **当 `profile.as_config == '1'`**：要求下载内容为合法顶层 JSON 对象，并调用 `config_builder.uc` 在每次校验独立的临时目录（`/tmp/nimbus-check-dir.tmp.<pid>.<seq>`）执行完整合成与 `sing-box check` 校验；若该订阅同时被当前生效的编排配置启用为节点源，亦需校验编排合成通过。
   - **当 `profile.as_config == '0'`**：支持完整配置对象（`{ "outbounds": [...] }`）或纯出站 JSON 数组（`[...]`），至少校验含非空有效出站条目；若当前生效配置为编排配置且存在启用的 `node_sets` 引用该订阅（`ns.enabled === true && ns.profile_id == id`），则以内存候选文档替换该源并执行完整 Stage A + Stage B 合成及 `sing-box check` 校验。
   - 任何校验失败均直接丢弃临时文件，**严禁覆写** `/etc/nimbus/profiles/<filename>`。
2. **哈希比对与原子替换**：
   - 下载与预校验在互斥锁外执行，提交阶段获取 `nimbus.lock` 后重新读取 UCI 与激活编排状态（防止下载期间切换 `as_config` 或修改激活编排造成 TOCTOU 漏检）；计算临时文件与现有 `/etc/nimbus/profiles/<filename>` 的 `SHA256`：哈希一致则记为 `"unchanged"` 不触发写盘；仅当变化时写入同目录临时文件并 `rename()` 原子替换，确保闪存零无效磨损。
   - 若该订阅正是当前 `global.active_profile`（`as_config == '1'`），或被当前生效的 `config composer` 启用为节点源，且服务处于 `running` 或 `waiting` 态，在**释放 `nimbus.lock` 后**自动触发运行期配置重建与平滑重载（避免与 `supervisor.uc --prepare-reload` 死锁）。
3. **定时调度（每小时分发器）**：
   - 因标准 5 段 Cron 无法精确表达任意小时周期（UCI `update_interval_hours` 为 `1`–`720`），当存在至少 1 个启用 `auto_update == '1'` 的订阅时，在 `/etc/crontabs/root` 注册一条每小时整点触发的任务（`0 * * * * ... # nimbus-profile`）。
   - 分发器遍历所有 `type == 'subscription'` 且 `auto_update == '1'` 的配置，检查 `(now - stat(file).mtime) >= update_interval_hours * 3600`（文件不存在视作立即到期），到期则执行 1–2 步更新流程。

---

## 9. 进程监督器与日志轮转规范 (`supervisor.uc`)

由 `/etc/init.d/nimbus` 通过 `procd` 直接启动（**不开启 `procd_set_param respawn`**），采用纯 `ucode` + `uloop` 实现：

1. **进程托管、缓存还原与 PID**：启动 `sing-box` 前，若 `/var/run/nimbus/config.json` 未显式指定绝对 `experimental.cache_file.path`、`/var/run/nimbus/cache.db` 不存在且 `/etc/nimbus/cache.db` 为非空普通文件，原子还原至 `/var/run/nimbus/cache.db`（权限 `0600`）；随后注入 `GOMEMLIMIT` 与 `GOGC=50`，拉起 `sing-box run -c /var/run/nimbus/config.json -D /var/run/nimbus`，将真实子进程 PID 写入 `/var/run/nimbus/sing-box.pid`。
2. **主动停机、缓存回写、等待退出与异常崩溃区分**：
   - 通过 `uloop.signal` 捕获 `SIGTERM` / `SIGINT`：置 `stopping = true`，向 `sing-box` 发送 `SIGTERM`（最多等待 5 秒后发送 `SIGKILL`），按自身 PID 校验清理 `sing-box.pid`（严禁误删新启动实例的 PID）后干净退出，**不触发** Fail Handler；`init.d/nimbus` 声明 `procd_set_param term_timeout 10` 确保 `procd` 不提前 `SIGKILL` 监督器。
   - `init.d/nimbus` 在 `service_stopped()`（`rc.common` 保证在 `procd_kill` 之后无条件执行）中先调用 `supervisor.uc --wait-exit >/dev/null || true`（`ucode` 内部 `sleep(50)` 轮询最多 6s，避免 BusyBox `sleep` 不支持小数及 `restart` 并发抢端口），随后执行 `supervisor.uc --stop >/dev/null`（保留 stderr 诊断输出并向上传递拆表/还原异常退出码，卸载钩子 `prerm` 另行兜底非阻塞）。`cmd_stop()` 先以 `10s` 超时尝试获取互斥锁：若停机前 `state` 为 `running`，先执行 `cache.db` 持久化回写（确认进程已退出、未配置显式绝对 `cache_file.path`、`SHA256` 相对 `/etc/nimbus/cache.db` 有变化且目标闪存剩余空间可查且 `>= 文件体积 + 512 KiB` 时原子回写权限 `0600`；回写成功或内容已一致时清理 `/var/run/nimbus/cache.db` 释放 `tmpfs`），再正常持锁完成拆表、清路由与还原 `dnsmasq` 后统一写入一次最终 `state: "stopped"`；仅在锁超时无锁强制拆机（`!lock_fh`）时先于拆机前提前写入 `state: "stopped"` 以阻断并发 `hotplug` 自愈或唤醒重入，并在拆机完成后再次写入最终状态与全部警告/错误并返回非零退出码，严禁停机留残。`delete_table()` 直接以参数数组执行 `nft 'add table inet nimbus; delete table inet nimbus'`（`/tmp` 写满时绕过临时输出文件直接 `system()` 执行），仅在主原子删表返回正退出码（`res.rc > 0`，如内核 `EBUSY`；绝不在负值超时或 spawn 失败如 `-9` 时重入）时，再以参数数组执行仅含 `flush table inet nimbus`（不写 `add table`，绝不凭空创建僵尸空表）的独立事务清空规则，使现有基础链回落至 `policy accept`，且所有 `res.rc != 0` 均向上返回 `{ ok: false }`。
3. **崩溃重试窗口、开机前置护栏、退出码与 Fail Handler**：
   - `/etc/init.d/nimbus-guard`（`START=18`，早于 `S19dnsmasq` 与 `S20network`）在开机阶段检查 `/etc/init.d/nimbus enabled`、`global.enabled == '1'` 且 `fail_open != '1'` 后调用 `supervisor.uc --boot-guard`，抢先载入极简静态护栏并写入 `state: "preparing"`、`static_guard: true`，彻底消除开机空档期泄漏窗口。
   - 若非 `stopping` 下 `sing-box` 异常退出，内部维护重试窗口（默认阈值 `60s`、退避 `1s`、最多重试 `3` 次）：窗口内瞬时崩溃直接拉起并更新 `sing-box.pid`，期间防火墙表与路由保持在线零泄漏。
   - 连续崩溃耗尽重试上限时，清理 `sing-box.pid`，获取锁并调用统一 Fail Handler（`fail_open='0'` 时原地保留现行 `tproxy_redirect` 表、`table 100` 路由与 `dnsmasq` 并写入 `state: "lockdown"`、`static_guard: false`，若主表缺失则降级加载极简静态护栏；`fail_open='1'` 删表清路由并还原 `dnsmasq`，写入 `state: "stopped"` 与 `last_error`）后主动退出，由 `procd` 保持停止态不再拉起。
   - `--prepare-reload` / `--prepare-restart` 在互斥锁超时时返回独立退出码 `11`（不调用 Fail Handler）：`init.d/nimbus` 跳过 `procd_kill` 保护健康运行中的 `sing-box`，`luci.nimbus.uc` 将 `rc=11` 映射为 `E_LOCKED` 交由前端自动重试。
   - `--prepare-reload` / `--prepare-restart` 在当前存在健康运行中的 `sing-box`（`old_state.state == 'running'` 且 PID 存活）且新配置前置校验（接口校验、缺失内核、`sing-box check`）失败时，**不触碰已生效的规则表、路由与 `dnsmasq`**，仅写入 `last_error` 并返回退出码 `13`：`init.d/nimbus` 跳过 `stop_daemon_only` 直接返回 `1`，保持旧服务无中断、零泄漏运行。
   - `--prepare-start` / `--prepare-reload` / `--prepare-restart` 在配置通过 `sing-box check` 校验但 `type: "local"` 尚无可用上游 DNS 时返回退出码 `12`：按 `fail_open` 处理（`fail_open='0'` 加载极简静态护栏、清路由并还原 `dnsmasq`，写入 `state: "waiting"`、`static_guard: true`；`fail_open='1'` 清表清路由还原 `dnsmasq`，写入 `state: "waiting"`、`static_guard: false`），`init.d/nimbus` 立即正常返回 `0`（不拉起 `procd` 进程、不阻塞开机），等待 `hotplug` 唤醒启动。
   - `init.d/nimbus` 显式覆写 `restart()` 与 `reload_service()` 共享在线切换逻辑：`restart()` 通过 `--prepare-restart` 原子刷新规则（`reset_counters: true`）并在成功后仅执行 `procd_kill` + `--wait-exit` + `--persist-cache`（在 `nimbus.lock` 保护下按需回写 `cache.db` 并保留内存副本供新实例直接复用）停止旧进程再重新 `start`，不调用 `stop` / `service_stopped()`，避免删表引发 Fail-Closed 泄漏窗口；前置预检失败（`rc=13`）或锁忙（`rc=11`）时跳过 `stop_daemon_only` 保护健康旧进程；进入 `waiting`（`rc=12`）或数据面应用失败时则保留护栏并停止旧进程。
4. **日志滞回截断轮转**：
   - 注册 `30s` 周期 `uloop.timer` 检查 `/var/log/nimbus.log` 大小：当体积超过 `524288` 字节（`512KB`）时，就地截取末尾 `262144` 字节（`256KB`，并对齐至首个 `\n` 完整行首），通过原地回写 + `f.truncate()` 完成截断；利用 `sing-box` 原生 `O_APPEND` 打开日志文件的特性，杜绝管道转发开销、空洞文件及删除 inode 导致的内存泄漏。

---

## 10. 内核与 OpenWrt 工程防坑铁律（经真核对抗审查沉淀）

本节沉淀在 OpenWrt 25.12+（`nftables 1.1.1+` + `dnsmasq 2.93` + 真核 VRF/veth 抓包）对抗审查中实证定位的关键底层陷阱，后续任何重构均严禁违背：

1. **`tproxy` 的 `NFT_BREAK` 穿透效应**：Linux 内核 `nft_tproxy_eval()` 在透明套接字缺失时不会执行同规则后续动作，而是直接跳向链中下一条规则。严禁把 `tproxy` 与其他状态写入/兜底规则混写在同一主链；必须以独立的 3 行尾部序列（`meta nfproto ipv4 ... tproxy ip ... accept`、`meta nfproto ipv6 ... tproxy ip6 ... accept`、尾随无条件 `drop`；`has_output_udp` 时封装为共享子链 `acl_proxy_udp`，否则置于 `prerouting_tproxy` 链尾）彻底隔断穿透，杜绝 `@fakeip_v6` 落入 `@reserved_v6` 覆写 `ct mark=0x10` 或携带 `fwmark` 误入本机 `dnsmasq :53` / `WireGuard`。
2. **`prerouting_acl` 必须早于 `-100`（`nf_nat_inet_fn()`），且 `prerouting_tproxy` 必须在 `fw4::dstnat` 之后**：Linux 内核 `nf_nat_register_fn()` 会把全部 `type nat` 链（无论声明 `-99`/`dstnat`/`-97`）合并挂入优先度固定为 `NF_IP_PRI_NAT_DST = -100` 的单一调度器 `nf_nat_inet_fn()` 中按优先级顺序求值并短路，因此所有依赖 `prerouting_acl` 写入 `ct mark` 再在 `prerouting_tcp`（`type nat`）读取的架构，必须将 `prerouting_acl` 置于 `dstnat - 10`（`-110`，晚于 `mwan3`/`pbr` 的 `-150` 且严格早于 `-100`）；反之 UDP TPROXY 若放在 `dstnat` 之前会导致 `fw4` UDP DNAT / `prerouting_dns` 的第 1 包在 `ct status dnat` 置位前被抢走（首包脑裂），故将 `prerouting_tproxy`（`type filter`）放在 `dstnat + 4`（`-96`，在 `-100` `nf_nat_inet_fn()` 之后），并在 `forward_acl` 的 `0x20` 防泄漏段前置 `ct status dnat return`（严格置于 `0x30` 阻断之后），同时对 `prerouting_acl`、`prerouting_tproxy` 与 `forward_acl` 补齐 `ct state invalid,untracked return` 保护，防止 `ct == NULL` / `invalid` 穿透及旁路由非对称 TCP 跌入线性扫描退化。
3. **`prerouting_tproxy` 必须保留 `fib daddr type ... return` 保护，而 `prerouting_acl` 与 `output_udp` 可前置缓存 `ct mark` 快路径**：若在执行 LAN UDP TPROXY 前省略 `fib daddr type local return`，当 PPPoE 重连期间 WAN IP 暂未就绪而 LAN 侧持久化 UDP 流（如 WireGuard 保活）率先缓存 `ct mark 0x20` 后，WAN IP 恢复后该 5 元组仍会被永久劫持黑洞；因此 `prerouting_tproxy` 必须始终在 TPROXY 之前保留 `fib daddr type { local, broadcast, multicast, anycast } return` 与 `@lan_v4`/`@lan_v6` 绕行。而 `prerouting_acl` 仅负责首包裁决写 `ct mark`、不执行劫持动作，且 `prerouting_tcp` 仅对新建连接生效，因此在无活跃 `lan_device` 规则且 `lan_device_mode == 'default_proxy'` 时，将全部有效缓存 `ct mark` 返回规则前置至 `ct direction reply return` 之后（`meta mark`/`ct state invalid,untracked`/`fib` 之前）完全安全；`output_udp` 将两条 `ct mark` 快路径前移至 `fib` 之前以消除本机已建立 UDP 流的每包 FIB 查找（接受本机进程向从远端变为本机新 WAN IP 复用同一 UDP 五元组的极低概率边缘权衡）。
4. **启动/重载永远“先路由、后规则”**：若先装 `table inet nimbus` 再建 `ip rule`/`table 100`，或重载时先删正在生效的 `ip rule`，未命中 TPROXY 或 `output_udp` 打标包将沿 `main` 表直接漏出 WAN。
5. **OpenWrt `dnsmasq` 默认 `rebind_protection='1'` 会 100% 吞掉 `fc00::/18`**：`dnsmasq` 将 RFC 4193 `fc00::/7` 视作私有重绑定空间且无 IP 前缀白名单选项；`dns.mode='dnsmasq_singbox'` 仅当生效 Fake-IP 与私有/ULA 网段重叠时按需关闭 `rebind_protection` 并支持旧备份补录无损还原。
6. **旁路由 IPv6 无 `send_redirects` sysctl 且 `all.rp_filter=0` 有副作用**：IPv6 必须靠 `nft` 丢弃发往 `@lan_ifaces` 的 `icmpv6 type nd-redirect` 防止客户端绕过旁路由；IPv4 严禁修改 `all.rp_filter`（会削弱 WAN 侧严格 RPF），利用 Linux `max(all, dev) = max(1, 2) = 2` 仅在开启严格 RPF 时为 LAN 设备设宽松值 `2`。
7. **IP 列表源必须防超网折叠且严禁 `O(N²)` 去重**：`1.0.0.0/1 + 128.0.0.0/1` 经 `nftables auto-merge` 会折叠为 `0.0.0.0/0` 击穿代理与 Lockdown，必须执行双向重叠拦截 + 最小前缀限制（v4 `>= 8`、v6 `>= 16`）；`nft_builder.uc` 必须用 `O(1)` 哈希去重（8500 条列表 `O(N²)` 在嵌入式路由器可卡死 20–45s 并打爆 5s 锁超时）；保留 `auto-merge`（不在 `ucode` 手写易溢出的 128 位 IPv6 区间合并）。
8. **OpenWrt `rc.common` / BusyBox / `apk` 生命周期铁律**：
   - `/etc/rc.common` 的 `stop()` 先跑 `stop_service` 再异步 `procd_kill`，最后无条件跑 `service_stopped`——因此清理必须在 `service_stopped()` 执行并先等旧进程退出；
   - OpenWrt BusyBox `sleep` 不支持小数（`sleep 0.1` 直接报错）且无 `usleep`，等待逻辑必须放在 `ucode`（`supervisor.uc --wait-exit`）；
   - `apk upgrade` 不执行 `pre-deinstall`（`prerm` 仅在 `apk del` 时运行），并在 `post-upgrade` 携带 `PKG_UPGRADE=1` 调用 `postinst` 执行无删表原子 `restart`，全程消除升级期间 Fail-Open 泄漏窗口；
   - BusyBox `ip -6 route show table <N>` 对 `local` 路由输出为空而 `ip -6 route show table all` 正常输出，`ensure_routes()` 必须支持空输出回退检查 `table all`。