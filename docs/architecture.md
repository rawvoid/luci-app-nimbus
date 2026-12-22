# System Architecture — luci-app-nimbus

本文档定义 `nimbus`（核心包）与 `luci-app-nimbus`（前端包）的系统分层架构、拓扑适配矩阵、完整生命周期状态机、存储分层模型以及 `apk` CI/CD 发布架构。

---

## 1. 分层架构总览

系统划分为**控制面（Control Plane）**、**数据面（Data Plane）**与**分层存储面（Storage Plane）**，核心逻辑全部运行在 OpenWrt 原生 `ucode` 运行时上。

```text
+-----------------------------------------------------------------------+
|  Browser (LuCI Client-side JS: /www/luci-static/resources/view/nimbus)|
+-----------------------------------+-----------------------------------+
                                    | ubus (HTTP/JSON-RPC, ACL protected)
                                    v
+-----------------------------------------------------------------------+
|  Control Plane                                                        |
|  +-----------------------------+   +-------------------------------+  |
|  | rpcd-mod-ucode              |   | procd (/etc/init.d/nimbus)    |  |
|  | /usr/share/rpcd/ucode/      |   | -> supervisor.uc (ucode)      |  |
|  | luci.nimbus.uc (非阻塞)     |   | hotplug.d | crond (list/sub)  |  |
|  +--------------+--------------+   +---------------+---------------+  |
|                 |                                  |                  |
|                 v                                  v                  |
|  +-----------------------------------------------------------------+  |
|  | /usr/share/nimbus/*.uc  (受 /var/run/nimbus/nimbus.lock 串行保护) |  |
|  |  config_composer | config_builder | nft_builder   | nft_manager   |  |
|  |  fw4_diag        | route_manager  | dns_manager   | access_config |  |
|  |  access_manager  | list_updater   |profile_updater| core_manager  |  |
|  |  runtime_ctx     | state_store    | supervisor    | rpc_worker    |  |
|  |  rpc_transport   | network        | common                          |  |
|  +--------+---------------+---------------+---------------+--------+  |
+-----------|---------------|---------------|---------------|-----------+
            |               |               |               |
            v               v               v               v
+-----------------------------------------------------------------------+
|  Data Plane (内核态 + sing-box)                                        |
|  +-------------------+  +-------------------+  +-------------------+  |
|  | table inet nimbus |  | Policy Routing    |  | dnsmasq (UCI)     |  |
|  | (完全独立于 fw4)  |  | ip -4/-6 rule     |  | 备份/接管/无损还原 |  |
|  | 双栈访问控制 Set  |  | table 100 (TPROXY)|  | 域名分流/拦截      |  |
|  +---------+---------+  +---------+---------+  +---------+---------+  |
|            |                      |                      |            |
|            +----------+-----------+----------------------+            |
|                       v                                               |
|            +---------------------+                                    |
|            | sing-box (由        |  <-- -D /var/run/nimbus            |
|            | supervisor.uc 托管) |      GOMEMLIMIT / RLIMIT_NOFILE    |
|            | REDIRECT + TPROXY   |      sing-box.pid                  |
|            +---------------------+                                    |
+-----------------------------------------------------------------------+
```

### 1.1 统一活动配置与两阶段配置合成管线

`nimbus` 不设全局「配置模式」，仅由单一 UCI 指针 `global.active_profile` 指定当前生效配置（按目标 Section 类型自动分流）：
- **编排配置（`config composer` 多实例）**：读取 `/etc/nimbus/composers/<filename>`（权限 `0600`）+ 共享 `/etc/nimbus/profiles/*.json`（按需提取非组出站节点）-> **Stage A** `config_composer.uc`（多源过滤提取、出站组展开与兜底、结构化编排与 RFC 7396 `override` 合并）-> **Stage B** `config_builder.uc` -> `/var/run/nimbus/config.json`。
- **独立订阅 / 本地配置（`config profile` 且 `as_config='1'`）**：读取 `/etc/nimbus/profiles/<filename>` -> **Stage B** `config_builder.uc`（透明入站复用/补齐、DNS 防环路、规则动作与双 API 探测、`sing-box check`）-> `/var/run/nimbus/config.json`。

---

## 2. 单仓库多包（Monorepo Feed）边界设计

仓库根目录符合 OpenWrt Feed 规范，对外产出全架构通用包（`PKGARCH:=all`）：

### 2.1 `nimbus`（核心服务包）
- **职责**：UCI 默认配置、服务生命周期管理、防火墙独立表、策略路由、DNS 托管、内核态访问控制（多源列表与域名规则）与订阅热更新、内核下载与校验、`rpcd` ucode 接口。
- **独立性**：不依赖任何 LuCI 组件，可在无 Web 界面的 OpenWrt 固件上通过 UCI 与 `ubus` 完整运行。
- **包依赖声明**：
  - **运行时依赖**：`ucode`、`ucode-mod-fs`、`ucode-mod-uci`、`ucode-mod-ubus`、`ucode-mod-uloop`、`rpcd-mod-ucode`、`nftables-json`（强依赖，用于 `nft -j`；不兼容 `nftables-nojson`）、`ip-full`（通过 OpenWrt `ALTERNATIVES` 优先级 `300` 与 `ip-tiny` 无冲突共存，规避 OpenWrt 25.12 `apk` 虚拟 `+ip` 解析歧义）、`ca-bundle`、`curl`。
  - **内核模块依赖**：`kmod-nft-core`、`kmod-nft-fib`（支持 `fib daddr type local`）、`kmod-nft-nat`、`kmod-nft-tproxy`。
- **卸载清理钩子（`Package/nimbus/prerm`）**：包卸载/移除前停止 `nimbus` 服务，删除 `table inet nimbus`、清空策略路由、从快照无损还原 `dnsmasq`，并移除 `/etc/crontabs/root` 中所有 `nimbus` 定时任务。
- **安装/升级钩子（`Package/nimbus/postinst`）**：在真实路由环境（非 `IPKG_INSTROOT` 镜像构建）下通过 `/etc/init.d/rpcd reload` 无损刷新 `rpcd-mod-ucode` 插件，并无条件启用 `/etc/init.d/nimbus-guard`（其 `boot()` 内部严格校验 `/etc/init.d/nimbus enabled`、`global.enabled='1'` 与 `fail_open='0'`，消除先禁用升级后启用的状态漂移）；在 OpenWrt 25.12+ `apk` 升级场景（不触发 `prerm`）下，若 `nimbus.global.enabled='1'` 则执行 `/etc/init.d/nimbus restart` 确保监督器加载新版 `ucode` 模块。

### 2.2 `luci-app-nimbus`（前端交互包）
- **职责**：LuCI 客户端 JS 视图、菜单路由（`menu.d`）、最小权限 ACL（`acl.d`）及多语言包（`luci-i18n-nimbus-zh-cn` 等）。
- **包依赖声明**：`+nimbus`、`+luci-base`。

---

## 3. 运行组合矩阵与主/旁路由适配

`nimbus` 当前聚焦于稳定完备的 **`proxy_mode = 'tproxy_redirect'`**，通过正交维度定义运行行为：**`{main, side}` × `{fail_open=0, fail_open=1}`**（`proxy_mode` 保留枚举扩展位）。

### 3.1 主路由 (`main`) 与旁路由 (`side`) 自动识别与适配

路由拓扑与出口 WAN 接口均由 `network.resolve_context()`（独立基础模块 `network.uc`，位于 `common.uc` 之上）自动识别，无需用户手动配置：
- **LAN 接口作用域（`lan_interfaces`）**：留空时自动从 OpenWrt `fw4` 的 `lan` Zone 读取逻辑接口（无 `lan` Zone 时回退 `['lan']`）；用户显式指定时按指定列表限定透明代理范围（非法接口名在启动/重载时 Fail-Fast 报错，合法但不存在的接口写入 `warnings`）。同时自动聚合引用 `@<lan>` 或共享同一 `l3_device` 的别名接口（如 `lan6`）。
- **拓扑自动判定（`main` vs `side`）**：检查 `ubus network.interface.dump` 中主路由表（`table` 为空、`254` 或 `main`）及内核 `/proc/net/route` 的默认路由（`0.0.0.0/0` 或 `::/0`）：只要存在任意默认路由经由受管 LAN L3 设备（`@lan_ifaces`）或 LAN 别名接口发出即判为 **`side`**，否则为 **`main`**；无活跃默认路由（冷启动/离线）时检查 `/etc/config/network` 中 LAN 及其别名接口是否配置了 `gateway`/`ip6gw` 或 `proto` 为 `dhcp`/`dhcpv6`（有则判为 `side`，否则 `main`）。
- **WAN 接口自动发现（仅 `main` 拓扑）**：按默认路由 `metric` 从小到大收集非 LAN/非回环活跃接口（跳过 `wireguard`/`tun`/`gre`/`vti` 隧道协议），并自动附带其 `<name>_6` 动态子接口及同设备/`@<wan>` 启用中兄弟接口；补充扫描 `fw4` 中命名为 `wan` 或同时满足「LAN Zone 转发目标且 `masq='1'`」的非 LAN Zone 接口（绝不误吞无伪装的 `iot`/`guest` 内网转发或未转发的 `docker` Zone）；冷启动无路由且无 `fw4` 时回退扫描 `network` 中 DHCP/PPPoE/蜂窝或带网关的非 LAN 启用接口及常规 `wan`/`wan6`。`side` 拓扑下自动返回空列表 `[]`。

| 适配项 | 主路由模式 (`main`，自动识别) | 旁路由模式 (`side`，自动识别) |
| :--- | :--- | :--- |
| **入站监听接口** | 自动识别的 `fw4` `lan` Zone（或用户显式指定的 `lan_interfaces`），解析为 L3 设备集合 `@lan_ifaces` | 同左（通常仅有一个 `lan` / `br-lan`） |
| **LAN 子网动态绕行** | 提取受管 LAN 及其别名接口（如 `lan6`）的全部 IPv4/IPv6 前缀写入 `lan_v4` / `lan_v6` Set，防止 LAN 内 IPv6 GUA 互访及 `proxy_local='1'` 场景被劫持或形成环路 | 同左（尤其针对旁路由无 `wan6`、IPv6 GUA 无法经 `wan_v6` 覆盖的场景） |
| **出口公网 IP 动态绕行** | 自动发现的 WAN 接口（含 `<wname>_6` 动态 IPv6 接口及 Multi-WAN）监听 `hotplug.d/iface` 事件，自动提取公网 IPv4、IPv6 及 PD 前缀写入 `wan_v4` / `wan_v6` Set（跳过 `fe80::/10` 链路本地地址） | 自动判定无 WAN 出口，省略 `wan_v4`/`wan_v6` Set，不报错、不阻塞启动；保留段、`lan_v4`/`lan_v6` 与 `fib daddr type local` 自动覆盖局域网与本机通信 |
| **Flow Offloading 协同** | 直连绕行流量在 `prerouting` 直接 `return` 进入 `forward`，完整保留 `fw4` 软/硬件加速；代理 TCP/UDP 流量进入本机处理 | 单臂转发流量走 `lan -> lan`；直连绕行流量直接回送上级主路由 |
| **ICMP Redirect 与 RPF 处理** | 保持系统默认 | IPv4 设 `all` 与各 LAN 物理设备 `send_redirects=0`（绝不修改 `all.rp_filter`；仅在开启严格 RPF 时为 LAN 设备设 `rp_filter=2` 宽松模式）；在 `table inet nimbus` 丢弃发往 `@lan_ifaces` 的 `icmpv6 type nd-redirect` |
| **防火墙与 DNS 边界检测** | 不改写 `/etc/config/firewall`：只读检测 LAN Zone `input`（含 `defaults.input` 继承与物理 `device`）、`syn_flood` 限速及 IPv6 `localservice` 风险并写入 `warnings` | 同左，额外检测 `defaults.drop_invalid='1'` 与未开 `masq` 的非对称直连冲突 |

### 3.2 `tproxy_redirect` 数据面处理流水线

访问控制（Access Control）100% 在内核态（`table inet nimbus` + `dnsmasq` 动态分流/拦截）闭环，**不改写任何用户态 `sing-box` 路由规则**。在 `table inet nimbus` 中通过前置单一裁决链 `prerouting_acl`（`dstnat - 10`，早于内核 `-100` `nf_nat_inet_fn()` 合流调度器）+ 2-bit `ct mark`（`0x10` 直连、`0x20` 送入代理、`0x30` 阻断，掩码 `0x30`）按以下顺序筛选流量：
1. 入站接口（`iifname != @lan_ifaces return`）、DNAT/回包早退（`ct status dnat return` / `ct direction reply return`）与统一前置的 `(has_lan_proxy, has_any_block)` 4 态缓存 `ct mark`（`0x10`/`0x20`/`0x30`，掩码 `0x30`，写入前清掩码 `ct mark & 0xffffffcf`）首包裁决高速快路径（第 2 包起全部存量流在链首直接返回，直连流完整进入 `fw4` Flow Offloading；`ct == NULL` 经 `NFT_BREAK` 落入后续 `invalid,untracked` 保护）
2. 防环路标记（`meta mark $OUTBOUND_MARK return`）、无效/未追踪连接保护（`ct state invalid,untracked return`）、本机/广播/多播地址（`fib daddr type { local, broadcast, multicast, anycast } return`）、局域网子网 `@lan_v4`/`@lan_v6` 互访豁免及必需的 ICMP/ICMPv6 差错与 NDP 报文放行（路由器管理与局域网互访不打标，不受 `block` 误伤）
3. 有序局域网设备控制（`lan_device` 按 `.index` 自上而下优先匹配：`bypass` 直连、`block` 阻断外网、`proxy` 进入流量规则管道；未命中按 `access.lan_device_mode` 兜底；策略变更仅对新建连接生效）
4. Fake-IP 自动识别优先通道（直进代理还原真实域名）与内置保留段 / WAN 公网 IP 绕行
5. 有序访问控制流量规则（`access_rule` 按 `.index` 自上而下 First-Match Wins：支持 IP/CIDR、批量端口/范围、IP+端口、经 `dnsmasq nftset` 驱动的域名及 `ip`/`domain` 列表源，统一三态动作 `bypass` / `proxy` / `block`）与 `access.default_policy` 默认兜底策略

末尾导流与阻断动作：
- **`tproxy_redirect`**：`prerouting_acl`（`dstnat - 10`）仅完成首包 `ct mark` 裁决后，新建 TCP 代理流（`ct mark == 0x20`）由极简 NAT 链 `prerouting_tcp`（`dstnat + 3`）执行单条双栈 `redirect`；UDP 代理流由后置过滤链 `prerouting_tproxy`（`dstnat + 4`，位于 `fw4::dstnat` 与 `prerouting_dns` 之后）经 3 行 IPv4/IPv6 `tproxy` + `drop` 序列（开启本机 UDP 代理时复用共享子链 `acl_proxy_udp`，否则内联于链尾）+ 策略路由指向 `local default dev lo`；漏入转发链的 `0x20` 代理流由 `forward_acl`（`filter - 1`，对 `ct state invalid,untracked` 放行且在 `0x30` 阻断之后对 `ct status dnat` 放行）执行关联差错静默丢弃、Fake-IP/存量未重定向 TCP/非 ICMP 隧道防漏拦截（同时放行真实 IP `ICMP`/`ICMPv6` 诊断与 `reply` 跳数差错），阻断流（`ct mark == 0x30`）亦由 `forward_acl` 即时返回 `TCP RST` / `ICMP admin-prohibited` 拒绝响应。

---

## 4. 服务生命周期与状态机

状态机运行态上下文记录于 `/var/run/nimbus/state.json`（由 `state_store.uc` 统一读写、密钥剥离与分域补丁；`warnings` 为 `{ code, scope, message }` 结构化数组，支持按 `scope` 精确替换与按 `code` 过滤）。

```text
                 [开机 S18 nimbus-guard (enabled=1 & fail_open=0): 先挂极简静态护栏]
                      [用户启用 / 系统开机 S99]
     +---------+  ---------------------------->  +-----------+
     | STOPPED |                                 | PREPARING |
     +---------+  <----------------------------  +-----+-----+
          ^           (fail_open=1 失败)               |
          |                                           | 1. 合成运行期 config.json
          |                                           | 2. 执行 sing-box check
          |                                           | 3a. 配置合法但 type="local" 尚无上游 DNS
          |                                           |     -> WAITING (静态护栏, hotplug 唤醒)
          |                                           | 3b. 就绪 -> procd 拉起 supervisor.uc
          |                                           | 3c. 启动失败 -> FAIL HANDLER (静态护栏)
          |                                           v
          |  [用户手动停止 (SIGTERM)]   +-----------+  <-- [hotplug ifup/ifupdate] --  +---------+
          +-----------------------------|  RUNNING  |                                  | WAITING |
          |  (停进程、删表、清路由、    +-----+-----+  -------------------------------> +----+----+
          |   还原 dnsmasq)                   |  ^     (重载时上游 DNS 未就绪)              |
          |                                   |  |                                          |
          |   访问控制热更新 / 重载预检失败   |  | 重载成功 (配置/内核/上游 DNS 变更)       |
          |   [原地保留健康旧进程与规则]      |  |                                          |
          |                                   |  |               (用户手动停止) ------------+
          |     supervisor.uc 内核重启耗尽 /  v  |
          |     启动失败               +-----------------------+
          +---------------------------|     FAIL HANDLER      |
           (fail_open = 1: 直连恢复)   +-----------+-----------+
                                                   | (fail_open = 0, 默认)
                                                   v
                                          +-----------------+
                                          |    LOCKDOWN     |
                                          | (Kill Switch)   |
                                          +-----------------+
                                            运行崩溃: 原地保表 (static_guard=false)
                                            启动失败: 极简静态护栏 (static_guard=true,
                                                      拦 LAN 转发与 LAN :53, 放行管理与 lo)
```

### 4.1 状态转换与原子动作

| **转换场景** | **`sing-box` 进程（经 `supervisor.uc`）** | **`table inet nimbus`** | **策略路由** | **`dnsmasq`** |
| :--- | :--- | :--- | :--- | :--- |
| **开机前置空档（`S18 nimbus-guard`，早于 `S20network`）** | 不启动 `sing-box`；仅当 `nimbus` 已启用开机自启且 `enabled='1'`、`fail_open='0'` 时由 `--boot-guard` 写入 `state: "preparing"`、`static_guard: true` | 原子加载极简静态护栏（`input_guard_dns` 拦非 `lo` `:53` + `forward_guard` 拦转发 `:53` 与公网转发；放行 SSH/LuCI/DHCP/私网） | 无 | 不触碰（本机 `lo` 可正常解析） |
| **`STOPPED/PREPARING -> RUNNING`** | 合成 `/var/run/nimbus/config.json` 并执行 `sing-box check`；校验通过后由 `procd` 拉起 `supervisor.uc`（不开 `procd respawn`），写入真实 PID 至 `sing-box.pid` | 原子加载 `running` 规则表（`nft -f`，保留未过期动态域名 IP，`static_guard: false`） | 加载表 `100` 双栈 `local` 路由指向 `lo` | 按需备份原 UCI、生成 `tmpfs` 访问控制域名片段（`dnsmasq --test` 预检）并同步接管配置 |
| **`PREPARING -> WAITING`（配置合法且含 `type="local"` DNS，但 OpenWrt 尚无上游 DNS）** | 不启动 `sing-box`（返回退出码 `12`，`init.d` 立即正常退出不阻塞开机） | `fail_open='0'` 时原子加载极简静态护栏（`static_guard: true`，同时阻断 LAN 公网转发与 LAN `:53` DNS 泄漏）；`fail_open='1'` 时清表不阻断 | 清理代理策略路由 | 保持未接管或按需无损还原（LAN `:53` 由 `input_guard_dns` 阻断，路由器本机 `lo` DNS 正常） |
| **`WAITING -> RUNNING`（`hotplug` 检测到上游 DNS 就绪）** | `90-nimbus` 触发 `supervisor.uc --hotplug` 以 `NIMBUS_HOTPLUG_WAKEUP=1 /etc/init.d/nimbus reload` 原子校验并拉起服务（若期间已被并发唤醒或手动停止则跳过） | 原子切换为 `running` 规则表 | 加载表 `100` 双栈 `local` 路由 | 同步接管配置与直连域名规则 |
| **`RUNNING` 在线重载/重启预检失败** | **保留健康运行中的旧 `sing-box` 进程不杀**（`--prepare-reload`/`--prepare-restart` 写入 `last_error` 后返回退出码 `13`，`init.d` 跳过 `stop_daemon_only` 并返回非零错误） | **维持原 `running` 表不变** | **维持不变** | **维持不变** |
| **`RUNNING` 访问控制与列表源更新** | **不重启、零感知** | IP 列表源变更走单事务 `nft -f` 刷新 `@src_<id>_v4/v6`；规则结构变更原子重建规则表并自动保留存量动态域名 Set | 不变 | `99-nimbus-acl.conf` 文本内容直接比对未变时不触碰；变化时经 `--test` 预检后重启生效 |
| **`RUNNING` 期间内核瞬时崩溃（`supervisor.uc` 重试窗口内）** | `supervisor.uc` 按退避策略自动重新拉起并更新 `sing-box.pid` | 维持 `running` 规则不撤除（TCP 重定向死端口回 RST、UDP `tproxy` 落 `drop`，零泄漏窗口） | 维持 | 维持 |
| **运行期崩溃耗尽进入 `LOCKDOWN`（原地保表，`fail_open=0`，`static_guard=false`）** | `supervisor.uc` 清理 `sing-box.pid`、写入 `state: "lockdown"` 后退出（不触发 `procd respawn`） | **原地保留现有 `tproxy_redirect` 表不动**（零换表间隙，直连继续放行、代理 TCP/UDP/本机出站全阻断、SSH/LuCI 可达；若主表意外缺失则降级加载极简静态护栏） | **维持表 `100` 路由**（保障 `proxy_local='1'` 本机 UDP 亦零泄漏） | **维持现状不回退**（`dns.mode='dnsmasq_singbox'` 下继续防 DNS 泄漏） |
| **非运行态启动失败进入 `LOCKDOWN`（静态护栏，`fail_open=0`，`static_guard=true`）** | 无运行中 `sing-box` 进程，写入 `state: "lockdown"`、`static_guard: true` 与 `last_error` | 原子加载极简静态护栏（`input_guard_dns` + `forward_guard`：阻断 LAN 公网转发及非 `lo` 入站/转发 `:53` DNS，放行 SSH/LuCI/DHCP/私网与路由器本机 `lo`） | 清理代理策略路由 | 不接管或无损还原（路由器本机可直接解析 GitHub 下载内核/修复订阅，同时 LAN 零 DNS 泄漏） |
| **故障回落直连（`fail_open=1`）** | 已退出或停止，`sing-box.pid` 已清理 | 执行 `nft delete table inet nimbus` | 清理表 `100` 及对应 `ip rule` | 清理 `99-nimbus-acl.conf`，从快照无损还原 `dnsmasq` UCI 并重载，状态转入 `stopped` 并保留 `last_error` |
| **用户手动停止（含 `WAITING` / `LOCKDOWN` / `PREPARING` 停止）** | `procd` 向 `supervisor.uc` 发送 `SIGTERM`；`supervisor.uc` 标记主动停机并转发 `SIGTERM` 给 `sing-box`，不触发 Fail Handler | 执行 `nft delete table inet nimbus` | 清理表 `100` 及对应 `ip rule` | 清理 `99-nimbus-acl.conf`，从快照无损还原 `dnsmasq` UCI 并重载 |

> **关于严格零 DNS 泄漏与本机恢复的说明**：
> - **严格防 DNS 泄漏必须开启 `dns.mode='dnsmasq_singbox'`**（否则 `dns.mode='none'` 下正常运行与原地保表期 `dnsmasq` 均使用系统上游 DNS）。
> - 在 **原地保表 `LOCKDOWN`（`static_guard=false`）** 下：若 `dns.mode='dnsmasq_singbox'`，`dnsmasq` 保持指向本机 `sing-box`（`noresolv='1'`）以防 LAN DNS 泄漏；若同时或单独开启了 `global.proxy_local='1'`，`output` 链亦继续拦截命中代理规则的路由器本机出站。上述两种情况下，如需路由器自身联网下载内核或更新订阅，请先点击“停止服务”还原 `dnsmasq` 与出站规则。
> - 在 **极简静态护栏（`static_guard=true`，开机空档 / `waiting` / 启动失败）** 下，LAN 侧 `:53` 与外网转发均被 `nftables` 直接拒止（零 IP/DNS 泄漏），而 `dnsmasq` 保持未接管/已还原且 `input_guard_dns` 放行 `lo`，因此路由器自身可直接在线下载 `sing-box` 内核或拉取订阅自救（如 `sysupgrade` 升级固件后）。

---

## 5. 存储分层与运行时路径

| 路径 | 介质 | 内容 | 读写策略 |
| :--- | :--- | :--- | :--- |
| `/etc/config/nimbus` | Flash | UCI 用户配置 | 仅用户修改配置时写入；不存放动态状态 |
| `/etc/nimbus/composers/` | Flash | 多套编排配置蓝图 `<filename>`（权限 `0600`，含手动出站/覆写 JSON 与各订阅源提取策略） | 经 `sing-box check` 预校验且内容变化时单次原子替换 |
| `/etc/nimbus/profiles/` | Flash | 远程订阅与本地只读 JSON 文件（任意条目均可被编排提取节点；启用 `as_config='1'` 者可直接作为 `active_profile` 独立运行） | 订阅更新在 `/tmp` 按 `as_config` 及当前生效配置引用情况预校验通过且 `SHA256` 变化时原子替换 |
| `/etc/nimbus/lists/local/` | Flash | 多个独立本地列表源 `.txt` 文件（支持 IP/CIDR 或域名格式） | 用户保存并通过格式校验且内容变化后原子写入 |
| `/etc/nimbus/lists/cache/` | Flash | 远程列表源离线缓存 `<section_id>.txt` | `curl -z` 增量拉取，校验通过且 `SHA256` 变化时原子替换；上次更新时间直接读 `mtime` |
| `/etc/nimbus/bin/` | Flash（可自定义外挂盘或 `/tmp`） | `sing-box` 二进制文件 | 仅在用户安装/升级内核时写入；操作前执行三阶段真实体积空间检查 |
| `/etc/nimbus/dns_backup.json` | Flash | `dnsmasq` 接管前原始 UCI 快照 | 首次接管写入，还原后删除 |
| `/etc/nimbus/cache.db` | Flash | `sing-box` 缓存持久化快照（保留选中节点、规则集与兼容缓存状态，权限 `0600`） | 正常停机（仅原处于 `running` 态）、关机、重启（及重载转等待/失败态停旧进程）后校验非显式绝对路径、内容 `SHA256` 变更且剩余空间充足（预留 512 KiB）时原子回写，停服回写成功后清理内存副本；启动时按需还原至 `/var/run/nimbus/cache.db` |
| `/var/run/nimbus/` | **RAM (`tmpfs`)** | `sing-box -D /var/run/nimbus` 工作目录（承接相对路径 `cache.db` 与 `dashboard/`）、`config.json`（`0600`）、`state.json`（`0600`，不含明文密钥）、`access_cache.json`（`0600`，访问控制统计与列表源缓存摘要）、`dnsmasq_cap.json`（`0600`，独立 `dnsmasq` `nftset` 能力探测缓存）、`sing-box.pid`、`*.nft`、`core_task.json`、`core_install.lock`、`nimbus.lock` | 全部驻留内存；`config_builder.uc` 将开启 `experimental.cache_file.enabled` 且非绝对路径的配置规范化为 `"path": "cache.db"`，用户显式绝对路径原样保留 |
| `/var/log/nimbus.log` | **RAM (`tmpfs`)** | 独立运行日志（默认级别 `warn`） | `sing-box` 原生 `O_APPEND` 写入；`supervisor.uc` 定时器实施滞回截断（超过 512KB 时就地截断保留尾部 256KB） |

**固件升级保留（`sysupgrade`）**：`/lib/upgrade/keep.d/nimbus` 注册 `/etc/config/nimbus`、`/etc/nimbus/composers/`、`/etc/nimbus/profiles/`、`/etc/nimbus/lists/`、`/etc/nimbus/dns_backup.json` 与 `/etc/nimbus/cache.db`；不包含 `/etc/nimbus/bin/` 下的大体积内核二进制。

---

## 6. 并发控制、进程托管与事件自愈

### 6.1 统一互斥锁与 `rpcd` 非阻塞约定
- CLI（`init.d`、`hotplug.d`、`crond`、Fail Handler）写操作通过 `/var/run/nimbus/nimbus.lock` 串行化，采用带有限超时重试的互斥锁保护。
- `rpcd-mod-ucode` 运行在 `rpcd` 单线程 `uloop` 主循环内：**严禁阻塞等锁或同步执行长耗时 `system()`**。所有写 RPC 入口必须通过 `f.lock('xn')` 非阻塞抢锁（占锁立即返回 `E_LOCKED`，仅读取原子落盘 `config.json` 的 `api_secret` 除外），耗时操作通过 `uloop.process` + 延迟 `req.reply()` 异步派发或独立后台进程执行，杜绝冻结全路由器 LuCI / `ubus`。

### 6.2 `procd`、`supervisor.uc` 托管与差异化重载
- **工作目录与权限**：`sing-box run -c /var/run/nimbus/config.json -D /var/run/nimbus`，`config.json` 与 `state.json` 权限固定为 `0600`。
- **动态 `GOMEMLIMIT`**：若 UCI `global.gomemlimit == 'auto'`，读取 `/proc/meminfo` 的 `MemTotal`，按 `min(MemTotal * 0.4, 256MiB)`（下限 `32MiB`）注入环境变量 `GOMEMLIMIT` 与 `GOGC=50`；否则注入用户指定值。
- **系统限制与内核缓冲**：`procd_set_param limits nofile="65535 65535"`（由 `supervisor.uc` 子进程继承）；启动时若当前值小于 `4194304`，自动提升 `net.core.rmem_max` 与 `net.core.wmem_max` 至 4MB。
- **为什么用 `supervisor.uc` 而不对主进程开 `procd respawn`**：
  1. `procd` 会在进程任何退出（包括 `exit 0`）后强制拉起，且崩溃耗尽 `respawn` 后**不提供脚本回调**，既无法触发 `LOCKDOWN` 也无法在进入 `LOCKDOWN` 后阻止 `procd` 把服务再次拉起。
  2. 因此 `procd` 仅直接托管 `/usr/share/nimbus/supervisor.uc`（**不配置 `procd_set_param respawn`**）。`supervisor.uc`（纯 `ucode` + `uloop`）负责：
     - 启动 `sing-box` 前，若当前配置未显式指定绝对 `cache_file.path`、`/var/run/nimbus/cache.db` 不存在且 `/etc/nimbus/cache.db` 为非空普通文件，原子还原至 `/var/run/nimbus/cache.db`；随后拉起 `sing-box` 并将其真实 PID 写入 `/var/run/nimbus/sing-box.pid`；
     - 捕获 `SIGTERM`/`SIGINT` 标记主动停机，转发 `SIGTERM` 给 `sing-box`（5s 宽限后 `SIGKILL`；`procd` 声明 `term_timeout 10` 防止提前强杀监督器），按自身 PID 校验清理 PID 文件后干净退出（**不触发** Fail Handler）；`init.d/nimbus` 在 `service_stopped()` 中先执行 `supervisor.uc --wait-exit`，再执行 `--stop`（停机前为 `running` 态且内容有变更、闪存空间充足时原子回写 `cache.db` 至 `/etc/nimbus/cache.db` 并清理内存副本释放 `tmpfs`；`apk` 升级不触发 `pre-deinstall`，在 `post-upgrade` 阶段直接走无删表原子 `restart`）；
     - 内部维护崩溃重试窗口（默认 60s 窗口 / 1s 退避 / 最多 3 次）；瞬时崩溃期间保留防火墙表与路由；耗尽重试次数后删除 PID 文件、执行统一 Fail Handler（按 `fail_open` 切入 `LOCKDOWN` 或回落直连，**不回写** `cache.db`）并自身退出；
     - 每 30s 通过 `uloop.timer` 检查 `/var/log/nimbus.log`：超过 512KB 时就地截断保留尾部 256KB（对齐换行边界），配合 `sing-box` 原生 `O_APPEND` 打开模式避免管道转发开销与空洞文件。
- **异常回调**：启动校验失败或 `supervisor.uc` 重试耗尽时，统一调用 Fail Handler 按 `fail_open` 执行切入 `LOCKDOWN` 或回落直连。
- **进程身份与双防环路（`UID=0` + `GID=nimbus`）**：`nimbus` 包通过 `USERID:=nimbus:nimbus`（并在 `uci-defaults` / `postinst` 经 `/lib/functions.sh` 的 `group_add_next nimbus` 兜底兼容 `apk` 升级）创建专用 `nimbus` 组；`init.d/nimbus` 在该组存在时仅声明 `procd_set_param group "nimbus"`（不降 `user`，保留 `UID=0` 与 `CAP_NET_ADMIN`，零 `procd-ujail`/`libcap` 依赖），由 `nft_builder.uc` 在 `output` 链注入 `meta skgid <gid> return` 叠加 `meta mark $OUTBOUND_MARK return`。
- **智能差异化重载（`reload_service`）与无删表原子重启（`restart`）**：`init.d` 通过 `procd_add_reload_trigger "nimbus"` 响应 UCI 变更，并由共享的在线切换路径同时驱动 `reload_service`（`--prepare-reload`）与 `restart`（`--prepare-restart`）。双方以统一命名退出码协同（`common.uc` 的 `EXIT_SKIP_RESTART=10`、`EXIT_LOCKED=11`、`EXIT_WAIT_UPSTREAM=12`、`EXIT_PRESERVE_LIVE_FAIL=13` 与 `init.d/nimbus` 同名常量对齐）：当健康运行中的服务在新配置预检阶段（接口校验、缺失内核、`sing-box check`）失败时，仅写入 `last_error` 并返回退出码 `13`（`EXIT_PRESERVE_LIVE_FAIL`），`init.d` 跳过 `stop_daemon_only` 原地保护健康的旧进程与规则不中断；互斥锁超时时统一返回退出码 `11`（`EXIT_LOCKED`）同样跳过 `procd_kill`；等待上游 DNS 时返回退出码 `12`（`EXIT_WAIT_UPSTREAM`）。校验通过后按**先策略路由、后防火墙规则**顺序原子替换 `table inet nimbus`，全程不触发 `service_stopped()` / `nft delete table`，彻底消除重启期间的 Fail-Closed 泄漏窗口。差异仅在于：`reload_service` 在 `config.json` 哈希、内核二进制、`GOMEMLIMIT` 与运行进程有效 `Gid` 均未变化时返回 `10`（`EXIT_SKIP_RESTART`）跳过重启 `sing-box` 并保留计数器；`restart` 则重置计数器并在准备完成后仅停止旧守护进程（`procd_kill` + `--wait-exit` + `--persist-cache`）再拉起全新 `sing-box` 实例。

### 6.3 `hotplug.d/iface/90-nimbus` 事件自愈与上游 DNS 感知
监听网络接口的 `ifup` / `ifupdate` / `ifdown` 事件（透传 `${ACTION:-}` 至 `supervisor.uc --hotplug`）：
- **极简静态护栏自愈（`static_guard == true`）**：处于 `waiting`（`fail_open='0'`）或静态护栏 `lockdown` 时，不执行接口集合刷新与拓扑重载，仅检查 `table inet nimbus` 是否缺失，缺失时重放 `rules.nft` 或重建静态护栏；`preparing`（含 `S18` 开机前置护栏期）直接跳过避免与 `S99nimbus` 启动竞态。
- **WAN/WAN6 与 LAN 接口/前缀变更及拓扑切换感知（`running` 与原地保表 `lockdown`）**：`hotplug` 刷新集合时固定遵循 `state.json` 中当前已加载主表的运行态 `topology`（防止主表重建前误刷不匹配的 `wan_*`），主路由模式提取最新自动发现的公网 `wan_v4` / `wan_v6`，所有模式均刷新受管 `lan_interfaces`（及其别名接口）的最新 `lan_ifaces` 设备集合与 `lan_v4` / `lan_v6` 前缀，执行单事务 `nft -f` 原子刷新对应 Set，不重启 `sing-box`。若检测到 `table inet nimbus` 已被外部清空，自动重放 `/var/run/nimbus/rules.nft`（及最新 `/var/run/nimbus/list_sets.nft` 与 `/var/run/nimbus/wan_sets.nft`）完成主表自愈，重放失败则按 `fail_open` 降级加载静态护栏或清表。仅在 `running` 态下，若非 `ifdown` 事件导致实时重新识别的拓扑与当前运行态 `state.topology` 不一致，自动在释放互斥锁后触发 `/etc/init.d/nimbus reload` 平滑收敛。
- **策略路由自愈**：当处于 `running` 态或原地保表 `lockdown`（`static_guard != true`）时，检查 `ip -4/-6 rule` 与表 `100` 路由是否被 `netifd` 重载清除，缺失则自动补回。
- **`waiting -> running` 自动拉起**：当 `state.json` 处于 `waiting` 态且 `global.enabled == '1'` 时，若非 `ifdown` 事件且探测到安全上游 DNS 已就绪，自动执行 `NIMBUS_HOTPLUG_WAKEUP=1 /etc/init.d/nimbus reload` 完成唤醒（`supervisor.uc --prepare-reload` 在互斥锁内二次确认仍处于 `waiting` 态，避免双栈并发重复启动或拉起已被用户手动停止的服务）。
- **运行态上游 DNS 变更自动重载**：当 `state.json` 处于 `running` 态且 `sing-box` 的 `type: "local"` 上游或访问控制直连域名依赖接口上游 DNS 时，若非 `ifdown` 事件（`ifup`/`ifupdate`）带来新的上游 IP 且与当前运行值不同，自动平滑重载（`ifdown` 瞬断期间保持运行不抖动）。

---

## 7. GitHub Actions CI/CD 与 GitHub Pages 软件源架构

项目为纯 `PKGARCH:=all` 包，所有校验、打包与 `apk` 签名软件源托管均由 GitHub Actions 自动完成。

### 7.1 CI 三阶段流水线

```text
[Push / PR / Tag]
       │
       ▼
Stage 1: Lint & Unit Tests (每次提交运行: .github/workflows/ci.yml)
  ├── Job A [Ubuntu Runner 宿主机]:
  │     ├── shellcheck -s sh (init.d / hotplug.d / uci-defaults / scripts / tests)
  │     ├── JSON 合法性校验 (menu.d / acl.d / fixtures)
  │     ├── LuCI JS 语法检查 (`node --check` / ESLint) 与 i18n 校验 (`check-i18n.sh`)
  │     ├── OpenWrt 打包校验 (`check-packaging.py`：`nimbus/Makefile` `prerm`/`postinst` 裸 `$` + `shellcheck -s sh` 与 `nimbus/files/` 安装清单 1:1 一致性)
  │     └── 确认仓库无残留 `uc.out`
  └── Job B [scripts/verify-local.sh -> openwrt/rootfs:*-openwrt-25.12 离线容器]:
        ├── 下载并校验真实 sing-box (linux-*-musl) 对合成配置执行 `sing-box check -c <out> -D /tmp/nimbus-check-dir`
        ├── 执行 `nft -c -f` 校验双态 nftables 规则语法
        ├── ucode -S -L ... -c -o /dev/null（独立脚本与测试）与 ucode -S -L ... -e "import ..."（ES 模块全量语法校验）
        └── tests/run_tests.sh (全量单元测试套件)
       │
       ▼
Stage 2: APK SDK Build & Repo Assembly (打 Tag 或 workflow_dispatch 触发: .github/workflows/release.yml)
  └── Job [build]: openwrt/sdk:x86-64-openwrt-25.12
        ├── 解析 Git Tag（支持 SemVer `vX.Y.Z` 及预发布 `vX.Y.Z-(alpha|beta|pre|rc)[.N]`），映射 `NIMBUS_PKG_VERSION`（如 `0.1.0_beta1`）并统一判定 `is_prerelease` / `publish_release` / `publish_pages`
        ├── 使用仓库 Secrets 中的 `APK_PRIVATE_KEY`（EC P-256）前置校验并实时派生公钥 `keys/nimbus-apk.pem`（非 dry_run 缺失即 fail-fast）
        ├── 若为按需初始化镜像先执行 `[ ! -d ./scripts ] && ./setup.sh`；挂载仓库为本地 feed `src-link nimbus /src` 并执行 `feeds update luci nimbus`
        ├── 编译 nimbus + luci-app-nimbus + luci-i18n-nimbus-zh-cn -> *.apk（三包版本统一），并通过 `apk mkndx` 生成内嵌签名索引 `packages.adb`
        └── 在同一作业内直接生成 `SHA256SUMS` 与 `index.html`，上传 `nimbus-repo` 及（非 dry_run 时）GitHub Pages 产物
       │
       ▼
Stage 3: Release & GitHub Pages Deploy
  ├── Job [publish-release]（仅 `v*` Tag 触发）：发布 GitHub Release（附带全部 `.apk` 与 `SHA256SUMS`；预发布 Tag 自动附加 `--prerelease`）
  └── Job [deploy-pages]（`v*` Tag 或 `dry_run=false` 触发，`concurrency: pages` 串行保护）：部署至 GitHub Pages（仓库本体不存放 `keys/` 目录；`index.html` 中 `apk` 安装指引须提示将 `/etc/apk/keys/nimbus-apk.pem` 单文件路径追加至 `/etc/sysupgrade.conf`，切勿保留整个 `/etc/apk/keys/` 目录）
```

### 7.2 GitHub Pages 软件源目录结构

```text
https://<owner>.github.io/luci-app-nimbus/
├── index.html                  # 安装指引页（apk 源配置命令）
├── SHA256SUMS                  # 全部包与公钥校验和
├── keys/
│   └── nimbus-apk.pem          # apk 校验公钥 (EC P-256)
└── apk/
    └── all/
        ├── packages.adb        # 含签名的 apk 索引
        ├── nimbus-<ver>.apk
        ├── luci-app-nimbus-<ver>.apk
        └── luci-i18n-nimbus-zh-cn-<ver>.apk
```