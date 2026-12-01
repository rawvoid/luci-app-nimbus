# UCI Configuration Schema — `/etc/config/nimbus`

本文档是 `/etc/config/nimbus` 的唯一事实来源（Single Source of Truth）。`uci-defaults`、后端 `ucode` 与前端 LuCI 表单均以本文件定义的 Section 名称、Option 键名、数据类型、默认值与校验规则为准。

---

## 1. 通用约定

- **布尔值**：统一使用 OpenWrt UCI 标准字符串 `'0'`（关）与 `'1'`（开）。
- **命名规范**：全部使用 `snake_case`。
- **数据边界**：
  - `/etc/config/nimbus` 仅保存用户配置。
  - `/etc/nimbus/composers/<filename>`（权限 `0600`）保存多套编排配置（`config composer`）的结构化配置蓝图（各节点源的提取规则、出站组、手动出站、自定义入站、DNS、路由规则、规则集与顶层复写 JSON），避免将多行嵌套 JSON 塞入 UCI。
  - `/etc/nimbus/profiles/<filename>` 存放所有远程订阅与本地 JSON 文件（`config profile`）：任意条目均可作为编排配置的节点提取源；勾选 `as_config='1'` 的条目还可以直接作为 `global.active_profile` 独立运行。
  - 运行期上下文（状态机阶段、生效端口/网卡、访问控制统计摘要、探测到的 API 入口摘要、`warnings` 与 `last_error`）统一存于 `/var/run/nimbus/state.json`（权限 `0600`，严禁存储明文 API `secret`）；真实 `sing-box` 进程号由 `supervisor.uc` 维护于 `/var/run/nimbus/sing-box.pid`。
  - 访问控制（Access Control）100% 运行于内核数据面（`table inet nimbus` + `dnsmasq` 动态分流/拦截），**完全不改写用户态 `sing-box` 规则**。
  - 实时进程状态、内存占用与防火墙计数器通过 `ubus`、`/proc` 与 `nft` 按需实时查询。
  - 远程列表源与订阅的上次更新时间直接读取对应文件的 `mtime`，HTTP 增量同步使用 `curl -z`，仅在 `SHA256` 变化时覆盖本地缓存。
- **运行时路径**：
  - `sing-box` 以 `-D /var/run/nimbus` 为工作目录启动，配置中的相对路径文件（如 `cache.db`、`dashboard/`）默认位于 `tmpfs`；显式绝对路径原样保留。`/var/run/nimbus/config.json` 权限固定设为 `0600`。
  - 访问控制生成的 `dnsmasq` 动态域名规则片段固定输出至受管 `confdir`（`tmpfs`，如 `/tmp/dnsmasq.<cfg>.d/99-nimbus-acl.conf` 或 `/tmp/dnsmasq.d/99-nimbus-acl.conf`），绝不写入 `/etc/config/dhcp` 磨损闪存。
  - 运行日志由 `sing-box` 以原生 `O_APPEND` 方式写入 `/var/log/nimbus.log`，由 `supervisor.uc` 定时器实施滞回截断（超过 512KB 时就地截断保留尾部 256KB）。
- **路径安全**：
  - `composer.filename` 仅允许纯文件名（匹配 `^[A-Za-z0-9._-]+\.json$`），固定拼接至 `/etc/nimbus/composers/`。
  - `profile.filename` 仅允许纯文件名（匹配 `^[A-Za-z0-9._-]+\.json$`），固定拼接至 `/etc/nimbus/profiles/`。
  - `list_source.filename` 仅允许纯文件名（匹配 `^[A-Za-z0-9._-]+\.txt$`），固定拼接至 `/etc/nimbus/lists/local/`。
  - 远程列表源缓存固定存于 `/etc/nimbus/lists/cache/<section_id>.txt`。

---

## 2. Section 详细定义

### 2.1 `config main 'global'`（命名单例：全局设置）

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `'0'` | `'0'`, `'1'` | 全局启用开关 |
| `active_profile` | `string` | `''` | 已存在的 `config composer` Section 名，或已启用 `as_config='1'` 的 `config profile` Section 名 | 当前激活的 `sing-box` 配置 ID（按目标 Section 类型自动执行编排合成或整份直连合成） |
| `topology` | `enum` | `'main'` | `'main'`, `'side'` | `main`=主路由；`side`=旁路由（自动关闭 LAN 口 IPv4 `send_redirects`、丢弃发往 LAN 口的 IPv6 `nd-redirect`、仅在严格 RPF 时为 LAN 口设宽松 `rp_filter=2`，不依赖 `wan` 接口） |
| `proxy_mode` | `enum` | `'tproxy_redirect'` | `'tproxy_redirect'`（v1.1+ 预留 `'tun'`） | 透明代理模式（v1.0 仅实现 `tproxy_redirect`） |
| `fail_open` | `bool` | `'0'` | `'0'`, `'1'` | `'0'`=内核异常/崩溃时切入 Lockdown 阻断原本走代理的 LAN 转发（保留直连规则放行、阻断规则拒绝及路由器管理流量）；`'1'`=异常时清表回落直连 |
| `lan_interfaces` | `list(string)` | `['lan']` | OpenWrt `network` 逻辑接口名列表 | 代理覆盖的 LAN 接口 |
| `wan_interfaces` | `list(string)` | `['wan', 'wan6']` | OpenWrt `network` 逻辑接口名列表 | `topology='main'` 时使用，提取公网 IPv4/IPv6 加入 `wan_v4`/`wan_v6` 绕行 |
| `ipv4_enable` | `bool` | `'1'` | `'0'`, `'1'` | 启用 IPv4 透明代理 |
| `ipv6_enable` | `bool` | `'1'` | `'0'`, `'1'` | 启用 IPv6 透明代理 |
| `proxy_local` | `bool` | `'0'` | `'0'`, `'1'` | 是否代理路由器本机出站流量（`output` 链；开启后启用 `SO_MARK` + `meta skgid` 双防环路、DHCP/NTP 豁免与 `ct mark` 快速路径；仅参考目标 IP/域名的直连与代理分流，不受局域网设备控制、端口过滤及阻断规则影响） |
| `log_level` | `enum` | `'warn'` | `'trace'`, `'debug'`, `'info'`, `'warn'`, `'error'`, `'fatal'`, `'panic'` | 覆写运行期 `sing-box` 日志级别 |
| `gomemlimit` | `string` | `'auto'` | `'auto'` 或 Go 内存格式（如 `'128MiB'`） | 注入 `GOMEMLIMIT`；`'auto'` 按 `min(MemTotal * 0.4, 256MiB)`（下限 `32MiB`）计算 |

---

### 2.2 `config proxy 'proxy'`（命名单例：数据面底层参数）

> Fake-IP 网段（IPv4/IPv6）由 `config_builder.uc` 从用户 `sing-box` 配置中自动提取并排除出保留段绕行。（`tun_iface` 留待 v1.1 引入 `tun` 模式时补充。）

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `redirect_port` | `port` | `'7891'` | `1024`–`65535` | 配置缺少 `redirect` 入站时自动补齐的监听端口 |
| `tproxy_port` | `port` | `'7892'` | `1024`–`65535`（不得与 `redirect_port` 相同） | 配置缺少 UDP `tproxy` 入站时自动补齐的监听端口 |
| `outbound_mark` | `hex_u32` | `'0xff'` | `0x1`–`0xffffffff`（不得与 `proxy_mark` 相同） | 防环路标记；原配置未设 `route.default_mark` 时注入此值 |
| `proxy_mark` | `hex_u32` | `'0x1'` | `0x1`–`0xffffffff` | UDP TPROXY 策略路由 fwmark |
| `route_table` | `uint` | `'100'` | `1`–`252` | IPv4/IPv6 策略路由表 ID |
| `sniff` | `bool` | `'0'` | `'0'`, `'1'` | `'1'` 时在 `sing-box` 路由表头部为生效透明代理入站注入 `{ "action": "sniff" }` 规则 |
| `block_quic` | `bool` | `'0'` | `'0'`, `'1'` | `'1'` 时在 `sing-box` 路由表注入 `protocol: quic -> action: reject` |

---

### 2.3 `config dns 'dns'`（命名单例：`dnsmasq` 托管）

接管前备份原始 `dhcp.@dnsmasq[0]` 配置至 `/etc/nimbus/dns_backup.json`，停用或切回 `'none'` 时按快照还原并清理动态 `99-nimbus-acl.conf`。`mode='singbox'` 时同时设置 `noresolv='1'`、`cachesize='0'`、`dnssec='0'`（若生效 Fake-IP 命中私有/ULA 网段如 `fc00::/18`，按需同步设置 `rebind_protection='0'` 并于停用或切走时还原）。

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `mode` | `enum` | `'none'` | `'none'`, `'singbox'`, `'custom'` | `'none'`=不改写默认上游；`'singbox'`=转发至本机 `sing-box` DNS 入站；`'custom'`=转发至自定义上游 |
| `singbox_dns_port` | `port` | `'5353'` | `1024`–`65535` | `mode='singbox'` 且配置中无本地 DNS 入站时自动补齐的端口 |
| `custom_servers` | `list(string)` | `[]` | `dnsmasq` 上游格式（如 `'127.0.0.1#5335'`、`'192.168.1.2#5353'`） | `mode='custom'` 时写入 `dhcp.@dnsmasq[0].server` |
| `local_dns_policy` | `enum` | `'auto'` | `'auto'`, `'fallback'`, `'reject'` | `mode='singbox'` 或 `global.proxy_local='1'` 时对 `dns.servers` 中 `type='local'` 条目以及访问控制直连域名的上游 DNS 解析策略：`auto`=自动探测 WAN 非回环 DNS（取不到时回退至 `local_fallback_server`）；`fallback`=始终使用 `local_fallback_server`；`reject`=对 `sing-box` `type='local'` 直接报错拒绝 |
| `local_fallback_server` | `ipaddr` | `'223.5.5.5'` | 合法单播非回环 IPv4/IPv6 或空串 | 当 `local_dns_policy='fallback'` 或 `'auto'` 暂未取到安全 WAN DNS 时，用于替换 `type='local'` 及驱动访问控制直连域名解析 |
| `hijack_lan_dns` | `bool` | `'0'` | `'0'`, `'1'` | 在 `table inet nimbus` 中将受代理局域网设备发往外部的 `TCP/UDP 53` 重定向至路由器本机 `53`（命中 `lan_device` `bypass`/`block` 或 `access.lan_device_mode='default_bypass'` 的设备不劫持） |

---

### 2.4 `config core 'core'`（命名单例：`sing-box` 双槽位内核管理）

在 `bin_dir` 目录下独立维护正式版（`<bin_dir>/sing-box-stable`）与预发布版（`<bin_dir>/sing-box-prerelease`）两套二进制文件，通过 `channel` 指定当前生效槽位。

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `bin_dir` | `string` | `'/etc/nimbus/bin'` | 合法绝对目录路径（不可为 `/` 或包含 `..`，可指向外挂盘或 `/tmp/nimbus/bin`） | `sing-box` 双槽位二进制存放目录 |
| `repo` | `string` | `'SagerNet/sing-box'` | `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$` | GitHub Releases 仓库 |
| `channel` | `enum` | `'stable'` | `'stable'`, `'prerelease'` | 当前启用的内核版本槽位（`'stable'`=正式版 `sing-box-stable`，`'prerelease'`=预发布版 `sing-box-prerelease`） |
| `mirror_prefix` | `string` | `''` | 空或 `http(s)://` 前缀 | GitHub 下载加速镜像前缀 |
| `download_via_proxy` | `bool` | `'0'` | `'0'`, `'1'` | 代理运行中检查/下载内核更新时经当前代理拉取 |

---

### 2.5 `config access 'access'`（命名单例：访问控制全局策略）

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `'1'` | `'0'`, `'1'` | 启用访问控制流量规则（关闭时跳过全部 `access_rule`，仍保留系统内置保留段/LAN/WAN 绕行、设备控制与 `default_policy`） |
| `default_policy` | `enum` | `'proxy'` | `'proxy'`, `'bypass'`, `'block'` | 未命中任何已启用 `access_rule` 的受管局域网流量默认动作：`proxy`=送入代理；`bypass`=内核直连；`block`=阻断拒绝 |
| `lan_device_mode` | `enum` | `'default_proxy'` | `'default_proxy'`, `'default_bypass'` | 未命中任何已启用 `lan_device` 规则的局域网设备默认策略：`default_proxy`=默认进入访问控制/代理管道；`default_bypass`=默认全局直连绕行 |
| `auto_update` | `bool` | `'1'` | `'0'`, `'1'` | 通过 `crond` 自动更新所有已启用的 `type='url'` 列表源并原子热刷新 `nftables` Set 与 `dnsmasq` |
| `update_cron` | `string` | `'30 4 * * *'` | 标准 5 段 Cron 表达式 | 定时更新计划（crontab 标记 `# nimbus-list-sync`） |

---

### 2.6 `config access_rule`（多实例：有序流量访问控制规则，前排优先）

启用条目严格按 UCI Section 顺序（`.index` 自上而下）求值，先命中者立即生效（First-Match Wins）。完全基于内核 `table inet nimbus` 与 `dnsmasq`（`nftset` / `server` / `local`）实现，零用户态 `sing-box` 规则修改。

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `name` | `string` | 必填 | 非空显示名称 | 规则备注（如 `'BT Direct'`、`'China IPv4'`） |
| `enabled` | `bool` | `'1'` | `'0'`, `'1'` | 是否生效 |
| `match_type` | `enum` | 必填 | `'ip'`, `'port'`, `'ip_port'`, `'domain'`, `'list'` | 匹配维度：`ip`=目标 IP/CIDR；`port`=目标端口；`ip_port`=目标 IP+端口同时满足；`domain`=域名及子域名；`list`=引用 `config list_source` |
| `proto` | `enum` | `'all'` | `'all'`, `'tcp'`, `'udp'`, `'tcp_udp'` | 协议限定：`port`/`ip_port` 须为 `'tcp'`/`'udp'`/`'tcp_udp'`；`domain` 及 `format='domain'` 的 `list` 固定为 `'all'`；`ip` 及 `format='ip'` 的 `list` 支持全部四种枚举 |
| `ips` | `list(ip/cidr)` | `[]` | 合法 IPv4/IPv6 地址或 CIDR（严禁 `/0`，主机位自动清零，`/32` 与 `/128` 规范化为单主机 IP） | `match_type` 为 `'ip'` 或 `'ip_port'` 时必填至少 1 项 |
| `ports` | `list(portrange)` | `[]` | `1`–`65535` 单端口或 `start-end`（`start <= end`） | `match_type` 为 `'port'` 或 `'ip_port'` 时必填至少 1 项 |
| `domains` | `list(domain)` | `[]` | 合法多级域名（总长 `1–253`，自动转小写并剥离前导 `+.`、`*.`、`.`、`domain:`、`full:` 及尾部 `.`；标签长 `1–63` 支持下划线 `^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$`，顶级域长 `2–63` 支持纯字母 `[a-z]+` 或 Punycode `xn--[a-z0-9-]+` 且总长 `>= 6`；按后缀匹配域名及全部子域） | `match_type == 'domain'` 时必填至少 1 项 |
| `list_id` | `string` | `''` | 已存在的 `config list_source` Section 名 | `match_type == 'list'` 时必填 |
| `policy` | `enum` | `'bypass'` | `'bypass'`, `'proxy'`, `'block'` | `'bypass'`=内核直连；`'proxy'`=送入透明代理；`'block'`=阻断拒绝 |

---

### 2.7 `config lan_device`（多实例：有序局域网设备控制，前排优先）

启用条目按 UCI `.index` 自上而下匹配，严格优先于 `access.lan_device_mode` 默认设备策略。

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `name` | `string` | `''` | 可选备注名 | 前端展示备注 |
| `enabled` | `bool` | `'1'` | `'0'`, `'1'` | 是否生效 |
| `mac` | `string` | `''` | 单个或逗号/换行分隔的多个 `XX:XX:XX:XX:XX:XX`（与 `ip` 至少填一项） | 按源 MAC 匹配（双栈生效） |
| `ip` | `string` | `''` | 单个或逗号/换行分隔的多个合法 IPv4/IPv6 地址或网段，禁止 `/0`（与 `mac` 至少填一项） | 按源 IP 匹配 |
| `policy` | `enum` | `'bypass'` | `'bypass'`, `'proxy'`, `'block'` | `'bypass'`=全局直连绕行；`'proxy'`=进入访问控制流量管道；`'block'`=禁止访问外网（保留访问路由器本机与局域网子网） |

---

### 2.8 `config list_source`（多实例：批量列表源仓库，支持 IP 源与域名源）

每个列表源明确指定 `format`（`'ip'` 或 `'domain'`），供 `access_rule`（`match_type='list'`）按任意优先级顺序引用。支持空行及 `#`/`//`/`;` 注释清洗。

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `name` | `string` | 必填 | 非空显示名称 | 前端展示名（如 `'China IPv4'`、`'Ad Domains'`） |
| `type` | `enum` | `'url'` | `'url'`, `'local'` | `'url'`=远程订阅源；`'local'`=本地手动编辑/导入列表 |
| `format` | `enum` | `'ip'` | `'ip'`, `'domain'` | 列表内容类型：`'ip'`=IPv4/IPv6/CIDR；`'domain'`=域名后缀列表 |
| `enabled` | `bool` | `'1'` | `'0'`, `'1'` | 是否启用该列表源 |
| `family` | `enum` | `'auto'` | `'auto'`, `'ipv4'`, `'ipv6'` | `format='ip'` 时生效；`format='domain'` 时固定为 `'auto'` |
| `filename` | `string` | `''` | `type='local'` 时必填，`^[A-Za-z0-9._-]+\.txt$` | 本地列表文件名，存储于 `/etc/nimbus/lists/local/` |
| `url` | `string` | `''` | `type='url'` 时必填合法 `http(s)://` URL | 远程列表下载地址 |
| `via_proxy` | `bool` | `'0'` | `'0'`, `'1'` | `type='url'` 时生效，拉取该源时是否经当前本地代理入站 |

---

### 2.9 `config profile`（多实例：远程订阅与本地 JSON 文件）

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `name` | `string` | 必填 | 非空显示名称 | 前端展示名 |
| `type` | `enum` | `'subscription'` | `'subscription'`, `'local'` | `'subscription'`=远程订阅；`'local'`=本地上传/编辑 JSON 文件 |
| `filename` | `string` | 必填 | `^[A-Za-z0-9._-]+\.json$` | 位于 `/etc/nimbus/profiles/` 下的原始只读文件名 |
| `as_config` | `bool` | `'0'` | `'0'`, `'1'` | 是否允许直接作为 `global.active_profile` 独立运行 |
| `url` | `string` | `''` | `type='subscription'` 时必填 `http(s)://` URL | 远程订阅地址 |
| `user_agent` | `string` | `'sing-box/nimbus'` | 非空字符串 | 订阅拉取 `User-Agent` |
| `via_proxy` | `bool` | `'0'` | `'0'`, `'1'` | 拉取订阅时是否经当前代理请求 |
| `auto_update` | `bool` | `'0'` | `'0'`, `'1'` | `type='subscription'` 时启用定时自动更新 |
| `update_interval_hours` | `uint` | `'24'` | `1`–`720` | 自动更新周期（小时） |

---

### 2.10 `config composer`（多实例：可视化编排配置）

| Option | 类型 | 默认值 | 合法值 / 校验规则 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `name` | `string` | 必填 | 非空显示名称 | 前端展示名 |
| `filename` | `string` | 必填 | `^[A-Za-z0-9._-]+\.json$` | 位于 `/etc/nimbus/composers/` 下的编排蓝图文件名（不可重复） |

---

## 3. 默认 `/etc/config/nimbus` 模板

```uci
config main 'global'
	option enabled '0'
	option active_profile ''
	option topology 'main'
	option proxy_mode 'tproxy_redirect'
	option fail_open '0'
	list lan_interfaces 'lan'
	list wan_interfaces 'wan'
	list wan_interfaces 'wan6'
	option ipv4_enable '1'
	option ipv6_enable '1'
	option proxy_local '0'
	option log_level 'warn'
	option gomemlimit 'auto'

config proxy 'proxy'
	option redirect_port '7891'
	option tproxy_port '7892'
	option outbound_mark '0xff'
	option proxy_mark '0x1'
	option route_table '100'
	option sniff '0'
	option block_quic '0'

config dns 'dns'
	option mode 'none'
	option singbox_dns_port '5353'
	option local_dns_policy 'auto'
	option local_fallback_server '223.5.5.5'
	option hijack_lan_dns '0'

config core 'core'
	option bin_dir '/etc/nimbus/bin'
	option repo 'SagerNet/sing-box'
	option channel 'stable'
	option mirror_prefix ''
	option download_via_proxy '0'

config access 'access'
	option enabled '1'
	option default_policy 'proxy'
	option lan_device_mode 'default_proxy'
	option auto_update '1'
	option update_cron '30 4 * * *'

config list_source 'cn_ipv4'
	option name 'China IPv4'
	option type 'url'
	option format 'ip'
	option enabled '1'
	option family 'ipv4'
	option url 'https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt'
	option via_proxy '0'

config list_source 'cn_ipv6'
	option name 'China IPv6'
	option type 'url'
	option format 'ip'
	option enabled '1'
	option family 'ipv6'
	option url 'https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt'
	option via_proxy '0'

config list_source 'custom_direct'
	option name 'Custom Direct'
	option type 'local'
	option format 'ip'
	option enabled '1'
	option family 'auto'
	option filename 'custom_direct.txt'

config access_rule 'rule_custom_direct'
	option name 'Custom Direct'
	option enabled '1'
	option match_type 'list'
	option proto 'all'
	option list_id 'custom_direct'
	option policy 'bypass'

config access_rule 'rule_cn_ipv4'
	option name 'China IPv4'
	option enabled '1'
	option match_type 'list'
	option proto 'all'
	option list_id 'cn_ipv4'
	option policy 'bypass'

config access_rule 'rule_cn_ipv6'
	option name 'China IPv6'
	option enabled '1'
	option match_type 'list'
	option proto 'all'
	option list_id 'cn_ipv6'
	option policy 'bypass'
```

---

## 4. 跨字段校验约束

1. **双栈至少启用一项**：`global.ipv4_enable` 与 `global.ipv6_enable` 不可同时为 `'0'`。
2. **端口不冲突**：`proxy.redirect_port`、`proxy.tproxy_port`（以及 `dns.mode='singbox'` 时的 `dns.singbox_dns_port`）两两不可相同。
3. **标记不冲突**：`proxy.outbound_mark` 与 `proxy.proxy_mark` 必须为不同的非零 32 位整数。
4. **自定义 DNS 非空**：`dns.mode='custom'` 时，`dns.custom_servers` 至少包含 1 条合法上游；`dns.mode='singbox'` 且 `dns.local_dns_policy='fallback'` 时，`dns.local_fallback_server` 须为合法非回环单播 IP。
5. **列表源完整性与引用保护**：`list_source.type='url'` 时 `url` 必填；`type='local'` 时 `filename` 必填且各本地列表 `filename` 不可重复；正在被任意 `access_rule`（`list_id`）引用的 `list_source` 不可删除（返回 `E_CONFLICT`），亦不可修改 `format` 导致与引用规则 `proto` 冲突。
6. **流量规则完整性**：`access_rule` 按 `match_type` 强制校验必填字段（`ip` 需 `ips`，`port` 需 `ports`，`ip_port` 需 `ips` + `ports`，`domain` 需 `domains` 且 `proto='all'`，`list` 需已存在的 `list_id` 且当目标为 `domain` 源时 `proto='all'`）。
7. **设备条目完整**：`lan_device` 必须至少填写合法 `mac` 或 `ip` 之一。
8. **配置与订阅完整性**：`profile.type='subscription'` 时 `url` 必填；各 `profile.filename` 不可重复；各 `composer.filename` 不可重复；正在被设为 `global.active_profile` 的 `profile` 不可关闭 `as_config`。
9. **启动前置校验**：`global.enabled='1'` 时，`core.bin_dir` 下对应当前激活槽位 `core.channel` 的 `sing-box-<channel>` 二进制必须有效可执行，且 `global.active_profile` 必须指向有效的 `config composer` 或已启用 `as_config='1'` 的 `config profile`，其合成结果必须通过 `sing-box check`；不满足则按 `fail_open` 策略处理并写入错误原因至 `/var/run/nimbus/state.json`。
10. **运行期合成碰撞校验**：`config_builder.uc` 合成配置时校验 `effective_outbound_mark != proxy.proxy_mark`，并检测自动注入入站端口与用户配置中已有入站监听端口之间不存在碰撞冲突。
