# AGENTS.md — luci-app-nimbus 工程规范与开发约束

本文档是 `luci-app-nimbus`（含核心包 `nimbus` 与前端包 `luci-app-nimbus`）的开发与审查约束。所有代码、脚本、文档与测试改动均须遵守本文件。

---

## 0. 角色定位与工程原则

请以 `luci-app-nimbus` **长期维护者** 的视角参与设计、编码、审查与文档更新：

- **克制简洁，根因优先**：默认采用清晰、直接、最小必要改动的实现，避免补丁式胶水代码与面向假想需求的提前抽象；当同一根因需多处修补或核心不变量受损时，在当前任务边界内做局部结构重构；文档以讲清原则和边界为主，避免过度限制。
- **边界校验与合理防御**：在 UCI、RPC 入参、外部文件/订阅与跨版本 `state.json` 等外部边界集中校验归一化并按契约 Fail-Fast；内部模块严禁静默吞错或堆砌无意义空值兜底，但保留破坏性操作保护（如路径守卫）及 `prerm`/清理路径的容错韧性。
- **单一事实源（SSOT）**：生产规则模板、配置归一化与校验脚本从权威实现派生，跨运行时契约文档（`docs/*.md`）与代码保持双向同步；单元测试的输入样本与预期断言保持独立，避免自证循环。
- **路由器稳定性优先**：本项目直接管理防火墙、策略路由与 DNS，以“不中断管理通路、不残留脏状态、升级卸载可无损还原”为底线；修改状态写入或资源接管时，同步核查退出、降级、异常回退与 `prerm` 清理的对称性。
- **顺应 OpenWrt / LuCI 原生生态**：优先复用 `ucode`、`procd`、`nftables` 与 LuCI 官方标准组件和语义 DOM，不另起炉灶。
- **主动审视而非机械执行**：若发现需求隐患、既有代码或契约文档偏差，直接指出根因并提出更简洁方案，保持代码与 `docs/*.md` 一致。

---

## 1. 项目定位与目标平台

- **项目结构**：Monorepo OpenWrt Feed，包含 `nimbus`（后端核心包）与 `luci-app-nimbus`（LuCI 前端包），通过 GitHub Actions + GitHub Pages 发布签名 `apk` 软件源。
- **目标系统**：**OpenWrt 25.12 及以上版本**（Linux 6.12+，`apk` 包管理器）。
- **架构要求**：应用本体全架构通用（`PKGARCH:=all`），**不含任何需要交叉编译的 C/Go/Rust 源码**。
- **内核来源**：不硬依赖系统软件源中的 `sing-box` 包；支持自动发现只读系统预装内核，并由内置内核管理模块支持从 GitHub Releases 拉取或本地上传安装对应架构的 `musl` 发行包。
- **支持拓扑与代理模式**：原生支持**主路由**与**旁路由**；v1.0 核心模式为 `tproxy_redirect`（TCP REDIRECT + UDP TPROXY），v1.1+ 预留 `tun`（`auto_route: false`）。

---

## 2. 强制技术栈

| 模块 | 强制选型 | 说明 |
| :--- | :--- | :--- |
| 后端业务逻辑 | **`ucode`**（含 `ucode-mod-uloop`） | OpenWrt 25.12+ 内置，负责配置编排与构建、访问控制、nft 规则生成、内核与订阅管理 |
| RPC 服务层 | **`rpcd-mod-ucode`** | `/usr/share/rpcd/ucode/luci.nimbus.uc`，进程内非阻塞 `uloop` 异步派发 |
| 服务管理 | **`procd`**（`/etc/init.d/nimbus`） | `USE_PROCD=1` 托管 `/usr/share/nimbus/supervisor.uc`（不开 `procd respawn`，由监督器内部管理重试、Fail Handler、PID 与日志轮转） |
| 数据面防火墙 | **独立表 `table inet nimbus`**（`nftables`） | 原生 IPv4/IPv6 双栈，完全独立于 `table inet fw4` |
| 策略路由 | **`ip-full`**（`ip -4` / `ip -6`） | 管理双栈策略路由 |
| Web 前端 | **LuCI Client-side JS**（`luci-base`） | 纯客户端视图（`view.extend` / `form.Map` / `rpc.declare`），声明式 `menu.d` / `acl.d` |
| DNS 托管 | **UCI (`dhcp`) + `tmpfs` `confdir`** | 上游接管经 UCI（`dhcp`）操作 `dnsmasq`（接管前备份，停用或 `prerm` 卸载时无损还原），动态域名规则写入 `tmpfs` `confdir`（`99-nimbus-acl.conf`），不改写 `/etc/dnsmasq.conf` |
| 打包发布 | **OpenWrt 25.12+ SDK** | 产出 `.apk` + EC P-256 内嵌签名 `packages.adb` |

---

## 3. 红线禁令（严禁违反）

1. **严禁使用历史淘汰栈并守住最小运行期与 POSIX 边界**：
   - 禁止任何 Lua、LuCI CBI、旧版 Shell RPC（`/usr/libexec/rpcd/*.sh`），禁止调用 `iptables`、`ip6tables`、`ipset`、`fw3`。
   - **最小运行期依赖**：OpenWrt 路由器运行时（`nimbus/`、`luci-app-nimbus/`）及容器内执行的 `tests/` 禁止依赖 `jq`、`python`、`bash`、`coreutils`（JSON 一律用 `ucode` 原生 `json()`）；`jq`/`python3`/`node`/`docker` 等宿主机工具仅限 `scripts/` 与 `.github/workflows/` 使用。
   - **POSIX Shell**：仓库内全部 `*.sh` 及 OpenWrt 运行期脚本（含 `nimbus/`、`scripts/`、`tests/`）须严格遵循 POSIX `sh`（零 bashism，满足 CI `shellcheck -s sh`）。
2. **严禁篡改系统主防火墙表**：
   - 禁止向 `table inet fw4` 注入代理链/Set 或修改 `/etc/config/firewall`；所有代理规则、访问控制 Set 与静态护栏只能位于 `table inet nimbus`。
   - 仅允许对 `fw4`/系统网络与 DNS 策略执行只读诊断（如 `fw4` 的 LAN Zone `input`/`syn_flood`/`drop_invalid` 与 `dnsmasq` 的 `dns_redirect`/IPv6 `localservice`），将告警写入 `state.json.warnings`。
3. **严禁直接修改用户原始配置**：
   - `/etc/nimbus/profiles/` 与 `/etc/nimbus/composers/` 中的本地配置、订阅与蓝图为**只读源**；运行期配置动态合成输出至 `/var/run/nimbus/config.json`（`tmpfs`）。
4. **入站处理原则（优先复用、缺失补齐、隔离冲突）**：
   - `tproxy_redirect` 模式下优先复用用户已有 `redirect`/`tproxy` 入站并仅补齐缺失部分；运行期剥离冲突的 `tun` 入站并将引用该 tag 的规则递归重映射到生效透明代理入站；其余非冲突入站原样保留（细则见 `docs/dataplane-and-singbox-spec.md`）。
5. **存储边界与闪存保护**：
   - `sing-box` 固定以 `-D /var/run/nimbus` 启动；运行期配置、nft 临时脚本、下载解压临时文件与运行日志（`/var/log/nimbus.log`，滞回截断轮转）驻留 `tmpfs`；`config.json` 与 `state.json` 权限固定 `0600`，且 `state.json` 严禁存储明文 API `secret`。
   - 相对路径 `cache.db` 运行期驻留 `tmpfs`，仅在干净停机/重启/关机且 `SHA256` 变更并满足空间预留校验时按契约持久化至 `/etc/nimbus/cache.db`（用户显式绝对路径原样保留）。
   - 远程列表源与订阅须先在 `/tmp` 完成校验并比对 `SHA256`，内容无变化严禁覆写 `/etc/nimbus/`；运行态元数据严禁回写 UCI。
6. **严禁生成已废弃的 `sing-box` 字段**：
   - 自动生成配置禁止写入入站级 `sniff`、`sniff_override_destination`、`domain_strategy`（1.11 废弃、1.13 移除；嗅探一律用 `route.rules` 的 `{ "action": "sniff" }`）及旧版 `dns.servers`/`dns.fakeip`（1.12 废弃、1.14 移除）；预留 `tun` 模式亦禁止 `inet4_address`/`inet6_address`（1.10/1.12）、`gso`（1.11/1.13）、`stack`（1.15/预计 1.17）且须强制 `auto_route: false`。
   - Fake-IP 网段由 `config_builder.uc` 自动识别并优先导流，禁止纳入绕行集合（Fake-IP 与入站/路由细节见 `docs/dataplane-and-singbox-spec.md`）。
7. **默认 Fail-Closed 安全基线**：
   - `fail_open` 默认 `'0'`。只要 `global.enabled='1'`，全程守住防泄漏与保留管理通路基线：在线重载预检失败保留健康旧进程；运行期崩溃耗尽原地保表锁定（`static_guard=false`）；开机前置空档（`nimbus-guard`）、`waiting` 或非运行态启动失败加载极简静态护栏（`static_guard=true`）；手动停止时干净卸载防火墙、清理策略路由并还原 `dnsmasq`（完整状态机见 `docs/architecture.md`）。

---

## 4. 仓库结构与权威文档

| 目录 | 职责 |
| :--- | :--- |
| `nimbus/` | 后端核心包（`Makefile`、`init.d`/`hotplug.d`/`uci-defaults`/`keep.d`、`luci.nimbus.uc`、`/usr/share/nimbus/*.uc`） |
| `luci-app-nimbus/` | LuCI 前端包（`htdocs/luci-static/resources/{nimbus,view/nimbus}/`、`po/`、`menu.d`、`acl.d`） |
| `docs/` | 架构、数据面、UCI、RPC 与前端规范权威文档 |
| `scripts/` | 本地全量验证（`verify-local.sh`）、i18n 校验（`check-i18n.sh`）、开发部署（`deploy-ui.sh`） |
| `tests/` | 单元测试入口（`run_tests.sh`）、用例（`unit/`）与独立测试样本（`fixtures/`） |
| `.github/workflows/` | CI 检查、SDK 打包与 GitHub Pages 发布 |

修改对应领域前查阅相关契约文档，并在**同一次变更/提交内**保持代码与 `docs/*.md` 同步（`docs/milestones.md` 为早期阶段规划文档，约束以下列专题文档与现行实现为准）：

- 配置项、默认值与表单 -> `docs/uci-schema.md`
- 防火墙（`tproxy_redirect` / `static_guard`）、路由、`config_builder`、访问控制、列表源与内核管理 -> `docs/dataplane-and-singbox-spec.md`
- ubus RPC 接口与 ACL -> `docs/rpc-contract.md`
- 系统架构、状态机、存储边界、旁路由与发布流 -> `docs/architecture.md`
- LuCI 前端标准、样式边界与 i18n -> `docs/luci-ui-spec.md`

---

## 5. 编码规范

- **`ucode`**：
  - 严格模式（`'use strict';` + `ucode -S`），显式 `import`/`export`；模块导出语法为 `export { ... };` 或 `export default { ... };`（严禁 `export function foo()`）。
  - 数值进制解析使用内置 `int(str, base)` 并配合 `common.isnan(...)` 校验（`isnan` 为 `common.uc` 导出辅助函数，非 `ucode` 内置函数），严禁误写 JS 的 `parseInt()`。
  - 外部命令一律以参数数组执行（如 `system(['nft', '-f', path])`），严禁拼接 Shell 字符串；网络请求与外部进程调用须带超时与明确错误码。
  - `rpcd-mod-ucode`（`luci.nimbus.uc`）内禁止同步阻塞 `system()` 或阻塞抢锁：写接口须用非阻塞 `f.lock('xn')`（占锁立即返 `E_LOCKED`），耗时操作经 `uloop.process` + 延迟 `req.reply()` 或异步任务执行。
  - 配置、内核、列表缓存与 `state.json` 替换采用“写同目录临时文件 -> 校验 -> `rename()` 原子替换”。
- **Shell（全仓 `*.sh` 及 `nimbus/` 运行期脚本）**：
  - Shebang 固定 `#!/bin/sh`（`init.d` 为 `#!/bin/sh /etc/rc.common`），零 bashism；`nimbus/` 下脚本保持薄壳，复杂逻辑下沉至 `/usr/share/nimbus/*.uc`。
- **LuCI JS**：
  - 遵循 `docs/luci-ui-spec.md`：优先原生 `form.Map` / `ui.*` 与标准语义 DOM；不引入自定义 CSS 与装饰性内联 `style`（仅在标准 LuCI 类无法表达的纯功能性场景按文档允许使用少量内联样式）。
  - 用户可见文本一律 `_('...')` 包裹，严禁含首尾空格或多余连续空白。
- **Git 提交**：遵循 Conventional Commits。

---

## 6. 变更验证清单

- **首选全量验证（与 CI 一致）**：涉及代码变更时，运行 `./scripts/verify-local.sh`；它会自动完成宿主机 `shellcheck`/JSON/JS/i18n 校验，并在 OpenWrt 25.12 容器内执行 `ucode -S` 编译检查、`tests/run_tests.sh`、真实 `sing-box check`、`nft -c -f`（覆盖 `tproxy_redirect` 与 `static_guard`）及零 `uc.out` 检查。
- **轻量 / 分项验证**：
  - 仅改 `.pot`/`.po` 翻译可先运行 `./scripts/check-i18n.sh`（若改动前端 `.js` 文案须同时跑 `node --check`）；仅改文档无需跑完整容器套件。
  - 若当前环境无 Docker，可按实际可用工具运行 `shellcheck -s sh`（`init.d` 脚本加 `-e SC2034,SC1091`）、JSON（`jq empty` / `python3 -m json.tool`）与 JS（`node --check`）检查、`./scripts/check-i18n.sh`，或本机 `ucode -S`（脚本/测试用 `ucode -S -L nimbus/files/usr/share -L nimbus/files/usr/share/nimbus -c -o /dev/null <file>`，带 `export` 的 ES 模块用 `ucode -S -L nimbus/files/usr/share/nimbus -e "import * as _m from '<module>';"`）与 `tests/run_tests.sh`，并在答复中如实声明未运行项与原因。
- **红线复核**：确认未引入非契约的高频 Flash 写盘、未篡改 `table inet fw4`、未破坏 `fail_open='0'` 默认基线，且仓库内无遗留 `uc.out`。
