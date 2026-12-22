# RPC & ACL Contract — `luci.nimbus`

本文档定义后端 `/usr/share/rpcd/ucode/luci.nimbus.uc` 暴露的 `ubus` 对象契约，以及前端包 `luci-app-nimbus` 的最小权限声明（`acl.d`）与菜单路由（`menu.d`）。前后端交互严格以本文件为准。

---

## 1. 通用约定

- **ubus 对象名**：`luci.nimbus`
- **实现位置**：`/usr/share/rpcd/ucode/luci.nimbus.uc`（由 `rpcd-mod-ucode` 进程内加载）
- **非阻塞与并发安全**：
  - `rpcd-mod-ucode` 运行在 `rpcd` 单线程 `uloop` 主循环内，**严禁阻塞等锁或同步执行长耗时外部命令**。
  - 除仅读取原子落盘 `config.json` 的 `api_secret` 外，其余写方法均须先以非阻塞 `f.lock('xn')` 获取 `/var/run/nimbus/nimbus.lock`；若锁被占用，立即返回 `code: "E_LOCKED"`。
  - 涉及外部进程探测、大文本解析校验或数据面热重载的操作统一通过 `uloop.process`（`/usr/share/nimbus/rpc_worker.uc` 或 `/etc/init.d/nimbus`）+ 延迟 `req.reply()`（经内部零副作用 `_defer_noop` 句柄保活，`_defer_noop` 不纳入 LuCI ACL）异步派发子进程执行；其中 `rpc_worker.uc` 按 `op` 懒加载并缓存所需模块，稳态 `status` 仅需刷新 `nft` 计数器时直接异步调用 `nft -j list counters table inet nimbus`（跳过 `rpc_worker.uc`）。覆盖：`status`（缓存未命中或运行态实时探测 `nft` 计数器/内核版本/`dnsmasq` 能力时）、`access_status`（`access_cache.json` 未命中时）、`core_info`、`core_check_update`、`core_switch`、`core_settings_save`（变更目录重载时）、`service_action`、`clear_cache`（活动态重启时）、`profile_preview`、`profile_save`、`profile_update`、`composer_list`、`composer_create`、`composer_nodes`、`composer_import`（`source="profile"` 时）、`composer_preview`、`composer_save`、`list_save`、`list_source_save`（含已有本地文件兼容性校验与热重载）、`list_update` 以及全部 `access_*`（`access_policy_save`、`access_rule_save`、`access_rule_delete`、`access_device_save`、`access_device_delete`、`access_reorder`）与 `list_delete` 数据面热更新写方法；`core_install` 派发脱离主请求的后台任务（由 `uloop.process` 回调收割，并发互斥由内核级 `core_install.lock` `flock` 保证）并通过 `core_task_status` 轮询。
- **文件名安全校验**：
  - Profile / Composer 文件名必须匹配 `^[A-Za-z0-9._-]+\.json$`，分别固定映射至 `/etc/nimbus/profiles/` 与 `/etc/nimbus/composers/`。
  - 本地列表源文件名必须匹配 `^[A-Za-z0-9._-]+\.txt$`，固定映射至 `/etc/nimbus/lists/local/`。
- **响应结构**：所有方法返回 JSON 对象，统一包含 `ok`（布尔值）；失败时必含 `code` 与 `error` 字段：
  ```json
  {
    "ok": false,
    "code": "E_VALIDATE_FAILED",
    "error": "line 14: invalid CIDR '1.2.3.999/24'"
  }
  ```
- **标准错误码**：
  - `E_INVALID_ARG`：参数缺失、类型错误或非法文件名
  - `E_NOT_FOUND`：目标文件或 UCI Section 不存在
  - `E_CONFLICT`：目标正在使用（如删除当前激活 Profile）或文件名已存在
  - `E_VALIDATE_FAILED`：JSON 语法错误、`sing-box check` 失败或列表源/规则格式校验失败
  - `E_LOCKED`：后台已有写操作正在执行
  - `E_NETWORK`：上游拉取失败、超时或 HTTP 状态码异常
  - `E_DISK_SPACE`：`/tmp` 或目标目录剩余空间不足
  - `E_INTERNAL`：未预期系统错误
- **大文件传输边界**：文本直接通过 `ubus` 参数传输上限为 `256KB`；超过该体积或文件上传场景通过 LuCI 原生 `/cgi-bin/cgi-upload` 写入 ACL 授权的固定临时路径后，由对应 RPC 方法校验目标为普通文件（非符号链接）后接管并原子落盘。

---

## 2. 服务状态与控制接口

### 2.1 `status`（只读，缓存未命中/运行态探测异步非阻塞派发）
聚合 `/var/run/nimbus/state.json`（`0600`，不含明文密钥）、`/var/run/nimbus/access_cache.json`（`0600`）、`/var/run/nimbus/dnsmasq_cap.json`（`0600`，独立 `dnsmasq` `nftset` 能力缓存）、`/var/run/nimbus/sing-box.pid`、`/proc/<pid>/status`；顶层 `topology`（`"main"` | `"side"`）与 `effective.lan_interfaces` / `effective.lan_ifaces` / `effective.wan_interfaces` 由系统自动识别（包括 `state == "stopped"` 时亦通过轻量 `ubus`/UCI/路由表查询实时返回；`side` 拓扑下 `wan_interfaces` 为空 `[]`）。当所有缓存均命中且仅需刷新 `nft -j list counters table inet nimbus` 时，`luci.nimbus.uc` 直接异步执行 `nft`（10s 超时保护）并在进程内解析计数器，跳过 `rpc_worker.uc` 冷启动；其他缓存未命中或需探测内核版本、`dnsmasq` 能力与访问控制摘要时，自动通过 `uloop.process` 派发 `rpc_worker.uc` 异步执行。

- **请求**：`{}`
- **响应**：
```json
{
  "ok": true,
  "state": "running",
  "static_guard": false,
  "enabled": true,
  "topology": "main",
  "proxy_mode": "tproxy_redirect",
  "fail_open": false,
  "active_profile": "main_composer",
  "active_kind": "composer",
  "active_name": "Main Composer",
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
  "process": {
    "running": true,
    "pid": 4312,
    "uptime": 86420,
    "rss_kb": 42180
  },
  "cache": {
    "size": 131072,
    "source": "runtime"
  },
  "core": {
    "bin_path": "/etc/nimbus/bin/sing-box-stable",
    "managed": true,
    "channel": "stable",
    "release_type": "stable",
    "installed": true,
    "version": "1.14.4"
  },
  "effective": {
    "outbound_mark": "0xff",
    "proxy_mark": "0x1",
    "route_table": 100,
    "proxy_local": false,
    "skgid": 450,
    "redirect_port": 7891,
    "tproxy_port": 7892,
    "dns_mode": "dnsmasq_singbox",
    "dns_port": 5353,
    "local_dns_source": "wan",
    "local_dns_server": "202.96.128.86",
    "local_dns_interface": "wan",
    "lan_interfaces": ["lan"],
    "lan_ifaces": ["br-lan"],
    "wan_interfaces": ["wan", "wan6"],
    "inbound_sources": {
      "redirect": "auto",
      "tproxy": "user"
    },
    "fakeip": {
      "ipv4": ["198.18.0.0/15"],
      "ipv6": ["fc00::/18"]
    }
  },
  "access": {
    "enabled": true,
    "default_policy": "proxy",
    "lan_device_mode": "default_proxy",
    "rule_count": 3,
    "device_count": 0,
    "source_count": 3,
    "v4_count": 3912,
    "v6_count": 1420,
    "domain_count": 0,
    "dnsmasq_nftset": true
  },
  "counters": {
    "tcp_connections": 15241,
    "udp_packets": 48920,
    "udp_bytes": 32910440,
    "acl_blocked_packets": 128,
    "acl_blocked_bytes": 9720,
    "lockdown_rejected_packets": 0
  },
  "apis": {
    "singbox_api": {
      "detected": true,
      "scheme": "http",
      "listen": "::",
      "port": 9091,
      "has_secret": true,
      "dashboard_enabled": true,
      "dashboard_path": "/dashboard/",
      "loopback_only": false,
      "no_secret": false
    },
    "clash_api": {
      "detected": false,
      "listen": null,
      "port": null,
      "has_secret": false,
      "external_ui": false,
      "loopback_only": false,
      "no_secret": false
    }
  },
  "last_error": null,
  "warnings": []
}
```
> `state` 枚举值：`"stopped"` | `"preparing"` | `"waiting"` | `"running"` | `"lockdown"`。`static_guard` 为 `true` 表示当前 `table inet nimbus` 挂载的是 20 行极简静态护栏（阻断 LAN 公网转发与非 `lo` `:53` DNS，不接管 `dnsmasq`，路由器本机可自救）；在 `lockdown` 且 `static_guard == false` 时表示运行期崩溃后的原地保表锁定。`active_kind` 枚举值：`"composer"` | `"profile"` | `null`（仅当 `active_profile` 指向有效 `config composer` 时 `composer` 返回编排摘要，否则为 `null`）。`cache.source` 枚举值：`"runtime"` | `"persisted"` | `"none"`，`cache.size` 单位为字节。`status`（只读）不返回明文 API `secret`。`effective.local_dns_source` 枚举值：`"none"` | `"wan"` | `"pending"`。当前 `proxy_mode` 固定为 `"tproxy_redirect"`。
> `counters` 口径说明：`tcp_connections` 来自 `type nat` 链（`prerouting_tcp`/`output_tcp`）的 `tcp_proxied` 计数器，反映新建 TCP 代理连接数（内核 NAT 链仅求值每条连接的首包，故不输出无意义的 SYN 字节数）；`udp_packets`/`udp_bytes` 为进入 `tproxy` 的上行 UDP 包数与字节数；`acl_blocked_*` 为 `forward_acl` 阻断包数与字节数；`lockdown_rejected_packets` 为静态护栏阻断包数。
> `warnings` 数组元素为结构化对象 `{ "code": "W_...", "scope": "acl"|"config"|"fw4"|"runtime", "message": "..." }`（由 `state_store.uc` 统一去重与按 `scope` 替换，前端按 `code` 精确过滤）。

### 2.2 `api_secret`（写）
仅在前端用户点击“打开 / 复制控制面板连接配置”时按需调用，从 `/var/run/nimbus/config.json`（`0600`）实时读取探测到的明文 API `secret`。保留在写权限 ACL 中仅用于读写权限隔离（阻止只读会话读取密钥）；因底层为原子替换的纯只读操作，该方法不获取 `nimbus.lock`。

- **请求**：`{}`
- **响应**：
```json
{
  "ok": true,
  "singbox_api_secret": "your-secret",
  "clash_api_secret": null
}
```

### 2.3 `service_action`（写，异步非阻塞派发）
通过 `uloop.process` 异步控制 `/etc/init.d/nimbus` 生命周期动作，完成后延迟 `req.reply()` 返回。

- **请求**：
```json
{
  "action": "start"
}
```
> `action` 枚举值：`"start"` | `"stop"` | `"restart"` | `"reload"`。
- **响应**：`{ "ok": true, "state": "running" }`（若因配置使用 `type: "local"` 而上游 DNS 尚未就绪进入等待态，返回 `{ "ok": true, "state": "waiting" }`；若健康运行中重载/重启预检失败，保持原服务 `state: "running"` 并返回 `ok: false, code: "E_VALIDATE_FAILED", state: "running", error: "..."`；若非运行态启动失败切入 `lockdown`，返回 `ok: false, code: "E_VALIDATE_FAILED", state: "lockdown", error: "..."`）。

### 2.4 `log_read`（只读）
读取 `/var/log/nimbus.log` 尾部日志。

- **请求**：
```json
{
  "lines": 200
}
```
> `lines` 可选，默认 `200`，范围 `1`–`2000`。
- **响应**：
```json
{
  "ok": true,
  "content": "...",
  "size_bytes": 18432,
  "truncated": false
}
```

### 2.5 `log_clear`（写）
清空 `/var/log/nimbus.log`（保留文件节点，截断为 0 字节）。

- **请求**：`{}`
- **响应**：`{ "ok": true }`

### 2.6 `clear_cache`（写，活动态异步非阻塞派发）
在 `nimbus.lock` 保护下清除 `sing-box` 运行期缓存 `/var/run/nimbus/cache.db` 与闪存持久化快照 `/etc/nimbus/cache.db`。
- 当服务未处于活动态且无存活 `sing-box.pid` 时，删除两份缓存文件后直接返回 `restarted: false`；
- 当服务处于活动态或存在存活进程时，先删除两份缓存文件（运行中进程仅持有已 unlink 的旧文件描述符，退出时不会触发回写），再释放 `nimbus.lock` 并通过 `uloop.process` 异步复用 `/etc/init.d/nimbus restart` 无删表重启 `sing-box`，完成后返回最新 `state` 与 `restarted`。

- **请求**：`{}`
- **响应**：
```json
{
  "ok": true,
  "restarted": true,
  "state": "running"
}
```

---

## 3. 订阅与本地文件管理接口（纯 RPC 驱动，无 `form.Map` 脏状态）

### 3.1 `profile_list`（只读）
返回所有 UCI `profile` Section（远程订阅与本地 JSON 文件）的完整元数据、对应只读文件状态（`mtime` 与文件体积直接由 `stat()` 获取）以及当前被哪些编排配置引用。

- **请求**：`{}`
- **响应**：
```json
{
  "ok": true,
  "active_profile": "main_composer",
  "profiles": [
    {
      "id": "main_sub",
      "name": "Main Subscription",
      "type": "subscription",
      "filename": "main_sub.json",
      "as_config": true,
      "url": "https://example.com/sub.json",
      "user_agent": "sing-box/nimbus",
      "via_proxy": false,
      "auto_update": true,
      "update_interval_hours": 24,
      "exists": true,
      "size_bytes": 24510,
      "mtime": 1795185600,
      "active": false,
      "used_by_composers": [
        { "id": "main_composer", "name": "Main Composer" }
      ]
    }
  ]
}
```

### 3.2 `profile_read`（只读）
读取原始只读订阅或本地配置文件内容供前端编辑器展示。

- **请求**：`{ "filename": "local_cfg.json" }`
- **响应**：
```json
{
  "ok": true,
  "filename": "local_cfg.json",
  "content": "{ ... }",
  "size_bytes": 8420,
  "mtime": 1795185600
}
```

### 3.3 `profile_preview`（只读，异步非阻塞派发）
通过 `uloop.process` 对指定已启用 `as_config='1'` 的 `config profile` 执行 Stage B 数据面合成，并在 `validate != false` 且内核存在时执行隔离目录 `sing-box check`，不写正式配置。

- **请求**：`{ "section_id": "main_sub", "validate": true }`
- **响应**：
```json
{
  "ok": true,
  "effective": { ... },
  "effective_json": "{ ... }",
  "warnings": [],
  "checked": true,
  "check_ok": true,
  "check_error": null
}
```

### 3.4 `profile_save`（写，异步非阻塞派发）
保存或导入原始 JSON 文件。支持直接传文本 `content`（上限 `256KB`），或由 LuCI 上传至 `/tmp/nimbus-upload.json` 后传 `from_upload: true`（校验为普通文件，拒绝符号链接，体积上限 `10 MiB`）。

- **请求**：
```json
{
  "filename": "local_cfg.json",
  "content": "{ ... }",
  "from_upload": false,
  "validate": true
}
```
- **行为**：
  1. 根据关联 `config profile` 的 `as_config` 属性执行格式校验：`as_config='1'` 时要求合法顶层 JSON 对象；`as_config='0'` 时允许合法 JSON 对象或非空出站数组，并校验可提取出有效出站条目；
  2. 当 `validate != false` 且 `sing-box` 二进制存在时：若 `as_config='1'`，走 `config_builder.uc` 在隔离目录 `-D /tmp/nimbus-check-dir` 执行 `sing-box check`；若当前生效配置为 `config composer` 且启用了该节点源，亦执行该编排配置的完整 Stage A + Stage B 合成校验；失败时拒绝落盘并返回详细报错；
  3. 原子写入 `/etc/nimbus/profiles/<filename>`（若 `from_upload=true`，完成后清理临时上传文件）；
  4. 若该文件正是当前激活配置（或被当前激活的编排配置启用为节点源）且服务处于 `running`、`lockdown` 或 `waiting` 态，返回 `reload_required: true`。
- **响应**：
```json
{
  "ok": true,
  "filename": "local_cfg.json",
  "size_bytes": 8420,
  "mtime": 1795189200,
  "checked": true,
  "reload_required": true
}
```

### 3.5 `profile_meta_save`（写）
新建或更新 UCI `config profile` 元数据（供 `subscriptions.js` 纯 RPC CRUD 调用）。

- **请求**：
```json
{
  "section_id": "",
  "name": "Main Subscription",
  "type": "subscription",
  "filename": "main_sub.json",
  "as_config": false,
  "url": "https://example.com/sub.json",
  "user_agent": "sing-box/nimbus",
  "via_proxy": false,
  "auto_update": true,
  "update_interval_hours": 24
}
```
> `section_id` 为空时自动生成合法 UCI Section 名新建；编辑时不可与其它 `profile` 的 `filename` 重复，若修改已有 `profile` 的 `filename` 则原子迁移磁盘文件（目标文件已存在时返回 `E_CONFLICT`，源路径非常规文件返回 `E_INVALID_ARG`，UCI 提交失败时自动回滚重命名）；若该条目正是当前 `global.active_profile`，不可将 `as_config` 设为 `false`（返回 `E_CONFLICT`）；若修改了 `auto_update` / `update_interval_hours`，同步更新 `/etc/crontabs/root` 中的 `# nimbus-profile` 定时项。
- **响应**：`{ "ok": true, "section_id": "main_sub" }`

### 3.6 `profile_delete`（写）
原子删除未处于使用状态的订阅/本地文件对应的 **UCI `config profile` Section 与 `/etc/nimbus/profiles/<filename>` 文件**，并同步 `# nimbus-profile` 定时项。

- **请求**：`{ "section_id": "old_cfg" }`
- **响应**：`{ "ok": true, "section_id": "old_cfg" }`（若为当前 `global.active_profile`，或被任意一套 `config composer` 中启用的 `node_sets` 引用时，返回 `E_CONFLICT` 并指明引用方）。

### 3.7 `profile_update`（写，异步非阻塞派发）
通过 `uloop.process` 调用 `profile_updater.uc` 立即拉取指定或全部 `type='subscription'` 订阅配置（下载与预校验在互斥锁外执行，提交时持 `nimbus.lock` 复核 `as_config` 与激活编排状态），仅在 `SHA256` 变化时原子替换；若更新了当前生效配置且服务处于 `running` 或 `waiting` 态，释放 `nimbus.lock` 后自动平滑重载。

- **请求**：
```json
{
  "section_id": "main_sub"
}
```
> `section_id` 省略或为空字符串时更新全部已配置订阅。
- **响应**：
```json
{
  "ok": true,
  "reloaded": true,
  "results": [
    {
      "id": "main_sub",
      "status": "updated",
      "changed": true,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size_bytes": 25120,
      "mtime": 1795190000,
      "error": null
    }
  ]
}
```
> `status` 枚举：`"updated"` | `"unchanged"` | `"failed"`（成功或无变化条目附带文件 `sha256` 摘要；任一目标订阅失败时顶层返回 `ok: false` 并携带首个失败原因的 `code` 与 `error`）。

---

## 3B. 多套编排配置管理接口（`config composer`）

### 3.8 `composer_list`（只读，异步非阻塞派发）
返回所有 UCI `config composer` 实例的元数据、文件状态、摘要统计以及当前 `global.active_profile`（经 `rpc_worker.uc` 异步执行，多套蓝图共享订阅 `doc_cache`；若单个文件已存在但为非常规文件或 JSON/Schema 损坏，顶层仍返回 `ok: true` 并在该条目标记 `invalid: true` 与 `error` 字段）。

- **请求**：`{}`
- **响应**：
```json
{
  "ok": true,
  "active_profile": "main_composer",
  "composers": [
    {
      "id": "main_composer",
      "name": "Main Composer",
      "filename": "main_composer.json",
      "exists": true,
      "invalid": false,
      "size_bytes": 4280,
      "mtime": 1795191000,
      "active": true,
      "summary": {
        "initialized": true,
        "node_sets": 1,
        "extracted_nodes": 12,
        "groups": 3,
        "manual_outbounds": 1,
        "inbounds": 1,
        "dns_servers": 3,
        "route_rules": 6,
        "rule_sets": 2
      }
    }
  ]
}
```

### 3.9 `composer_get`（只读）
读取指定 `section_id` 对应的 `/etc/nimbus/composers/<filename>`（文件缺失时返回空画布并标 `exists: false`；若文件已存在但 JSON 损坏或 Schema 校验失败，显式返回 `E_VALIDATE_FAILED`），并附带全部共享 `config profile` 摘要与当前数据面自动托管的入站信息。

- **请求**：`{ "section_id": "main_composer" }`
- **响应**：
```json
{
  "ok": true,
  "id": "main_composer",
  "name": "Main Composer",
  "filename": "main_composer.json",
  "active": true,
  "exists": true,
  "mtime": 1795191000,
  "composer": {
    "schema_version": 1,
    "node_sets": [],
    "inbounds": [],
    "outbound_groups": [],
    "outbounds": [],
    "dns": {},
    "rule_sets": [],
    "route": {},
    "override": {}
  },
  "composer_json": "{ ... }",
  "profiles": [],
  "auto_inbounds": {
    "proxy_mode": "tproxy_redirect",
    "redirect_port": 7891,
    "tproxy_port": 7892,
    "dns_mode": "none",
    "singbox_dns_port": 5353
  },
  "upstream_dns": {
    "server": "202.96.128.86",
    "interface": "wan",
    "side_lan_risk": false
  },
  "defaults": {
    "exclude_types": [ "selector", "urltest", "direct", "block", "dns" ],
    "strip_fields": [ "domain_resolver", "routing_mark" ]
  }
}
```

### 3.9b `composer_preset`（只读）
返回后端权威编排预设（单一事实源，供前端“预设与导入”弹窗直接拉取，避免前后端镜像维护预设与默认常量）。

- **请求**：`{ "preset": "standard" | "blank" }`（默认 `"standard"`）
- **响应**：
```json
{
  "ok": true,
  "preset": "standard",
  "composer": { "...": "..." },
  "composer_json": "{ ... }",
  "defaults": {
    "exclude_types": [ "selector", "urltest", "direct", "block", "dns" ],
    "strip_fields": [ "domain_resolver", "routing_mark" ]
  }
}
```
> `"standard"` 预设每次调用均由服务端生成新的 32 位随机 hex API `secret`；非法 `preset` 返回 `E_INVALID_ARG`。

### 3.10 `composer_create`（写，异步非阻塞派发）
新建一套 `config composer` 实例（创建 UCI Section 并原子写入 `/etc/nimbus/composers/<filename>`，权限 `0600`）。支持从预设（`init_mode: "standard"` 会自动生成 32 位随机 hex `services[0].secret`）、空白画布、克隆已有编排、导入已有订阅/本地文件或原始 JSON 初始化；显式 `filename` 若与磁盘未登记文件冲突则返回 `E_CONFLICT`（自动生成文件名时跳过已有磁盘文件）。

- **请求**：
```json
{
  "name": "Main Composer",
  "filename": "main_composer.json",
  "init_mode": "standard",
  "clone_from": "",
  "import_profile_id": "",
  "content": ""
}
```
> `init_mode` 枚举：`"standard"`（默认，标准分流预设）| `"blank"` | `"clone"`（必填 `clone_from`）| `"import_profile"`（必填 `import_profile_id`）| `"import_json"`（必填 `content`，上限 `256KB`）。`filename` 省略时根据 `name` 自动生成唯一 `.json` 文件名。
- **响应**：`{ "ok": true, "section_id": "main_composer", "name": "Main Composer", "filename": "main_composer.json", "warnings": [] }`

### 3.11 `composer_nodes`（只读，异步非阻塞派发）
使用后端 `ucode` 正则引擎（POSIX ERE 不区分大小写）解析编排中的 `node_sets` 并返回去重后的提取节点预览列表，不写盘；响应中的 `per_group_counts.<group_id>` 同步按各出站组的完整展开规则汇总 `explicit`（指定出站）与 `nodes`（`standalone_proxies` 独立代理节点与 `node_sets` 提取节点去重合计，因此当引入 `standalone_proxies` 时单组 `nodes` 计数可大于顶层仅含订阅节点的 `nodes` 数组长度）。

- **请求**：
```json
{
  "section_id": "main_composer",
  "node_set_ids": "ns_hk,ns_jp",
  "composer_json": ""
}
```
> `node_set_ids` 为逗号分隔的节点集 ID 字符串（前端 `api.js` 自动支持数组序列化），省略、为空或含 `"*"` 时汇总全部已启用节点集；传入临时 `composer` 对象或 `composer_json` 字符串（上限 `256KB`，优先使用 `composer_json` 以确保 RFC 7396 `null` 删除标记完整穿透 OpenWrt `rpcd` `blobmsg`）可实时预览未保存的提取规则效果；未传入临时草稿时按 `section_id` 从磁盘加载。
- **响应**：
```json
{
  "ok": true,
  "nodes": [
    {
      "node_set_id": "ns_hk",
      "profile_id": "main_sub",
      "original_tag": "HK-01",
      "tag": "[A] HK-01",
      "type": "vless",
      "server": "example.com",
      "server_port": 443
    }
  ],
  "per_set_counts": {
    "ns_hk": 12
  },
  "per_group_counts": {
    "grp_proxy": {
      "explicit": 2,
      "nodes": 12,
      "total": 14
    }
  },
  "warnings": []
}
```

### 3.12 `composer_preview`（只读，异步非阻塞派发）
通过 `uloop.process` 对指定 `section_id` 已保存的或请求传入的 `composer` / `composer_json` 草稿执行 Stage A 编排与 Stage B 数据面合成，并在 `validate != false` 且内核存在时执行隔离目录 `sing-box check`，不写正式配置。

- **请求**：`{ "section_id": "main_composer", "composer": { ... }, "composer_json": "", "validate": true }`
> 支持以 `composer_json`（JSON 字符串，上限 `256KB`）传入草稿，确保 RFC 7396 `null` 键在 `rpcd` `blobmsg` 传输中不被丢失；响应除对象 `composed` / `effective` 外，亦会同步返回对应 JSON 字符串 `composed_json` / `effective_json`。
- **响应**：
```json
{
  "ok": true,
  "composed": { ... },
  "effective": { ... },
  "composed_json": "{ ... }",
  "effective_json": "{ ... }",
  "warnings": [],
  "checked": true,
  "check_ok": true,
  "check_error": null,
  "summary": {
    "initialized": true,
    "node_sets": 1,
    "extracted_nodes": 12,
    "groups": 3,
    "manual_outbounds": 1,
    "inbounds": 0,
    "dns_servers": 3,
    "route_rules": 6,
    "rule_sets": 2
  }
}
```

### 3.13 `composer_save`（写，异步非阻塞派发）
校验并原子保存指定 `section_id` 对应的 `/etc/nimbus/composers/<filename>`（权限 `0600`，`composer` 序列化后体积上限 `256KB`）；支持同步更新 UCI 显示名 `name`；当 `validate != false` 时先走 Stage A + Stage B 校验（内核存在时同步执行 `sing-box check`，无内核时仅跳过二进制检查并返回 `checked: false`）；规范化 JSON 文本内容与磁盘一致时不写盘；仅当 `reload == true`、`global.enabled == '1'`、`section_id == global.active_profile` 且服务处于 `running`、`lockdown` 或 `waiting` 态时触发平滑重载（触发重载时响应附带重载后的 `state`；`reload_required` 同样要求 `global.enabled == '1'`）。

- **请求**：`{ "section_id": "main_composer", "name": "Main Composer", "composer": { ... }, "composer_json": "", "validate": true, "reload": false }`
> 请求支持传入 `composer` 对象或 `composer_json`（JSON 字符串，上限 `256KB`）；优先解析 `composer_json`，确保 RFC 7396 `null` 字段完整穿透 OpenWrt `rpcd` `blobmsg`；响应亦按需附带规范化后的 `composer_json` 字符串。
- **响应**：
```json
{
  "ok": true,
  "section_id": "main_composer",
  "name": "Main Composer",
  "checked": true,
  "changed": true,
  "mtime": 1795192000,
  "reload_required": true,
  "reloaded": false,
  "composer": { ... },
  "composer_json": "{ ... }",
  "warnings": []
}
```

### 3.14 `composer_delete`（写）
原子删除未处于激活状态的编排配置对应的 **UCI `config composer` Section 与 `/etc/nimbus/composers/<filename>` 文件**。

- **请求**：`{ "section_id": "lab_composer" }`
- **响应**：`{ "ok": true, "section_id": "lab_composer" }`（若该编排配置正是当前 `global.active_profile`，返回 `E_CONFLICT`）。

### 3.15 `composer_import`（只读，`source="profile"` 时异步非阻塞派发）
将指定 `profile_id` 对应文件或传入的原始 `sing-box` JSON 文本（上限 `256KB`）逆向拆解为 `composer` 结构草稿（未归类顶层块自动放入 `override`），不写盘。

- **请求**：`{ "source": "profile", "profile_id": "main_sub", "content": "" }`
> `source` 枚举：`"profile"` | `"json"`。
- **响应**：`{ "ok": true, "composer": { ... }, "composer_json": "{ ... }", "warnings": [] }`

---

## 4. 访问控制与列表源管理接口（纯 RPC 驱动，100% 内核态热更新）

所有访问控制修改均不触碰 `/var/run/nimbus/config.json`、不重启 `sing-box`；当服务处于 `running` 或原地保表 `lockdown`（`static_guard != true`）态时通过后台异步 Worker（`rpc_worker.uc`）原子刷新 `table inet nimbus`，并通过文本内容直接比对按需同步 `dnsmasq`（`99-nimbus-acl.conf` 内容未变时不触碰）；处于极简静态护栏（`static_guard == true`）或 `stopped` 态时仅落盘与更新缓存，待服务恢复 `running` 时统一生效。

### 4.1 `access_status`（只读，缓存未命中异步非阻塞派发）
返回全局 `access` 策略、`dnsmasq` `nftset` 编译能力探测结果、按优先级排序的全部 `access_rule` 与 `lan_device` 条目，以及全部 `list_source` 统计与被引用关系（命中 `/var/run/nimbus/access_cache.json` 时直接返回，未命中时经 `uloop.process` 派发 `rpc_worker.uc` 异步统计并回填缓存）。

- **请求**：`{}`
- **响应**：
```json
{
  "ok": true,
  "access": {
    "enabled": true,
    "default_policy": "proxy",
    "lan_device_mode": "default_proxy",
    "auto_update": true,
    "update_cron": "30 3 * * *"
  },
  "capabilities": {
    "dnsmasq_nftset": true
  },
  "rules": [
    {
      "id": "rule_bt",
      "name": "BT Direct",
      "enabled": true,
      "match_type": "port",
      "proto": "tcp_udp",
      "ips": [],
      "ports": ["6881-6999", "51413"],
      "domains": [],
      "list_id": "",
      "policy": "bypass"
    },
    {
      "id": "rule_cn_ipv4",
      "name": "China IPv4",
      "enabled": true,
      "match_type": "list",
      "proto": "all",
      "ips": [],
      "ports": [],
      "domains": [],
      "list_id": "cn_ipv4",
      "policy": "bypass"
    }
  ],
  "devices": [
    {
      "id": "dev_nas",
      "name": "Home NAS",
      "enabled": true,
      "mac": "AA:BB:CC:DD:EE:FF",
      "ip": "192.168.1.10",
      "policy": "bypass"
    }
  ],
  "sources": [
    {
      "id": "cn_ipv4",
      "name": "China IPv4",
      "type": "url",
      "format": "ip",
      "enabled": true,
      "family": "ipv4",
      "url": "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt",
      "via_proxy": false,
      "exists": true,
      "size_bytes": 62140,
      "mtime": 1795140000,
      "v4_count": 3903,
      "v6_count": 0,
      "domain_count": 0,
      "used_by_rules": ["rule_cn_ipv4"]
    }
  ]
}
```

### 4.2 `access_policy_save`（写，异步热更新）
保存 UCI `config access 'access'` 全局策略（`enabled`、`default_policy`、`lan_device_mode`、`auto_update`、`update_cron`），同步 `# nimbus-list-sync` 定时任务，并在服务活动时原子热刷新数据面。

- **请求**：
```json
{
  "enabled": true,
  "default_policy": "proxy",
  "lan_device_mode": "default_proxy",
  "auto_update": true,
  "update_cron": "30 3 * * *"
}
```
- **响应**：`{ "ok": true, "hot_reloaded": true, "dns_reloaded": false, "warnings": [] }`

### 4.3 `access_rule_save`（写，异步热更新）
新建或更新 UCI `config access_rule` 条目（`ubus` 线格式中 `ips`、`ports`、`domains` 为逗号/空白/换行分隔字符串；前端 `api.js` 自动支持将 JS 数组序列化为分隔字符串），严格校验语法、协议约束与 `list_id` 引用后原子热更新数据面（若原域名规则条件发生变更，自动清空对应动态域名 Set 旧缓存元素）。

- **请求**：
```json
{
  "section_id": "",
  "name": "BT Direct",
  "enabled": true,
  "match_type": "port",
  "proto": "tcp_udp",
  "ips": "",
  "ports": "6881-6999, 51413",
  "domains": "",
  "list_id": "",
  "policy": "bypass"
}
```
- **响应**：`{ "ok": true, "section_id": "rule_bt_direct", "hot_reloaded": true, "dns_reloaded": false, "warnings": [] }`

### 4.4 `access_rule_delete`（写，异步热更新）
删除指定 `config access_rule` 条目并热更新数据面。

- **请求**：`{ "section_id": "rule_bt_direct" }`
- **响应**：`{ "ok": true, "section_id": "rule_bt_direct", "hot_reloaded": true, "dns_reloaded": false, "warnings": [] }`

### 4.5 `access_device_save`（写，异步热更新）
新建或更新 UCI `config lan_device` 局域网设备控制条目（`policy` 支持 `"bypass"` | `"proxy"` | `"block"`，`mac` 与 `ip` 均支持单个或逗号分隔多个合法条目，至少提供其一）。

- **请求**：
```json
{
  "section_id": "",
  "name": "Home NAS",
  "enabled": true,
  "mac": "AA:BB:CC:DD:EE:FF",
  "ip": "192.168.1.10",
  "policy": "bypass"
}
```
- **响应**：`{ "ok": true, "section_id": "dev_home_nas", "hot_reloaded": true, "dns_reloaded": false, "warnings": [] }`

### 4.6 `access_device_delete`（写，异步热更新）
删除指定 `config lan_device` 条目并热更新数据面。

- **请求**：`{ "section_id": "dev_home_nas" }`
- **响应**：`{ "ok": true, "section_id": "dev_home_nas", "hot_reloaded": true, "dns_reloaded": false, "warnings": [] }`

### 4.7 `access_reorder`（写，异步热更新）
按给定顺序重排全部 `access_rule`（`target: "rule"`）或 `lan_device`（`target: "device"`）的优先级顺序（`ubus` 线格式中 `section_ids` 为逗号分隔字符串；前端 `api.js` 自动支持将数组序列化为逗号分隔字符串，须完整覆盖当前同类型 Section 集合）。

- **请求**：
```json
{
  "target": "rule",
  "section_ids": "rule_bt_direct,rule_custom_direct,rule_cn_ipv4,rule_cn_ipv6"
}
```
- **响应**：`{ "ok": true, "target": "rule", "hot_reloaded": true, "dns_reloaded": false, "warnings": [] }`

### 4.8 `list_source_save`（写，本地列表校验与热更新异步派发）
新建或更新 UCI `config list_source` 元数据（支持 `format: "ip" | "domain"`）；新建 `type='local'` 源时自动创建空 `.txt` 文件；若已有规则引用该源且尝试将 `format` 改为 `'domain'` 但引用规则 `proto != 'all'`，返回 `E_CONFLICT`；若已有非空本地文件需校验兼容性，经 `rpc_worker.uc` 异步解析校验（不兼容目标 `format` 返回 `E_VALIDATE_FAILED`）并在提交后异步热刷新数据面。当新建或修改未被任何生效规则引用的 `list_source` 时，`table inet nimbus` 保持不变且保留流量计数器（`hot_reloaded: false`）。

- **请求**：
```json
{
  "section_id": "",
  "name": "Custom Direct",
  "type": "local",
  "format": "ip",
  "enabled": true,
  "family": "auto",
  "filename": "custom_direct.txt",
  "url": "",
  "via_proxy": false
}
```
- **响应**：`{ "ok": true, "section_id": "custom_direct", "hot_reloaded": false, "dns_reloaded": false, "warnings": [] }`

### 4.9 `list_read`（只读）
读取指定本地列表文本文件内容。

- **请求**：`{ "filename": "custom_direct.txt" }`
- **响应**：
```json
{
  "ok": true,
  "filename": "custom_direct.txt",
  "content": "# custom\n1.1.8.0/24\n",
  "size_bytes": 20,
  "mtime": 1795150000
}
```

### 4.10 `list_save`（写，异步解析校验与热更新）
经 `rpc_worker.uc` 异步按已注册 `type='local'` 的关联 `list_source` 的 `format`（`ip` 或 `domain`；未注册文件名返回 `E_NOT_FOUND`）严格校验并保存本地列表文件（支持直传 `content` 上限 `256KB` 或 `from_upload: true` 从 `/tmp/nimbus-upload.txt` 导入）。通过后仅在文本内容变化时原子落盘并触发数据面热刷新。

- **请求**：
```json
{
  "filename": "custom_direct.txt",
  "content": "# comment\n1.1.8.0/24\n2400:3200::/32\n",
  "from_upload": false
}
```
- **成功响应**：
```json
{
  "ok": true,
  "filename": "custom_direct.txt",
  "format": "ip",
  "changed": true,
  "size_bytes": 42,
  "v4_count": 1,
  "v6_count": 1,
  "domain_count": 0,
  "hot_reloaded": true,
  "dns_reloaded": false,
  "warnings": []
}
```
- **校验失败响应**（不覆盖原文件，`invalid_lines` 最多返回前 10 条）：
```json
{
  "ok": false,
  "code": "E_VALIDATE_FAILED",
  "error": "invalid entries found",
  "invalid_count": 1,
  "invalid_lines": [
    { "line": 4, "text": "1.2.3.999/24", "reason": "invalid IPv4/CIDR" }
  ]
}
```

### 4.11 `list_delete`（写，异步热更新）
删除未被任何 `access_rule` 引用的 `config list_source` Section 及其对应本地/缓存文件（若仍被规则引用返回 `E_CONFLICT`；删除未引用列表源不触碰 `table inet nimbus` 且保留流量计数器，`hot_reloaded: false`）。

- **请求**：`{ "section_id": "unused_list" }`
- **响应**：`{ "ok": true, "section_id": "unused_list", "hot_reloaded": false, "dns_reloaded": false, "warnings": [] }`

### 4.12 `list_update`（写，异步非阻塞派发）
通过 `uloop.process` 调用 `rpc_worker.uc` -> `list_updater.uc` 立即拉取指定或全部已启用的 `type='url'` 远程列表源（按各自 `format` 校验），仅在 `SHA256` 变化时更新缓存，并按需刷新 `nftables` Set 与 `dnsmasq`。

- **请求**：`{ "section_id": "cn_ipv4" }`（省略或为空字符串时更新全部已启用远程源）
- **响应**：
```json
{
  "ok": true,
  "all_succeeded": true,
  "hot_reloaded": true,
  "dns_reloaded": false,
  "warnings": [],
  "results": [
    {
      "id": "cn_ipv4",
      "format": "ip",
      "status": "updated",
      "changed": true,
      "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "v4_count": 3903,
      "v6_count": 0,
      "domain_count": 0,
      "error": null
    }
  ]
}
```
> - `status` 枚举：`"updated"` | `"unchanged"` | `"failed"`（成功或缓存未变条目附带 `sha256` 摘要）。
> - `all_succeeded`：全部目标源成功时为 `true`，任一目标源失败时为 `false`。批量更新（未传单条 `section_id`）若有部分源成功、部分源失败，顶层返回 `ok: true, all_succeeded: false` 并对已更新源完成热重载；当**全部**目标源均失败（或单条指定 `section_id` 失败、或热重载失败）时，顶层返回 `ok: false`（附带 `code`、`error`、`all_succeeded: false` 与 `results`）。
> - `warnings`：本次触发访问控制热重载时产生的诊断警告（如 `MAX_ACL_DOMAINS` 域名截断提示或 `dnsmasq` 缺失 `nftset` 提示；未触发重载时为 `[]`）。

---

## 5. `sing-box` 内核管理接口（纯 RPC 驱动，无 `form.Map` 脏状态）

在 `core.bin_dir` 下独立维护托管 `stable`（`sing-box-stable`）与 `prerelease`（`sing-box-prerelease`）双版本槽位，同时自动发现系统预装或独立安装的 `sing-box` 二进制（只读展示，绝不更新或删除）；通过 `core.active_bin` 指定当前生效内核绝对路径。因跨网络下载大体积二进制可能超过 `uhttpd`/`ubus` 单次请求超时，`core_install` 采用**后台异步任务 + 轮询状态文件（`/var/run/nimbus/core_task.json`）**模式。

### 5.1 `core_info`（只读，异步非阻塞派发）
通过 `uloop.process` 派发 `rpc_worker.uc` 异步探测本机架构映射、下载与存储设置、系统预装 `sing-box` 列表（经 `realpath` + `(dev, ino)` 去重且排除 `core.bin_dir` 内文件）、托管双槽位状态（调用 `<bin> version` 精确解析完整版本号、发布类型 `release_type` 与构建环境）与关键挂载点可用空间。

- **请求**：`{}`
- **响应**：
```json
{
  "ok": true,
  "active_bin": "/etc/nimbus/bin/sing-box-stable",
  "active_missing": false,
  "service_active": true,
  "settings": {
    "bin_dir": "/etc/nimbus/bin",
    "repo": "SagerNet/sing-box",
    "mirror_prefix": "",
    "download_via_proxy": false
  },
  "arch": {
    "openwrt_arch": "aarch64_cortex-a53",
    "target": "arm64",
    "libc": "musl",
    "abi": "musl",
    "preferred_suffix": "linux-arm64-musl.tar.gz"
  },
  "system_cores": [
    {
      "managed": false,
      "deletable": false,
      "active": false,
      "exists": true,
      "executable": true,
      "bin_path": "/usr/bin/sing-box",
      "version": "1.12.0",
      "release_type": "stable",
      "environment": "go1.23.4 linux/arm64",
      "revision": "a1b2c3d4",
      "size_bytes": 24100000,
      "mtime": 1795000000
    }
  ],
  "slots": {
    "stable": {
      "channel": "stable",
      "managed": true,
      "deletable": false,
      "active": true,
      "exists": true,
      "executable": true,
      "bin_path": "/etc/nimbus/bin/sing-box-stable",
      "version": "1.14.4",
      "release_type": "stable",
      "environment": "go1.23.4 linux/arm64",
      "revision": "0a1b2c3d",
      "size_bytes": 24812032,
      "mtime": 1795100000
    },
    "prerelease": {
      "channel": "prerelease",
      "managed": true,
      "deletable": true,
      "active": false,
      "exists": true,
      "executable": true,
      "bin_path": "/etc/nimbus/bin/sing-box-prerelease",
      "version": "1.15.0-alpha.12",
      "release_type": "prerelease",
      "environment": "go1.24.0 linux/arm64",
      "revision": "8f3a1c2e",
      "size_bytes": 25690112,
      "mtime": 1795180000
    }
  },
  "disk": {
    "tmp_free_kb": 198400,
    "target_free_kb": 84200
  }
}
```
> `active_missing`：当 `active_bin` 非空但其指向的二进制不存在或不可执行时为 `true`；`service_active`：当 `state.json` 为 `preparing`/`waiting`/`running`/`lockdown` 或 `sing-box.pid` 存活时为 `true`；`slots.*.deletable`：托管槽位文件存在且（非激活或 `!service_active`）时为 `true`；`release_type` 枚举值：`"stable"` | `"prerelease"` | `"unknown"` | `null`（未安装或探测失败时为 `null`）。

### 5.2 `core_check_update`（只读，异步非阻塞派发）
通过 `uloop.process` 异步按 UCI `core.repo`、`core.mirror_prefix`、`core.download_via_proxy` 查询 GitHub Release 并匹配本机架构资产（仅针对托管 `stable` / `prerelease` 槽位，不检查也不更新系统内核）：
- `channel` 省略或传 `"all"` 时同时查询双槽位并返回 `channels.stable` 与 `channels.prerelease`；
- `channel` 传 `"stable"` 或 `"prerelease"` 时查询单槽位；其中 `"prerelease"` 严格筛选 `draft == false && prerelease == true` 的最新预发布版本。

- **请求**：`{ "channel": "all" }`（可选：`"all"`（默认）| `"stable"` | `"prerelease"`）
- **单槽位响应**：
```json
{
  "ok": true,
  "channel": "stable",
  "latest_version": "1.14.5",
  "installed_version": "1.14.4",
  "prerelease": false,
  "published_at": "2026-11-18T10:00:00Z",
  "release_url": "https://github.com/SagerNet/sing-box/releases/tag/v1.14.5",
  "asset": {
    "name": "sing-box-1.14.5-linux-arm64-musl.tar.gz",
    "size_bytes": 11842900,
    "download_url": "https://github.com/SagerNet/sing-box/releases/download/v1.14.5/sing-box-1.14.5-linux-arm64-musl.tar.gz",
    "digest": "sha256:..."
  },
  "update_available": true
}
```
- **双槽位（`channel: "all"`）响应**：`{ "ok": true, "channels": { "stable": { ... }, "prerelease": { ... } } }`（单侧无匹配或查询失败时对应子对象携带 `ok: false, code, error`；双侧均因网络失败时顶层返回 `ok: false`）。

### 5.3 `core_install`（写，异步触发）
向托管槽位触发后台内核安装/升级任务（脱离主请求不残留僵尸进程，仅写入 `core.bin_dir/sing-box-{stable,prerelease}`，绝不修改系统内核），立即返回，进度由 `core_task_status` 轮询。仅当最终写入的托管槽位路径正是当前 `core.active_bin` 且更新前服务处于 `running` 或 `waiting` 态时自动重载服务；更新非激活槽位不触发重载。

- **请求**：
```json
{
  "channel": "prerelease",
  "source": "github",
  "download_url": "",
  "digest": "",
  "asset_size": 0
}
```
> `source` 枚举值（v1.0）：
> - `"github"`：必须指定 `channel`（`"stable"` | `"prerelease"`），按对应通道的 `core_check_update` 规则拉取最新匹配资产（若显式传入 `download_url`、可选 `digest` 与可选正整数 `asset_size` 则直接按真实包体大小做下载前空间预检并下载该资产；`asset_size` 非法时返回 `E_INVALID_ARG`）
> - `"upload"`：将已通过 LuCI 上传至 `/tmp/nimbus-upload.bin` 的 `.tar.gz` 压缩包或裸二进制（校验为普通文件、非符号链接，并通过 `<bin> version` 可执行校验）自动识别版本类型并落盘：`channel` 可省略（默认自动识别，`prerelease` 落入 `sing-box-prerelease`，`stable` 或 `unknown` 落入 `sing-box-stable`）
- **响应**：`{ "ok": true, "started": true, "channel": "prerelease" }`（`upload` 自动分槽时初始返回 `"channel": null`，待后台探测出版本类型后在 `core_task_status` 中写入具体槽位名；若已有任务在执行返回 `E_LOCKED`）。

### 5.4 `core_task_status`（只读）
轮询后台内核安装任务状态。

- **请求**：`{}`
- **响应**：
```json
{
  "ok": true,
  "channel": "prerelease",
  "state": "downloading",
  "progress": 64,
  "message": "Downloading sing-box-1.15.0-alpha.14-linux-arm64-musl.tar.gz",
  "installed_version": null,
  "error": null,
  "updated_at": 1795190512
}
```
> `state` 枚举值：`"idle"` | `"checking_space"` | `"downloading"` | `"verifying"` | `"installing"` | `"reloading"` | `"done"` | `"failed"`。

### 5.5 `core_switch`（写，异步预检与平滑切换）
切换当前启用的内核绝对路径（`core.active_bin`）：
1. 校验 `bin_path` 为合法绝对路径，且必须属于托管双槽位路径（`<bin_dir>/sing-box-stable` / `<bin_dir>/sing-box-prerelease`）或自动发现的系统内核规范路径（任意其他路径返回 `E_INVALID_ARG`）；
2. 校验目标二进制存在且可执行（未安装返回 `E_NOT_FOUND`）；
3. 若服务处于 `running`、`lockdown` 或 `waiting` 态且已配置活动配置，先通过 `uloop.process` 以目标二进制在隔离目录执行完整配置合成与 `sing-box check` 预校验——不兼容时直接拒绝并返回 `E_VALIDATE_FAILED` 及详细报错，保持原内核继续运行；
4. 预检通过后提交 UCI `core.active_bin` 并在服务活动时平滑重载生效（触发重载时响应附带重载后的 `state`）。

- **请求**：`{ "bin_path": "/usr/bin/sing-box" }`
- **响应**：
```json
{
  "ok": true,
  "bin_path": "/usr/bin/sing-box",
  "managed": false,
  "channel": null,
  "release_type": "stable",
  "version": "1.12.0",
  "reloaded": true
}
```

### 5.6 `core_remove`（写）
删除托管目录 `core.bin_dir` 下的槽位二进制（`"stable"` | `"prerelease"`）以释放存储空间（严禁删除任何系统内核）：
- 非激活槽位可直接删除，返回 `cleared_active: false`；
- 若目标槽位正是当前 `core.active_bin`：服务处于活动态（`state.json` 为 `preparing`/`waiting`/`running`/`lockdown` 或 `sing-box.pid` 进程存活）时返回 `E_CONFLICT` 拒绝删除；服务已停止时允许删除，同时清空 UCI `core.active_bin` 与 `state.json.core`，返回 `cleared_active: true`。

- **请求**：`{ "channel": "prerelease" }`
- **响应**：`{ "ok": true, "channel": "prerelease", "cleared_active": false }`

### 5.7 `core_settings_save`（写）
校验并保存内核下载与存储配置（`bin_dir`、`repo`、`mirror_prefix`、`download_via_proxy`）。若修改了 `bin_dir`：
- 当原 `core.active_bin` 指向旧托管目录下的 `sing-box-stable` 或 `sing-box-prerelease` 时，同步将 `core.active_bin` 映射至新 `bin_dir` 下对应槽位路径；若服务处于 `running`、`lockdown` 或 `waiting` 态，新路径存在可执行内核时自动重载服务（并附带重载后的 `state`），否则返回 `core_missing: true` 提示先安装内核（不中断当前内存运行中的进程）；
- 当原 `core.active_bin` 指向系统预装内核时，保持 `core.active_bin` 不变且无需重载服务。

- **请求**：
```json
{
  "bin_dir": "/etc/nimbus/bin",
  "repo": "SagerNet/sing-box",
  "mirror_prefix": "",
  "download_via_proxy": false
}
```
- **响应**：`{ "ok": true, "reloaded": false, "core_missing": false }`

---

## 6. 最小权限声明 (`acl.d`) 与菜单路由 (`menu.d`)

### 6.1 `/usr/share/rpcd/acl.d/luci-app-nimbus.json`

严格分离只读与写入权限，仅放开必需的 `ubus` 方法、UCI 配置与固定临时上传路径：

```json
{
	"luci-app-nimbus": {
		"description": "Grant access to Nimbus transparent proxy management",
		"read": {
			"ubus": {
				"luci.nimbus": [
					"status",
					"log_read",
					"profile_list",
					"profile_read",
					"profile_preview",
					"access_status",
					"list_read",
					"core_info",
					"core_check_update",
					"core_task_status",
					"composer_list",
					"composer_get",
					"composer_preset",
					"composer_nodes",
					"composer_preview",
					"composer_import"
				],
				"network.interface": [ "dump" ],
				"luci-rpc": [ "getHostHints" ]
			},
			"uci": [ "nimbus" ]
		},
		"write": {
			"cgi-io": [ "upload" ],
			"ubus": {
				"luci.nimbus": [
					"api_secret",
					"service_action",
					"log_clear",
					"clear_cache",
					"profile_save",
					"profile_meta_save",
					"profile_delete",
					"profile_update",
					"access_policy_save",
					"access_rule_save",
					"access_rule_delete",
					"access_device_save",
					"access_device_delete",
					"access_reorder",
					"list_source_save",
					"list_save",
					"list_delete",
					"list_update",
					"core_install",
					"core_switch",
					"core_remove",
					"core_settings_save",
					"composer_create",
					"composer_save",
					"composer_delete"
				]
			},
			"uci": [ "nimbus" ],
			"file": {
				"/tmp/nimbus-upload.json": [ "write" ],
				"/tmp/nimbus-upload.txt": [ "write" ],
				"/tmp/nimbus-upload.bin": [ "write" ]
			}
		}
	}
}
```

### 6.2 `/usr/share/luci/menu.d/luci-app-nimbus.json`

```json
{
	"admin/services/nimbus": {
		"title": "Nimbus",
		"order": 30,
		"action": {
			"type": "firstchild"
		},
		"depends": {
			"acl": [ "luci-app-nimbus" ],
			"uci": { "nimbus": true }
		}
	},
	"admin/services/nimbus/overview": {
		"title": "Overview",
		"order": 10,
		"action": {
			"type": "view",
			"path": "nimbus/overview"
		}
	},
	"admin/services/nimbus/settings": {
		"title": "Settings",
		"order": 20,
		"action": {
			"type": "view",
			"path": "nimbus/settings"
		}
	},
	"admin/services/nimbus/access": {
		"title": "Access Control",
		"order": 30,
		"action": {
			"type": "view",
			"path": "nimbus/access"
		}
	},
	"admin/services/nimbus/subscriptions": {
		"title": "Subscriptions",
		"order": 40,
		"action": {
			"type": "view",
			"path": "nimbus/subscriptions"
		}
	},
	"admin/services/nimbus/config": {
		"title": "Configurations",
		"order": 50,
		"action": {
			"type": "view",
			"path": "nimbus/config"
		}
	},
	"admin/services/nimbus/core": {
		"title": "Core",
		"order": 60,
		"action": {
			"type": "view",
			"path": "nimbus/core"
		}
	},
	"admin/services/nimbus/logs": {
		"title": "Logs",
		"order": 70,
		"action": {
			"type": "view",
			"path": "nimbus/logs"
		}
	}
}
```