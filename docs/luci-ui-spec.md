# LuCI UI & Multi-Theme Specification — `luci-app-nimbus`

本文档是 `luci-app-nimbus` 前端视图（`luci-app-nimbus/htdocs/luci-static/resources/`）的最高视觉与结构契约。**所有页面元素、表单控件、交互反馈、语义类名与页面布局都必须严格遵守 OpenWrt LuCI 官方标准**，不得绕过官方体系编写自定义结构或装饰性样式，并须在 **Bootstrap**（官方默认）、**Argon** 与 **Vantage** 三类代表性主题下保持无回归。

---

## 1. 总则：严格遵守 LuCI 官方标准

1. **官方组件与标准 DOM 优先（零自造控件）**：
   - 纯配置表单页（如 `view/nimbus/settings.js`）优先采用官方 `form.Map` / `form.TypedSection` 体系生成标准表单。
   - 动态视图（`overview.js`、`access.js`、`subscriptions.js`、`config.js`、`core.js`、`logs.js` 与 `composer.js`）使用官方 `'use strict';` 模块规范（`'require view';`、`'require form';`、`'require rpc';`、`'require ui';`、`'require dom';`），所有元素都必须复用 OpenWrt LuCI 标准 DOM 类名与 `ui.*` 组件，**严禁自造私有表格、私有分页卡片、私有开关/多选框、`<datalist>` 或非标准按钮样式**。
   - 公共 RPC 封装与编排配置辅助逻辑分别收口于 `luci-app-nimbus/htdocs/luci-static/resources/nimbus/api.js` 与 `luci-app-nimbus/htdocs/luci-static/resources/nimbus/composer_snippets.js`。
2. **零自定义样式表与零装饰性内联样式**：
   - **禁止引入任何自定义 `.css` 文件或 `<style>` 块**。
   - **禁止书写任何装饰性内联 `style`**（如 `margin`、`padding`、`font-size`、`opacity`、`gap`、`display:flex`、`display:grid`、自定义颜色/背景/边框/圆角/阴影）。排版间距、字号对比、响应式折叠与色彩语义必须 100% 交由路由器当前激活的 LuCI 主题接管。
   - 仅允许第 4 节所列封闭白名单内的少数跨主题兼容功能性样式。
3. **语义化结构与跨主题一致性**：
   - 任何 DOM 改动必须同时满足桌面端横向表格/多列对齐与移动端响应式（`data-title`）折叠显示，并在 Bootstrap、Argon、Vantage 三套主题下实测无遮挡、无错位、无文字对比度异常。
4. **操作简洁与敏感状态边界**：
   - 已有增删改自动刷新或后台轮询的页面，不设置冗余手动 `Refresh` 按钮（实时日志流需配合 `Pause`/`Resume` 的 `logs.js` 除外）。
   - `overview.js` 自动识别并展示 `services[].type == "api"`（sing-box 原生 API 与内置 Dashboard）及 `experimental.clash_api` 快捷入口；禁止常驻明文渲染 API `secret`，仅在用户主动触发查看/复制时按需调用写权限 RPC `api_secret`。

---

## 2. 页面布局与元素规范（强约束）

### 2.1 页面骨架、标题层级与统一 Tab 卡片

- **页面外层骨架**：固定使用 `div.cbi-map`，首部依次为 `<h2>`（页面主标题）和可选的 `div.cbi-map-descr`（页面说明），其后放置各个 `div.cbi-section` 卡片。
- **严格标题层级（不可跳级）**：
  - `<h2>`：页面主标题
  - `<h3>`：顶层 `.cbi-section` 卡片标题（必须为卡片内第一个子元素，供主题渲染卡片标题栏）
  - `<h4>`：Tab 内容区内部子区块或嵌套子 `.cbi-section` 的次级标题
- **统一 Tab 卡片布局**：
  - 使用 `ul.cbi-tabmenu`（`li.cbi-tab` / `li.cbi-tab-disabled`，带 `data-tab`）控制**唯一一个外层 `div.cbi-section`** 作为当前激活 Tab 的内容面板。
  - 若某 Tab 内含多组配置或表格（如 `access.js` 与 `composer.js`），直接在该外层 `div.cbi-section` 内嵌套子 `.cbi-section` 或 `.cbi-section.cbi-tblsection`（由主题自动合并外框并补齐内部分隔线），**严禁把同一 Tab 下的多个模块拆成外层平铺的多张卡片或在 Tab 内嵌套 `div.cbi-map`**。

### 2.2 数据表格（`.cbi-section.cbi-tblsection`）

仓库内全部数据表（含模态框内的滚动节点/预览列表）必须严格采用 LuCI 表格结构，**严禁裸放 `<table>`**：

```js
E('div', { 'class': 'cbi-section cbi-tblsection' }, [
    E('h3', {}, _('Section Title')), // 位于 Tab 内部时改用 h4
    E('div', { 'class': 'cbi-section-descr' }, _('Optional description')),
    E('table', { 'class': 'table cbi-section-table' }, [
        E('thead', { 'class': 'thead cbi-section-thead' }, [
            E('tr', { 'class': 'tr table-titles cbi-section-table-titles' }, [
                E('th', { 'class': 'th' }, _('Name')),
                E('th', { 'class': 'th right cbi-section-actions' }, _('Actions'))
            ])
        ]),
        E('tbody', { 'class': 'tbody cbi-section-tbody' }, [
            // 数据行：所有非操作列 <td> 必须声明 data-title 以适配移动端卡片视图
            E('tr', { 'class': 'tr cbi-section-table-row' }, [
                E('td', { 'class': 'td', 'data-title': _('Name') }, [
                    E('strong', {}, item.name),
                    E('br'),
                    E('small', {}, item.remark)
                ]),
                E('td', { 'class': 'td right cbi-section-actions' }, buttons)
            ])
            // 空表占位行：
            // E('tr', { 'class': 'tr placeholder' }, [
            //     E('td', { 'class': 'td center', 'colspan': '2' }, E('em', {}, _('No items.')))
            // ])
        ])
    ]),
    E('div', { 'class': 'cbi-section-create' }, [ /* Add / Import 等创建区按钮 */ ])
])
```

- **单元格纯行内内容约束**：数据列 `<td>` 内只允许使用 `<strong>`、`<span>`、`<code>`、`<small>`、`<em>` 与 `<br>`，**严禁在数据 `<td>` 内嵌套块级 `<div>`**（操作列 `.cbi-section-actions` 内可放按钮包装容器）。

### 2.3 表单行、输入框与标准控件

- **模态框与动态表单行**：弹窗使用 `ui.showModal(title, children, 'cbi-modal')`，全部表单项必须置于 `.cbi-section-node` 内的 `.cbi-value` → `label.cbi-value-title` + `.cbi-value-field` 中，辅助提示置于 `.cbi-value-description`。
- **标准输入框类**：单行输入使用 `.cbi-input-text`，下拉框使用 `.cbi-input-select`，多行文本/JSON 使用 `.cbi-input-textarea`；输入框与紧邻动作按钮并排使用 `.control-group`。
- **复选框（`.cbi-checkbox`）**：`form.Map` 之外的所有复选框必须使用 LuCI 标准 DOM，配全局唯一 `id` 与空内容 `<label for="...">`；说明文字放于外部同级 `.cbi-value-description`，不得塞入 `<label>` 内部：

```js
E('div', { 'class': 'cbi-checkbox' }, [
    E('input', {
        'id': uniqueId,
        'type': 'checkbox',
        'checked': enabled ? 'checked' : null
    }),
    E('label', { 'for': uniqueId })
])
```

- **可编辑下拉与多选（`ui.Combobox` / `ui.Dropdown`）**：
  - 既支持从预设挑选又支持自由输入（如 `type`、`detour`、`final`）的字段，必须使用 `new ui.Combobox(value, choices, opts)`（已封装于 `composer_snippets.createComboInput()`），监听容器 `cbi-dropdown-change` 事件；**严禁使用原生 `<input list="...">` + `<datalist>`**。
  - 多选列表必须使用 `new ui.Dropdown(values, choices, { multiple: true, ... })`。

### 2.4 按钮语义、链接、提示框与状态元素

- **按钮声明与容器**：所有非表单提交按钮必须声明 `'type': 'button'`，并严格按动作语义选用 LuCI 按钮类：
  - `.btn.cbi-button`（普通次要动作）
  - `.btn.cbi-button.cbi-button-add`（新增 / 添加）
  - `.btn.cbi-button.cbi-button-save`（保存 / 确认）
  - `.btn.cbi-button.cbi-button-apply`（立即应用 / 启动 / 主动作）
  - `.btn.cbi-button.cbi-button-action`（编辑 / 预览 / 检测 / 下载等操作）
  - `.btn.cbi-button.cbi-button-negative` / `.cbi-button-reset`（删除 / 停止 / 危险或重置操作）
  - 操作栏统一使用 `.cbi-section-create`、`.button-row` 或模态框底部 `.right`。
- **导航链接规范**：**严禁使用普通 `<a class="btn cbi-button">`**；页面间跳转统一置于 `.cbi-section-descr` 或 `.alert-message` 内作普通 `<a href>` 文本链接。若确需主色强调的独立外链（如 Overview 中的 Dashboard 入口），必须附带 `.cbi-button-apply`。
- **告警、徽标与进度条**：
  - 告警框使用 `div.alert-message.error`（禁止使用非标准的 `.danger`）与 `div.alert-message.warning`。
  - 状态标签使用 `span.label`（正常/运行）、`span.label.notice`（准备中/等待/信息）、`span.label.warning`（`lockdown` / 警告）。
  - 进度条使用 `.cbi-progressbar > div[style="width:<pct>%;"]`。

---

## 3. 跨主题兼容根因备忘

以下问题已在 **Bootstrap**、**Argon** 与 **Vantage** 三套主题实测复现并定位根因，开发与审查时必须回避：

| 现象 / 陷阱 | 主题 CSS 根因 | 强制对策 |
| :--- | :--- | :--- |
| `<a class="btn cbi-button">` 文字变蓝且基线偏高 | Argon `a:link, a:visited, a:active`（权重 `0,1,1`）覆盖 `.btn`（权重 `0,1,0`）的文字颜色 | 禁用普通 `<a class="btn">`；跨页入口放入 `.cbi-section-descr` 文本链接 |
| 非 `.cbi-tblsection` 表格首行被表头遮挡 | Vantage 对普通 `.table` 启用 sticky `<th>`，仅对 `.cbi-tblsection` 保持 `position: static` 并支持横向滚动 | 所有数据表（含模态框滚动表）均包在 `.cbi-section.cbi-tblsection` |
| 表格首列内容左偏、其余列居中 | Argon 通过 `.td > div:first-child` 特殊处理单元格内首层块级元素 | 数据 `<td>` 仅用行内短语标签 + `<br>`，禁止嵌套 `<div>` |
| 顶层卡片缺少完整标题栏与底边线 | Vantage 仅对 `.cbi-section > h3:first-child` 渲染完整卡片头部栏 | 顶层卡片标题统一用 `<h3>`，内部子分区用 `<h4>` |
| 同页多个小卡片切换 Tab 时视觉割裂 | 平铺 `div.cbi-map` 会生成多张独立外框；而单一 `div.cbi-section` 嵌套子 `.cbi-section` 时 Argon/Vantage 会自动消除重复边框与内边距并添加分隔线 | Tab 内容根容器固定为 `div.cbi-section` |
| 裸 `<input type="checkbox">` 错位或移动端不可见 | 主题依赖 `.cbi-checkbox input + label::before` 自绘或对齐 | 必须使用 `.cbi-checkbox` + 唯一 `id`/`for` 空 `<label>` |
| 行内工具栏 `<select>` 被拉满整行宽度 | Vantage `.vt-main select` 全局设为 `width: 100%` | 工具栏内独立 `<select>` 允许按第 4 节白名单设 `style="width:auto;"` |
| 代码/JSON `<textarea>` 宽度塌缩 | Argon 对 `.cbi-value textarea` 设为 `width: auto` | 多行 JSON / 列表 / 日志 `<textarea>` 允许按白名单设 `width:100%` |
| 排序箭头列（`↑ ↓`）在窄列内折行 | Argon `.nowrap` 对 `.td` 存在限制 | 排序操作列 `<td>` 允许保留 `white-space:nowrap;` |

---

## 4. 内联 `style` 封闭白名单

本节所列为全仓库**唯一合法的内联 `style` 封闭白名单**，严禁在此清单之外新增任何内联样式；若因新版主题兼容性确需扩展，必须先论证为何标准 LuCI class 无法解决并同步更新本节后再改代码：

1. **动态显隐切换**：初始隐藏 `'style': 'display:none;'` 及运行时 `.style.display` 控制。
2. **多行代码 / JSON / 规则 / 日志 `<textarea>` 与等宽秘钥框**：`'style': 'width:100%;font-family:monospace;resize:vertical;'`（含 Secret 展示输入框的 `'font-family:monospace;'`）。
3. **工具栏内行内 `<select class="cbi-input-select">`**（如模板片段、日志行数选择器）：`'style': 'width:auto;'`。
4. **表格排序操作列 `<td>`**（`↑ ↓` 按钮组）：`'style': 'white-space:nowrap;'`。
5. **错误日志 `<pre>`、长路径 `<code>` 断行及表格 URL 单行截断**：
   - `<pre>` 校验报错输出：`'style': 'white-space:pre-wrap;word-break:break-word;'`
   - 长文件路径 / URL `<code>`：`'style': 'word-break:break-all;'`
   - 表格长 URL 单行省略（须配 `title`）：`'style': 'display:inline-block;max-width:<200|240>px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom;'`
6. **模态框内滚动容器**（须包在 `.cbi-section.cbi-tblsection` 内侧）：`'style': 'max-height:240px;overflow-y:auto;'`。
7. **标准 LuCI 进度条**：`.cbi-progressbar` 内部进度填充条的 `'style': 'width:%d%%;'`。

---

## 5. 国际化（i18n）与开发联调规范

- **`.lmo` 空白规范化红线**：
  OpenWrt `po2lmo` 与运行时 `luci.core` 在编译与查找 `.lmo` 时会对 `msgid` 执行空白规范化（折叠连续 ASCII 空白并裁剪首尾空白）。因此：
  - **严禁在 `_('...')` 内保留前导或尾随空格、多余换行**（禁用 `_('File: ')` 或 `_('Select in: ')`），连接空格必须置于 `_('...')` 外部（如 `[ _('File:'), ' ', filenameCode ]`）。
  - 快速部署脚本（`scripts/deploy-ui.sh` 中的 Python `.lmo` 编译器）必须同步执行一致的 `canon_key()` 空白规范化哈希逻辑，避免联调环境出现“`.po` 已翻译却回退为英文”的假性失效。
- **翻译同步与静态校验**：
  - 每次修改 `_('...')` 文案，必须同步更新 `luci-app-nimbus/po/templates/nimbus.pot` 与 `luci-app-nimbus/po/zh_Hans/nimbus.po`，确保双方 `msgid` 集合零差异、JS 中不存在未入库 key，并通过 `msgfmt --check -o /dev/null` 校验。
- **UI 热更新与缓存处理**：
  - 向 OpenWrt 测试环境推送前端资源与 `.lmo` 时可使用 `scripts/deploy-ui.sh`（脚本内置 JS/JSON 预检、缓存清理与服务重载）。
  - 浏览器调试期间务必打开开发者工具的 **Disable cache**，防止浏览器缓存的旧版 JS 模块与新版控件/API 签名混用引发运行时异常。
