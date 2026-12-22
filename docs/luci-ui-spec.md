# LuCI UI & Multi-Theme Specification — `luci-app-nimbus`

本文档是 `luci-app-nimbus` 前端（`luci-app-nimbus/htdocs/luci-static/resources/`）的开发约定。核心目标只有一个：**所有页面元素、表单控件、交互反馈与布局结构都严格遵循 OpenWrt LuCI 官方标准**，将视觉细节交由主题接管，不迁就破坏官方 CSS/DOM 约定的第三方主题，从而在 **Bootstrap**（官方默认）与 **Vantage** 等遵循 LuCI 官方标准的主题下一致、稳健、不走样。

---

## 1. 核心原则

1. **优先使用 LuCI 官方组件与标准 DOM**：
   - 静态配置表单页（如 `view/nimbus/settings.js`）优先使用 `form.Map` / `form.NamedSection` / `form.TypedSection`。
   - 动态视图（`view/nimbus/*.js`）及共享前端模块（`nimbus/api.js`、`nimbus/ui_helpers.js`、`nimbus/access_shared.js`、`nimbus/access_rules.js`、`nimbus/access_devices.js`、`nimbus/access_sources.js`、`nimbus/composer.js`、`nimbus/composer_model.js`、`nimbus/composer_modals.js`、`nimbus/composer_outbounds.js`、`nimbus/composer_rules.js`、`nimbus/composer_snippets.js`）遵循 LuCI 客户端模块规范（`'use strict';` + `'require ...';`），复用标准 `cbi-*` DOM 结构与 `ui.*` 组件，不自造私有表格、私有开关/复选框、`<datalist>` 或非标准按钮样式。其中 `nimbus/api.js` 仅承载纯 RPC 与格式化工具，`nimbus/ui_helpers.js` 承载共享 LuCI DOM、弹窗、上传、通知与剪贴板辅助函数。
2. **不引入自定义样式表与装饰性内联样式**：
   - 不新增自定义 `.css` 文件或 `<style>` 块。
   - 不写装饰性内联 `style`（如颜色、背景、边框、圆角、阴影、字号、内外边距、`display:flex` / `display:grid` 排版）；配色、间距与响应式折叠统一交给路由器激活的 LuCI 主题处理。
   - 仅在标准 LuCI 类无法表达的纯功能性场景下按第 4 节原则使用少量内联样式。
3. **跨主题与移动端兼容**：
   - 页面结构需同时兼顾桌面端对齐与移动端响应式（`data-title` 折叠），在 Bootstrap、Vantage 等官方及标准主题下无遮挡、无错位、无对比度异常。
4. **交互克制与敏感信息边界**：
   - 已有自动刷新或后台轮询的页面统一复用 LuCI 顶栏原生轮询开关（`poll-status`），不堆砌冗余手动 `Refresh` / `Pause` 按钮。
   - `overview.js` 自动识别并展示 `services[].type == "api"`（sing-box 原生 API 与内置 Dashboard）及 `experimental.clash_api` 快捷入口；不常驻明文渲染 API `secret`，仅在用户主动查看/复制时按需调用写权限 RPC `api_secret`。
   - **提示与告警分级**：常规操作成功静默完成（靠界面刷新体现，不自造定时横幅），仅失败、异常或警告时使用 `ui.addNotification`（`.error` / `.warning`，避免与页内告警栏或进度框重复）；复制等按钮微交互采用就地文案反馈；表单与弹窗校验失败由所属容器内 `errBox` 就地承接；概览页未启用或缺少核心/配置等前置条件仅在尝试启动/重启时按需提示，不在停止态常驻展示。

---

## 2. LuCI 官方布局与元素约定

### 2.1 页面骨架、标题层级与 Tab 容器

- **页面骨架**：外层使用 `div.cbi-map`，首部为 `<h2>` 与可选的 `div.cbi-map-descr`，主体由若干 `div.cbi-section` 区块组成。
- **标题层级**：`<h2>` 为页面主标题；多卡片页面中各顶层 `.cbi-section` 的首子元素使用 `<h3>`（供主题渲染卡片标题栏）；Tab 内子分区或嵌套子 `.cbi-section` 使用 `<h4>`。
- **Tab 页面布局**：使用 `ul.cbi-tabmenu`（`li.cbi-tab` / `li.cbi-tab-disabled`，带 `data-tab`）控制**单一外层 `div.cbi-section`** 作为当前激活 Tab 面板；Tab 内含多组表单或表格时在其中嵌套子 `.cbi-section` / `.cbi-tblsection`，避免把同一 Tab 拆成外层平铺的多张独立卡片或在 Tab 内嵌套 `div.cbi-map`。

### 2.2 表格结构

- **多列列表表格**（含模态框内滚动列表）：统一采用 LuCI 标准表格结构，包在 `.cbi-section.cbi-tblsection` 内：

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
            E('tr', { 'class': 'tr cbi-section-table-row' }, [
                E('td', { 'class': 'td', 'data-title': _('Name') }, [
                    E('strong', {}, item.name),
                    E('br'),
                    E('small', {}, item.remark)
                ]),
                E('td', { 'class': 'td right cbi-section-actions' }, buttons)
            ])
        ])
    ]),
    E('div', { 'class': 'cbi-section-create' }, [ /* Add / Import 等创建区按钮 */ ])
])
```

  - 非操作列 `<td>` 声明 `data-title` 以适配移动端折叠视图；空表占位行使用 `tr.tr.placeholder > td.td.center[colspan]`。
  - 有序表格统一将排序列置于第一列（表头 `Order`，单元格 `td.td.nowrap` 放置 `↑` / `↓` `.btn.cbi-button.cbi-button-neutral`），不单独增设序号列，末列保持 `Actions`。
  - 数据列 `<td>` 优先使用行内元素（`<strong>`、`<span>`、`<code>`、`<small>`、`<em>`、`<a>`）与 `<br>`，或直接放置标准控件（如 `.cbi-checkbox`、排序 `<button>`），避免无意义的块级 `<div>` 嵌套。
- **两列键值状态表**（如 `overview.js`）：可沿用 LuCI 官方状态页惯例，在 `.cbi-section` 内使用无表头的两列 `table.table`（`tr.tr` + `td.td.left`）。

### 2.3 表单行与标准控件

- **弹窗与表单行**：模态框使用 `ui.showModal(title, children, 'cbi-modal')`，表单项采用标准 `.cbi-section-node > .cbi-value`（`label.cbi-value-title` + `.cbi-value-field` + 可选 `.cbi-value-description`）。在 `.cbi-value-field` 内放置只读文本/行内元素（`<em>`、`<code>`、`<strong>` 等）或 `.control-group` 时，按 LuCI `form.js`/`ui.js` 惯例用一层无类 `<div>` 包裹，确保在各主题下与左侧标题垂直对齐。
- **输入框与按钮组**：单行输入 `.cbi-input-text`、密钥/口令输入 `.cbi-input-password`、下拉框 `.cbi-input-select`、多行输入 `.cbi-input-textarea`；输入框与紧邻动作按钮并排使用 `.control-group`。
- **复选框（`.cbi-checkbox`）**：`form.Map` 之外的复选框使用 LuCI 标准结构，配唯一 `id` 与空内容 `<label for="...">`（说明文字放外部 `.cbi-value-description` 或同级文本标签）：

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

- **可编辑下拉与多选**：既选预设又可自由输入的字段使用 `new ui.Combobox(...)`（已封装于 `composer_snippets.createComboInput()`，监听 `cbi-dropdown-change`），不使用 `<datalist>`；多选使用 `new ui.Dropdown(..., { multiple: true })`。

### 2.4 按钮、链接、提示框与状态元素

- **按钮**：非表单提交按钮声明 `'type': 'button'`，按动作语义显式选用 LuCI 标准按钮类（`.btn.cbi-button` 及 `cbi-button-add` / `save` / `apply` / `action` / `edit` / `neutral` / `negative` / `reset`），中性/返回/取消/辅助按钮统一显式附加 `cbi-button-neutral`（不裸写 `.btn.cbi-button`）；表格操作列 `cbi-section-actions` 内相邻按钮间保留 `' '` 间隔；操作栏使用 `.cbi-section-create`、`.button-row` 或模态框底部 `.right`。
- **导航链接**：页面间跳转放入 `.cbi-section-descr`、`.alert-message` 或状态表实体值中作普通 `<a href>` 文本链接；独立外链动作按钮（如 Overview 中的 Dashboard 入口）使用 `.btn.cbi-button.cbi-button-apply`。
- **告警、状态徽标与进度条**：
  - 告警框使用 `div.alert-message`（`.error` / `.warning` / `.notice`）。
  - 状态标签使用 `.label.success`（运行中/当前激活/成功/受保护）、`.label.notice`（已同步/准备中/等待/信息）、`.label.warning`（未保存更改/`lockdown`/警告/超限）、`.label`（已停止/已启用等中性状态）。
  - 进度条使用 `.cbi-progressbar > div[style="width:<pct>%;"]`。

---

## 3. 多主题常见踩坑备忘

以下问题已在 OpenWrt 官方主题 **Bootstrap** 与 **Vantage** 下实测核验，开发与评审时注意遵循：

| 现象 / 陷阱 | 主题 CSS 根因 | 推荐做法 |
| :--- | :--- | :--- |
| 带表头的列表表格首行被表头遮挡 | Vantage 对普通 `.table` 启用 sticky `<th>`，仅对 `.cbi-tblsection` 保持 `position: static` 并提供横向滚动 | 所有带 `<th>` 的列表表格均包在 `.cbi-section.cbi-tblsection` 内 |
| 多卡片页顶部缺少标题栏与底边线 | Vantage 仅对 `.cbi-section > h3:first-child` 渲染完整卡片头部栏 | 顶层卡片首子元素使用 `<h3>`，内部子分区用 `<h4>` |
| Tab 内多个子模块视觉割裂 | 平铺多张顶层卡片或 `div.cbi-map` 会生成重复外框；单一 `div.cbi-section` 内嵌套子 `.cbi-section` 可由主题自动合并外框并补分隔线 | Tab 内容根容器固定为单一 `div.cbi-section` |
| 裸 `<input type="checkbox">` 错位或移动端不可见 | 主题依赖 `.cbi-checkbox input + label::before` 自绘或对齐 | 使用 `.cbi-checkbox` + 唯一 `id`/`for` 空 `<label>` |
| 工具栏内独立 `<select>` 被拉满整行 | Vantage `.vt-main select` 全局设为 `width: 100%` | 行内工具栏 `<select>` 可设 `width:auto;` |
| iOS 上整页出现横向滚动条（桌面浏览器模拟不复现） | iOS WebKit 中 `<select>` 框宽正常，但超长选项文字仍计入页面可滚动宽度（Vantage 下实测） | 固定选项文案保持简短（手机框内一行放得下），细节放到字段说明中 |
| 多行代码/JSON `<textarea>` 宽度受限 | Bootstrap 默认将通用 `<textarea>` 设为 `width: 210px`，Vantage 表单区域受 `--field-max`（`360px`）约束 | 代码/JSON/日志 `<textarea>` 使用 `.cbi-input-textarea` 并设 `width:100%;` |
| `.cbi-value-field` 内纯文本/只读内容偏上不居中 | Vantage 仅对 `.cbi-value-field > div:not([class])` 启用 `min-height: var(--ctl-h); display: flex; align-items: center;` | 只读文本、行内元素组合及 `.control-group` 在 `.cbi-value-field` 内统一包一层无类 `<div>` |
| `.label` 展示长文案或多标签列表时换行溢出边框且撑宽列 | Vantage 将 `.label` 固定为 `height: 22px`（未设 `white-space: nowrap` 且无纵向外边距），Bootstrap 则强制 `white-space: nowrap` 并转为全大写 | `.label` 仅用于简短单行状态徽标；规则引用、出站组列表等改用 `<small>` 内行内元素（`<strong>`、`<span>`、`<em>`）渲染，条目较多时折叠为 `(+N more)` 链接配 `title` 与详情弹窗 |
| `.cbi-section-descr` 仅剩 `(i)` 图标、悬停才显示说明 | Vantage `addIntroHelp()` 会将行内 `<button class="vt-help">` 插入为首子节点并在多行时以 `max-height: 1lh; overflow: hidden` 折叠；若内部直接嵌套块级 `<div>`，`<div>` 会被挤到第 2 行而被 `1lh` 完整裁掉 | `.cbi-section-descr` / `.cbi-map-descr` 仅放纯文本或行内元素（`<span>`、`<a>`、`<code>`、`<strong>`），禁止嵌套块级 `<div>`；独立状态摘要行（如架构与磁盘空间）改用同级 `<p>` 渲染 |

---

## 4. 内联 `style` 使用原则

**原则**：禁止装饰性内联样式（颜色、背景、边框、圆角、阴影、字号、内外边距、`flex`/`grid` 布局）；仅在 LuCI 标准类名无法覆盖的**纯功能性**场景按需使用，典型场景包括：

- **显隐控制**：初始 `display:none;` 及运行时 `.style.display` 切换。
- **代码 / JSON / 秘钥等宽与可调高度**：多行 `<textarea>` 的 `width:100%;font-family:monospace;resize:vertical;` 及秘钥框的 `font-family:monospace;`。
- **跨主题控件防变形**：工具栏独立 `<select>` 的 `width:auto;`。
- **文本断行与长 URL 截断**：报错 `<pre>` 的 `white-space:pre-wrap;word-break:break-word;`、长路径 `<code>` 的 `word-break:break-all;`、表格长 URL 单行省略（配 `title`）。
- **滚动容器与进度条**：弹窗内预览列表容器的 `max-height` / `overflow-y:auto`、`.cbi-progressbar` 填充条的 `width:<pct>%;`。
- **非展示辅助 DOM**：如剪贴板降级使用的临时离屏元素定位。

---

## 5. 国际化（i18n）与开发联调

- **避免非规范空白 `msgid`**：
  OpenWrt 官方编译工具 `po2lmo`（C 实现，SDK 打包 `.apk` 时由 `luci.mk` 调用）对 `msgid` **原样计算哈希**；而运行时查找（浏览器 `cbi.js` 的 `trimws()` 与服务端 `lib/lmo.c` 的 `lmo_canon_hash()`）会折叠连续空白并裁剪首尾空白。因此：
  - **禁止在 `_('...')` 与 `.pot`/`.po` 的 `msgid` 中包含首尾空格、多余连续空格或换行**（禁用 `_('File: ')`），连接空格必须放在 `_('...')` 外部（如 `[ _('File:'), ' ', filenameCode ]`）。
  - `scripts/deploy-ui.sh` 中的 Python `.lmo` 编译器必须与官方 `po2lmo` 保持一致（原样哈希，不隐式归一化兜底），防止本地热部署掩盖正式打包后的翻译失效问题。
- **避免与系统词库 `msgid` 冲突**：LuCI 运行时将 `base.*.lmo` 等系统词库与插件词库合并查找，裸泛化单词容易命中系统已有译文（例如 `Source` 在 `luci-base` 中译为网络语义的“源地址”）。遇到多义短词应使用带语境的短语（如 `Initialization`、`Source Profile`）。
- **翻译同步与静态校验**：
  - 每次变更 `_('...')` 文案，必须同步更新 `luci-app-nimbus/po/templates/nimbus.pot` 与 `luci-app-nimbus/po/zh_Hans/nimbus.po`，确保双方 `msgid` 集合一致、无非法空白，并通过 `msgfmt --check -o /dev/null` 校验。
- **热更新与浏览器缓存**：
  - 向测试路由器推送前端资源与 `.lmo` 可使用 `scripts/deploy-ui.sh`（内置 JS/JSON/i18n 预检、缓存清理与服务重载）。
  - 浏览器调试期间建议开启开发者工具的 **Disable cache**，避免旧版 JS 模块与新版控件或 API 签名混用。
