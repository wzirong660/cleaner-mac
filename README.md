# 清理助手 · Cleaner for macOS

> 一个装在自己 Mac 上的清理 + 卸载小工具：**绝不直接删除**，所有动作先进隔离区、可撤销。
>
> 原生窗口（Swift + WKWebView），本地运行、不联网、无遥测。后端是单文件 Python，只用标准库。
>
> 当前版本：**v2.9.3**（2026-12-12）。

![platform](https://img.shields.io/badge/macOS-12%2B-7a6244)
![license](https://img.shields.io/badge/license-MIT-8f9a6b)
![version](https://img.shields.io/badge/version-2.9.3-7a6244)
![tests](https://img.shields.io/badge/tests-101%20passing-3a7a4d)

| 清理 | 卸载 | 存储 |
|---|---|---|
| ![清理](docs/screenshots/clean.png) | ![卸载](docs/screenshots/uninstall.png) | ![存储](docs/screenshots/storage.png) |

> 截图取自早期版本（v2.4），用于展示基础界面。当前版本已新增 AI 工作台、AI 一次性文档、整理、系统/内存记录、电脑体检等页面，详见 [CHANGELOG.md](CHANGELOG.md)。

---

## 直接下载

不想自己编译：到 [Releases](https://github.com/wzirong660/cleaner-mac/releases/latest) 下载 `cleaner-mac-v2.9.3.zip`，解压后把「清理助手.app」拖进「应用程序」。

- 本次构建：**Apple Silicon（arm64）**，部署目标 **macOS 12+**，ad-hoc 签名、未做 Apple 公证。
- 首次打开如果被系统拦截：在 Finder 里右键 App → 打开；若提示“已损坏，无法打开”，在终端执行 `xattr -dr com.apple.quarantine /Applications/清理助手.app`。

---

## 为什么做这个

市面上的清理工具大多**直接删**。对普通用户来说，"删错了能不能找回来"比"多清 2 GB"重要得多。

清理助手的核心设计：

1. **隔离区优先** —— 清理和卸载都先把文件移到 `~/清理隔离区/`，写 manifest，随时无损撤销；满 30 天才真正删除，也可以手动提前清空。
2. **每一条都解释** —— 列表里点「这是什么？能不能删？」会告诉你：它是什么、能不能删、建议怎么处理，还能「在 Finder 显示」。
3. **判断保守** —— 敏感目录只提示不自动清；数据库/密钥/签名文件永远不碰；卸载残留只对 Bundle ID 严格匹配的默认勾选，同名匹配的标黄、默认不勾。
4. **事务化 + 崩溃可恢复** —— 批量操作要么全成、要么全回滚；断电/崩溃后下次启动会自动把半途的批次补成可撤销批次。

## 功能

- **清理**：安全项（`.DS_Store`、`__pycache__`、临时文件）、AI 一次性文档、重复文件（内容哈希）、大文件（参考 Finder 上次使用时间）、旧安装包、旧截图、空文件夹
- **卸载软件**：列出 App 及体积/图标/安全徽章，按 Bundle ID 找残留（应用数据/缓存/偏好/容器/启动项…）并逐条解释；系统 App 也能卸载（管理员密码 + 二次确认）；整体可撤销
- **AI 工作台 / AI 副产物**：识别 DSH、Qoder 等 AI 工具的会话、附件、缓存、日志和运行时；会话/凭据/运行时只展示，不参与自动清理
- **整理**：选择文件夹 → 按类型/日期/智能分类预览 → 一键整理；不递归、不碰隐藏文件，可撤销
- **系统 / 电脑体检**：存储圆环图与分类占用、导出图片；只读内存状态与内存记录（开发抓包，v2.9.1）；电脑体检评分（系统/内存/磁盘/CPU/电池/温度/稳定性/权限，v2.9.3）
- **体验**：搜索/排序/全部展开、首次启动 5 步引导（下图）、自定义确认弹层、真实 App 图标、加载骨架屏

  <img src="docs/screenshots/guide.png" width="560" alt="首次启动引导">
- **原生外壳**：Dock 图标、原生菜单（⌘R 重扫 / ⌘1 清理 / ⌘2 卸载 / ⌘Q 退出）、退出自动关闭后端

## 快速开始

环境要求：macOS 12+，系统自带 Python 3（只用标准库），Xcode Command Line Tools（编译原生外壳需要）。

```bash
git clone https://github.com/wzirong660/cleaner-mac.git cleaner-mac
cd cleaner-mac

# 1) 编译原生 App 到 ~/Applications/清理助手.app
bash app-shell/build.sh

# 2) 打开
open ~/Applications/清理助手.app
```

不想装 App，也可以只跑后端、用浏览器看：

```bash
python3 cleaner.py review          # http://127.0.0.1:8890/
python3 cleaner.py scan --dry-run  # 只看不动
python3 cleaner.py doctor          # 权限诊断
```

> 第一次打开可能遇到 Gatekeeper 提示（未做 Apple 公证）：右键 App → 打开 即可。
>
> 想让扫描更完整：系统设置 → 隐私与安全性 → **完全磁盘访问** → 勾选「清理助手」。

## 配置

复制 `config.example.json` 到 `~/Library/Application Support/副产物清理助手/config.json` 后按需修改（App 首次启动也会自动生成一份）。

| 键 | 说明 |
|---|---|
| `roots` | 扫描范围，默认 `["~"]` |
| `prune_names` / `prune_prefixes` | 整个跳过的目录（`~/Library`、`.git`、`node_modules`…） |
| `sensitive_prefixes` | 只提示、不自动清的个人目录（**按你自己的情况填**） |
| `protected_apps` | 不允许卸载的 App（bundle id 或名称包含匹配） |
| `thresholds` | 各类阈值：多少天算旧、多大算大、哈希上限等 |
| `quarantine` | 隔离区位置与保留天数 |
| `auto_apply_safe` | 是否自动隔离安全项（默认 `false`，只列出来让你确认） |
| `review_port` | 本地端口（默认 8890） |
| `dup_keep` | 重复文件保留策略：`newest` / `oldest` |


## 安全加固

- **隔离批次唯一**：uuid 后缀 + 全局锁，杜绝同秒两批互相覆盖
- **撤销不销毁数据**：恢复失败时不删批次、不删记录，可重试
- **路径归一化**：`..`/符号链接/大小写/Unicode 统一 realpath + NFD + casefold 校验
- **本地 HTTP 防护**：Host/Origin/Sec-Fetch-Site 校验 + 随机客户端 token + 仅 `application/json`
- **随机端口**：后端由内核分配端口（`--port 0`），外壳从日志读取
- **原生外壳**：后端脚本打进 bundle（签名保护内）、后端身份+token 校验、stdin 管道看门狗、环境变量白名单、导航 origin 白名单、单实例
- v2.8–v2.9.2 又补了跨进程锁、事务索引回写、路径归一化、HTTP 输入校验等修复，完整清单见 [CHANGELOG.md](CHANGELOG.md)

## 安全模型

- 所有移动都走 `quarantine_batch()`：预检 → 移动 → 失败整批回滚；移动前写 `journal.json`，启动时自动恢复
- 白名单保护：`.db`/`.sqlite`/`.pem`/`.key`/`.app` 等永不作为清理候选；照片图库目录跳过
- 需要管理员权限的系统 App 通过 `osascript ... with administrator privileges` 提权，移动后改回当前用户所有，撤销时恢复原属主
- HTTP 服务只监听 `127.0.0.1`，无外部网络请求
- 会话历史/凭据/运行时永不参与自动清理；AI 工具只允许清理 `safe` 级（缓存/日志）
- 整理只处理所选文件夹的顶层文件，不递归、不碰隐藏文件；家目录/根目录/敏感目录会被拒绝

## 测试

```bash
bash tests/run.sh
```

覆盖：分类扫描、重复文件策略、忽略规则、隔离/撤销、失败回滚、崩溃恢复、残留置信度、系统 App 二次确认、自我保护、配置损坏恢复、存储统计、单批/清空隔离区（101 个用例，全部使用临时目录，不碰真实数据）。

## 项目结构

```
cleaner.py             后端全部逻辑（扫描/隔离/撤销/卸载/存储/HTTP UI，标准库）
app-shell/             原生外壳源码（Swift + WKWebView + Info.plist + build.sh + 图标）
tests/                 自动化测试
docs/                  使用指引与截图
config.example.json    配置示例
```

架构：原生 App 启动一个本地 Python 后端（127.0.0.1），用 WKWebView 显示页面；所有业务逻辑在后端，界面只是一层 HTML。

## English TL;DR

A macOS cleaner & uninstaller that **never hard-deletes**: everything is first moved to a quarantine folder with a manifest and can be undone. Native Swift shell + local Python (stdlib-only) backend; no network, no telemetry. Features: scan & explain junk files, AI-byproduct cleanup, uninstall apps with bundle-ID leftover detection (system apps supported with admin password), organize files, storage/memory views, a computer health-check page, first-run guide. Run the 101-test suite with `bash tests/run.sh`.

## License

[MIT](LICENSE)
