# Changelog

## v2.9.3 — 2026-12-12

- 新增「电脑体检」页：系统/内存/磁盘/CPU/电池/温度/稳定性/完全磁盘访问，只读评分与建议
- 体检结果缓存 60 秒，支持手动重新体检；不修改/删除/上传任何文件
- 测试：99 → 101
## v2.9.2 — 2026-12-12

- 数据安全：扫描/apply 互斥；pending id 改为路径稳定哈希，旧选择带 scan_id 校验，重扫后不会误删别的文件
- 事务：purge 与撤销全程持跨进程文件锁；索引/状态写入改用唯一临时文件；空待确认项不会在扫描后复活
- 隔离区：列表只显示真正隔离批次，不再混入整理/AI 归档；清空失败会如实返回
- 重复文件：跳过数据库/密钥等 never_suffix 类型
- AI 工作台：恢复 Desktop/Documents 等 loose dirs 的 AI 文档识别
- 整理：目标分类目录若为符号链接则跳过，避免文件被移出所选目录
- 修复：取消勾选 App 本体仍会卸载、doctor 拒绝目录分支 NameError、apply 计数不准、Content-Type 精确校验、畸形 JSON 400
- 测试：91 → 99
## v2.9.1 — 2026-12-07

- 系统页新增「内存记录（开发抓包）」：只读采样系统内存 + 各 App 组 RSS，
  可设置 2/5/10/30 秒间隔，记录峰值已用 / 压缩 / Swap / 最低空闲，并显示曲线与 App 组峰值排行
- 采样写入 `state/memory_samples.jsonl`（超过 20MB 自动轮换），可在 Finder 显示
- 自动按 App bundle 分组：DSH、Qoder、Safari/Chrome、Pixelmator、Python 等 Helper 会归到同一组
- 测试：89 → 91（进程分组、记录器启停与峰值）
- 说明：记录器默认关闭、不常驻；只读采样，不参与任何清理决策

## v2.9.0 — 2026-12-07

- **UI 视觉精修（不改结构/交互）**：暖纸感配色与层次、卡片/侧栏/按钮/表格统一圆角与阴影、
  自定义复选框、粘性顶栏、对比度与暗色模式优化、"减少动态效果"适配
- F6：Swift `ping()` 改异步回调，启动轮询/健康检查不再阻塞主线程
- M10：扫描保存 pending 时按最新 ignore 过滤，避免扫描期间点「保留」被新结果复活
- M11：目录大小超过 20 万文件时返回 `truncated` 计数，存储页显示提示
- vm_stat 解析抽成 `_parse_vm_stat()`，补多格式 fixture；补跨卷移动回归测试
- 测试：89 个



- F6：Swift `ping()` 改异步回调，健康检查/启动轮询不再阻塞主线程（待下次重编译生效）
- M10：扫描保存 pending 时按最新 ignore 过滤，避免扫描期间点「保留」被新结果复活
- M11：目录大小统计超过 20 万文件时返回 `truncated` 计数，存储页显示提示
- vm_stat 解析抽成 `_parse_vm_stat()`，补多格式 fixture 测试
- 补跨卷移动风格（copy+delete）下隔离/撤销的回归测试
- 测试：89 个

## v2.8.4 — 2026-12-07

- 修复完全磁盘访问检测：macOS 27 已移除用户级 `~/Library/Application Support/com.apple.TCC/TCC.db`，
  旧检测永远返回「未知」。改为检测系统级 `/Library/Application Support/com.apple.TCC/TCC.db`
  的可读性（`os.access`，不打开文件、不会弹 TCC 窗口）
- 真机在确认已授权后才探测桌面/文稿/下载；未授权仍不做主动探测
- 说明：ad-hoc 签名下每次重编译都会改变 cdhash，TCC 授权与 cdhash 绑定；
  重编译后需在「完全磁盘访问」里移除并重新添加 App（否则 TCC 会拒绝：code requirement 不匹配）
- 测试 85 个

## v2.8.3 — 2026-12-07

- **N13（Medium）**：撤销范围与整理白名单统一为「家目录 ∪ roots」，并锚定到批次记录目录
  （`organize` 的 `dir`、`ai-archive` 的 `ai_artifact_dir`），家目录外的扫描根整理后可正常撤销
- 撤销失败区分「策略拒绝」与「临时失败」：越界返回 `refused`，文案改为「无法撤销，可删除记录」
- 新增 `/api/organize/discard` 与 `/api/ai-artifacts/discard`：文件保持现状，仅删除批次记录；
  整理页增加「删除记录」按钮，避免批次永久卡死
- 空隔离区清理提示无索引的孤儿目录（`orphans` / `orphan_bytes` 前端已消费）
- 测试补强：`/api/self-uninstall` 路由层不起退出线程、批次号错误精确断言、空 `dir` 明确文案、
  家目录外 root 的整理/归档撤销、整理批次删除记录
- 测试：79 → 85

## v2.8.2 — 2026-12-07

- **N6（High）**：`purge()` 索引回写改为锁内增量删除，修复「扫描+清理并发时批次索引成批丢失」
- N8：`_tx_migrate` 改为先写新索引、后搬旧文件，迁移中途崩溃不再丢批次；失败写日志
- N9：`cleanup_root` 在 `_tx_norm_row` 中钳制到隔离区，`purge()` 只删隔离区内目录
- N7：整理目录改为白名单（家目录/扫描根内），空路径直接拒绝；修正 SECURITY.md 不实描述
- N10：预览不再创建目录（mkdir 移到执行阶段）
- N11：批次号首字符不能是点（`.`/`..` 被拒）
- N12：撤销时校验 manifest 的 dst 在隔离区、src 在家目录内
- 测试：71 → 79（purge 并发守恒、迁移失败保留、清理越界、整理白名单、预览无副作用、点号批次号、manifest 越界、自卸载不启动退出线程）

## v2.8.1 — 2026-12-07

- **N1（Critical）：修复网页 UI 全部 POST 被 403** —— v2.7 加令牌校验时页面 `api()` 没有发送
  `X-Cleaner-Token`，清理/整理/卸载/退出等所有按钮实际都不可用；现已发送并补端到端测试
- N2：`_self_uninstall` 返回是否成功，失败（CLI 模式/无权限/异常）不再关闭后端
- N3：`api()` 统一提示 HTTP 错误；卸载按钮检查 `r.ok`，失败不再假装成功
- N4：管理员撤销/回滚遇到同名冲突改用 `.restored-<ts>`，避免覆盖或塞进目录
- N5：`app_bundle_from` 要求 `Contents/Info.plist` 存在，避免把 `.app` 结尾的普通目录当 App
- 修复：符号链接叶子必须先判链接再 `resolve`，否则可能搬走链接指向的目标文件
- M12：`prune_names` 补 venv 名；含 `pyvenv.cfg` 的目录整体跳过
- M13：删掉 AI 文档的 `sensitive=False` 硬编码
- M16：图标 `sips` 改为 per-App 锁，不再全局串行
- M17：照片库后缀抽成常量；`Mail/Messages/AddressBook/Calendars` 纳入体积统计排除
- 测试：63 → 71

## v2.8 — 2026-12-07

- P0 统一事务层：隔离区 / 整理 / AI 归档 / 自卸载合并到一个 Batch 模型与单一索引，
  统一 commit / undo / purge / recover / migrate，旧索引与旧批次自动迁移且仍可撤销
- P1 状态治理：原子写 + fsync、state schema 版本与迁移、事务/状态共用一把可重入锁
- P2 扫描优化：AI 扫描改为目录级剪枝，减少 per-file realpath
- 权限提示修复：未授予完全磁盘访问时，权限/存储检测不再主动触发 TCC 弹窗
- 测试：59 → 63

## v2.7.1 — 2026-12-07

- 修复复检补充：H1（CLI 模式拒绝卸载、只搬 .app、没搬动时报错、SELF_UNINSTALLED 哨兵）、
  C2（organize/ai undo 全程持锁，organize_apply/ai_archive 索引加锁）、
  C3（候选路径不缓存，消除符号链接变化后的陈旧判定）、M6（_walk 目录级判定，扫描恢复性能）、
  M13/M12/M17/M16、recover_incomplete「两边都存在」分支
- 测试 56 个

## v2.7 — 2026-12-07

- 安全加固：修复外部代码审查的 C1–C6 / H1–H8 全部 Critical/High
- 原生外壳：随机端口、后端身份+token、stdin 看门狗、bundle 内后端、导航白名单、单实例
- 测试：49 个（新增 7 个安全回归测试）


## v2.6 — 2026-12-06

- AI 工作台：DSH/Codex/Claude Code/Cursor/Gemini CLI 检测与分类，会话仅展示
- AI 副产物：识别对话产出的 md/pdf 等文档，支持归档/隔离与撤销
- 整理：智能分类、一键整理、按类型/日期、预览与撤销
- 系统页：存储 + 内存（活动监视器口径：已用/缓存文件/压力/Swap/Top App）
- 安全等级图例与常驻徽章；首次引导与权限状态卡
- 41 个自动化测试

## v2.4 — 2026-12-06

首个可发布版本。
