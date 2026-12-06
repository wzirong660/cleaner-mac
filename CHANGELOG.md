# Changelog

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
