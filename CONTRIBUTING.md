# 贡献指南

欢迎 issue 和 PR。这个项目的目标是「**普通用户敢用的清理工具**」，所以请优先保证安全和可撤销性，而不是清理得更多。

## 开发

```bash
# 后端（只用标准库）
python3 cleaner.py scan --dry-run
python3 cleaner.py review

# 测试
bash tests/run.sh

# 编译原生外壳
bash app-shell/build.sh
```

## PR 约定

- 新增清理规则必须说明：为什么安全、误删风险、如何撤销
- 涉及删除/移动的逻辑必须有对应测试（`tests/test_cleaner.py`）
- 不要引入第三方 Python 依赖（后端保持只用标准库）
- 不要提交个人路径、配置、隔离区内容或日志

## 安全问题

见 [SECURITY.md](SECURITY.md)。
