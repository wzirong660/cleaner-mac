# -*- coding: utf-8 -*-
"""清理助手 · 自动化测试（只读/临时目录，不碰真实数据）

运行：
    cd "$HOME/Library/Application Support/副产物清理助手"
    /usr/bin/python3 -m unittest discover -s tests -v
"""
import argparse
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("cleaner", str(ROOT / "cleaner.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

OLD = time.time() - 200 * 86400
MID = time.time() - 10 * 86400


def touch(path: Path, size: int = 0, mtime: float = None):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"x" * size)
    if mtime:
        os.utime(path, (mtime, mtime))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cleaner-test-")).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.state = self.tmp / "state"
        self.quarantine = self.tmp / "quarantine"
        self.config = {
            "prune_prefixes": [],
            "sensitive_prefixes": [str(self.home / "敏感")],
            "auto_apply_safe": False,
            "notify": False,
            "purge_on_scan": False,
            "ai_artifact_dir": str(self.home / "Documents/AI产物"),
            "ai_loose_dirs": [str(self.home / "Desktop"), str(self.home / "Documents")],
            "ai_md_days": 3,
            "dup_keep": "newest",
            "thresholds": {
                "temp_days": 7, "archive_days": 90, "archive_min_mb": 0.001,
                "big_file_mb": 1000, "big_file_days": 999,
                "screenshot_days": 30, "downloads_organize_days": 30,
                "empty_dir_days": 30, "dup_min_kb": 1, "dup_max_hash_gb": 1,
                "ai_md_days": 3,
            },
        }
        self.cfg_path = self.tmp / "config.json"
        self.cfg_path.write_text(json.dumps(self.config), encoding="utf-8")
        self._admin = m._run_admin
        m._run_admin = lambda cmd: (False, "test: no admin")
        self.ctx = self.make_ctx()

    def tearDown(self):
        m._run_admin = self._admin
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_ctx(self):
        args = argparse.Namespace(config=str(self.cfg_path), root=[str(self.home)],
                                  state_dir=str(self.state),
                                  quarantine_dir=str(self.quarantine))
        ctx = m.Ctx(args)
        ctx.home = self.home
        ctx.roots = [self.home]
        ctx.sensitive = [self.home / "敏感"]
        ctx.perm_denied = []
        return ctx


class ScanTests(Base):
    def test_分类正确(self):
        h = self.home
        touch(h / "Desktop/.DS_Store", 10)
        touch(h / "Documents/proj/a.pyc", 10)
        touch(h / "Documents/proj/__pycache__/x.pyc", 10)
        touch(h / "Documents/proj/old.tmp", 10, MID)
        touch(h / "Downloads/dup1.bin", 4096, OLD)
        (h / "Documents").mkdir(parents=True, exist_ok=True)
        shutil.copy(h / "Downloads/dup1.bin", h / "Documents/dup2.bin")
        touch(h / "Downloads/old.zip", 20480, OLD)
        touch(h / "Desktop/Screen Shot 2026-01-01.png", 100, OLD)
        (h / "Documents/empty_old").mkdir(parents=True)
        os.utime(h / "Documents/empty_old", (OLD, OLD))
        touch(h / "Documents/AI产物/旧报告.md", 100, OLD)
        touch(h / "Desktop/体检清单.md", 100, OLD)
        touch(h / "敏感/secret.bin", 100, OLD)

        pending = m.scan(self.ctx, dry_run=False)
        kinds = {it["kind"] for it in pending["items"]}
        for need in ("safe", "duplicate", "archive", "screenshot", "empty_dir", "ai_doc"):
            self.assertIn(need, kinds, f"缺少分类 {need}，实际 {kinds}")

        # 敏感目录里的东西不进入自动清理
        auto_paths = [i.get("path", "") for i in (pending.get("auto") or {}).get("items", [])]
        self.assertFalse(any("secret.bin" in p for p in auto_paths))

    def test_重复文件保留策略(self):
        h = self.home
        touch(h / "Downloads/a.bin", 4096, OLD)
        (h / "Documents").mkdir(parents=True, exist_ok=True)
        shutil.copy(h / "Downloads/a.bin", h / "Documents/b.bin")
        os.utime(h / "Documents/b.bin", (time.time(), time.time()))
        p = m.scan(self.ctx, dry_run=False)
        dups = [i for i in p["items"] if i["kind"] == "duplicate"]
        self.assertEqual(len(dups), 1)
        # 默认保留较新（Documents/b.bin），删除较旧（Downloads/a.bin）
        self.assertIn("Downloads/a.bin", dups[0]["path"])

    def test_忽略后不再出现(self):
        touch(self.home / "Downloads/old.zip", 5000, OLD)
        p1 = m.scan(self.ctx, dry_run=False)
        item = next(i for i in p1["items"] if i["kind"] == "archive")
        m.apply_items(self.ctx, [item["id"]], "keep")
        p2 = m.scan(self.ctx, dry_run=False)
        self.assertFalse(any(i["kind"] == "archive" for i in p2["items"]))


class QuarantineTests(Base):
    def test_隔离与撤销(self):
        f = self.home / "Downloads/old.zip"
        touch(f, 5000, OLD)
        batch = m.quarantine_batch(self.ctx, [{"path": str(f)}])
        self.assertFalse(f.exists(), "文件应已移走")
        self.assertTrue((self.quarantine / batch["batch"] / "manifest.json").is_file())
        r = m.undo_batch(self.ctx, batch["batch"])
        self.assertTrue(r["ok"])
        self.assertTrue(f.exists(), "撤销后应恢复")

    def test_失败整批回滚(self):
        a = self.home / "Downloads/a.txt"
        b = self.home / "Downloads/b.txt"
        touch(a, 10)
        touch(b, 10)
        orig = m.shutil.move
        calls = {"n": 0}

        def flaky(src, dst):
            calls["n"] += 1
            if calls["n"] == 2:
                raise RuntimeError("模拟失败")
            return orig(src, dst)

        m.shutil.move = flaky
        try:
            r = m.quarantine_batch(self.ctx, [{"path": str(a)}, {"path": str(b)}])
        finally:
            m.shutil.move = orig
        self.assertTrue(r.get("rolled_back"), r)
        self.assertTrue(a.exists() and b.exists(), "整批应回滚")
        # 隔离区里不应留下文件
        left = list((self.quarantine).rglob("*")) if self.quarantine.exists() else []
        self.assertFalse(any(p.is_file() and p.name == "a.txt" for p in left))

    def test_崩溃恢复(self):
        bdir = self.quarantine / "manual-crashed"
        files = bdir / "files"
        files.mkdir(parents=True)
        orig = self.home / "Downloads/lost.zip"
        dst = files / str(orig).lstrip("/")
        touch(dst, 100)
        journal = {"batch": "manual-crashed", "when": "2026-01-01 00:00:00",
                   "kind": "manual", "label": "崩溃测试",
                   "planned": [{"src": str(orig), "dst": str(dst)}]}
        (bdir / "journal.json").write_text(json.dumps(journal), encoding="utf-8")
        n = m.recover_incomplete(self.ctx)
        self.assertEqual(n, 1)
        mf = bdir / "manifest.json"
        self.assertTrue(mf.is_file(), "应补出 manifest")
        data = json.loads(mf.read_text())
        self.assertEqual(data["kind"], "recovered")
        self.assertEqual(len(data["entries"]), 1)
        # 恢复出的批次也能撤销
        r = m.undo_batch(self.ctx, "manual-crashed")
        self.assertTrue(r["ok"])
        self.assertTrue(orig.exists(), "恢复出的批次撤销后应回到原位")


class LeftoverTests(Base):
    def test_置信度(self):
        app = self.home / "Applications/Fake.app"
        (app / "Contents").mkdir(parents=True)
        (app / "Contents/Info.plist").write_text(
            '<?xml version="1.0"?><plist version="1.0"><dict>'
            '<key>CFBundleIdentifier</key><string>local.test.fake</string>'
            '<key>CFBundleName</key><string>FakeApp</string>'
            '</dict></plist>', encoding="utf-8")
        (self.home / "Library/Application Support/FakeApp").mkdir(parents=True)
        (self.home / "Library/Caches/local.test.fake").mkdir(parents=True)
        (self.home / "Library/Preferences").mkdir(parents=True, exist_ok=True)
        (self.home / "Library/Preferences/local.test.fake.plist").write_text("x")
        res = m.find_app_leftovers(str(app), home=self.home)
        conf = {i["kind"]: i.get("confidence") for i in res["leftovers"]}
        self.assertEqual(conf.get("应用数据"), "name", "同名目录应是低置信度")
        self.assertEqual(conf.get("缓存"), "bundleid")
        self.assertEqual(conf.get("偏好设置"), "bundleid")


class UninstallTests(Base):
    def test_系统App需要二次确认(self):
        app = self.home / "Applications/SysFake.app"
        (app / "Contents").mkdir(parents=True)
        (app / "Contents/Info.plist").write_text(
            '<?xml version="1.0"?><plist version="1.0"><dict>'
            '<key>CFBundleIdentifier</key><string>com.apple.fake</string>'
            '<key>CFBundleName</key><string>SysFake</string>'
            '</dict></plist>', encoding="utf-8")
        with self.assertRaises(RuntimeError):
            m.uninstall_app(self.ctx, str(app), [], include_app=True, force=False)
        r = m.uninstall_app(self.ctx, str(app), [], include_app=True, force=True)
        self.assertTrue(r["ok"], r)
        self.assertFalse(app.exists())
        m.undo_batch(self.ctx, r["batch"])
        self.assertTrue(app.exists(), "撤销后系统 App 应恢复")

    def test_保护自己(self):
        app = self.home / "Applications/清理助手.app"
        (app / "Contents").mkdir(parents=True)
        (app / "Contents/Info.plist").write_text(
            '<?xml version="1.0"?><plist version="1.0"><dict>'
            '<key>CFBundleIdentifier</key><string>local.cleaner.app</string>'
            '</dict></plist>', encoding="utf-8")
        with self.assertRaises(RuntimeError):
            m.uninstall_app(self.ctx, str(app), [], include_app=True, force=True)


class ConfigTests(Base):
    def test_配置损坏自动恢复(self):
        bad = self.tmp / "bad.json"
        bad.write_text("{ broken json", encoding="utf-8")
        args = argparse.Namespace(config=str(bad), root=[str(self.home)],
                                  state_dir=str(self.state),
                                  quarantine_dir=str(self.quarantine))
        ctx = m.Ctx(args)
        self.assertTrue(ctx.config_broken, "应标记配置损坏")
        self.assertTrue(bad.with_suffix(".broken.json").exists(), "应备份坏配置")
        json.loads(bad.read_text(encoding="utf-8"))  # 已恢复成合法 JSON


class AppDescTests(Base):
    def test_已知App描述(self):
        d = m.app_description("com.apple.garageband10", "GarageBand")
        self.assertEqual(d["safety"], "safe")
        self.assertIn("音乐", d["what"])

    def test_未知系统App保守(self):
        d = m.app_description("com.apple.somethingnew", "Something")
        self.assertEqual(d["safety"], "caution")

    def test_未知第三方App(self):
        d = m.app_description("com.example.thing", "Thing")
        self.assertEqual(d["safety"], "safe")

    def test_图标路径安全(self):
        self.assertIsNone(m.app_icon_png(self.ctx, "/etc/passwd"))
        self.assertIsNone(m.app_icon_png(self.ctx, "/tmp"))


class PurgeTests(Base):
    def _make_batch(self, bid):
        bdir = self.quarantine / bid / "files"
        bdir.mkdir(parents=True)
        (bdir / "x.txt").write_text("data", encoding="utf-8")
        batches = self.ctx.batches()
        batches.append({"batch": bid, "when": "2026-01-01 00:00:00", "kind": "manual",
                        "count": 1, "bytes": 4, "label": "测试"})
        self.ctx.save_batches(batches)
        return bdir

    def test_单批提前删除(self):
        bdir = self._make_batch("zz-batch-1")
        r = m.purge_batch(self.ctx, "zz-batch-1")
        self.assertTrue(r["ok"], r)
        self.assertFalse(bdir.exists(), "批次目录应被删除")
        self.assertFalse(any(b["batch"] == "zz-batch-1" for b in self.ctx.batches()))

    def test_清空隔离区(self):
        self._make_batch("zz-batch-a")
        self._make_batch("zz-batch-b")
        r = m.empty_quarantine(self.ctx)
        self.assertTrue(r["ok"])
        self.assertEqual(r["removed"], 2)
        self.assertEqual(self.ctx.batches(), [])

    def test_不存在的批次报错(self):
        r = m.purge_batch(self.ctx, "no-such")
        self.assertFalse(r["ok"])


class StorageTests(Base):
    def test_存储统计(self):
        touch(self.home / "Documents/a.bin", 4096)
        data = m.storage_info(self.ctx, force=True)
        self.assertTrue(data["ok"])
        self.assertGreater(data["total"], 0)
        self.assertGreaterEqual(data["used"], 0)
        names = [c["name"] for c in data["categories"]]
        self.assertIn("文稿", names)
        # 分类之和不应超过已用（允许 1MB 误差）
        self.assertLessEqual(sum(c["bytes"] for c in data["categories"]),
                             data["used"] + 1024 * 1024)


if __name__ == "__main__":
    unittest.main(verbosity=2)
