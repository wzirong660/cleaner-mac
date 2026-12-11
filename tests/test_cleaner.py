# -*- coding: utf-8 -*-
"""清理助手 · 自动化测试（只读/临时目录，不碰真实数据）

运行：
    cd "$HOME/Library/Application Support/副产物清理助手"
    /usr/bin/python3 -m unittest discover -s tests -v
"""
import argparse
import importlib.util
import json
import threading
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
            "downloads_dir": str(self.home / "Downloads"),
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


class AiArtifactTests(Base):
    def _doc(self, name="报告-测试.md", content=b"# r\n"):
        d = self.home / "Documents" / "AI产物"
        d.mkdir(parents=True, exist_ok=True)
        f = d / name
        f.write_bytes(content)
        return f

    def test_扫描副产物(self):
        f = self._doc()
        (self.home / "Documents" / "AI产物" / "README.md").write_text("x")
        (self.home / "Desktop").mkdir(parents=True, exist_ok=True)
        (self.home / "Desktop" / "随手笔记.txt").write_text("x")   # 无关键词、不在 AI 目录 → 不列
        d = m.ai_artifacts(self.ctx)
        paths = [x["path"] for x in d["files"]]
        self.assertIn(str(f), paths)
        self.assertNotIn(str(self.home / "Documents" / "AI产物" / "README.md"), paths)
        self.assertNotIn(str(self.home / "Desktop" / "随手笔记.txt"), paths)

    def test_归档与撤销(self):
        f = self._doc("归档测试.md")
        r = m.ai_archive(self.ctx, [str(f)])
        self.assertTrue(r["ok"], r)
        self.assertFalse(f.exists())
        self.assertTrue(any(Path(p).name == "归档测试.md" for p in
                            (self.home / "Documents" / "AI产物").rglob("归档测试.md")))
        u = m.ai_undo(self.ctx, r["batch"])
        self.assertTrue(u["ok"])
        self.assertTrue(f.exists(), "撤销后应回到原位")

    def test_强制刷新能发现新文件(self):
        d = self.home / "Documents" / "AI产物"
        d.mkdir(parents=True, exist_ok=True)
        m.ai_artifacts(self.ctx)              # 先建立缓存
        (d / "新报告.md").write_text("x")      # 缓存期内新增
        self.assertEqual(m.ai_artifacts(self.ctx)["total"], 0, "缓存期内应看不到")
        self.assertEqual(m.ai_artifacts(self.ctx, force=True)["total"], 1, "force 应能看到")

    def test_跳过照片图库(self):
        lib = self.home / "Pictures" / "Photos Library.photoslibrary"
        lib.mkdir(parents=True)
        f = lib / "报告.md"
        f.write_text("x")
        ai_dir = self.home / "Documents" / "AI产物"
        ai_dir.mkdir(parents=True, exist_ok=True)
        self.assertFalse(m._ai_candidate(f, self.ctx, ai_dir))

    def test_不碰代码与依赖(self):
        d = self.home / "Documents" / "AI产物" / "node_modules"
        d.mkdir(parents=True)
        (d / "x.js").write_text("x")
        (self.home / "Documents" / "AI产物" / "a.py").write_text("x")
        res = m.ai_artifacts(self.ctx)
        names = [x["name"] for x in res["files"]]
        self.assertNotIn("x.js", names)
        self.assertNotIn("a.py", names)


class HarnessTests(Base):
    def _make_dsh(self):
        h = self.home / ".dsh"
        for sub in ("cache", "logs", "attachments", "dsh-runtimes", "storages"):
            (h / sub).mkdir(parents=True)
            (h / sub / "x.bin").write_bytes(b"x" * 2048)
        (h / ".credentials.yaml").write_text("key: x", encoding="utf-8")
        sess = h / "sessions" / "--Users-demo-Desktop-~9879~76EE--"
        sess.mkdir(parents=True)
        (sess / "s1.jsonl").write_bytes(b"x" * 4096)
        return h

    def test_检测到DSH并分类(self):
        self._make_dsh()
        d = m.harness_report(self.ctx, force=True)
        self.assertTrue(d["ok"])
        tools = {t["id"]: t for t in d["tools"]}
        self.assertTrue(tools["dsh"]["installed"], "应检测到 DSH")
        items = {i["key"]: i for i in tools["dsh"]["items"]}
        self.assertEqual(items["cache"]["safety"], "safe")
        self.assertEqual(items["runtimes"]["safety"], "rebuild")
        self.assertEqual(items["sessions"]["safety"], "keep")
        self.assertEqual(items["credentials"]["safety"], "keep")
        self.assertGreater(d["totals"]["safe"], 0)
        self.assertGreater(d["totals"]["rebuild"], 0)

    def test_会话按工作区解码(self):
        self._make_dsh()
        d = m.harness_report(self.ctx, force=True)
        dsh = next(t for t in d["tools"] if t["id"] == "dsh")
        self.assertTrue(dsh["sessions"], "应有会话列表")
        self.assertIn("项目", dsh["sessions"][0]["name"], dsh["sessions"][0]["name"])

    def test_没装工具时为空(self):
        d = m.harness_report(self.ctx, force=True)
        self.assertFalse(any(t["installed"] for t in d["tools"]))

    def test_凭据永不作为可清项(self):
        self._make_dsh()
        d = m.harness_report(self.ctx, force=True)
        dsh = next(t for t in d["tools"] if t["id"] == "dsh")
        self.assertNotIn("credentials", [i["key"] for i in dsh["items"] if i["safety"] != "keep"])


class SecurityTests(Base):
    def _file(self, name):
        f = self.home / name
        f.write_text("x")
        return f

    def test_is_under_不可被dotdot绕过(self):
        evil = str(self.home) + "/../SECRET/passwd.txt"
        self.assertFalse(m.is_under(evil, [self.home]), evil)
        self.assertTrue(m.is_under(self.home / "Desktop", [self.home]))
        # 大小写不敏感（APFS）
        self.assertTrue(m.is_under(Path(str(self.home).upper()), [str(self.home)]))

    def test_同秒两批不会互相覆盖(self):
        a, b = self._file("a.txt"), self._file("b.txt")
        r1 = m.quarantine_batch(self.ctx, [{"path": str(a)}])
        r2 = m.quarantine_batch(self.ctx, [{"path": str(b)}])
        self.assertNotEqual(r1["batch"], r2["batch"])
        mf1 = self.quarantine / r1["batch"] / "manifest.json"
        mf2 = self.quarantine / r2["batch"] / "manifest.json"
        self.assertTrue(mf1.is_file() and mf2.is_file())
        e1 = json.loads(mf1.read_text())["entries"]
        e2 = json.loads(mf2.read_text())["entries"]
        self.assertTrue(any("a.txt" in e["src"] for e in e1))
        self.assertTrue(any("b.txt" in e["src"] for e in e2))
        self.assertTrue(m.undo_batch(self.ctx, r1["batch"])["ok"])
        self.assertTrue(m.undo_batch(self.ctx, r2["batch"])["ok"])
        self.assertTrue(a.exists() and b.exists())

    def test_undo失败时保留批次(self):
        a, b = self._file("u1.txt"), self._file("u2.txt")
        r = m.quarantine_batch(self.ctx, [{"path": str(a)}, {"path": str(b)}])
        orig = m.shutil.move

        def flaky(src, dst):
            if "u2.txt" in str(src):
                raise PermissionError("mock")
            return orig(src, dst)

        m.shutil.move = flaky
        try:
            res = m.undo_batch(self.ctx, r["batch"])
        finally:
            m.shutil.move = orig
        self.assertFalse(res["ok"])
        self.assertTrue((self.quarantine / r["batch"] / "manifest.json").exists(), "失败时批次必须保留")
        self.assertIn(r["batch"], [x["batch"] for x in self.ctx.batches()])
        # 重试（模拟修好后）应能恢复
        res2 = m.undo_batch(self.ctx, r["batch"])
        self.assertTrue(res2["ok"], res2)

    def test_非法批次号被拒(self):
        for bad in ("../x", "a/b", "", "..", "x" * 200):
            r = m.undo_batch(self.ctx, bad)
            self.assertFalse(r["ok"], bad)

    def test_回滚失败的条目保留在manifest(self):
        files = [self._file(f"r{i}.txt") for i in range(3)]
        orig = m.shutil.move
        state = {"n": 0}

        def flaky(src, dst):
            state["n"] += 1
            # 前两次成功，第三次失败（触发整批回滚）；回滚时第一次也失败
            if state["n"] == 3 or state["n"] == 4:
                raise OSError("mock fail")
            return orig(src, dst)

        m.shutil.move = flaky
        try:
            r = m.quarantine_batch(self.ctx, [{"path": str(f)} for f in files])
        finally:
            m.shutil.move = orig
        self.assertFalse(r.get("count", 0) >= 3)
        if (self.quarantine / r["batch"] / "manifest.json").exists():
            manifest = json.loads((self.quarantine / r["batch"] / "manifest.json").read_text())
            self.assertTrue(any("src" in e for e in manifest["entries"]))
        else:
            # 全部回滚成功也可以接受，但不能有文件丢失
            for f in files:
                self.assertTrue(f.exists() or (self.quarantine / r["batch"]).exists())

    def test_整理黑名单(self):
        lib = self.home / "Library" / "Preferences"
        lib.mkdir(parents=True)
        self.assertFalse(m.organize_plan(self.ctx, str(lib), "ext").get("ok"))

    def test_HTTP层拒绝跨站与缺token(self):
        import http.client, threading
        from http.server import ThreadingHTTPServer
        m.Handler.ctx = self.ctx
        m.Handler.token = "testtoken"
        srv = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            def req(method, path, body=b"{}", headers=None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request(method, path, body=body, headers=headers or {})
                r = c.getresponse()
                data = r.read()
                c.close()
                return r.status, data

            st, _ = req("POST", "/api/apply",
                        headers={"Content-Type": "text/plain", "Origin": "https://evil.example.com"})
            self.assertEqual(st, 403)
            st, _ = req("POST", "/api/apply", headers={"Content-Type": "application/json"})
            self.assertEqual(st, 403)
            st, _ = req("POST", "/api/apply",
                        headers={"Content-Type": "application/json",
                                 "X-Cleaner-Token": "testtoken"})
            self.assertEqual(st, 200)
            # 恶意 Host：手动构造请求
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.putrequest("GET", "/api/state", skip_host=True)
            c.putheader("Host", "evil.example.com")
            c.endheaders()
            r = c.getresponse()
            self.assertEqual(r.status, 403)
            c.close()
        finally:
            srv.shutdown()
            srv.server_close()


class ReviewFixTests(Base):
    def _file(self, name):
        f = self.home / name
        f.write_text("x")
        return f

    def test_三个undo端点都拒绝非法批次号(self):
        (self.ctx.state_dir / "organize").mkdir(parents=True, exist_ok=True)
        (self.ctx.state_dir / "ai_archive").mkdir(parents=True, exist_ok=True)
        victim = self.ctx.state_dir / "victim.json"
        victim.write_text(json.dumps({"entries": []}))
        for fn in (m.undo_batch, m.organize_undo, m.ai_undo):
            r = fn(self.ctx, "../../victim")
            self.assertFalse(r.get("ok"), fn.__name__)
        self.assertTrue(victim.exists(), "植入的 manifest 不应被消费")

    def test_is_under_符号链接父目录不可绕过(self):
        secret = self.tmp / "SECRET"
        secret.mkdir()
        (secret / "机密.md").write_text("s")
        link = self.home / "link"
        try:
            link.symlink_to(secret)
        except OSError:
            self.skipTest("无法创建符号链接")
        self.assertFalse(m.is_under(link / "机密.md", [self.home]))

    def test_批次号连续冲突时不覆盖已有manifest(self):
        frozen = "manual-FROZEN"
        pre = self.quarantine / frozen / "files"
        pre.mkdir(parents=True)
        keep = pre.parent / "manifest.json"
        keep.write_text('{"entries":[{"src":"KEEP"}]}')
        orig = m._batch_id
        m._batch_id = lambda kind: frozen
        try:
            r = m.quarantine_batch(self.ctx, [{"path": str(self._file("c.txt"))}])
        finally:
            m._batch_id = orig
        self.assertTrue(r.get("error"), r)
        self.assertIn("KEEP", keep.read_text(), "已有 manifest 不能被覆盖")

    def test_外壳令牌与后端令牌一致(self):
        import http.server
        old_env = os.environ.get("CLEANER_TOKEN")
        old_serve = http.server.ThreadingHTTPServer.serve_forever
        old_token = getattr(m.Handler, "token", None)
        try:
            os.environ["CLEANER_TOKEN"] = "shelltoken"
            http.server.ThreadingHTTPServer.serve_forever = lambda self: None
            import contextlib, io
            with contextlib.redirect_stdout(io.StringIO()):
                m.serve_review(self.ctx, port=0, open_browser=False)
            self.assertEqual(m.Handler.token, "shelltoken")
        finally:
            if old_env is None:
                os.environ.pop("CLEANER_TOKEN", None)
            else:
                os.environ["CLEANER_TOKEN"] = old_env
            http.server.ThreadingHTTPServer.serve_forever = old_serve
            m.Handler.token = old_token


class FinalFixTests(Base):
    def test_崩溃恢复_两边都存在也记录(self):
        bdir = self.quarantine / "manual-both"
        files = bdir / "files"
        files.mkdir(parents=True)
        src = self.home / "Documents/x.txt"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text("new")
        dst = files / str(src).lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("old-copy")
        (bdir / "journal.json").write_text(json.dumps({
            "batch": "manual-both", "when": "2026-01-01 00:00:00",
            "kind": "manual", "planned": [{"src": str(src), "dst": str(dst)}]}))
        n = m.recover_incomplete(self.ctx)
        self.assertEqual(n, 1)
        manifest = json.loads((bdir / "manifest.json").read_text())
        self.assertTrue(manifest["entries"], "两边都存在时也必须记录，不能留孤儿")
        self.assertIn("note", manifest["entries"][0])

    def test_app_bundle_from(self):
        self.assertIsNone(m.app_bundle_from(Path("/tmp/some/cleaner.py")))
        fake = self.tmp / "Demo.app/Contents/Resources/cleaner.py"
        fake.parent.mkdir(parents=True)
        (fake.parents[1] / "Info.plist").write_text("x")
        got = m.app_bundle_from(fake)
        self.assertIsNotNone(got)
        self.assertEqual(got.name, "Demo.app")
        # N5：同名但缺 Contents/Info.plist 的目录不能被当成 App
        fake2 = self.tmp / "Fake.app/Contents/Resources/cleaner.py"
        fake2.parent.mkdir(parents=True)
        self.assertIsNone(m.app_bundle_from(fake2))

    def test_notify转义(self):
        calls = []
        orig = m.subprocess.run
        m.subprocess.run = lambda *a, **k: calls.append(a) or type("R", (), {"returncode": 0})()
        old = self.ctx.config.get("notify")
        self.ctx.config["notify"] = True
        try:
            m.notify(self.ctx, '标题"x', '正文\\n换行"引号')
        finally:
            m.subprocess.run = orig
            self.ctx.config["notify"] = old
        script = calls[0][0][-1] if calls else ""
        self.assertTrue(script.startswith("display notification "), script)
        self.assertIn('\\"', script, "引号必须转义")
        self.assertNotIn("\n", script, "换行必须被处理")


class UiStateTests(Base):
    def test_默认状态(self):
        d = m.ui_state(self.ctx)
        self.assertTrue(d["ok"])
        self.assertFalse(d["guide_seen"])
        self.assertEqual(d["org_last_dir"], "")

    def test_保存与持久化(self):
        m.ui_state_save(self.ctx, {"guide_seen": True, "org_last_dir": "/tmp/x"})
        d = m.ui_state(self.ctx)
        self.assertTrue(d["guide_seen"])
        self.assertEqual(d["org_last_dir"], "/tmp/x")
        # 新的 ctx（模拟重启）仍能读到
        ctx2 = self.make_ctx()
        d2 = m.ui_state(ctx2)
        self.assertTrue(d2["guide_seen"])

    def test_部分更新不覆盖其他字段(self):
        m.ui_state_save(self.ctx, {"guide_seen": True})
        m.ui_state_save(self.ctx, {"org_last_dir": "/tmp/y"})
        d = m.ui_state(self.ctx)
        self.assertTrue(d["guide_seen"])
        self.assertEqual(d["org_last_dir"], "/tmp/y")



class TransactionRefactorTests(Base):
    def test_统一索引结构(self):
        f1 = self.home / "Downloads/a.txt"
        f2 = self.home / "Downloads/b.txt"
        touch(f1, 10); touch(f2, 10)
        r = m.quarantine_batch(self.ctx, [{"path": str(f1)}, {"path": str(f2)}])
        self.assertTrue(r.get("batch"), r)
        raw = json.loads((self.state / "batches.json").read_text())
        self.assertIsInstance(raw, dict)
        self.assertEqual(raw["schema"], 2)
        row = next(x for x in raw["batches"] if x["id"] == r["batch"])
        self.assertEqual(row["kind"], "manual")
        self.assertTrue(Path(row["manifest"]).is_file())
        self.assertTrue((self.state / "schema.json").is_file())

    def test_整理批次进入统一索引且不能被purge(self):
        base = self.home / "Documents/整理目标"
        base.mkdir(parents=True)
        (base / "a.pdf").write_text("x")
        (base / "b.png").write_bytes(b"x")
        r = m.organize_apply(self.ctx, str(base), "ext")
        self.assertTrue(r.get("ok"), r)
        rows = {x["id"]: x for x in self.ctx.batches()}
        self.assertIn(r["batch"], rows)
        self.assertEqual(rows[r["batch"]]["kind"], "organize")
        self.assertFalse(m.purge_batch(self.ctx, r["batch"])["ok"], "整理批次不能按隔离区清理")
        u = m.organize_undo(self.ctx, r["batch"])
        self.assertTrue(u["ok"], u)
        self.assertTrue((base / "a.pdf").exists())
        self.assertTrue((base / "b.png").exists())

    def test_旧数据迁移后仍可撤销(self):
        f = self.home / "Downloads/legacy.txt"
        touch(f, 10)
        bid = "manual-legacy-20260101-000000"
        bdir = self.quarantine / bid / "files"
        bdir.mkdir(parents=True)
        dst = bdir / str(f).lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(f), str(dst))
        manifest = {"batch": bid, "when": "2026-01-01 00:00:00", "kind": "manual",
                    "entries": [{"src": str(f), "dst": str(dst), "size": 10, "is_dir": False}],
                    "bytes": 10}
        (self.quarantine / bid / "manifest.json").write_text(json.dumps(manifest))
        (self.state / "batches.json").write_text(json.dumps(
            [{"batch": bid, "when": manifest["when"], "kind": "manual",
              "count": 1, "bytes": 10, "label": "旧批次"}]))

        obid = "organize-legacy-20260101-000000"
        of = self.home / "Documents/legacyorg/a.txt"
        of.parent.mkdir(parents=True)
        of.write_text("x")
        odst = self.home / "Documents/legacyorg/docs/a.txt"
        odst.parent.mkdir()
        shutil.move(of, odst)
        (self.state / "organize").mkdir(parents=True, exist_ok=True)
        (self.state / "organize" / f"{obid}.json").write_text(json.dumps(
            {"batch": obid, "when": "2026-01-01 00:00:00", "kind": "organize",
             "entries": [{"src": str(of), "dst": str(odst), "size": 1}]}))
        (self.state / "organize_batches.json").write_text(json.dumps(
            [{"batch": obid, "when": "2026-01-01 00:00:00", "kind": "organize",
              "count": 1, "bytes": 1}]))

        ctx2 = self.make_ctx()
        rows = {x["id"]: x for x in ctx2.batches()}
        self.assertIn(bid, rows)
        self.assertIn(obid, rows)
        self.assertTrue((self.state / "legacy" / "organize_batches.json.migrated").is_file())
        u = m.undo_batch(ctx2, bid)
        self.assertTrue(u["ok"], u)
        self.assertTrue(f.exists(), "旧隔离批次撤销后应恢复")
        u2 = m.organize_undo(ctx2, obid)
        self.assertTrue(u2["ok"], u2)
        self.assertTrue(of.exists(), "旧整理批次撤销后应恢复")

    def test_并发隔离撤销索引守恒(self):
        files = []
        for i in range(12):
            f = self.home / "Downloads" / f"c{i}.txt"
            touch(f, 10)
            files.append(f)
        errors = []

        def worker(idx):
            for _ in range(3):
                group = files[idx * 3:(idx + 1) * 3]
                r = m.quarantine_batch(self.ctx, [{"path": str(x)} for x in group])
                if not r.get("batch") or r.get("error"):
                    errors.append(r)
                    continue
                u = m.undo_batch(self.ctx, r["batch"])
                if not u.get("ok"):
                    errors.append(u)

        ts = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertFalse(errors, errors[:2])
        self.assertEqual(self.ctx.batches(), [])
        self.assertTrue(all(x.exists() for x in files), "并发操作后文件必须全部回位")



class ReviewN1N5Tests(Base):
    def test_页面api一定带令牌(self):
        import re
        src = re.search(r"async function api\(path, body\)\{(.*?)\n\}", m.PAGE, re.S)
        self.assertIsNotNone(src, "找不到 api()")
        body = src.group(1)
        self.assertRegex(body, r'"X-Cleaner-Token"\s*:\s*window\.__TOKEN')
        self.assertIn("fetch(", body)
        self.assertIn("卸载失败", m.PAGE, "卸载按钮必须检查 r.ok")

    def test_页面令牌端到端(self):
        import http.client, threading
        from http.server import ThreadingHTTPServer
        m.Handler.ctx = self.ctx
        m.Handler.token = "tok-e2e"
        srv = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/")
            r = c.getresponse(); html = r.read().decode("utf-8"); c.close()
            self.assertIn('window.__TOKEN = "tok-e2e"', html)
            self.assertIn("X-Cleaner-Token", html)
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("POST", "/api/apply", body=b"{}",
                      headers={"Content-Type": "application/json",
                               "X-Cleaner-Token": "tok-e2e"})
            r = c.getresponse(); body = r.read().decode("utf-8"); c.close()
            self.assertEqual(r.status, 200, body)
        finally:
            srv.shutdown(); srv.server_close()

    def test_自卸载失败不退出(self):
        calls = {}
        h = object.__new__(m.Handler)
        h.ctx = self.ctx
        h._json = lambda obj, status=200: calls.update({"status": status, "obj": obj})
        ok = m.Handler._self_uninstall(h)          # 测试进程不在 .app 里 → CLI 模式
        self.assertFalse(ok)
        self.assertFalse(calls.get("obj", {}).get("ok", True))
        self.assertFalse((self.state / "SELF_UNINSTALLED").exists())

    def test_管理员撤销同名冲突保护(self):
        src = self.home / "Documents" / "Some.app"
        src.mkdir(parents=True)
        bdir = self.quarantine / "manual-admin01" / "files"
        bdir.mkdir(parents=True)
        dst = bdir / str(src).lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        src.mkdir(parents=True)                     # 原位置被重新创建（冲突）
        (self.quarantine / "manual-admin01" / "manifest.json").write_text(json.dumps({
            "batch": "manual-admin01", "when": "2026-01-01 00:00:00", "kind": "manual",
            "entries": [{"src": str(src), "dst": str(dst), "size": 0, "is_dir": True,
                         "uid": 0, "gid": 0, "admin": True}], "bytes": 0}))
        rows = self.ctx.batches()
        rows.append({"batch": "manual-admin01", "kind": "manual", "when": "2026-01-01 00:00:00",
                     "count": 1, "bytes": 0})
        self.ctx.save_batches(rows)
        captured = []
        orig = m._run_admin
        m._run_admin = lambda cmd: (captured.append(cmd), (False, "mock"))[1]
        try:
            r = m.undo_batch(self.ctx, "manual-admin01")
        finally:
            m._run_admin = orig
        self.assertFalse(r["ok"])
        self.assertTrue(captured, "应尝试管理员撤销")
        self.assertIn(".restored-", captured[0], "同名冲突时必须换名，不能覆盖/塞进目录")

    def test_并发整理索引守恒(self):
        dirs = []
        for i in range(8):
            d = self.home / f"Documents/dir{i}"
            d.mkdir(parents=True)
            (d / "a.txt").write_text("x")
            dirs.append(d)
        errors = []
        def worker(d):
            r = m.organize_apply(self.ctx, str(d), "ext")
            if not r.get("ok"):
                errors.append(r)
        ts = [threading.Thread(target=worker, args=(d,)) for d in dirs]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertFalse(errors, errors[:2])
        self.assertEqual(len(m.organize_batches(self.ctx)), 8, "并发写索引不能丢条目")
        for row in list(m.organize_batches(self.ctx)):
            self.assertTrue(m.organize_undo(self.ctx, row["batch"])["ok"])

    def test_符号链接叶子不会被清理(self):
        outside = self.tmp / "outside-secret.md"
        outside.write_text("secret")
        link = self.home / "Downloads" / "link.md"
        link.parent.mkdir(parents=True)
        link.symlink_to(outside)
        r = m.quarantine_batch(self.ctx, [{"path": str(link)}])
        self.assertEqual(r.get("count", 0), 0)
        self.assertTrue(outside.exists(), "符号链接目标不能被搬走")

    def test_恶意bundleid不越界(self):
        app = self.home / "Applications" / "Evil.app"
        (app / "Contents").mkdir(parents=True)
        (app / "Contents/Info.plist").write_text(
            '<?xml version="1.0"?><plist version="1.0"><dict>'
            '<key>CFBundleIdentifier</key><string>../../etc</string>'
            '<key>CFBundleName</key><string>Evil</string></dict></plist>')
        d = m.find_app_leftovers(str(app), home=str(self.home))
        for it in d.get("items", []):
            p = it["path"]
            self.assertFalse(p.startswith("/etc"), p)
            self.assertTrue(p.startswith(str(self.home)) or p.startswith("/Library"), p)

    def test_launchd安装失败会抛错(self):
        orig_run, orig_plist = m.subprocess.run, m.plist_path
        m.plist_path = lambda: self.tmp / "test.plist"
        class R:
            returncode = 1
            stderr = "boom"
            stdout = ""
        m.subprocess.run = lambda *a, **k: R()
        try:
            with self.assertRaises(RuntimeError):
                m.install_launchd(self.ctx, 3, 30)
        finally:
            m.subprocess.run, m.plist_path = orig_run, orig_plist



class ReviewV282Tests(Base):
    def _expire(self, bdirs):
        old = time.time() - 40 * 86400
        for d in bdirs:
            os.utime(d, (old, old))

    def test_purge与提交并发时索引守恒(self):
        expired = []
        for i in range(6):
            f = self.home / "Downloads" / f"exp{i}.txt"
            touch(f, 10)
            r = m.quarantine_batch(self.ctx, [{"path": str(f)}])
            expired.append(r["batch"])
        self._expire([self.quarantine / b for b in expired])
        errors = []
        def purge_worker():
            try:
                m.purge(self.ctx)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
        def commit_worker():
            for i in range(6):
                f = self.home / "Downloads" / f"new{i}.txt"
                touch(f, 10)
                r = m.quarantine_batch(self.ctx, [{"path": str(f)}])
                if not r.get("batch"):
                    errors.append(r)
        t1 = threading.Thread(target=purge_worker)
        t2 = threading.Thread(target=commit_worker)
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertFalse(errors, errors[:2])
        indexed = {r["id"] for r in self.ctx.batches()}
        dirs = {d.name for d in self.quarantine.iterdir() if d.is_dir()}
        self.assertEqual(dirs, indexed, "隔离区目录与索引必须一一对应（不允许孤儿）")
        for r in list(self.ctx.batches()):
            self.assertTrue(m.undo_batch(self.ctx, r["id"])["ok"], r["id"])

    def test_迁移中途失败不丢旧索引(self):
        bid = "organize-crash-20260101-000000"
        (self.state / "organize").mkdir(parents=True, exist_ok=True)
        (self.state / "organize" / f"{bid}.json").write_text(json.dumps(
            {"batch": bid, "when": "2026-01-01 00:00:00", "kind": "organize",
             "entries": [], "bytes": 0}))
        (self.state / "organize_batches.json").write_text(json.dumps(
            [{"batch": bid, "when": "2026-01-01 00:00:00", "kind": "organize",
              "count": 0, "bytes": 0}]))
        orig = m._tx_save_rows
        def boom(ctx, rows):
            raise OSError("disk full")
        m._tx_save_rows = boom
        try:
            m._tx_migrate(self.ctx)
        finally:
            m._tx_save_rows = orig
        self.assertTrue((self.state / "organize_batches.json").exists(), "失败时旧索引必须原地保留")
        m._tx_migrate(self.ctx)          # 重试
        self.assertIn(bid, [r["id"] for r in self.ctx.batches()])

    def test_purge不碰隔离区外的目录(self):
        victim = self.home / "重要资料"
        victim.mkdir()
        (victim / "合同.pdf").write_text("x")
        old = time.time() - 40 * 86400
        os.utime(victim, (old, old))
        rows = self.ctx.batches()
        rows.append({"id": "manual-evil01", "kind": "manual", "when": "2026-01-01 00:00:00",
                     "count": 1, "bytes": 1, "cleanup_root": str(victim)})
        self.ctx.save_batches(rows)
        m.purge(self.ctx)
        self.assertTrue((victim / "合同.pdf").exists(), "隔离区外的目录不能被 30 天清理")
        self.assertNotIn("manual-evil01", [r["id"] for r in self.ctx.batches()])

    def test_整理拒绝空目录与范围外路径(self):
        self.assertFalse(m.organize_apply(self.ctx, "", "smart").get("ok"))
        self.assertFalse(m.organize_plan(self.ctx, "/tmp", "ext").get("ok"))
        self.assertFalse(m.organize_plan(self.ctx, "/Users/Shared", "ext").get("ok"))
        d = self.home / "合法目录"
        d.mkdir()
        (d / "a.txt").write_text("x")
        self.assertTrue(m.organize_plan(self.ctx, str(d), "ext").get("ok"))

    def test_预览不会创建目录(self):
        d = self.home / "预览目录"
        d.mkdir()
        (d / "a.png").write_text("x")
        (d / "b.pdf").write_text("x")
        plan = m.organize_plan(self.ctx, str(d), "ext")
        self.assertTrue(plan["ok"])
        self.assertEqual(sorted(x.name for x in d.iterdir()), ["a.png", "b.pdf"])

    def test_点号批次号被拒(self):
        for bad in (".", "..", "...", "1abc", "-x", "_x", "a" * 200, "../../victim"):
            r = m.tx_undo(self.ctx, bad)
            self.assertFalse(r.get("ok"), bad)
            self.assertIn("非法批次号", r.get("error", ""), bad)

    def test_manifest条目越界不撤销(self):
        outside = self.home / "外部目标.txt"
        outside.write_text("keep")
        home_file = self.home / "Downloads" / "victim.txt"
        touch(home_file, 10)
        bid = "manual-planted1"
        mf = self.quarantine / bid / "manifest.json"
        mf.parent.mkdir(parents=True)
        mf.write_text(json.dumps({"batch": bid, "kind": "manual",
                                  "entries": [{"src": str(home_file), "dst": str(outside),
                                               "size": 4, "is_dir": False}]}))
        rows = self.ctx.batches()
        rows.append({"id": bid, "kind": "manual", "when": "2026-01-01 00:00:00",
                     "count": 1, "bytes": 4})
        self.ctx.save_batches(rows)
        r = m.tx_undo(self.ctx, bid)
        self.assertFalse(r.get("ok"), r)
        self.assertTrue(outside.exists(), "隔离区外的文件不能被撤销逻辑搬走")

    def test_自卸载失败不启动退出线程(self):
        h = object.__new__(m.Handler)
        h.ctx = self.ctx
        h._json = lambda obj, status=200: None
        h._self_uninstall = lambda: False
        started = []
        orig_thread = m.threading.Thread
        class FakeThread:
            def __init__(self, *a, **k):
                started.append(True)
            def start(self):
                started.append(True)
        m.threading.Thread = FakeThread
        try:
            ok = m.Handler._start_exit_if_uninstalled(h)
        finally:
            m.threading.Thread = orig_thread
        self.assertFalse(ok)
        self.assertFalse(started, "卸载失败时不能启动退出线程")



class ReviewV283Tests(Base):
    def test_整理_家目录外的root可撤销(self):
        ext = self.tmp / "外接盘"
        ext.mkdir()
        (ext / "a.pdf").write_text("x")
        (ext / "b.png").write_text("x")
        self.ctx.roots = [self.home, ext]
        r = m.organize_apply(self.ctx, str(ext), "ext")
        self.assertTrue(r.get("ok"), r)
        u = m.organize_undo(self.ctx, r["batch"])
        self.assertTrue(u.get("ok"), u)
        self.assertEqual(u.get("restored"), 2)
        self.assertTrue((ext / "a.pdf").exists())

    def test_AI归档目录在家目录外可撤销(self):
        ext = self.tmp / "外接盘"
        ext.mkdir()
        self.ctx.roots = [self.home, ext]
        self.ctx.config["ai_artifact_dir"] = str(ext / "AI产物")
        src = self.home / "Desktop" / "笔记.md"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text("x")
        r = m.ai_archive(self.ctx, [str(src)])
        self.assertTrue(r.get("ok"), r)
        u = m.ai_undo(self.ctx, r["batch"])
        self.assertTrue(u.get("ok"), u)
        self.assertTrue(src.exists(), "家目录外的归档目录也要能撤销")

    def test_整理空目录给出明确错误(self):
        r = m.organize_plan(self.ctx, "")
        self.assertFalse(r.get("ok"))
        self.assertIn("请先选择一个具体文件夹", r.get("error", ""))

    def test_整理批次可以删除记录(self):
        d = self.home / "丢弃测试"
        d.mkdir()
        (d / "a.txt").write_text("x")
        r = m.organize_apply(self.ctx, str(d), "ext")
        self.assertTrue(r.get("ok"))
        rd = m.tx_discard(self.ctx, r["batch"])
        self.assertTrue(rd.get("ok"), rd)
        self.assertNotIn(r["batch"], [x["id"] for x in self.ctx.batches()])
        self.assertTrue((d / "文档" / "a.txt").exists(), "丢弃记录不能动文件")

    def test_越界撤销给出不可重试文案(self):
        outside = self.home / "外部.txt"
        outside.write_text("x")
        home_file = self.home / "Downloads" / "victim.txt"
        touch(home_file, 10)
        bid = "manual-planted2"
        mf = self.quarantine / bid / "manifest.json"
        mf.parent.mkdir(parents=True)
        mf.write_text(json.dumps({"batch": bid, "kind": "manual",
                                  "entries": [{"src": str(home_file), "dst": str(outside),
                                               "size": 1, "is_dir": False}]}))
        rows = self.ctx.batches()
        rows.append({"id": bid, "kind": "manual", "when": "2026-01-01 00:00:00",
                     "count": 1, "bytes": 1})
        self.ctx.save_batches(rows)
        r = m.tx_undo(self.ctx, bid)
        self.assertFalse(r.get("ok"))
        self.assertGreaterEqual(r.get("refused", 0), 1)
        self.assertIn("无法撤销", r.get("error", ""), r)
        self.assertTrue(outside.exists())

    def test_自卸载路由失败不启动退出线程(self):
        import http.client, threading, time
        from http.server import ThreadingHTTPServer
        m.Handler.ctx = self.ctx
        m.Handler.token = "route-tok"
        orig_uninstall = m.Handler._self_uninstall
        orig_exit = m.Handler._exit_after_uninstall
        started = []
        def fake_uninstall(self):
            self._json({"ok": False, "error": "mock 卸载失败"})
            return False
        m.Handler._self_uninstall = fake_uninstall
        m.Handler._exit_after_uninstall = lambda self: started.append(True)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            c.request("POST", "/api/self-uninstall", body=b"{}",
                      headers={"Content-Type": "application/json",
                               "X-Cleaner-Token": "route-tok"})
            r = c.getresponse(); body = r.read().decode("utf-8"); c.close()
            self.assertEqual(r.status, 200, body)
            self.assertIn('"ok":false', body.replace(" ", ""))
            time.sleep(0.9)
            self.assertFalse(started, "路由层卸载失败也不能启动退出线程")
        finally:
            m.Handler._self_uninstall = orig_uninstall
            m.Handler._exit_after_uninstall = orig_exit
            srv.shutdown(); srv.server_close()


class LowPriorityTests(Base):
    def test_扫描期间保留项不被复活(self):
        f = self.home / "Downloads" / "keepme.txt"
        touch(f, 10)
        items = [{"id": "i1", "path": str(f), "size": 10, "mtime": f.stat().st_mtime},
                 {"id": "i2", "path": str(self.home / "其他.txt"), "size": 1, "mtime": 0}]
        self.ctx.save_ignores([{"path": str(f), "size": 10,
                                "mtime": f.stat().st_mtime, "when": "x"}])
        out = m._filter_pending_ignores(self.ctx, items)
        self.assertEqual([x["id"] for x in out], ["i2"])

    def test_目录大小截断会留标记(self):
        d = self.home / "manyfiles"
        d.mkdir()
        for i in range(5):
            (d / f"f{i}.txt").write_text("x")
        m._DIR_SIZE_TRUNCATED.clear()
        m._dir_size(d, cap_files=1)
        self.assertIn(str(d), m._DIR_SIZE_TRUNCATED)

    def test_vm_stat解析多格式(self):
        out1 = ('Mach Virtual Memory Statistics: (page size of 16384 bytes)\n'
                '"Pages free": 100.\n"Pages wired down": 10.\n'
                '"File-backed pages": 20.\n')
        page, st = m._parse_vm_stat(out1)
        self.assertEqual(page, 16384)
        self.assertEqual(st["Pages free"], 100)
        self.assertEqual(st["Pages wired down"], 10)
        self.assertEqual(st["File-backed pages"], 20)
        # 没有 page size 行时回退 4096
        page2, st2 = m._parse_vm_stat('"Pages free": 7.\n')
        self.assertEqual(page2, 4096)
        self.assertEqual(st2["Pages free"], 7)

    def test_跨卷移动风格下隔离与撤销(self):
        import shutil as _sh
        (self.home / "Downloads").mkdir(parents=True, exist_ok=True)
        files = []
        for i in range(20):
            f = self.home / "Downloads" / f"x{i}.bin"
            f.write_bytes(b"x" * 100)
            files.append(f)
        orig = m.shutil.move
        qroot = str(self.quarantine)
        def cross(src, dst):
            if str(dst).startswith(qroot):
                _sh.copy2(src, dst)
                os.unlink(src)
                return dst
            return orig(src, dst)
        m.shutil.move = cross
        try:
            r = m.quarantine_batch(self.ctx, [{"path": str(f)} for f in files])
        finally:
            m.shutil.move = orig
        self.assertTrue(r.get("batch"), r)
        self.assertFalse(any(f.exists() for f in files))
        u = m.undo_batch(self.ctx, r["batch"])
        self.assertTrue(u.get("ok"), u)
        self.assertTrue(all(f.exists() for f in files), "跨卷风格移动后撤销必须全部还原")



class MemoryRecorderTests(Base):
    def test_进程分组(self):
        ps = ("1024 /Applications/DSH NEXT.app/Contents/MacOS/DSH NEXT\n"
              "2048 /Applications/DSH NEXT.app/Contents/Frameworks/Helper\n"
              "512 /Applications/Qoder CN.app/Contents/MacOS/Qoder CN\n"
              "256 /usr/libexec/some-daemon\n")
        groups = dict(m._mem_process_groups(ps))
        self.assertEqual(groups["DSH NEXT"], 3072 * 1024)
        self.assertEqual(groups["Qoder CN"], 512 * 1024)
        self.assertEqual(groups["some-daemon"], 256 * 1024)

    def test_记录器启停与峰值(self):
        try:
            r = m.mem_recorder_start(self.ctx, 60)
            self.assertTrue(r["running"])
            st = r
            for _ in range(20):
                time.sleep(0.1)
                st = m.mem_recorder_status(self.ctx)
                if st["samples"] >= 1:
                    break
            self.assertGreaterEqual(st["samples"], 1, st)
            self.assertGreater(st["peaks"]["used"], 0, st["peaks"])
            self.assertTrue((self.state / "memory_samples.jsonl").exists())
            self.assertTrue(st["peaks"]["groups"], "应记录进程组峰值")
        finally:
            m.mem_recorder_stop(self.ctx)
        st = m.mem_recorder_status(self.ctx)
        self.assertFalse(st["running"])
        self.assertGreaterEqual(st["samples"], 1)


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


class PermissionTests(Base):
    def test_权限检测_可读(self):
        p = self.home / "Library" / "Application Support" / "com.apple.TCC"
        p.mkdir(parents=True)
        (p / "TCC.db").write_bytes(b"x")
        r = m.permission_status(self.ctx)
        self.assertTrue(r["fda"], r)

    def test_权限检测_不可读(self):
        p = self.home / "Library" / "Application Support" / "com.apple.TCC"
        p.mkdir(parents=True)
        f = p / "TCC.db"
        f.write_bytes(b"x")
        os.chmod(f, 0)
        try:
            r = m.permission_status(self.ctx)
            self.assertFalse(r["fda"], r)
        finally:
            os.chmod(f, 0o644)

    def test_不需要相册权限(self):
        self.assertFalse(m.permission_status(self.ctx)["photos_needed"])


class OrganizeTests(Base):
    def _folder(self):
        d = self.home / "下载"
        d.mkdir()
        for name in ("a.png", "b.jpg", "c.md", "d.zip", "e.unknownext"):
            (d / name).write_bytes(b"x")
        (d / ".DS_Store").write_text("x")
        (d / "sub").mkdir()
        return d

    def test_预览按类型(self):
        d = self._folder()
        plan = m.organize_plan(self.ctx, str(d), "ext")
        self.assertTrue(plan["ok"], plan)
        self.assertEqual(plan["count"], 5)
        folders = {g["folder"] for g in plan["groups"]}
        self.assertIn("图片", folders)
        self.assertIn("文档", folders)
        self.assertIn("其他", folders)      # e.unknownext
        self.assertNotIn(".DS_Store", [x for mv in plan["moves"] for x in [Path(mv["src"]).name]])

    def test_执行与撤销(self):
        d = self._folder()
        r = m.organize_apply(self.ctx, str(d), "ext")
        self.assertTrue(r["ok"], r)
        self.assertTrue((d / "图片" / "a.png").exists())
        self.assertTrue((d / "文档" / "c.md").exists())
        self.assertFalse((d / "a.png").exists())
        u = m.organize_undo(self.ctx, r["batch"])
        self.assertTrue(u["ok"])
        self.assertTrue((d / "a.png").exists(), "撤销后应回到原位")
        self.assertFalse((d / "图片").exists(), "撤销后应清掉空文件夹")

    def test_按日期(self):
        d = self.home / "日期测试"; d.mkdir()
        f = d / "old.pdf"; f.write_text("x")
        os.utime(f, (time.time() - 90 * 86400,) * 2)
        plan = m.organize_plan(self.ctx, str(d), "date")
        self.assertTrue(plan["count"] == 1)
        self.assertRegex(plan["moves"][0]["folder"], r"^\d{4}-\d{2}$")

    def test_不允许整理家目录(self):
        self.assertFalse(m.organize_plan(self.ctx, str(self.home), "ext").get("ok"))


class SmartOrganizeTests(Base):
    def test_智能分类(self):
        cases = {
            "Screen Shot 2026-01-01.png": "截图",
            "迁移清单.pdf": "AI文档",
            "普通文档.pdf": "文档",
            "安装包.dmg": "安装包",
            "资料.zip": "压缩包",
            "代码.py": "代码",
            "怪文件.xyz": "其他",
        }
        for name, want in cases.items():
            self.assertEqual(m._smart_category(name), want, name)

    def test_一键整理smart(self):
        d = self.home / "一键整理"; d.mkdir()
        (d / "Screen Shot 1.png").write_text("x")
        (d / "迁移清单.pdf").write_text("x")
        (d / "安装包.dmg").write_text("x")
        r = m.organize_apply(self.ctx, str(d), "smart")
        self.assertTrue(r["ok"], r)
        self.assertTrue((d / "截图" / "Screen Shot 1.png").exists())
        self.assertTrue((d / "AI文档" / "迁移清单.pdf").exists())
        self.assertTrue((d / "安装包" / "安装包.dmg").exists())


class MemsweepTests(Base):
    def test_未安装时状态(self):
        d = m.memsweep_status(self.ctx)
        self.assertTrue(d["ok"])
        self.assertFalse(d["installed"])


class MemoryTests(Base):
    def test_内存信息与活动监视器口径(self):
        d = m.memory_info(self.ctx)
        self.assertTrue(d["ok"])
        self.assertGreater(d["total"], 0)
        self.assertGreaterEqual(d["used"], 0)
        self.assertIn(d["pressure"], ("normal", "warn", "critical", "unknown"))
        self.assertIsInstance(d["top"], list)
        # 已用 = App + 联动 + 压缩（不含缓存文件）
        self.assertEqual(d["used"], d["app"] + d["wired"] + d["compressed"])
        self.assertLessEqual(d["used"], d["total"])
        self.assertGreaterEqual(d["cached"], 0)
        self.assertGreaterEqual(d["free"], 0)


class SafetyInvariantTests(Base):
    def test_项目文件不会被标记为可删(self):
        proj = self.home / "Documents" / "myproject"
        (proj / "src").mkdir(parents=True)
        (proj / "node_modules" / "x").mkdir(parents=True)
        (proj / ".venv").mkdir()
        (proj / "src" / "main.py").write_text("print('hi')\n")
        (proj / "package.json").write_text("{}")
        (proj / "src" / "__pycache__").mkdir()
        (proj / "src/__pycache__/main.cpython-39.pyc").write_bytes(b"x")
        old_ts = time.time() - 2 * 86400
        os.utime(proj / "src/__pycache__/main.cpython-39.pyc", (old_ts, old_ts))
        os.utime(proj / "src" / "__pycache__", (old_ts, old_ts))
        (proj / ".DS_Store").write_text("x")

        pending = m.scan(self.ctx, dry_run=False)
        safe = [i for i in pending["items"] if i["kind"] == "safe"]
        safe_paths = {i["path"] for i in safe}
        self.assertIn(str(proj / ".DS_Store"), safe_paths)
        self.assertIn(str(proj / "src/__pycache__"), safe_paths)
        for bad in ("src/main.py", "package.json", "node_modules", ".venv"):
            self.assertFalse(any(str(proj / bad) in p for p in safe_paths),
                             f"项目文件不应出现在可删列表：{bad}")

    def test_清理可选安全项后项目完好(self):
        proj = self.home / "Documents" / "demo"
        proj.mkdir(parents=True)
        code = proj / "app.py"
        code.write_text("print('ok')\n")
        junk = proj / ".DS_Store"
        junk.write_text("x")
        before = code.read_bytes()
        pending = m.scan(self.ctx, dry_run=False)
        items = [i for i in pending["items"] if i["kind"] == "safe"]
        m.apply_items(self.ctx, [i["id"] for i in items], "quarantine")
        self.assertTrue(code.exists())
        self.assertEqual(code.read_bytes(), before, "项目代码必须原样")
        self.assertFalse(junk.exists())

    def test_工具安全清理只清safe项(self):
        dsh = self.home / ".dsh"
        for sub in ("cache", "logs", "sessions"):
            (dsh / sub).mkdir(parents=True)
            (dsh / sub / "x.bin").write_bytes(b"x")
        r = m.harness_clean(self.ctx, "dsh", ["cache", "logs", "sessions", "dsh-runtimes"])
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["count"], 2, "只应清 cache/logs，sessions/runtimes 被拒绝")
        self.assertFalse((dsh / "cache").exists())
        self.assertTrue((dsh / "sessions").exists(), "会话必须保留")


class StorageTests(Base):
    def test_存储跳过照片图库(self):
        lib = self.home / "Pictures" / "Photos Library.photoslibrary"
        lib.mkdir(parents=True)
        (lib / "big.bin").write_bytes(b"x" * 4096)
        (self.home / "Pictures" / "normal.png").write_bytes(b"x" * 1024)
        d = m.storage_info(self.ctx, force=True)
        self.assertTrue(d["photos_skipped"], d)
        pic = next(c for c in d["categories"] if c["name"] == "图片")
        self.assertEqual(pic["bytes"], 1024, "只应统计图库外的文件")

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


class RegressionV292Tests(Base):
    def test_扫描id稳定且旧扫描id被拒绝(self):
        f = self.home / "Downloads/old.zip"
        touch(f, 5000, OLD)
        p1 = m.scan(self.ctx, dry_run=False)
        item = next(i for i in p1["items"] if i["kind"] == "archive")
        old_sid = p1["scan_id"]
        # 重扫：同一路径 id 不变
        p2 = m.scan(self.ctx, dry_run=False)
        same = next(i for i in p2["items"] if i["path"] == str(f))
        self.assertEqual(item["id"], same["id"])
        self.assertNotEqual(old_sid, p2["scan_id"])
        r = m.apply_items(self.ctx, [same["id"]], "quarantine", old_sid)
        self.assertFalse(r.get("ok"))
        self.assertTrue(r.get("stale"))
        self.assertTrue(f.exists(), "过期选择不能移动文件")

    def test_apply的count是实际移动数量(self):
        a = self.home / "Downloads/a.zip"
        b = self.home / "Downloads/b.zip"
        touch(a, 5000, OLD)
        touch(b, 6000, OLD)
        p = m.scan(self.ctx, dry_run=False)
        ids = [i["id"] for i in p["items"] if i["kind"] == "archive"]
        self.assertEqual(len(ids), 2, [i for i in p["items"] if i["kind"]=="archive"])
        a.unlink()
        r = m.apply_items(self.ctx, ids, "quarantine")
        self.assertTrue(r.get("ok"), r)
        self.assertEqual(r["count"], 1, r)

    def test_重复文件跳过never_suffix(self):
        a = self.home / "Downloads/a.pem"
        b = self.home / "Documents/b.pem"
        touch(a, 4096, OLD)
        b.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(a, b)
        p = m.scan(self.ctx, dry_run=False)
        self.assertFalse(any(i["kind"] == "duplicate" and
                             i["path"].endswith(".pem") for i in p["items"]))

    def test_AI_loose目录回归(self):
        touch(self.home / "Desktop/体检报告.md", 100, OLD)
        d = m.ai_artifacts(self.ctx, force=True)
        self.assertTrue(any(f["path"].endswith("Desktop/体检报告.md") for f in d["files"]), d)

    def test_隔离区列表只含隔离批次(self):
        folder = self.home / "整理测试"
        touch(folder / "a.txt", 10, OLD)
        org = m.organize_apply(self.ctx, str(folder), "ext")
        self.assertTrue(org.get("ok"), org)
        f = self.home / "Downloads/x.zip"
        touch(f, 5000, OLD)
        q = m.quarantine_batch(self.ctx, [{"path": str(f)}])
        self.assertTrue(q.get("batch"), q)
        data = m.build_page_data(self.ctx)
        kinds = {(b.get("kind") or "manual") for b in data["quarantine"]}
        self.assertFalse(kinds - set(m._TX_QUARANTINE_KINDS), kinds)
        self.assertIn("manual", kinds)
        self.assertNotIn("organize", kinds)

    def test_整理目标符号链接被跳过(self):
        folder = self.home / "整理符号链接"
        folder.mkdir()
        (folder / "a.txt").write_text("x")
        outside = self.home / "私人"
        outside.mkdir()
        target = m._organize_target(folder, "smart", "a.txt", time.time())
        (folder / target).symlink_to(outside, target_is_directory=True)
        plan = m.organize_plan(self.ctx, str(folder), "smart")
        self.assertTrue(plan.get("ok"), plan)
        self.assertEqual(plan["count"], 0, plan)
        self.assertIn("a.txt", plan["skipped"])

    def test_doctor_拒绝目录不再NameError(self):
        import contextlib, io
        desk = self.home / "Desktop"
        desk.mkdir(parents=True, exist_ok=True)
        os.chmod(desk, 0)
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                m.cmd_doctor(self.ctx, None)
            self.assertIn("完全磁盘访问", out.getvalue())
        finally:
            os.chmod(desk, 0o755)


class HTTPValidationV292Tests(Base):
    def test_ContentType精确匹配与坏payload返回400(self):
        import http.client, threading
        from http.server import ThreadingHTTPServer
        m.Handler.ctx = self.ctx
        m.Handler.token = "testtoken"
        srv = ThreadingHTTPServer(("127.0.0.1", 0), m.Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            def post(body, ctype):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("POST", "/api/apply", body=body,
                          headers={"Content-Type": ctype, "X-Cleaner-Token": "testtoken"})
                r = c.getresponse(); data = r.read(); c.close()
                return r.status, data
            st, _ = post(b"{}", "application/jsonx")
            self.assertEqual(st, 403)
            st, _ = post(b"[]", "application/json")
            self.assertEqual(st, 400)
            st, _ = post(b"null", "application/json")
            self.assertEqual(st, 400)
            st, _ = post(b'{"ids": 1}', "application/json")
            self.assertEqual(st, 400)
            # ping 不带 token 不能泄露 token；带 token 才回传
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/api/ping")
            r = c.getresponse(); body = r.read(); c.close()
            self.assertEqual(r.status, 200)
            self.assertNotIn("token", json.loads(body))
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/api/ping", headers={"X-Cleaner-Token": "testtoken"})
            r = c.getresponse(); body = r.read(); c.close()
            self.assertEqual(json.loads(body).get("token"), m.Handler.token)
        finally:
            srv.shutdown(); srv.server_close()

class HealthTests(Base):
    def test_体检返回完整评分(self):
        d = m.health_check(self.ctx, force=True)
        self.assertTrue(d.get("ok"), d)
        self.assertGreaterEqual(d["score"], 0)
        self.assertLessEqual(d["score"], 100)
        self.assertIn(d["grade"], ("优秀", "良好", "注意", "需要处理"))
        keys = {it["key"] for it in d["items"]}
        for k in ("system", "memory", "disk", "cpu", "battery", "thermal", "stability", "permission"):
            self.assertIn(k, keys)
        for it in d["items"]:
            self.assertIn(it["status"], ("good", "warn", "bad", "na"))
            self.assertTrue(it["name"])

    def test_体检不修改文件(self):
        before = sorted(p.name for p in self.home.rglob("*"))
        m.health_check(self.ctx, force=True)
        after = sorted(p.name for p in self.home.rglob("*"))
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main(verbosity=2)
