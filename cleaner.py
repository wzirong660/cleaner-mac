#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""副产物清理助手（cleaner）

目标：定时扫描家目录里的"副产物"（临时文件、缓存、重复文件、旧安装包、
旧截图、空目录…），安全的直接隔离，敏感的/不确定的进入待确认队列，
用本地网页逐项确认后才动。

安全模型（重要）：
  1. 永远不硬删除：所有清理都是"移动到隔离区"（~/清理隔离区/），
     带 manifest，可以一键撤销；隔离满 N 天（默认 30）才真正删除。
  2. 敏感目录（private、项目、项目源码、密钥等，见 config.json）里的东西
     *永远不会* 被自动清理，只会以"敏感"标记进入待确认队列，默认不勾选。
  3. 只扫描配置里 roots 指定的目录；跳过 Library/iCloud/.git/node_modules/
     conda 等系统区域；不跟随符号链接。
  4. 网页服务只绑定 127.0.0.1。

常用命令：
  python3 cleaner.py scan            # 扫描：自动隔离安全项 + 生成待确认队列
  python3 cleaner.py scan --dry-run  # 只看不动
  python3 cleaner.py review          # 打开本地网页逐项确认（默认 127.0.0.1:8890）
  python3 cleaner.py apply --ids 1,3 # 命令行确认（不经过网页时用）
  python3 cleaner.py undo            # 撤销最近一批
  python3 cleaner.py purge           # 立即删除超过保留天数的隔离内容
  python3 cleaner.py status          # 看状态
  python3 cleaner.py install         # 安装每日定时任务（launchd，03:30）
  python3 cleaner.py uninstall       # 卸载定时任务
"""
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import hashlib
import plistlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import unicodedata
import secrets
from functools import lru_cache
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

try:
    import fcntl
except ImportError:  # pragma: no cover - only non-macOS
    fcntl = None

APP_DIR = Path(__file__).resolve().parent
CONFIG_PATH = APP_DIR / "config.json"
LAUNCHD_LABEL = "local.cleaner.schedule"

HTML_NAME = "review.html"


# --------------------------------------------------------------------------
# 基础工具
# --------------------------------------------------------------------------
def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def today_str() -> str:
    return datetime.now().strftime("%Y%m%d")


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return f"{n:.1f} TB"


def expand(p: str) -> Path:
    return Path(os.path.expanduser(str(p))).resolve()


def app_bundle_from(script_path: Path):
    """从脚本路径反推 .app 根；不在 bundle 里返回 None（H1）。"""
    for parent in Path(script_path).resolve().parents:
        if parent.suffix == ".app" and (parent / "Contents" / "Info.plist").is_file():
            return parent
    return None


def _norm_one(s: str) -> str:
    try:
        rp = os.path.realpath(s)
    except OSError:
        rp = s
    return unicodedata.normalize("NFD", rp).casefold()


@lru_cache(maxsize=256)
def _norm_prefix_cached(s: str) -> str:
    """只缓存 prefix（数量少、运行期稳定）；候选路径每次实算，避免符号链接变化后判定陈旧。"""
    return _norm_one(s)


def is_under(path: Path, prefixes) -> bool:
    # 必须用归一化结果判定（realpath + NFD + casefold）：
    # 纯字符串比较会被 `..` 和「符号链接父目录」绕过（C3）。
    rs = _norm_one(str(path))
    for pre in prefixes:
        if not pre:
            continue
        rp = _norm_prefix_cached(str(pre))
        if rs == rp or rs.startswith(rp + os.sep):
            return True
    return False


def _under_dir(path, root) -> bool:
    a = os.path.realpath(str(path))
    b = os.path.realpath(str(root))
    return a == b or a.startswith(b + os.sep)


DEFAULT_CONFIG = {
    "_说明": "roots 决定扫描范围；prune 目录整个跳过；sensitive 目录只进待确认且标敏感；阈值单位见名字。",
    "roots": ["~"],
    "prune_names": [".git", ".svn", ".hg", "node_modules", ".venv", "venv",
                    "site-packages", "dist-packages", "miniconda3", "anaconda3",
                    ".Trash", ".npm", ".conda", ".dsh", ".ssh", ".gnupg",
                    ".cache", ".local", ".gradle", ".m2", ".cargo", ".rustup",
                    "env", ".env", "virtualenv", "venv-prod", ".direnv",
                    ".Trash", "Library"],
    "prune_prefixes": [
        "~/Library",
        "~/Library/Mobile Documents",
        "~/.Trash",
        "~/清理隔离区",
    ],
    "sensitive_prefixes": [
        "~/Documents/项目",
        "~/私人",
    ],
    "never_suffix": [".db", ".sqlite", ".db-wal", ".db-shm", ".pem", ".key",
                     ".crt", ".p12", ".mobileprovision", ".app"],
    "never_names": [".DS_Store"],  # 会被特判为安全项，这里只作占位
    "thresholds": {
        "temp_days": 7,
        "archive_days": 90,
        "archive_min_mb": 10,
        "big_file_mb": 300,
        "big_file_days": 180,
        "screenshot_days": 30,
        "downloads_organize_days": 30,
        "empty_dir_days": 30,
        "dup_min_kb": 1024,
        "dup_max_hash_gb": 6,
        "auto_safe_days": 0,
    },
    "quarantine": {
        "dir": "~/清理隔离区",
        "keep_days": 30,
    },
    "ai_artifact_dir": "~/Documents/AI产物",
    "ai_loose_dirs": ["~/Desktop", "~/Documents"],
    "ai_md_days": 3,
    "ai_md_name_hints": ["报告", "清单", "汇总", "总结", "分析", "记录", "方案", "计划",
                          "体检", "复检", "迁移", "草稿", "建议", "备忘", "复盘"],
    "review_port": 8890,
    "auto_apply_safe": True,
    "notify": True,
}


def deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


class Ctx:
    """一次运行的上下文：配置、路径、状态。"""

    def __init__(self, args):
        self.args = args
        self._lock = _STATE_LOCK      # P1：状态与事务共用同一把可重入锁
        self.config_path = (Path(args.config).expanduser() if getattr(args, "config", None)
                            else CONFIG_PATH)
        self.config_broken = False
        cfg = {}
        if self.config_path.is_file():
            try:
                cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
                if not isinstance(cfg, dict):
                    cfg = {}
                    self.config_broken = True
            except Exception as e:  # noqa: BLE001
                print(f"[warn] config.json 读不了，已备份并用默认配置：{e}", file=sys.stderr)
                cfg = {}
                self.config_broken = True
        self.config = deep_merge(DEFAULT_CONFIG, cfg)
        if self.config_broken:
            try:
                if self.config_path.is_file():
                    shutil.copyfile(self.config_path,
                                    self.config_path.with_suffix(".broken.json"))
            except OSError:
                pass
            try:
                self.config_path.parent.mkdir(parents=True, exist_ok=True)
                self._write_json(self.config_path, self.config)
            except OSError:
                pass

        home = expand("~")
        self.roots = [expand(p) for p in (args.root or self.config["roots"])]
        self.home = home
        self.prune_prefixes = [expand(p) for p in self.config["prune_prefixes"]]
        self.prune_names = set(self.config["prune_names"])
        self.sensitive = [expand(p) for p in self.config["sensitive_prefixes"]]
        self.never_suffix = {s.lower() for s in self.config["never_suffix"]}
        self.never_names = set(self.config.get("never_names") or [])
        self.downloads = expand(self.config.get("downloads_dir", "~/Downloads"))
        self.th = self.config["thresholds"]

        state = Path(args.state_dir) if args.state_dir else APP_DIR / "state"
        self.state_dir = state
        qdir = Path(args.quarantine_dir) if args.quarantine_dir else expand(self.config["quarantine"]["dir"])
        global QUARANTINE_DIR
        QUARANTINE_DIR = qdir
        self.quarantine_dir = qdir
        for d in (self.state_dir, state / "reports", qdir):
            d.mkdir(parents=True, exist_ok=True)
        self.pending_file = state / "pending.json"
        self.batches_file = state / "batches.json"
        self.ignore_file = state / "ignore.json"
        self.last_scan_file = state / "last_scan.json"
        self.log_file = state / "cleaner.log"
        try:
            _tx_migrate(self)
        except Exception:  # noqa: BLE001
            pass

    # ---- 状态读写 ----
    def _read_json(self, p: Path, default):
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return default

    def _write_json(self, p: Path, obj):
        # 唯一临时名：同目录多进程/多线程同时写不会互相踩 .tmp
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp", dir=str(p.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(obj, f, ensure_ascii=False, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def pending(self):
        return self._read_json(self.pending_file, {"generated": None, "items": [], "auto": None})

    def save_pending(self, obj):
        with self._lock, _state_file_lock(self):
            self._write_json(self.pending_file, obj)

    def batches(self):
        return _tx_rows(self)

    def save_batches(self, obj):
        with self._lock, _state_file_lock(self):
            _tx_save_rows(self, obj)

    def ignores(self):
        return self._read_json(self.ignore_file, [])

    def save_ignores(self, obj):
        with self._lock, _state_file_lock(self):
            self._write_json(self.ignore_file, obj)

    def log(self, msg: str):
        line = f"{now_str()}  {msg}\n"
        try:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line)
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------------
# 缓存与扫描状态（性能）
# --------------------------------------------------------------------------
_SCAN_LOCK = threading.Lock()
_SCAN_STATE = {"running": False, "started": 0.0, "last_seconds": 0.0}


def _load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return default


def _save_json(path: Path, obj):
    """原子写：唯一临时名 + fsync + replace。"""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                                   dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(obj, f, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    except Exception:  # noqa: BLE001
        pass


def scan_running() -> bool:
    return bool(_SCAN_STATE["running"])


def start_scan_async(ctx) -> bool:
    """后台起一次扫描；已经在扫就返回 False。"""
    with _SCAN_LOCK:
        if _SCAN_STATE["running"]:
            return False
        _SCAN_STATE["running"] = True
        _SCAN_STATE["started"] = time.time()

    def run():
        t0 = time.time()
        try:
            scan(ctx, dry_run=False)
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"async scan failed: {exc}")
        finally:
            with _SCAN_LOCK:
                _SCAN_STATE["running"] = False
                _SCAN_STATE["last_seconds"] = round(time.time() - t0, 2)

    threading.Thread(target=run, daemon=True).start()
    return True


# --------------------------------------------------------------------------
# 扫描
# --------------------------------------------------------------------------
def _filter_pending_ignores(ctx: Ctx, items):
    """扫描结束时按最新 ignore 列表过滤，避免用户在扫描期间点「保留」后被新结果复活。"""
    try:
        ign = {(i.get("path"), i.get("size"), round(i.get("mtime", 0), 0))
               for i in ctx.ignores()}
    except Exception:  # noqa: BLE001
        return items
    out = []
    for it in items:
        key = (it.get("path"), it.get("size"), round(it.get("mtime", 0), 0))
        if key in ign:
            continue
        out.append(it)
    return out


def _walk(ctx: Ctx):
    """遍历 roots，返回 (files, dirs, empty_dirs)。跳过 prune 区域、软链。"""
    files, dirs, empty = [], [], []
    seen = set()

    def rec(d: Path, depth: int):
        if is_under(d, ctx.prune_prefixes):     # 目录级判定，子项继承
            return
        try:
            entries = list(os.scandir(d))
        except PermissionError:
            if not hasattr(ctx, "perm_denied"):
                ctx.perm_denied = []
            ctx.perm_denied.append(str(d))
            return
        except OSError:
            return
        if not entries:
            empty.append((d, depth))
            return
        for e in entries:
            try:
                if e.is_symlink():
                    continue
                p = Path(e.path)
                if str(p) in seen:
                    continue
                seen.add(str(p))
                if e.is_dir(follow_symlinks=False):
                    if p.name in ctx.prune_names:
                        continue
                    if (p / "pyvenv.cfg").is_file():
                        continue        # M12：Python 虚拟环境根，整体视为不可清理
                    if p.name == "__pycache__":
                        try:
                            if age_days(p.stat().st_mtime) < 1:
                                continue        # M12：刚生成的字节码缓存先不动
                        except OSError:
                            continue
                        dirs.append(p)      # 记为可清理目录，不再深入
                        continue
                    if p.name.endswith((".app", ".framework", ".bundle") + _PHOTO_SUFFIXES):
                        continue
                    dirs.append(p)
                    rec(p, depth + 1)
                elif e.is_file(follow_symlinks=False):
                    st = e.stat(follow_symlinks=False)
                    files.append({"path": str(p), "size": st.st_size,
                                  "mtime": st.st_mtime, "depth": depth})
            except OSError:
                continue

    for root in ctx.roots:
        if root.is_dir() and not is_under(root, ctx.prune_prefixes):
            rec(root, 1)
    return files, dirs, empty


def is_sensitive(ctx: Ctx, p) -> bool:
    return is_under(Path(p), ctx.sensitive)


def age_days(mtime: float) -> float:
    return (time.time() - mtime) / 86400.0


def sha256_file(p: str, limit: int) -> str:
    h = hashlib.sha256()
    total = 0
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            total += len(chunk)
            if total > limit:
                try:
                    return "big:" + str(os.path.getsize(p))
                except OSError:
                    return "big:" + str(total)
            h.update(chunk)
    return h.hexdigest()


def _item_id(path) -> str:
    """稳定 id：同一路径在重扫后仍是同一个 id，避免旧勾选误删别的文件。"""
    return "p" + hashlib.sha256(_norm_one(str(path)).encode("utf-8")).hexdigest()[:16]


def scan(ctx: Ctx, dry_run: bool = False):
    th = ctx.th
    ignores = {(i["path"], i["size"], round(i["mtime"], 0)) for i in ctx.ignores()}
    files, dirs, empty = _walk(ctx)
    t0 = time.time()
    scan_id = uuid.uuid4().hex[:12]

    items = []          # 待确认
    auto_items = []     # 自动隔离

    def add(kind, path, size, mtime, reason, action="quarantine", sensitive=None, extra=None):
        if (str(path), size, round(mtime, 0)) in ignores:
            return
        it = {"id": _item_id(path), "kind": kind, "path": str(path), "size": size,
              "mtime": mtime, "age_days": round(age_days(mtime), 1),
              "reason": reason, "action": action,
              "sensitive": is_sensitive(ctx, path) if sensitive is None else sensitive}
        if extra:
            it.update(extra)
        items.append(it)

    # ---- 1. 自动安全项：.DS_Store / __pycache__ / *.pyc / 临时文件 ----
    temp_days = th["temp_days"]
    for f in files:
        p = Path(f["path"])
        name = p.name
        suf = p.suffix.lower()
        if is_sensitive(ctx, p):
            continue
        if name == ".DS_Store":
            auto_items.append({**f, "reason": ".DS_Store（Finder 垃圾）"})
        elif suf == ".pyc" and age_days(f["mtime"]) >= th["auto_safe_days"]:
            auto_items.append({**f, "reason": "Python 编译缓存"})
        elif (suf in (".tmp", ".temp", ".part", ".crdownload", ".download") or
              name.endswith("~") or name.startswith(".~")):
            if age_days(f["mtime"]) >= temp_days:
                auto_items.append({**f, "reason": f"{temp_days} 天前的临时文件"})

    for d in dirs:
        if d.name == "__pycache__" and not is_sensitive(ctx, d):
            size = 0
            try:
                for dp, _, fns in os.walk(d):
                    for fn in fns:
                        try:
                            size += os.path.getsize(os.path.join(dp, fn))
                        except OSError:
                            pass
            except OSError:
                pass
            auto_items.append({"path": str(d), "size": size, "mtime": d.stat().st_mtime,
                               "depth": 1, "dir": True, "reason": "__pycache__ 缓存目录"})

    # ---- 2. 重复文件（内容哈希；带缓存 + 并行） ----
    dot0 = time.time()
    hash_cache_path = ctx.state_dir / "hash_cache.json"
    hash_cache = _load_json(hash_cache_path, {})
    new_hash_cache = {}
    dup_min = th["dup_min_kb"] * 1024
    cand = [f for f in files if f["size"] >= dup_min
            and not is_sensitive(ctx, f["path"])
            and not suf_never(ctx, Path(f["path"]))]
    by_size = {}
    for f in cand:
        by_size.setdefault(f["size"], []).append(f)
    max_hash = int(th["dup_max_hash_gb"] * (1 << 30))

    tasks = []
    budget = max_hash
    for size, group in by_size.items():
        if budget <= 0:
            break                       # M4：预算耗尽就停，别只 break 内层
        if len(group) < 2:
            continue
        for f in group:
            if budget <= 0:
                break
            budget -= size
            tasks.append(f)

    def _hash_key(f):
        try:
            st = os.stat(f["path"])
            return "%s|%d|%.3f|%d|%.3f" % (f["path"], f["size"], f["mtime"],
                                           st.st_ino, st.st_ctime)
        except OSError:
            return "%s|%d|%.3f" % (f["path"], f["size"], f["mtime"])

    def hash_one(f):
        key = _hash_key(f)
        if key in hash_cache:
            return key, hash_cache[key]
        try:
            return key, sha256_file(f["path"], max_hash)
        except OSError:
            return key, None

    results = {}
    if tasks:
        workers = min(12, max(2, len(tasks)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for key, h in ex.map(hash_one, tasks):
                if h:
                    results[key] = h
                    new_hash_cache[key] = h

    by_hash = {}
    for size, group in by_size.items():
        if len(group) < 2:
            continue
        for f in group:
            key = _hash_key(f)
            h = results.get(key)
            if h:
                by_hash.setdefault((size, h), []).append(f)

    if len(new_hash_cache) > 20000:
        new_hash_cache = dict(list(new_hash_cache.items())[-20000:])
    cache_hits = sum(1 for f in tasks if _hash_key(f) in hash_cache)
    ctx.log(f"dup hashing: {len(tasks)} 个候选, 缓存命中 {cache_hits}, 用时 {time.time()-dot0:.2f}s")
    _save_json(hash_cache_path, new_hash_cache)

    dup_keep = (ctx.config.get("dup_keep") or "newest").lower()
    for (_size, _h), same in by_hash.items():
        if len(same) < 2:
            continue
        same.sort(key=lambda x: x["mtime"], reverse=(dup_keep != "oldest"))
        keep = same[0]
        for dup in same[1:]:
            add("duplicate", dup["path"], dup["size"], dup["mtime"],
                f"与较早/较新的副本内容相同（保留：{keep['path']}）",
                extra={"keep": keep["path"]})

    # ---- 3. 旧安装包/压缩包 ----
    arch_suf = {".dmg", ".pkg", ".iso", ".zip", ".7z", ".rar", ".tar", ".gz",
                ".tgz", ".bz2", ".xz", ".zst"}
    arch_min = th["archive_min_mb"] * 1024 * 1024
    for f in files:
        p = Path(f["path"])
        suf = p.suffix.lower()
        if suf not in arch_suf or f["size"] < arch_min:
            continue
        if age_days(f["mtime"]) < th["archive_days"]:
            continue
        if str(p).startswith(str(ctx.quarantine_dir)):
            continue
        add("archive", p, f["size"], f["mtime"],
            f"{int(age_days(f['mtime']))} 天没动的安装包/压缩包（阈值 {th['archive_days']} 天）")

    # ---- 4. 大而旧的文件（同时参考 Finder 的「上次使用时间」） ----
    big = th["big_file_mb"] * 1024 * 1024
    for f in files:
        if f["size"] >= big and age_days(f["mtime"]) >= th["big_file_days"]:
            p = Path(f["path"])
            if suf_never(ctx, p):
                continue
            last_used = _last_used_ts(p)
            if last_used is not None and age_days(last_used) < th["big_file_days"]:
                continue
            extra = "（无法确认上次使用，请先确认）" if last_used is None else ""
            add("big_file", p, f["size"], f["mtime"],
                f"{int(age_days(f['mtime']))} 天没动的大文件（{human(f['size'])}），删前请确认{extra}")

    # ---- 5. 旧截图 ----
    shot_re = re.compile(r"^(Screen Shot|Screenshot|截屏|屏幕快照|CleanShot)", re.I)
    for f in files:
        p = Path(f["path"])
        if shot_re.match(p.name) and p.suffix.lower() in (".png", ".jpg", ".jpeg", ".mov", ".mp4"):
            if age_days(f["mtime"]) >= th["screenshot_days"] and not is_sensitive(ctx, p):
                add("screenshot", p, f["size"], f["mtime"],
                    f"{int(age_days(f['mtime']))} 天前的截图/录屏（阈值 {th['screenshot_days']} 天）")

    # ---- 6. 空目录 ----
    for d, depth in empty:
        if depth <= 1:
            continue
        if is_sensitive(ctx, d) or is_under(d, ctx.prune_prefixes):
            continue
        if d.name in ctx.prune_names:
            continue
        try:
            st = d.stat()
        except OSError:
            continue
        if age_days(st.st_mtime) >= th["empty_dir_days"]:
            add("empty_dir", d, 0, st.st_mtime,
                f"{int(age_days(st.st_mtime))} 天前的空目录（阈值 {th['empty_dir_days']} 天）",
                extra={"dir": True})

    # ---- 6.5 AI 一次性文档（md） ----
    ai_days = ctx.config.get("ai_md_days", th.get("ai_md_days", 3))
    hints = tuple(ctx.config.get("ai_md_name_hints") or [])
    loose = [expand(x) for x in (ctx.config.get("ai_loose_dirs") or [])]
    ai_dir = expand(ctx.config.get("ai_artifact_dir", "~/Documents/AI产物"))
    keep_md = {x.lower() for x in (ctx.config.get("ai_keep_md")
                                   or ["readme.md", "agents.md", "changelog.md", "license.md"])}

    for f in files:
        p = Path(f["path"])
        if p.suffix.lower() != ".md" or p.name.lower() in keep_md:
            continue
        age = age_days(f["mtime"])
        if age < ai_days:
            continue
        in_ai = is_under(p, [ai_dir])
        in_loose = any(os.path.realpath(str(p.parent)) == os.path.realpath(str(d)) for d in loose)
        hinted = any(h in p.name for h in hints)
        if in_ai or (in_loose and hinted):
            add("ai_doc", p, f["size"], f["mtime"],
                f"AI 一次性文档，{int(age)} 天没看"
                + ("（AI 产物目录）" if in_ai else ""))

    # ---- 7. Downloads 整理建议（不删，只归档） ----
    dl = ctx.downloads
    if dl.is_dir() and not is_sensitive(ctx, dl):
        try:
            dl_entries = list(os.scandir(dl))
        except PermissionError:
            if not hasattr(ctx, "perm_denied"):
                ctx.perm_denied = []
            ctx.perm_denied.append(str(dl))
            dl_entries = []
        except OSError:
            dl_entries = []
        for e in dl_entries:
            try:
                if not e.is_file(follow_symlinks=False):
                    continue
                st = e.stat()
            except OSError:
                continue
            if age_days(st.st_mtime) < th["downloads_organize_days"]:
                continue
            add("organize", Path(e.path), st.st_size, st.st_mtime,
                f"Downloads 里 {int(age_days(st.st_mtime))} 天没动，建议归档到 Downloads/归档/年-月/",
                action="organize")

    # ---- 同一路径去重：保留优先级最高的一条，其余原因合并 ----
    priority = {"duplicate": 0, "archive": 1, "big_file": 2, "screenshot": 3,
                "empty_dir": 4, "ai_doc": 5, "organize": 6}
    merged = {}
    for it in items:
        key = it["path"]
        if key not in merged:
            merged[key] = it
        else:
            old = merged[key]
            if priority.get(it["kind"], 9) < priority.get(old["kind"], 9):
                it["reason"] = old["reason"] + "；" + it["reason"]
                merged[key] = it
            elif it["reason"] not in old["reason"]:
                old["reason"] = old["reason"] + "；" + it["reason"]
    items = list(merged.values())

    # ---- 排序 ----
    order = {"duplicate": 0, "big_file": 1, "archive": 2, "screenshot": 3,
             "empty_dir": 4, "ai_doc": 5, "organize": 6}
    items.sort(key=lambda x: (order.get(x["kind"], 9), -x["size"]))

    # ---- 安全项：自动清 vs 放进待确认 ----
    auto_batch = None
    auto_apply = ctx.config.get("auto_apply_safe", True) and not dry_run
    if auto_items:
        if auto_apply:
            auto_batch = quarantine_batch(ctx, auto_items, kind="auto",
                                         label="自动清理安全项")
        else:
            for it in auto_items:
                add("safe", Path(it["path"]), it.get("size", 0), it.get("mtime", 0),
                    it.get("reason", "安全项"), extra={"dir": bool(it.get("dir"))})

    # 扫描期间被 apply/用户移走的文件不应再出现在待确认里（防“复活”）
    items = [it for it in items if Path(it["path"]).exists()]
    pending = {"generated": now_str(),
               "scan_id": scan_id,
               "scan_seconds": round(time.time() - t0, 1),
               "files_scanned": len(files),
               "auto": auto_batch,
               "items": items,
               "perm_denied": sorted(set(getattr(ctx, "perm_denied", []) or []))}
    with ctx._lock:
        pending["items"] = _filter_pending_ignores(ctx, pending["items"])
        ctx.save_pending(pending)
    if not dry_run and ctx.config.get("purge_on_scan", True):
        try:
            purge(ctx)
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"purge on scan failed: {exc}")
    ctx._write_json(ctx.last_scan_file, {"when": now_str(), "files": len(files),
                                         "pending": len(items),
                                         "auto": (auto_batch or {}).get("count", 0)})
    write_report(ctx, pending)
    if getattr(ctx, "perm_denied", None):
        ctx.log("permission denied: " + ", ".join(sorted(set(ctx.perm_denied))[:20]))
    ctx.log(f"scan: files={len(files)} pending={len(items)} auto={(auto_batch or {}).get('count', 0)}")
    return pending


def suf_never(ctx: Ctx, p: Path) -> bool:
    return p.suffix.lower() in ctx.never_suffix or p.name in ctx.never_names


def write_report(ctx: Ctx, pending: dict):
    lines = [f"# 清理助手扫描报告 {pending['generated']}", "",
             f"- 扫描文件：{pending.get('files_scanned', '?')}",
             f"- 待确认：{len(pending.get('items', []))} 项",
             f"- 自动隔离：{(pending.get('auto') or {}).get('count', 0)} 项", ""]
    auto = pending.get("auto") or {}
    if auto.get("items"):
        lines += ["## 自动隔离", ""]
        for it in auto["items"][:200]:
            lines.append(f"- `{it['path']}`（{human(it['size'])}）")
        lines.append("")
    by_kind = {}
    for it in pending.get("items", []):
        by_kind.setdefault(it["kind"], []).append(it)
    names = {"duplicate": "重复文件", "big_file": "大文件", "archive": "旧安装包/压缩包",
             "screenshot": "旧截图", "empty_dir": "空目录", "organize": "整理建议",
             "safe": "安全项", "ai_doc": "AI 一次性文档"}
    for kind, its in by_kind.items():
        lines += [f"## {names.get(kind, kind)}（{len(its)}）", ""]
        for it in its:
            flag = "【敏感】" if it.get("sensitive") else ""
            lines.append(f"- {flag}`{it['path']}` — {human(it['size'])}，{it['reason']}")
        lines.append("")
    try:
        (ctx.state_dir / "reports" / f"{today_str()}.md").write_text("\n".join(lines), encoding="utf-8")
    except OSError:
        pass


# --------------------------------------------------------------------------
# 隔离区 / 撤销 / 清理
# --------------------------------------------------------------------------
def _run_admin(shell_cmd: str):
    """用 osascript 以管理员权限执行 shell 命令（会弹系统密码框）。"""
    esc = shell_cmd.replace("\\", "\\\\").replace('"', '\\"')
    apple = 'do shell script "' + esc + '" with administrator privileges'
    try:
        r = subprocess.run(["/usr/bin/osascript", "-e", apple],
                           capture_output=True, text=True, timeout=300)
        if r.returncode == 0:
            return True, ""
        msg = (r.stderr or r.stdout or "").strip().splitlines()
        return False, (msg[-1] if msg else "管理员操作失败")
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _shq(p) -> str:
    return shlex.quote(str(p))


_BATCH_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,127}$")
_STATE_LOCK = threading.RLock()
_QUARANTINE_LOCK = _STATE_LOCK      # 兼容旧名：事务与状态共用一把可重入锁
_SERVER_TOKEN = None
_FILE_LOCK_LOCAL = threading.local()


@contextlib.contextmanager
def _state_file_lock(ctx: Ctx):
    """跨进程状态锁（flock），同线程可重入；用于 batches/purge/undo。"""
    depth = getattr(_FILE_LOCK_LOCAL, "depth", 0)
    if depth:
        _FILE_LOCK_LOCAL.depth = depth + 1
        try:
            yield
        finally:
            _FILE_LOCK_LOCAL.depth -= 1
        return
    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = ctx.state_dir / ".state.lock"
    f = open(lock_path, "a+b")
    try:
        if fcntl is not None:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        _FILE_LOCK_LOCAL.depth = 1
        _FILE_LOCK_LOCAL.file = f
        yield
    finally:
        _FILE_LOCK_LOCAL.depth = 0
        _FILE_LOCK_LOCAL.file = None
        try:
            if fcntl is not None:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        finally:
            f.close()


def _batch_id(kind: str) -> str:
    # 加随机后缀：同秒多次操作不会落到同一个批次目录（C1）
    return f"{kind}-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"


def _batch_id_ok(batch_id: str) -> bool:
    return bool(batch_id) and bool(_BATCH_RE.match(batch_id)) and ".." not in batch_id


def _rollback_quarantine(ctx: Ctx, moved):
    """把已移动的条目移回原处；返回没恢复成功的条目（H7/C5）。"""
    unresolved = []
    normal = [m for m in moved if not m.get("admin")]
    admin = [m for m in moved if m.get("admin")]
    for m in normal:
        try:
            if not m["dst"].exists():
                continue
            src = Path(m["src"])
            if src.exists():
                # 原位置已有同名文件：不能把 dst 塞进 src 目录里（H7）
                unresolved.append(m)
                ctx.log(f"rollback skipped (src exists): {src}")
                continue
            src.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(m["dst"]), str(src))
        except OSError as exc:
            unresolved.append(m)
            ctx.log(f"rollback failed {m['dst']} -> {m['src']}: {exc}")
    if admin:
        lines = []
        targets = {}
        ts = int(time.time())
        for m in admin:
            src = Path(m["src"])
            target = src
            if src.exists():
                target = src.with_name(src.name + f".restored-{ts}")
            targets[id(m)] = target
            lines.append("mkdir -p " + _shq(target.parent))
            lines.append("mv " + _shq(m["dst"]) + " " + _shq(target) + " || exit 1")
            if m.get("uid") is not None:
                lines.append("chown -R %d:%d %s" % (int(m["uid"]), int(m.get("gid", 0)), _shq(target)))
        ok, err = _run_admin(" && ".join(lines))
        for m in admin:
            if ok and targets[id(m)].exists() and not Path(m["dst"]).exists():
                continue
            unresolved.append(m)
        if not ok:
            ctx.log(f"admin rollback failed: {err}")
    return unresolved


# ==========================================================================
# 统一事务层（P0）：Batch 索引 + commit / undo / purge / list / recover / migrate
# 三种批次（隔离区 / 整理 / AI 归档）共用同一套语义：
#   预检 → journal → 移动 → 清单 → 索引；失败回滚；撤销失败保留；清理只删隔离区
# ==========================================================================
_TX_SCHEMA = 2
_TX_QUARANTINE_KINDS = ("manual", "auto", "ai-doc", "ai-tool", "uninstall",
                        "self-uninstall", "recovered")


def _tx_manifest_for(ctx: Ctx, kind: str, bid: str) -> Path:
    if kind == "organize":
        return ctx.state_dir / "organize" / f"{bid}.json"
    if kind == "ai-archive":
        return ctx.state_dir / "ai_archive" / f"{bid}.json"
    return ctx.quarantine_dir / bid / "manifest.json"


def _tx_cleanup_for(ctx: Ctx, kind: str, bid: str) -> Path:
    if kind in _TX_QUARANTINE_KINDS:
        return ctx.quarantine_dir / bid
    return Path("")


def _tx_norm_row(ctx: Ctx, row) -> dict:
    if not isinstance(row, dict):
        return {}
    bid = str(row.get("id") or row.get("batch") or "")
    if not bid:
        return {}
    kind = str(row.get("kind") or "manual")
    out = dict(row)
    out["id"] = bid
    out["batch"] = bid
    out["kind"] = kind
    if not out.get("manifest"):
        out["manifest"] = str(_tx_manifest_for(ctx, kind, bid))
    cr = row.get("cleanup_root")
    if not cr:
        cr = _tx_cleanup_for(ctx, kind, bid)
    elif kind in _TX_QUARANTINE_KINDS and not _under_dir(cr, ctx.quarantine_dir):
        cr = _tx_cleanup_for(ctx, kind, bid)   # 越界一律退回默认，下游自动安全
    out["cleanup_root"] = str(cr) if str(cr) not in ("", ".") else ""
    return out


def _tx_rows(ctx: Ctx) -> list:
    raw = _load_json(ctx.batches_file, [])
    if isinstance(raw, dict):
        rows = raw.get("batches") or []
    elif isinstance(raw, list):
        rows = raw
    else:
        rows = []
    out, seen = [], set()
    for r in rows:
        n = _tx_norm_row(ctx, r)
        if n and n["id"] not in seen:
            out.append(n)
            seen.add(n["id"])
    return out


def _tx_save_rows(ctx: Ctx, rows) -> None:
    clean, seen = [], set()
    for r in rows:
        n = _tx_norm_row(ctx, r)
        if n and n["id"] not in seen:
            clean.append(n)
            seen.add(n["id"])
    ctx._write_json(ctx.batches_file, {"schema": _TX_SCHEMA, "batches": clean})


def _tx_add(ctx: Ctx, row) -> None:
    with ctx._lock, _state_file_lock(ctx):
        rows = [r for r in _tx_rows(ctx) if r["id"] != row.get("id")]
        rows.append(_tx_norm_row(ctx, row))
        _tx_save_rows(ctx, rows)


def _tx_drop(ctx: Ctx, bid: str) -> None:
    with ctx._lock, _state_file_lock(ctx):
        _tx_save_rows(ctx, [r for r in _tx_rows(ctx) if r["id"] != bid])


def _tx_find(ctx: Ctx, bid: str):
    for r in _tx_rows(ctx):
        if r["id"] == bid:
            return r
    return None


def _tx_manifest_ok(ctx: Ctx, path: Path) -> bool:
    return _under_dir(path, ctx.state_dir) or _under_dir(path, ctx.quarantine_dir)


def _tx_migrate(ctx: Ctx) -> None:
    """把 v2.7 的三套索引迁移到统一索引；幂等，旧文件备份到 state/legacy/。"""
    with _QUARANTINE_LOCK:
        try:
            raw = _load_json(ctx.batches_file, None)
            rows = _tx_rows(ctx)
            seen = {r["id"] for r in rows}
            legacy_dir = ctx.state_dir / "legacy"
            moved_sides = []
            for fname, kind in (("organize_batches.json", "organize"),
                                ("ai_batches.json", "ai-archive")):
                side = ctx.state_dir / fname
                data = _load_json(side, None)
                if isinstance(data, list):
                    for r in data:
                        bid = str(r.get("batch") or r.get("id") or "")
                        if not bid or bid in seen:
                            continue
                        rows.append({"id": bid, "batch": bid, "kind": kind,
                                     "when": r.get("when", ""), "label": r.get("label", ""),
                                     "count": r.get("count", 0), "bytes": r.get("bytes", 0),
                                     "dir": r.get("dir", "")})
                        seen.add(bid)
                    moved_sides.append((fname, side))
            if isinstance(raw, list):
                try:
                    shutil.copyfile(ctx.batches_file, ctx.state_dir / "batches.legacy.json")
                except OSError:
                    pass
            # N8：先写新索引，再搬旧文件；中途崩溃时旧文件还在，重跑可幂等补齐
            _tx_save_rows(ctx, rows)
            for fname, side in moved_sides:
                try:
                    legacy_dir.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(side), str(legacy_dir / (fname + ".migrated")))
                except OSError:
                    pass
            schema_file = ctx.state_dir / "schema.json"
            _save_json(schema_file, {"schema": _TX_SCHEMA, "app": "cleaner",
                                     "migrated": now_str()})
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"tx migrate failed: {exc}")


def tx_commit(ctx: Ctx, kind: str, bid: str, moves, manifest_path, *, label: str = "",
              cleanup_root=None, journal_path=None, admin_ok: bool = True,
              extra=None) -> dict:
    """统一提交：moves=[{src,dst}]（dst 由调用方算好）。返回旧接口兼容的 dict。"""
    with _QUARANTINE_LOCK:
        manifest_path = Path(manifest_path)
        if journal_path is None:
            journal_path = manifest_path.with_name("journal.json")
        journal_path = Path(journal_path)
        if manifest_path.exists():
            return {"ok": False, "batch": bid, "error": "批次已存在", "count": 0, "bytes": 0}
        planned, valid = [], []
        for mv in moves or []:
            try:
                src = Path(mv["src"])
                dst = Path(mv["dst"])
                st = src.stat()
                mv2 = dict(mv)
                mv2.update({"src": src, "dst": dst, "is_dir": src.is_dir(),
                            "uid": st.st_uid, "gid": st.st_gid})
                if mv2.get("size") is None:
                    mv2["size"] = st.st_size if src.is_file() else _du_size(src)
                valid.append(mv2)
                planned.append({"src": str(src), "dst": str(dst)})
            except OSError as exc:
                planned.append({"src": str(mv.get("src")), "error": str(exc)})
        if not valid:
            return {"ok": False, "batch": bid, "error": "没有任何可移动的条目",
                    "count": 0, "bytes": 0}
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        journal_path.parent.mkdir(parents=True, exist_ok=True)
        _save_json(journal_path, {"batch": bid, "id": bid, "when": now_str(),
                                  "kind": kind, "label": label, "planned": planned})
        moved, admin_pending, failed = [], [], []
        for m in valid:
            try:
                m["dst"].parent.mkdir(parents=True, exist_ok=True)
                if m["dst"].exists():
                    raise FileExistsError(str(m["dst"]))
                shutil.move(str(m["src"]), str(m["dst"]))
                moved.append(m)
            except FileNotFoundError:
                continue
            except PermissionError:
                if admin_ok:
                    admin_pending.append(m)
                else:
                    failed.append((m, "需要管理员权限"))
            except Exception as exc:  # noqa: BLE001
                failed.append((m, str(exc)))
        if admin_pending:
            lines = []
            for m in admin_pending:
                lines.append("mkdir -p " + _shq(m["dst"].parent))
                lines.append("mv " + _shq(m["src"]) + " " + _shq(m["dst"]) + " || exit 1")
            lines.append("chown -R %d:%d %s" % (os.getuid(), os.getgid(),
                                                _shq(manifest_path.parent)))
            ok, err = _run_admin(" && ".join(lines))
            for m in admin_pending:
                if ok and m["dst"].exists() and not m["src"].exists():
                    m["admin"] = True
                    moved.append(m)
                else:
                    failed.append((m, err or "需要管理员权限"))
        if failed:
            unresolved = _rollback_quarantine(ctx, moved)
            entries = []
            for m in moved:
                still = any(m is u for u in unresolved)
                e = {"src": str(m["src"]), "dst": str(m["dst"]), "size": m["size"],
                     "is_dir": m["is_dir"], "uid": m["uid"], "gid": m["gid"],
                     "rolled_back": not still, "still_quarantined": still}
                if m.get("admin"):
                    e["admin"] = True
                entries.append(e)
            now = now_str()
            manifest = {"batch": bid, "id": bid, "when": now, "kind": kind, "label": label,
                        "entries": entries,
                        "errors": [f"{m['src']}：{e}" for m, e in failed[:10]],
                        "partial": bool(unresolved), "rolled_back": not unresolved,
                        "bytes": sum(m["size"] for m in unresolved)}
            _save_json(manifest_path, manifest)
            try:
                journal_path.unlink()
            except FileNotFoundError:
                pass
            if unresolved:
                row = {"id": bid, "batch": bid, "kind": kind, "when": now,
                       "label": (label + "（部分回滚）").strip(),
                       "count": len(unresolved), "bytes": manifest["bytes"],
                       "manifest": str(manifest_path),
                       "cleanup_root": str(cleanup_root or "")}
                row.update(extra or {})
                _tx_add(ctx, row)
                return {"ok": False, "batch": bid, "partial": True, "rolled_back": False,
                        "count": len(unresolved), "bytes": manifest["bytes"],
                        "error": "；".join(manifest["errors"][:5])}
            try:
                shutil.rmtree(manifest_path.parent, ignore_errors=True) if cleanup_root \
                    and Path(cleanup_root) == manifest_path.parent else manifest_path.unlink(missing_ok=True)
            except OSError:
                pass
            return {"ok": False, "batch": bid, "rolled_back": True, "count": 0, "bytes": 0,
                    "error": "；".join(manifest["errors"][:5])}
        total = sum(m["size"] for m in moved)
        entries = []
        for m in moved:
            e = {"src": str(m["src"]), "dst": str(m["dst"]), "size": m["size"],
                 "is_dir": m["is_dir"], "uid": m["uid"], "gid": m["gid"]}
            if m.get("admin"):
                e["admin"] = True
            entries.append(e)
        now = now_str()
        manifest = {"batch": bid, "id": bid, "when": now, "kind": kind, "label": label,
                    "entries": entries, "bytes": total}
        _save_json(manifest_path, manifest)
        try:
            journal_path.unlink()
        except FileNotFoundError:
            pass
        row = {"id": bid, "batch": bid, "kind": kind, "when": now, "label": label,
               "count": len(moved), "bytes": total, "manifest": str(manifest_path),
               "cleanup_root": str(cleanup_root or "")}
        row.update(extra or {})
        _tx_add(ctx, row)
        ctx.log(f"tx {kind} {bid}: {len(moved)} entries, {human(total)}")
        return {"ok": True, "batch": bid, "id": bid, "count": len(moved),
                "bytes": total, "when": now, "kind": kind, "label": label}


def tx_undo(ctx: Ctx, bid: str) -> dict:
    with _QUARANTINE_LOCK, _state_file_lock(ctx):
        if not _batch_id_ok(bid):
            return {"ok": False, "error": "非法批次号"}
        row = _tx_find(ctx, bid)
        if row is None:
            return {"ok": False, "error": "批次不存在"}
        mf = Path(row["manifest"])
        if not _tx_manifest_ok(ctx, mf):
            return {"ok": False, "error": "非法批次路径"}
        if not mf.is_file():
            return {"ok": False, "error": "找不到批次清单"}
        manifest = _load_json(mf, {}) or {}
        restored = failed = refused = 0
        failures = []
        refusals = []
        admin_entries = []
        parents = set()
        kind = row.get("kind") or "manual"
        # N13：撤销与整理白名单使用同一份范围（家目录 ∪ roots），并锚定到批次记录目录
        scope = [ctx.home] + list(ctx.roots or [])
        anchors = []
        if row.get("dir"):
            anchors.append(Path(row["dir"]))
        if kind == "ai-archive":
            ad = ctx.config.get("ai_artifact_dir")
            if ad:
                anchors.append(Path(os.path.expanduser(str(ad))))
        anchors = [d for d in anchors if is_under(d, scope)] or scope
        refused = 0
        for e in manifest.get("entries") or []:
            if "error" in e and not e.get("still_quarantined"):
                continue
            src, dst = Path(e.get("src", "")), Path(e.get("dst", ""))
            if not dst.exists():
                continue
            if kind in ("organize", "ai-archive"):
                # organize：源与目标都在批次目录；ai-archive：目标是归档目录，源可在家目录/扫描根内
                dst_ok = is_under(dst, anchors)
                src_ok = is_under(src, anchors) if kind == "organize" else is_under(src, scope)
                if not (dst_ok and src_ok):
                    refused += 1
                    refusals.append(f"{dst}：超出本批次记录的范围，已跳过")
                    continue
            elif not _under_dir(dst, ctx.quarantine_dir):
                refused += 1
                refusals.append(f"{dst}：不在本批次隔离区内，已跳过")
                continue
            if e.get("admin"):
                admin_entries.append(e)
                continue
            parents.add(dst.parent)
            try:
                if src.exists():
                    src = src.with_name(src.name + f".restored-{int(time.time())}")
                src.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(dst), str(src))
                restored += 1
            except OSError as exc:
                failed += 1
                failures.append(f"{dst}：{exc}")
        if admin_entries:
            admin_plan = []
            lines = []
            ts = int(time.time())
            for e in admin_entries:
                src = Path(e["src"])
                target = src
                if src.exists():        # N4：原位置已被占用，不能 mv 覆盖/塞进目录
                    target = src.with_name(src.name + f".restored-{ts}")
                admin_plan.append((e, target))
                lines.append("mkdir -p " + _shq(target.parent))
                lines.append("mv " + _shq(e["dst"]) + " " + _shq(target) + " || exit 1")
                if e.get("uid") is not None:
                    lines.append("chown -R %d:%d %s" % (int(e["uid"]), int(e.get("gid", 0)),
                                                        _shq(target)))
            ok, err = _run_admin(" && ".join(lines))
            for e, target in admin_plan:
                if ok and target.exists() and not Path(e["dst"]).exists():
                    restored += 1
                else:
                    failed += 1
                    failures.append(f"{e['dst']}：{err or '管理员操作失败'}")
        if failed or refused:
            manifest["last_undo"] = {"when": now_str(), "restored": restored,
                                     "failed": failed, "refused": refused,
                                     "failures": failures[:10], "refusals": refusals[:10]}
            _save_json(mf, manifest)
            if refused and not failed:
                err = ("这批的目录已不在允许范围内，无法撤销（记录已保留，可删除记录）；"
                       + "；".join(refusals[:3]))
            elif failed and not refused:
                err = ("部分文件没能恢复，批次已保留（可再试一次）；"
                       + "；".join(failures[:3]))
            else:
                err = ("部分文件没恢复/超出范围，批次已保留；"
                       + "；".join((failures + refusals)[:3]))
            ctx.log(f"tx undo {bid} PARTIAL: restored={restored} failed={failed} refused={refused}")
            return {"ok": False, "restored": restored, "failed": failed,
                    "refused": refused, "error": err}
        kind = row.get("kind") or "manual"
        if kind in ("organize", "ai-archive"):
            for d in sorted(parents, key=lambda x: len(x.parts), reverse=True):
                try:
                    cur = d
                    while cur.is_dir() and not any(cur.iterdir()):
                        cur.rmdir()
                        cur = cur.parent
                except OSError:
                    break
            try:
                mf.unlink(missing_ok=True)
            except OSError:
                pass
        else:
            cr = Path(row.get("cleanup_root") or (ctx.quarantine_dir / bid))
            if _under_dir(cr, ctx.quarantine_dir):
                shutil.rmtree(cr, ignore_errors=True)
            else:
                try:
                    mf.unlink(missing_ok=True)
                except OSError:
                    pass
        _tx_drop(ctx, bid)
        ctx.log(f"tx undo {bid}: restored={restored}")
        return {"ok": True, "restored": restored, "failed": 0}


def tx_purge(ctx: Ctx, bid: str) -> dict:
    with _QUARANTINE_LOCK, _state_file_lock(ctx):
        if not _batch_id_ok(bid):
            return {"ok": False, "error": "非法批次号"}
        row = _tx_find(ctx, bid)
        if row is None:
            return {"ok": False, "error": "批次不存在"}
        if (row.get("kind") or "manual") not in _TX_QUARANTINE_KINDS:
            return {"ok": False, "error": "只能清理隔离区批次"}
        cr = Path(row.get("cleanup_root") or (ctx.quarantine_dir / bid))
        if not _under_dir(cr, ctx.quarantine_dir):
            return {"ok": False, "error": "非法批次路径"}
        try:
            if cr.exists():
                shutil.rmtree(cr)
        except OSError as exc:
            return {"ok": False, "error": str(exc)}
        _tx_drop(ctx, bid)
        ctx.log(f"tx purge {bid}: {row.get('count', 0)} entries")
        return {"ok": True, "batch": bid, "count": row.get("count", 0),
                "bytes": row.get("bytes", 0)}


def tx_discard(ctx: Ctx, bid: str) -> dict:
    """丢弃 organize / ai-archive 批次记录（文件保持现状，不再可撤销）。"""
    with _QUARANTINE_LOCK, _state_file_lock(ctx):
        if not _batch_id_ok(bid):
            return {"ok": False, "error": "非法批次号"}
        row = _tx_find(ctx, bid)
        if row is None:
            return {"ok": False, "error": "批次不存在"}
        kind = row.get("kind") or "manual"
        if kind not in ("organize", "ai-archive"):
            return {"ok": False, "error": "只有整理/归档批次可以删除记录"}
        mf = Path(row["manifest"])
        if not _tx_manifest_ok(ctx, mf):
            return {"ok": False, "error": "非法批次路径"}
        try:
            mf.unlink(missing_ok=True)
        except OSError as exc:
            return {"ok": False, "error": str(exc)}
        _tx_drop(ctx, bid)
        ctx.log(f"tx discard {bid} ({kind})")
        return {"ok": True, "batch": bid, "kind": kind, "msg": "记录已删除，文件保持现状"}


def tx_list(ctx: Ctx, kind=None) -> list:
    return [r for r in _tx_rows(ctx) if not kind or r.get("kind") == kind]


def recover_incomplete(ctx: Ctx) -> int:
    """启动时把「有 journal、没 manifest」的批次补成可撤销批次（隔离区）。"""
    if not ctx.quarantine_dir.is_dir():
        return 0
    recovered = 0
    with _QUARANTINE_LOCK:
        try:
            dirs = [d for d in ctx.quarantine_dir.iterdir() if d.is_dir()]
        except OSError:
            return 0
        for d in dirs:
            jf, mf = d / "journal.json", d / "manifest.json"
            if not jf.is_file() or mf.is_file():
                continue
            try:
                j = json.loads(jf.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                try:
                    jf.unlink(missing_ok=True)
                except OSError:
                    pass
                continue
            entries = []
            for pl in j.get("planned", []):
                src, dst = Path(pl.get("src", "")), Path(pl.get("dst", ""))
                try:
                    if dst.exists():
                        e = {"src": str(src), "dst": str(dst),
                             "size": _du_size(dst) if dst.is_dir() else dst.stat().st_size,
                             "is_dir": dst.is_dir()}
                        if src.exists():
                            e["note"] = "原位置也有同名文件（跨卷移动中途崩溃的典型形态）"
                        entries.append(e)
                except OSError:
                    pass
            bid = j.get("batch") or j.get("id") or d.name
            manifest = {"batch": bid, "id": bid, "when": j.get("when", now_str()),
                        "kind": "recovered", "label": (j.get("label") or "") + "（崩溃恢复）",
                        "entries": entries, "bytes": sum(e["size"] for e in entries)}
            _save_json(mf, manifest)
            try:
                jf.unlink(missing_ok=True)
            except OSError:
                pass
            _tx_add(ctx, {"id": bid, "batch": bid, "kind": "recovered",
                          "when": manifest["when"], "label": manifest["label"],
                          "count": len(entries), "bytes": manifest["bytes"],
                          "manifest": str(mf), "cleanup_root": str(d)})
            recovered += 1
            ctx.log(f"recovered crashed batch {bid} ({len(entries)} entries)")
    return recovered


def quarantine_batch(ctx: Ctx, entries, kind="manual", label=""):
    """事务化隔离：预检 → journal → 移动 → 清单 → 统一索引；失败整批回滚。"""
    with _QUARANTINE_LOCK:
        bid = ""
        bdir = None
        files_dir = None
        for _attempt in range(3):
            cand = _batch_id(kind)
            cand_dir = ctx.quarantine_dir / cand / "files"
            try:
                cand_dir.mkdir(parents=True, exist_ok=False)
            except FileExistsError:
                continue
            bid, bdir, files_dir = cand, cand_dir.parent, cand_dir
            break
        if files_dir is None:
            return {"batch": "", "error": "无法创建隔离批次目录（连续 3 次批次号冲突）",
                    "count": 0, "bytes": 0}
        moves = []
        for e in entries:
            raw = e["path"] if isinstance(e, dict) else e
            try:
                src = Path(raw).expanduser()
                if src.is_symlink():          # 必须先判链接，resolve 之后就不是链接了
                    continue
                src = src.resolve()
                if not src.exists():
                    continue
                rel = str(src).lstrip(os.sep)
                dst = files_dir / rel
                i = 1
                while dst.exists():
                    dst = files_dir / f"{rel}.{i}"
                    i += 1
                moves.append({"src": src, "dst": dst})
            except Exception:  # noqa: BLE001
                continue
        if not moves:
            shutil.rmtree(bdir, ignore_errors=True)
            return {"batch": bid, "error": "没有任何可移动的条目", "count": 0, "bytes": 0}
        r = tx_commit(ctx, kind, bid, moves, bdir / "manifest.json",
                      label=label, cleanup_root=bdir, journal_path=bdir / "journal.json")
        if r.get("ok"):
            return {"batch": bid, "count": r["count"], "bytes": r["bytes"],
                    "when": r.get("when"), "kind": kind, "label": label}
        out = {"batch": bid, "count": r.get("count", 0), "bytes": r.get("bytes", 0),
               "error": r.get("error", "移动失败")}
        if r.get("rolled_back"):
            out["rolled_back"] = True
        if r.get("partial"):
            out["partial"] = True
        return out


def organize_files(ctx: Ctx, items):
    """把 Downloads 旧文件归档到 Downloads/归档/年-月/。"""
    dl = ctx.downloads
    month = datetime.now().strftime("%Y-%m")
    type_map = {
        "images": {".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".svg", ".psd"},
        "docs": {".pdf", ".md", ".docx", ".doc", ".xlsx", ".pptx", ".txt", ".csv", ".pages", ".key", ".numbers"},
        "archives": {".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".dmg", ".pkg", ".iso"},
        "media": {".mp4", ".mov", ".mkv", ".mp3", ".wav", ".m4a"},
    }
    moved = []
    for it in items:
        src = Path(it["path"])
        if not src.is_file():
            continue
        sub = "其它"
        for k, exts in type_map.items():
            if src.suffix.lower() in exts:
                sub = k
                break
        dst_dir = dl / "归档" / month / sub
        try:
            dl_rp = Path(os.path.realpath(str(dl)))
            dst_rp = Path(os.path.realpath(str(dst_dir)))
            if dst_dir.is_symlink() or (dst_rp != dl_rp
                                        and not str(dst_rp).startswith(str(dl_rp) + os.sep)):
                ctx.log(f"organize skipped symlink target {dst_dir}")
                continue
        except OSError:
            continue
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / src.name
        if dst.exists():
            dst = dst.with_name(f"{src.stem}-{int(time.time()%100000)}{src.suffix}")
        try:
            shutil.move(str(src), str(dst))
            moved.append({"src": str(src), "dst": str(dst)})
        except OSError as exc:
            ctx.log(f"organize failed {src}: {exc}")
    return moved


def apply_items(ctx: Ctx, ids, action="quarantine", scan_id=None):
    """按 pending id 应用；scan_id 用于拒绝过期的旧选择。"""
    if not isinstance(ids, (list, tuple)):
        return {"ok": False, "error": "ids 必须是数组"}
    pending = ctx.pending()
    if scan_id and pending.get("scan_id") and str(scan_id) != str(pending.get("scan_id")):
        return {"ok": False, "stale": True,
                "error": "扫描结果已更新，请刷新页面后重新选择"}
    if scan_running():
        return {"ok": False, "scanning": True,
                "error": "正在扫描，请等扫描完成再操作"}
    items = {it["id"]: it for it in pending.get("items", []) if isinstance(it, dict)}
    chosen = [items[i] for i in ids if i in items]
    if not chosen:
        return {"ok": False, "error": "没有选中任何条目"}
    if action == "quarantine":
        chosen = [it for it in chosen if it.get("action") == "quarantine"]
        if not chosen:
            return {"ok": False, "error": "没有可隔离的条目"}
        batch = quarantine_batch(ctx, chosen, kind="manual", label="网页确认清理")
        if batch.get("error"):
            return {"ok": False, "error": batch["error"]}
        moved = int(batch.get("count", 0) or 0)
        chosen_ids = {c["id"] for c in chosen}
        with ctx._lock:
            latest = ctx.pending()
            def keep(it):
                if it.get("id") not in chosen_ids:
                    return True
                # 移动失败/文件已不在的条目：存在就留给人重试，不存在就清掉
                try:
                    return Path(it.get("path", "")).exists()
                except OSError:
                    return False
            latest["items"] = [it for it in latest.get("items", []) if keep(it)]
            ctx.save_pending(latest)
        return {"ok": True, "batch": batch["batch"], "count": moved,
                "bytes": batch.get("bytes", 0)}
    if action == "organize":
        chosen = [it for it in chosen if it.get("action") == "organize"]
        if not chosen:
            return {"ok": False, "error": "没有可整理的条目"}
        moved = organize_files(ctx, chosen)
        if not moved:
            return {"ok": False, "error": "没有文件被移动（可能已不存在或目标不可写）"}
        moved_src = {os.path.realpath(str(m.get("src", ""))) for m in moved}
        chosen_ids = {c["id"] for c in chosen}
        total = 0
        for m in moved:
            try:
                total += os.path.getsize(m["dst"])
            except OSError:
                pass
        with ctx._lock:
            latest = ctx.pending()
            def keep_org(it):
                if it.get("id") not in chosen_ids:
                    return True
                try:
                    return os.path.realpath(str(it.get("path", ""))) not in moved_src
                except OSError:
                    return True
            latest["items"] = [it for it in latest.get("items", []) if keep_org(it)]
            ctx.save_pending(latest)
        return {"ok": True, "count": len(moved), "bytes": total}
    if action == "keep":
        with ctx._lock:
            pending = ctx.pending()
            by_id2 = {it["id"]: it for it in (pending.get("items") or [])}
            ignored = ctx.ignores()
            chosen_ids = set()
            for iid in ids:
                it = by_id2.get(iid)
                if not it:
                    continue
                ignored.append({"path": it["path"], "size": it["size"],
                                "mtime": it["mtime"], "when": now_str()})
                chosen_ids.add(it["id"])
            ctx.save_ignores(ignored)
            pending["items"] = [it for it in pending.get("items", [])
                                if it["id"] not in chosen_ids]
            ctx.save_pending(pending)
        return {"ok": True, "count": len(chosen_ids)}
    return {"ok": False, "error": f"未知操作 {action}"}


def undo_batch(ctx: Ctx, batch_id=None):
    """统一撤销（默认撤销最近一批隔离）。"""
    with _STATE_LOCK:
        rows = [r for r in _tx_rows(ctx) if r.get("kind") in _TX_QUARANTINE_KINDS]
        if not rows:
            return {"ok": False, "error": "没有可撤销的批次"}
        if not batch_id:
            batch_id = rows[-1]["id"]
        return tx_undo(ctx, batch_id)


def purge_batch(ctx: Ctx, batch_id: str):
    """永久删除某一批隔离文件（用户主动确认，不可恢复）。"""
    return tx_purge(ctx, batch_id)


def empty_quarantine(ctx: Ctx):
    """清空整个隔离区（用户主动确认，不可恢复）。"""
    with _STATE_LOCK, _state_file_lock(ctx):
        rows = [r for r in _tx_rows(ctx) if r.get("kind") in _TX_QUARANTINE_KINDS]
        removed, total, errors = 0, 0, []
        for b in rows:
            r = tx_purge(ctx, b["id"])
            if r.get("ok"):
                removed += 1
                total += r.get("bytes", 0)
            else:
                errors.append(r.get("error"))
        indexed = {r["id"] for r in _tx_rows(ctx)}
        orphans = 0
        orphan_bytes = 0
        try:
            for d in ctx.quarantine_dir.iterdir():
                if not d.is_dir():
                    continue
                if d.name not in indexed:
                    orphans += 1
                    try:
                        orphan_bytes += sum(os.path.getsize(os.path.join(dp, fn))
                                            for dp, _, fns in os.walk(d) for fn in fns)
                    except OSError:
                        pass
                    try:
                        shutil.rmtree(d)
                    except OSError as exc:
                        errors.append(f"孤儿目录 {d.name}: {exc}")
        except OSError as exc:
            errors.append(str(exc))
        ctx.log(f"empty quarantine: {removed} batches, orphans={orphans}, {human(total)}")
        return {"ok": not errors, "removed": removed, "bytes": total, "errors": errors,
                "orphans": orphans, "orphan_bytes": orphan_bytes}


def purge(ctx: Ctx, days=None):
    keep_days = int(days if days is not None else ctx.config["quarantine"]["keep_days"])
    cutoff = time.time() - keep_days * 86400
    removed = 0
    removed_bytes = 0
    errors = []
    # P1：purge 全程持锁，与 undo 串行；按当前索引逐批处理，失败保留索引行
    with _QUARANTINE_LOCK, _state_file_lock(ctx):
        rows = _tx_rows(ctx)
        keep_rows = []
        for b in rows:
            kind = b.get("kind") or "manual"
            if kind not in _TX_QUARANTINE_KINDS:
                keep_rows.append(b)
                continue
            bid = b["id"]
            bdir = Path(b.get("cleanup_root") or (ctx.quarantine_dir / bid))
            if not _under_dir(bdir, ctx.quarantine_dir):
                keep_rows.append(b)
                errors.append(f"{bid}: 清理目录越界，已跳过")
                continue
            if not bdir.exists():
                # 目录已被手工删掉：只清索引行
                continue
            try:
                if bdir.stat().st_mtime > cutoff:
                    keep_rows.append(b)
                    continue
                size = sum(os.path.getsize(os.path.join(dp, fn))
                           for dp, _, fns in os.walk(bdir) for fn in fns)
                shutil.rmtree(bdir)
            except OSError as exc:
                keep_rows.append(b)
                errors.append(f"{bid}: {exc}")
                continue
            removed += 1
            removed_bytes += size
        _tx_save_rows(ctx, keep_rows)
    ctx.log(f"purge: removed={removed} bytes={human(removed_bytes)}")
    out = {"ok": not errors, "removed": removed, "bytes": removed_bytes, "keep_days": keep_days}
    if errors:
        out["errors"] = errors[:10]
    return out


# --------------------------------------------------------------------------
# 通知 / 报告
# --------------------------------------------------------------------------
def notify(ctx: Ctx, title: str, msg: str):
    if not ctx.config.get("notify", True):
        return
    try:
        def _esc(x):
            return str(x).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
        script = f'display notification "{_esc(msg)}" with title "{_esc(title)}"'
        subprocess.run(["/usr/bin/osascript", "-e", script], capture_output=True, timeout=10)
    except Exception:  # noqa: BLE001
        pass


def do_scan(ctx: Ctx, dry_run=False):
    pending = scan(ctx, dry_run=dry_run)
    auto = pending.get("auto") or {}
    n = len(pending.get("items", []))
    if auto.get("count"):
        notify(ctx, "清理助手",
               f"自动隔离 {auto['count']} 项（{human(auto['bytes'])}）；"
               f"另有 {n} 项待确认" if n else f"自动隔离 {auto['count']} 项（{human(auto['bytes'])}）")
    elif n:
        notify(ctx, "清理助手", f"有 {n} 项待确认，运行 cleaner.py review 查看")
    return pending


# --------------------------------------------------------------------------
# 本地网页
# --------------------------------------------------------------------------
PAGE = r"""<!doctype html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/png" href="/icon.png">
<title>清理助手</title>
<style>
:root{
  --bg:#f4f1eb; --panel:#fbf9f4; --card:#fffdf9; --ink:#2b2722; --ink2:#6b6257;
  --mute:#9a9184; --line:#e7e1d5; --line2:#f0ece3;
  --accent:#7a6244; --accent-ink:#fff; --good:#3f7a55; --warn:#a8761f; --bad:#b4452f;
  --shadow:0 1px 2px rgba(60,45,25,.05),0 6px 18px rgba(60,45,25,.06);
  --r:12px;
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#1d1b18; --panel:#252220; --card:#2a2723; --ink:#eee9e0; --ink2:#c3bbae;
    --mute:#8f877a; --line:#3a352f; --line2:#332f29;
    --accent:#d8c3a0; --accent-ink:#2a241c; --shadow:0 1px 2px rgba(0,0,0,.35),0 10px 26px rgba(0,0,0,.35);
  }
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--ink);
  font:13.5px/1.65 -apple-system,BlinkMacSystemFont,"PingFang SC","Helvetica Neue",sans-serif;
  -webkit-font-smoothing:antialiased}
.app{display:flex;height:100vh;overflow:hidden}

/* ---------- 侧边栏 ---------- */
.sidebar{width:218px;flex:0 0 218px;background:linear-gradient(180deg,var(--panel),var(--card));
  border-right:1px solid var(--line);display:flex;flex-direction:column;padding:14px 12px}
.brand{display:flex;gap:10px;align-items:center;padding:6px 8px 14px}
.brand img{width:34px;height:34px;border-radius:9px;box-shadow:var(--shadow)}
.brand b{display:block;font-size:14.5px;letter-spacing:.3px}
.brand small{display:block;color:var(--mute);font-size:11px;margin-top:-2px}
nav{display:flex;flex-direction:column;gap:3px}
.nav-btn{display:flex;align-items:center;gap:9px;border:0;background:transparent;color:var(--ink2);
  padding:8px 10px;border-radius:9px;font:inherit;text-align:left;cursor:pointer}
.nav-btn:hover{background:var(--line2)}
.nav-btn.active{background:var(--accent);color:var(--accent-ink);font-weight:600}
.nav-btn .ico{width:18px;text-align:center;font-size:15px}
.nav-btn .n{margin-left:auto;font-size:11px;opacity:.75;font-variant-numeric:tabular-nums}
.sidebar-foot{margin-top:auto;padding:10px 8px 4px;border-top:1px solid var(--line2);
  color:var(--mute);font-size:11.5px;line-height:1.7}
.sidebar-foot b{color:var(--ink2);font-weight:600}

/* ---------- 主区 ---------- */
main{flex:1;min-width:0;display:flex;flex-direction:column;overflow:hidden}
.head{padding:18px 24px 10px;display:flex;align-items:flex-end;gap:12px}
.head h1{margin:0;font-size:19px;letter-spacing:.3px}
.head .sub{color:var(--mute);font-size:12px;margin-left:2px}
.head .spacer{flex:1}
.content{flex:1;overflow-y:auto;padding:6px 24px 96px}
.panel{display:none}.panel.on{display:block}

/* 卡片 */
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  padding:11px 13px;box-shadow:var(--shadow)}
.card .k{color:var(--mute);font-size:11.5px}
.card .v{font-size:19px;font-weight:650;margin-top:1px;font-variant-numeric:tabular-nums}
.card .v small{font-size:11.5px;font-weight:400;color:var(--mute);margin-left:3px}

/* 提示条 */
.notice{border:1px solid #e7d3a7;background:#fbf1dc;color:#7a5d1e;border-radius:var(--r);
  padding:10px 13px;margin-bottom:14px;font-size:12.5px;display:none}
.notice.show{display:block}
.notice b{color:#5f4a19}
.notice button{margin-left:8px}

/* 分组 */
.group{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  box-shadow:var(--shadow);margin-bottom:12px;overflow:hidden}
.group-head{display:flex;align-items:center;gap:10px;padding:11px 14px;cursor:pointer;
  border-bottom:1px solid var(--line2);user-select:none}
.group-head:hover{background:var(--panel)}
.group-head .t{font-weight:640}
.group-head .meta{color:var(--mute);font-size:11.5px}
.group-head .spacer{flex:1}
.group-head .caret{color:var(--mute);transition:.2s;font-size:11px}
.group.collapsed .caret{transform:rotate(-90deg)}
.group.collapsed .rows{display:none}
.rows{max-height:340px;overflow-y:auto}
.row{display:flex;gap:11px;padding:8px 14px;border-bottom:1px solid var(--line2);
  align-items:flex-start;cursor:default}
.row:last-child{border-bottom:0}
.row:hover{background:var(--panel)}
.row .chk{margin-top:3px}
.row .body{flex:1;min-width:0}
.row .p{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;
  color:var(--ink2);word-break:break-all;line-height:1.5}
.row .why{color:var(--mute);font-size:11.5px;margin-top:1px}
.row .sz{color:var(--ink2);font-size:11.5px;white-space:nowrap;padding-top:1px}
.tag{display:inline-block;font-size:10.5px;padding:0 6px;border-radius:5px;
  background:#f0e0d8;color:var(--bad);margin-left:6px;vertical-align:1px}
.tag.sens{background:#efe4cf;color:#7a5a25}
.tag.sys{background:#e6e1d8;color:var(--mute)}
.empty{color:var(--mute);text-align:center;padding:40px 0;font-size:13px}
.expl{margin-top:3px;font-size:11.5px}
.expl .more,.expl .more-left{color:var(--accent);cursor:pointer;border-bottom:1px dashed color-mix(in srgb,var(--accent) 45%,transparent)}
.expl .body2{margin-top:5px;padding:8px 10px;background:var(--panel);border:1px solid var(--line2);
  border-radius:8px;line-height:1.65;color:var(--ink2)}
.expl .body2 b{color:var(--ink)}
.expl .body2 .row2{margin:2px 0}
.safety{display:inline-block;font-size:10.5px;padding:0 6px;border-radius:5px;margin-left:6px;vertical-align:1px}
.safety.safe{background:#e5f0e6;color:#3a7a4d}
.safety.review{background:#f6ecd6;color:#8a6a1f}
.safety.risky{background:#f8e2db;color:#a8513c}
.safety.none{background:#e9e5dc;color:var(--mute)}
.reveal{font-size:11px;color:var(--mute);cursor:pointer;margin-left:8px;border-bottom:1px dashed var(--line)}
.reveal:hover{color:var(--accent)}

/* 按钮 */
button{font:inherit;cursor:pointer}
.btn{border:1px solid var(--line);background:var(--card);color:var(--ink);
  padding:6px 13px;border-radius:8px}
.btn:hover{background:var(--panel)}
.btn.primary{background:var(--accent);color:var(--accent-ink);border-color:transparent;font-weight:600}
.btn.primary:hover{filter:brightness(1.06)}
.btn.ghost{border-color:transparent;background:transparent;color:var(--ink2)}
.btn.ghost:hover{background:var(--line2)}
.btn.danger{color:var(--bad);border-color:#e5c3b8}
.btn.danger:hover{background:#fbefe9}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn.sm{padding:3px 9px;font-size:12px;border-radius:7px}

/* 底部操作条 */
.actionbar{position:fixed;left:218px;right:0;bottom:0;display:flex;gap:10px;align-items:center;
  padding:12px 24px;background:color-mix(in srgb,var(--card) 88%,transparent);
  backdrop-filter:blur(12px);border-top:1px solid var(--line)}
.actionbar .sel{color:var(--mute);font-size:12.5px}
.actionbar .spacer{flex:1}
.actionbar.hidden{display:none}

/* 卸载页 */
.unwrap{display:grid;grid-template-columns:290px 1fr;gap:14px;min-height:0}
.applist{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  overflow:hidden;box-shadow:var(--shadow);display:flex;flex-direction:column;max-height:calc(100vh - 150px)}
.search{padding:9px 11px;border-bottom:1px solid var(--line2)}
.search input{width:100%;border:1px solid var(--line);background:var(--panel);color:var(--ink);
  border-radius:8px;padding:6px 10px;font:inherit;outline:none}
.search input:focus{border-color:var(--accent)}
.apps{overflow-y:auto;padding:5px}
.app-item{display:flex;gap:9px;align-items:center;padding:7px 8px;border-radius:9px;cursor:pointer}
.app-item:hover{background:var(--line2)}
.app-item.on{background:var(--accent);color:var(--accent-ink)}
.app-item.on .a-meta{color:color-mix(in srgb,var(--accent-ink) 72%,transparent)}
.app-item .tile{width:30px;height:30px;border-radius:8px;flex:0 0 30px;display:grid;place-items:center;
  font-weight:700;font-size:13px;color:#fff;background:linear-gradient(145deg,#b79a72,#7a6244)}
.app-item.on .tile{background:rgba(255,255,255,.22);color:var(--accent-ink)}
.app-item .a-body{min-width:0;flex:1}
.app-item .a-name{font-size:12.5px;font-weight:560;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.app-item .a-meta{font-size:10.5px;color:var(--mute);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.detail{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  box-shadow:var(--shadow);padding:16px;overflow-y:auto;max-height:calc(100vh - 150px)}
.detail .dhead{display:flex;gap:12px;align-items:center;margin-bottom:4px}
.detail .dhead .tile{width:44px;height:44px;border-radius:11px;display:grid;place-items:center;
  font-weight:700;font-size:18px;color:#fff;background:linear-gradient(145deg,#b79a72,#7a6244)}
.detail h2{margin:0;font-size:17px}
.detail .dmeta{color:var(--mute);font-size:11.5px}
.detail .warn{color:var(--warn);font-size:12px;margin:10px 0}
.detail .lef{margin-top:12px;border-top:1px solid var(--line2);padding-top:10px}
.detail .actions{display:flex;gap:9px;align-items:center;margin-top:14px;flex-wrap:wrap}
.hint{color:var(--mute);font-size:11.5px}

/* 安全图例 */
.legend{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:11.5px;
  color:var(--mute);margin:0 0 10px}
.legend .safety{font-size:10.5px}
/* 确认弹层 */
.ask{position:fixed;inset:0;background:rgba(43,37,28,.34);backdrop-filter:blur(4px);
  display:flex;align-items:center;justify-content:center;z-index:120}
.ask-box{width:420px;max-width:calc(100vw - 80px);background:var(--card);border-radius:14px;
  box-shadow:0 20px 50px rgba(43,37,28,.22);padding:18px 20px 14px;animation:gpop .16s ease}
.ask-msg{font-size:13.5px;line-height:1.8;color:var(--ink2);white-space:pre-wrap}
.ask-btns{display:flex;justify-content:flex-end;gap:8px;margin-top:16px}

/* 使用指引 */
.guide{position:fixed;inset:0;background:rgba(43,37,28,.38);backdrop-filter:blur(6px);
  display:flex;align-items:center;justify-content:center;z-index:100}
.guide[hidden]{display:none}
.guide-box{width:560px;max-width:calc(100vw - 80px);background:var(--card);border-radius:18px;
  box-shadow:0 24px 60px rgba(43,37,28,.25);overflow:hidden;animation:gpop .2s ease}
@keyframes gpop{from{opacity:0;transform:translateY(10px) scale(.98)}to{opacity:1;transform:none}}
.guide-head{display:flex;align-items:center;justify-content:space-between;padding:16px 20px 0}
.guide-head .gstep{font-size:11.5px;color:var(--mute);letter-spacing:.5px}
.gx{border:0;background:transparent;color:var(--mute);font-size:15px;cursor:pointer;padding:4px 6px;border-radius:7px}
.gx:hover{background:var(--line2);color:var(--ink)}
.guide-body{padding:10px 24px 6px;min-height:228px}
.guide-body .gicon{width:44px;height:44px;border-radius:12px;background:var(--accent-soft);
  display:grid;place-items:center;font-size:22px;margin-bottom:12px}
.guide-body h2{margin:0 0 8px;font-size:18px;font-weight:650;color:var(--ink)}
.guide-body p{margin:0 0 8px;font-size:13px;line-height:1.85;color:var(--ink2)}
.guide-body ul{margin:4px 0 0;padding-left:18px;font-size:13px;line-height:1.9;color:var(--ink2)}
.guide-body li b{color:var(--ink)}
.guide-body .tip{background:var(--panel);border:1px solid var(--line2);border-radius:9px;
  padding:8px 11px;font-size:12px;color:var(--ink2);margin-top:10px;line-height:1.7}
.guide-foot{display:flex;align-items:center;justify-content:space-between;padding:10px 20px 18px}
.dots{display:flex;gap:6px}
.dots i{width:7px;height:7px;border-radius:50%;background:var(--line);transition:background .15s,transform .15s}
.dots i.on{background:var(--accent);transform:scale(1.15)}
.gbtns{display:flex;gap:8px}
.guide-hint{position:absolute;right:16px;bottom:14px;font-size:11.5px;color:var(--mute)}
.side-help{display:flex;align-items:center;gap:8px;padding:8px 10px;margin:0 10px 8px;
  border-radius:8px;font-size:12px;color:var(--mute);cursor:pointer;transition:background .12s}
.side-help:hover{background:var(--line2);color:var(--ink)}
/* 动效与细节 */
.panel{animation:fadein .18s ease}
@keyframes fadein{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:none}}
.row{transition:background .12s}
.row:hover{background:color-mix(in srgb,var(--accent) 4%,transparent)}
.app-item{transition:transform .12s,background .12s}
.app-item:hover{transform:translateX(2px)}
.tile{position:relative;overflow:hidden}
.tile span{display:grid;place-items:center;width:100%;height:100%}
.tile img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
.skel{background:linear-gradient(90deg,var(--line2) 25%,#f7f3ea 50%,var(--line2) 75%);
  background-size:200% 100%;animation:sh 1.2s linear infinite;border-radius:6px}
@keyframes sh{0%{background-position:200% 0}100%{background-position:-200% 0}}
.toast{animation:up .16s ease}
@keyframes up{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.tag.ok{background:#e5f0e6;color:#3a7a4d}
.tag.caution{background:#f6ecd6;color:#8a6a1f}
.tag.no{background:#f8e2db;color:#a8513c}
.safety{display:inline-block;font-size:10.5px;padding:0 7px;border-radius:5px;vertical-align:1px}
.safety.safe{background:#e5f0e6;color:#3a7a4d}
.safety.caution{background:#f6ecd6;color:#8a6a1f}
.safety.unsafe{background:#f8e2db;color:#a8513c}
.appdesc{background:var(--panel);border:1px solid var(--line2);border-radius:10px;
  padding:10px 12px;margin:8px 0;line-height:1.75;font-size:12.5px;color:var(--ink2)}
.appdesc b{color:var(--ink)}
.toolrow{display:flex;gap:8px;align-items:center;margin:0 0 10px}
.toolrow .search{flex:0 1 260px;height:30px;padding:0 10px;border:1px solid var(--line);
  border-radius:8px;background:var(--card);font:12.5px var(--sans);color:var(--ink);outline:none}
.toolrow .search:focus{border-color:var(--accent)}
.toolrow .sel{height:30px;padding:0 8px;border:1px solid var(--line);border-radius:8px;
  background:var(--card);font:12.5px var(--sans);color:var(--ink2);outline:none}
.toolrow .grow{flex:1}
.btn.del{color:#a8513c;border-color:#eccfc5}
.btn.del:hover{background:#fbeee9;border-color:#d9a99b}
/* 整理页 */
.orgbar{display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap}
.orgpath{font-size:12px;color:var(--ink2);font-family:ui-monospace,Menlo,monospace;
  background:var(--panel);border:1px solid var(--line2);border-radius:8px;padding:4px 10px;
  max-width:520px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chips{display:flex;gap:6px}
.chip{border:1px solid var(--line);background:var(--card);color:var(--ink2);
  border-radius:16px;padding:5px 12px;font-size:12px;cursor:pointer;transition:all .12s}
.chip.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.chip:hover{border-color:var(--accent)}
.ogroup{border-top:1px solid var(--line2);padding:7px 2px}
.ogroup:first-child{border-top:0}
.ogroup .gh{display:flex;align-items:center;gap:8px;font-size:12.5px}
.ogroup .gh .f{font-weight:600;color:var(--ink)}
.ogroup .gh .c{color:var(--mute);font-size:11.5px}
.ogroup .gh .b{margin-left:auto;color:var(--ink2);font-variant-numeric:tabular-nums}
.ogroup details{margin:4px 0 0 4px}
.ogroup summary{cursor:pointer;font-size:11.5px;color:var(--accent);list-style:none}
.ogroup summary::-webkit-details-marker{display:none}
.ogroup .fl{font-size:11px;color:var(--mute);padding:2px 0 0 14px;line-height:1.7;
  font-family:ui-monospace,Menlo,monospace}
/* AI 副产物 */
.aisec{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  box-shadow:var(--shadow);padding:14px 16px;margin-bottom:14px}
.aihead{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.aihead .t{font-size:14px;font-weight:650;color:var(--ink)}
.aihead .meta{font-size:11.5px;color:var(--mute)}
.aibadge{display:inline-block;font-size:10.5px;padding:0 6px;border-radius:5px;margin-left:4px}
.aibadge.read{background:#e5f0e6;color:#3a7a4d}
.aibadge.unread{background:#f6ecd6;color:#8a6a1f}
.airow{display:flex;align-items:center;gap:10px;padding:6px 2px;
  border-top:1px solid var(--line2);font-size:12.5px}
.airow .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
  font-family:ui-monospace,Menlo,monospace;font-size:11.5px;color:var(--ink2)}
.airow .sz{width:80px;text-align:right;font-variant-numeric:tabular-nums;color:var(--ink2)}
.airow .dt{width:72px;text-align:right;font-size:11px;color:var(--mute)}
.aiactions{display:flex;gap:8px;justify-content:flex-end;margin-top:10px}
/* AI 工作台 */
.hcard{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  box-shadow:var(--shadow);padding:14px 16px;margin-bottom:12px}
.hhead{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.hhead .nm{font-size:15px;font-weight:650;color:var(--ink)}
.hhead .root{font-size:11.5px;color:var(--mute);font-family:ui-monospace,Menlo,monospace}
.hhead .sz{font-size:13px;font-weight:600;color:var(--ink2);margin-left:auto;font-variant-numeric:tabular-nums}
.hrow{display:flex;align-items:center;gap:10px;padding:6px 2px;border-top:1px solid var(--line2);font-size:12.5px}
.hrow:first-child{border-top:0}
.hrow .lb{width:104px;color:var(--ink)}
.hrow .sz2{width:78px;text-align:right;font-variant-numeric:tabular-nums;color:var(--ink2)}
.hrow .why{flex:1;color:var(--mute);font-size:11.5px;line-height:1.5}
.hrow.locked .lb{color:var(--mute)}
.hsess{margin-top:8px;border-top:1px dashed var(--line2);padding-top:8px}
.hsess summary{cursor:pointer;font-size:12px;color:var(--accent);list-style:none}
.hsess summary::-webkit-details-marker{display:none}
.hsess summary:before{content:"▸ ";color:var(--mute)}
.hsess[open] summary:before{content:"▾ "}
.hsess .srow{display:flex;gap:10px;padding:3px 6px 3px 14px;font-size:12px;color:var(--ink2)}
.hsess .srow .n{flex:1;font-family:ui-monospace,Menlo,monospace;font-size:11px;color:var(--mute)}
.hsess .srow .v{font-variant-numeric:tabular-nums}
.mrow{display:flex;align-items:center;gap:10px;padding:6px 2px;border-top:1px solid var(--line2);font-size:12.5px}
.mrow:first-child{border-top:0}
.mrow .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--ink2)}
.mrow .v{width:88px;text-align:right;font-variant-numeric:tabular-nums;color:var(--ink2)}
.hinfo{background:var(--panel);border:1px solid var(--line2);border-radius:9px;
  padding:8px 11px;font-size:12px;color:var(--ink2);margin-bottom:12px;line-height:1.7}
.safety.safe{background:#e5f0e6;color:#3a7a4d}
.safety.review{background:#f6ecd6;color:#8a6a1f}
.safety.rebuild{background:#e6ecf5;color:#4a6288}
.safety.keep{background:#eeeae2;color:#8a8278}
/* 存储页 */
.storage{display:grid;grid-template-columns:260px 1fr;gap:18px;align-items:start}
.donut-wrap{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  box-shadow:var(--shadow);padding:18px;display:flex;flex-direction:column;align-items:center;gap:6px}
.donut{position:relative;width:190px;height:190px}
.donut svg{transform:rotate(-90deg)}
.donut .ctr{position:absolute;inset:0;display:grid;place-items:center;text-align:center}
.donut .ctr b{font-size:26px;display:block;line-height:1.1}
.donut .ctr span{font-size:11px;color:var(--mute)}
.donut .cap{font-size:12px;color:var(--mute);margin-top:4px}
.stbar{display:flex;height:16px;border-radius:8px;overflow:hidden;background:#e9e2d4;
  margin:10px 0 4px;width:100%;border:1px solid var(--line2)}
.stbar i{display:block;height:100%}
.stcats{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  box-shadow:var(--shadow);padding:14px 16px}
.strow{display:flex;align-items:center;gap:10px;padding:7px 2px;border-bottom:1px solid var(--line2)}
.strow:last-child{border-bottom:0}
.dot{width:10px;height:10px;border-radius:3px;flex:0 0 10px}
.strow .nm{width:120px;font-size:12.5px}
.strow .b{flex:1;height:6px;background:var(--line2);border-radius:3px;overflow:hidden}
.strow .b i{display:block;height:100%;border-radius:3px}
.strow .v{width:86px;text-align:right;font-size:12px;color:var(--ink2);font-variant-numeric:tabular-nums}
.strow .pc{width:52px;text-align:right;font-size:11.5px;color:var(--mute);font-variant-numeric:tabular-nums}
.sthead{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px}
.sthead .t{font-weight:600;font-size:13.5px}
/* 关于页 */
.about{max-width:640px}
.about .logo{width:64px;height:64px;border-radius:16px;box-shadow:var(--shadow);margin-bottom:12px}
.about h2{margin:0 0 2px;font-size:18px}
.about .ver{color:var(--mute);font-size:12px;margin-bottom:16px}
.about ul{margin:0;padding-left:18px;color:var(--ink2)}
.about li{margin:4px 0}
.about .box{background:var(--card);border:1px solid var(--line);border-radius:var(--r);
  padding:14px 16px;box-shadow:var(--shadow);margin:12px 0}
.about code{background:var(--line2);padding:1px 5px;border-radius:4px;font-size:11.5px}

/* toast */
#toast{position:fixed;left:50%;bottom:80px;transform:translate(-50%,10px);background:var(--ink);
  color:var(--bg);padding:9px 16px;border-radius:9px;font-size:12.5px;opacity:0;transition:.22s;
  pointer-events:none;z-index:50;box-shadow:var(--shadow)}
#toast.show{opacity:1;transform:translate(-50%,0)}
#prog{display:none;height:3px;margin:0 24px 0;background:var(--line2);border-radius:3px;overflow:hidden}
#prog.on{display:block}
#prog i{display:block;height:100%;width:32%;background:var(--accent);border-radius:3px;
  animation:indet 1.1s ease-in-out infinite}
@keyframes indet{0%{margin-left:-32%}100%{margin-left:100%}}
kbd{font:11px ui-monospace,Menlo,monospace;border:1px solid var(--line);border-bottom-width:2px;
  border-radius:4px;padding:0 4px;background:var(--panel)}
@media (max-width:820px){
  .sidebar{width:64px;flex:0 0 64px}
  .brand b,.brand small,.nav-btn span.lbl,.sidebar-foot{display:none}
  .nav-btn{justify-content:center}
  .actionbar{left:64px}
  .unwrap{grid-template-columns:1fr}
}

/* ==========================================================================
   v2.9 视觉精修（覆盖层，不动结构/JS）
   设计语言：暖纸感、低对比边框、克制阴影、清晰层级、120ms 微交互
   ========================================================================== */
:root{
  color-scheme: light dark;
  --bg:#f3f0e9;
  --panel:#faf7f0;
  --card:#fffdf8;
  --ink:#241f19;
  --ink2:#5f574c;
  --mute:#8f8678;
  --line:#e5ded0;
  --line2:#f0ebdf;
  --accent:#6d563a;
  --accent-deep:#57452e;
  --accent-ink:#fffaf0;
  --accent-soft:color-mix(in srgb, var(--accent) 12%, transparent);
  --good:#376b4c;
  --warn:#9a6a19;
  --bad:#a24330;
  --r:14px;
  --r-sm:10px;
  --shadow:0 1px 1px rgba(48,36,20,.04), 0 8px 24px -12px rgba(48,36,20,.18);
  --shadow-md:0 2px 4px rgba(48,36,20,.05), 0 18px 40px -18px rgba(48,36,20,.28);
  --sans:-apple-system,BlinkMacSystemFont,"PingFang SC","Helvetica Neue",sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,monospace;
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#171513; --panel:#1f1c19; --card:#26221e; --ink:#f1ece2; --ink2:#c8c0b2;
    --mute:#92897b; --line:#352f28; --line2:#2c2722;
    --accent:#d8bd95; --accent-deep:#c7a97e; --accent-ink:#241d14;
    --accent-soft:color-mix(in srgb, var(--accent) 16%, transparent);
    --shadow:0 1px 1px rgba(0,0,0,.4), 0 10px 30px -14px rgba(0,0,0,.7);
    --shadow-md:0 2px 6px rgba(0,0,0,.45), 0 24px 50px -20px rgba(0,0,0,.8);
  }
}
html,body{height:100%}
body{
  background:
    radial-gradient(1100px 700px at 8% -12%, color-mix(in srgb, #fff 55%, transparent) 0%, transparent 55%),
    radial-gradient(900px 620px at 108% 4%, color-mix(in srgb, var(--accent) 7%, transparent) 0%, transparent 52%),
    var(--bg);
  font-family:var(--sans);
  font-size:13.5px;
  line-height:1.7;
  letter-spacing:.005em;
}
@media (prefers-color-scheme:dark){
  body{background:
    radial-gradient(1000px 700px at 10% -10%, color-mix(in srgb, #fff 5%, transparent) 0%, transparent 55%),
    radial-gradient(800px 600px at 105% 0%, color-mix(in srgb, var(--accent) 9%, transparent) 0%, transparent 50%),
    var(--bg);}
}
::selection{background:color-mix(in srgb, var(--accent) 26%, transparent);color:var(--ink)}
:focus-visible{outline:2px solid color-mix(in srgb,var(--accent) 52%, transparent);outline-offset:2px;border-radius:6px}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:color-mix(in srgb,var(--mute) 26%, transparent);border-radius:8px;border:3px solid transparent;background-clip:padding-box}
::-webkit-scrollbar-thumb:hover{background:color-mix(in srgb,var(--mute) 40%, transparent);background-clip:padding-box}
::-webkit-scrollbar-track{background:transparent}

/* 侧边栏 */
.sidebar{
  width:224px;flex:0 0 224px;
  background:color-mix(in srgb, var(--panel) 94%, transparent);
  border-right:1px solid color-mix(in srgb,var(--line) 90%, transparent);
  padding:16px 12px 12px;
  backdrop-filter:blur(18px);
}
.brand{padding:4px 8px 16px;gap:11px}
.brand img{width:36px;height:36px;border-radius:10px;box-shadow:0 6px 16px -8px rgba(48,36,20,.5),0 1px 0 rgba(255,255,255,.35) inset}
.brand b{font-size:14.5px;font-weight:680;letter-spacing:.2px}
.brand small{font-size:10.5px;letter-spacing:.4px;text-transform:uppercase;margin-top:1px}
nav{gap:2px}
.nav-btn{
  padding:8px 10px;border-radius:10px;color:var(--ink2);font-weight:520;
  transition:background .12s ease,color .12s ease,transform .12s ease;
}
.nav-btn:hover{background:color-mix(in srgb,var(--accent) 7%, transparent);color:var(--ink)}
.nav-btn.active{
  background:linear-gradient(180deg,var(--accent),var(--accent-deep));
  color:var(--accent-ink);font-weight:620;
  box-shadow:0 8px 20px -12px color-mix(in srgb,var(--accent) 75%, transparent), 0 1px 0 rgba(255,255,255,.18) inset;
}
.nav-btn.active .n{opacity:.9}
.nav-btn .ico{width:19px;font-size:15px;filter:saturate(.9)}
.sidebar-foot{border-top:1px solid var(--line2);padding-top:12px;font-size:11px;letter-spacing:.01em}
.side-help{border-radius:9px}

/* 顶栏 */
.head{padding:20px 28px 10px;align-items:center}
.head h1{font-size:20px;font-weight:680;letter-spacing:-.01em}
.head .sub{font-size:11.5px;letter-spacing:.02em;color:var(--mute)}
.content{padding:8px 28px 100px}
.actionbar{left:224px;padding:12px 28px;border-top:1px solid var(--line);
  background:color-mix(in srgb,var(--card) 82%, transparent);backdrop-filter:blur(20px) saturate(120%);
  box-shadow:0 -10px 30px -22px rgba(48,36,20,.35)}

/* 指标卡 */
.cards{gap:12px;margin-bottom:16px}
.card{padding:13px 15px;border-radius:var(--r);border-color:color-mix(in srgb,var(--line) 86%, transparent);
  background:linear-gradient(180deg,color-mix(in srgb,var(--card) 92%, #fff) 0%, var(--card) 100%);
  transition:transform .14s ease, box-shadow .14s ease, border-color .14s ease}
.card:hover{transform:translateY(-1px);box-shadow:var(--shadow-md);border-color:color-mix(in srgb,var(--accent) 22%, var(--line))}
.card .k{font-size:11px;letter-spacing:.04em;text-transform:uppercase;color:var(--mute)}
.card .v{font-size:21px;font-weight:680;letter-spacing:-.02em;margin-top:2px}
.card .v small{font-size:11px;letter-spacing:0}

/* 提示 / 分组 / 行 */
.notice{border-radius:12px;box-shadow:0 1px 0 rgba(255,255,255,.4) inset}
.group,.hcard,.aisec,.stcats,.donut-wrap,.detail,.applist,.about .box{
  border-color:color-mix(in srgb,var(--line) 88%, transparent);
  box-shadow:var(--shadow);
}
.group{transition:box-shadow .14s ease}
.group:hover{box-shadow:var(--shadow-md)}
.group-head{padding:12px 15px;border-bottom-color:var(--line2)}
.group-head .t{font-weight:640;letter-spacing:-.005em}
.rows{max-height:min(380px,52vh)}
.row{padding:9px 15px;transition:background .12s ease}
.row:hover{background:color-mix(in srgb,var(--accent) 6%, transparent)}
.row .p{font-family:var(--mono);font-size:11px;line-height:1.55}
.row .why{font-size:11px}
.tag,.safety,.aibadge{border:1px solid transparent;font-weight:560;letter-spacing:.02em;
  padding:1px 7px;border-radius:6px}
.safety.safe{background:color-mix(in srgb,var(--good) 12%, transparent);color:var(--good);border-color:color-mix(in srgb,var(--good) 18%, transparent)}
.safety.review,.tag.caution{background:color-mix(in srgb,var(--warn) 13%, transparent);color:var(--warn);border-color:color-mix(in srgb,var(--warn) 20%, transparent)}
.safety.risky,.safety.unsafe,.tag.no{background:color-mix(in srgb,var(--bad) 12%, transparent);color:var(--bad);border-color:color-mix(in srgb,var(--bad) 18%, transparent)}
.safety.none,.tag.sys{background:color-mix(in srgb,var(--mute) 10%, transparent);color:var(--mute)}
.tag.ok{background:color-mix(in srgb,var(--good) 12%, transparent);color:var(--good);border-color:color-mix(in srgb,var(--good) 18%, transparent)}
.empty{padding:52px 0;font-size:12.5px;letter-spacing:.02em;opacity:.9}
.expl .body2{background:color-mix(in srgb,var(--panel) 80%, transparent);border-color:var(--line2);border-radius:10px}
.expl .more,.expl .more-left,.reveal{border-bottom-color:color-mix(in srgb,var(--accent) 35%, transparent)}
.expl .more:hover,.expl .more-left:hover,.reveal:hover{color:var(--ink)}

/* 按钮 */
.btn{height:32px;padding:0 14px;border-radius:var(--r-sm);border-color:var(--line);
  background:var(--card);color:var(--ink);font-weight:550;letter-spacing:.01em;
  transition:background .12s ease,border-color .12s ease,transform .08s ease,box-shadow .12s ease}
.btn:hover{background:color-mix(in srgb,var(--accent) 6%, var(--card));border-color:color-mix(in srgb,var(--accent) 22%, var(--line))}
.btn:active{transform:scale(.985)}
.btn.primary{
  background:linear-gradient(180deg,var(--accent),var(--accent-deep));
  border-color:transparent;color:var(--accent-ink);font-weight:620;
  box-shadow:0 8px 18px -12px color-mix(in srgb,var(--accent) 80%, transparent), 0 1px 0 rgba(255,255,255,.16) inset;
}
.btn.primary:hover{filter:brightness(1.05)}
.btn.ghost:hover{background:color-mix(in srgb,var(--accent) 7%, transparent)}
.btn.danger{color:var(--bad);border-color:color-mix(in srgb,var(--bad) 24%, var(--line))}
.btn.danger:hover{background:color-mix(in srgb,var(--bad) 8%, transparent)}
.btn.sm{height:26px;padding:0 10px;font-size:11.5px;border-radius:8px}

/* 输入 */
.search input,.toolrow .search,.toolrow .sel{
  height:34px;border-radius:10px;background:var(--card);border-color:var(--line);
  font-family:var(--sans);font-size:12.5px;transition:border-color .12s ease,box-shadow .12s ease}
.search input:focus,.toolrow .search:focus,.toolrow .sel:focus{
  border-color:color-mix(in srgb,var(--accent) 50%, var(--line));
  box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 12%, transparent);outline:none}
.search{padding:10px 12px}
input[type=checkbox]{accent-color:var(--accent);width:15px;height:15px}

/* 卸载 / 整理 / AI / 存储 */
.applist,.detail{padding:15px}
.app-item{padding:8px 9px;border-radius:10px}
.app-item:hover{background:color-mix(in srgb,var(--accent) 7%, transparent)}
.app-item.on{background:linear-gradient(180deg,var(--accent),var(--accent-deep));color:var(--accent-ink);box-shadow:0 6px 16px -12px color-mix(in srgb,var(--accent) 80%, transparent)}
.app-item.on .a-meta{color:color-mix(in srgb,var(--accent-ink) 72%, transparent)}
.detail h2{letter-spacing:-.01em}
.chip{padding:5px 13px;border-radius:999px;font-weight:520}
.chip.on{background:linear-gradient(180deg,var(--accent),var(--accent-deep));border-color:transparent;color:var(--accent-ink)}
.orgpath{background:color-mix(in srgb,var(--panel) 78%, transparent);font-size:11.5px}
.airow,.hrow,.mrow{padding:7px 3px}
.airow:hover,.hrow:hover,.mrow:hover{background:color-mix(in srgb,var(--accent) 4%, transparent)}
.aibadge.read{background:color-mix(in srgb,var(--good) 12%, transparent);color:var(--good)}
.aibadge.unread{background:color-mix(in srgb,var(--warn) 14%, transparent);color:var(--warn)}
.hcard .hhead .nm,.aihead .t{letter-spacing:-.01em}
.hinfo{background:color-mix(in srgb,var(--panel) 76%, transparent);border-radius:10px}
.hsess summary,.ogroup summary{color:var(--accent);font-weight:550}
.strow{padding:8px 3px}
.strow .b{height:7px;border-radius:999px}
.strow .b i{border-radius:999px}
.donut .ctr b{letter-spacing:-.03em}
.stbar{height:14px;border-radius:999px;border:0;background:var(--line2)}
.stbar i{border-radius:999px}

/* 弹层 / 引导 / 遮罩 */
.ask,.guide{background:color-mix(in srgb, #1c1712 42%, transparent);backdrop-filter:blur(8px) saturate(110%)}
.ask-box{border-radius:18px;border:1px solid color-mix(in srgb,var(--line) 80%, transparent);
  box-shadow:0 30px 80px -24px rgba(30,22,12,.45),0 1px 0 rgba(255,255,255,.4) inset;
  padding:20px 22px 16px;animation:pop .18s cubic-bezier(.2,.9,.3,1)}
.guide-box{border-radius:22px;border:1px solid color-mix(in srgb,var(--line) 78%, transparent);
  box-shadow:0 40px 100px -30px rgba(30,22,12,.55),0 1px 0 rgba(255,255,255,.4) inset;
  animation:pop .22s cubic-bezier(.2,.9,.3,1)}
@keyframes pop{from{opacity:0;transform:translateY(12px) scale(.985)}to{opacity:1;transform:none}}
.ask-msg{font-size:13px;line-height:1.85}
.guide-body h2{letter-spacing:-.015em}
.guide-body .gicon{background:linear-gradient(160deg,color-mix(in srgb,var(--accent) 20%, transparent),color-mix(in srgb,var(--accent) 8%, transparent));
  border:1px solid color-mix(in srgb,var(--accent) 16%, transparent);border-radius:14px}
.guide-body .tip{background:color-mix(in srgb,var(--panel) 80%, transparent);border-radius:10px}
.dots i{width:6px;height:6px}
.gx{border-radius:8px}
.gx:hover{background:color-mix(in srgb,var(--accent) 8%, transparent);color:var(--ink)}
#toast{border-radius:12px;border:1px solid color-mix(in srgb,var(--line) 40%, transparent);
  background:color-mix(in srgb,var(--ink) 94%, transparent);color:var(--bg);
  box-shadow:0 18px 40px -20px rgba(0,0,0,.55);backdrop-filter:blur(14px);font-weight:520}
#prog{background:transparent;height:3px}
#prog i{background:linear-gradient(90deg,transparent,var(--accent),transparent);border-radius:999px}
.nav-btn, .btn, .card, .group, .row, .app-item, .chip {will-change:transform}
@media (prefers-reduced-motion: reduce){
  *{animation-duration:.01ms !important;animation-iteration-count:1 !important;transition-duration:.01ms !important;scroll-behavior:auto !important}
}


/* ---- v2.9 视觉精修 · 第二层（细节与对比度） ---- */
:root{--mute:#857b6d;--ink2:#574f45}
.sidebar{background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 98%, #fff) 0%,var(--panel) 60%,color-mix(in srgb,var(--panel) 94%, var(--bg)) 100%)}
.nav-btn{position:relative;overflow:visible}
.nav-btn.active::before{content:"";position:absolute;left:-12px;top:9px;bottom:9px;width:3px;border-radius:0 3px 3px 0;
  background:color-mix(in srgb,var(--accent) 92%, transparent)}
.nav-btn.active{box-shadow:0 10px 22px -14px color-mix(in srgb,var(--accent) 85%, transparent),0 1px 0 rgba(255,255,255,.18) inset}
.head{position:sticky;top:0;z-index:8;
  background:linear-gradient(180deg,color-mix(in srgb,var(--bg) 92%, transparent) 0%,color-mix(in srgb,var(--bg) 76%, transparent) 100%);
  backdrop-filter:blur(16px) saturate(120%);border-bottom:1px solid color-mix(in srgb,var(--line) 55%, transparent);
  padding:16px 28px 11px}
.content{padding-top:16px}
.cards .card{background:linear-gradient(180deg,color-mix(in srgb,var(--card) 96%, #fff) 0%,var(--card) 100%);
  border-color:color-mix(in srgb,var(--line) 80%, transparent)}
.cards .card .v{letter-spacing:-.025em}
.legend{padding:8px 11px;border:1px solid color-mix(in srgb,var(--line) 70%, transparent);
  border-radius:10px;background:color-mix(in srgb,var(--card) 68%, transparent);margin-bottom:12px}
.tag,.safety,.aibadge{font-weight:620}
.safety.safe{background:color-mix(in srgb,var(--good) 15%, var(--card));color:color-mix(in srgb,var(--good) 90%, #1c3b28);border-color:color-mix(in srgb,var(--good) 22%, transparent)}
.safety.review,.tag.caution{background:color-mix(in srgb,var(--warn) 16%, var(--card));color:color-mix(in srgb,var(--warn) 88%, #3d2a08);border-color:color-mix(in srgb,var(--warn) 24%, transparent)}
.safety.risky,.safety.unsafe,.tag.no{background:color-mix(in srgb,var(--bad) 14%, var(--card));color:color-mix(in srgb,var(--bad) 90%, #3a120b);border-color:color-mix(in srgb,var(--bad) 22%, transparent)}
.tag.ok{background:color-mix(in srgb,var(--good) 15%, var(--card));color:color-mix(in srgb,var(--good) 90%, #1c3b28);border-color:color-mix(in srgb,var(--good) 22%, transparent)}
.row{box-shadow:inset 0 0 0 transparent}
.row:hover{box-shadow:inset 2px 0 0 color-mix(in srgb,var(--accent) 55%, transparent)}
.group-head{background:linear-gradient(180deg,color-mix(in srgb,var(--panel) 72%, transparent),transparent)}
input[type=checkbox]{-webkit-appearance:none;appearance:none;width:15px;height:15px;border-radius:4px;
  border:1.5px solid color-mix(in srgb,var(--mute) 46%, var(--line));background:var(--card);
  display:inline-grid;place-items:center;cursor:pointer;transition:background .12s,border-color .12s,box-shadow .12s;
  vertical-align:-2px}
input[type=checkbox]:hover{border-color:color-mix(in srgb,var(--accent) 55%, var(--line))}
input[type=checkbox]:checked{background:linear-gradient(180deg,var(--accent),var(--accent-deep));border-color:var(--accent);
  box-shadow:0 2px 6px -3px color-mix(in srgb,var(--accent) 70%, transparent)}
input[type=checkbox]:checked::after{content:"";width:4px;height:8px;border:solid var(--accent-ink);border-width:0 1.6px 1.6px 0;
  transform:rotate(42deg) translate(-.5px,-.5px)}
input[type=checkbox]:focus-visible{outline:2px solid color-mix(in srgb,var(--accent) 45%, transparent);outline-offset:2px}
/* 深色模式细节 */
@media (prefers-color-scheme:dark){
  .head{background:linear-gradient(180deg,color-mix(in srgb,var(--bg) 94%, transparent) 0%,color-mix(in srgb,var(--bg) 78%, transparent) 100%)}
  input[type=checkbox]:checked::after{border-color:var(--accent-ink)}
  .safety.safe{color:#a8d8b9}.safety.review,.tag.caution{color:#e8c98d}.safety.risky,.safety.unsafe,.tag.no{color:#f0b0a0}
}

</style>
</head>
<body>
<div class="app">
  <aside class="sidebar">
    <div class="brand"><img src="/icon.png" alt=""><div><b>清理助手</b><small>Cleaner</small></div></div>
    <nav>
      <button class="nav-btn active" data-tab="clean"><span class="ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M14 3l7 7"/><path d="M11.5 5.5l7 7"/><path d="M12 11l-6 6-3 3 3-7 6-2z"/><path d="M4 21l2-2"/></svg></span><span class="lbl">清理</span><span class="n" id="navClean"></span></button>
      <button class="nav-btn" data-tab="uninstall"><span class="ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 8l-9-5-9 5 9 5 9-5z"/><path d="M3 8v8l9 5 9-5V8"/><path d="M12 13v8"/></svg></span><span class="lbl">卸载软件</span></button>
      <button class="nav-btn" data-tab="harness"><span class="ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="7" width="16" height="12" rx="3"/><path d="M9 4h6"/><path d="M9 12h.01"/><path d="M15 12h.01"/><path d="M9 16h6"/></svg></span><span class="lbl">AI 工作台</span></button>
      <button class="nav-btn" data-tab="organize"><span class="ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/><path d="M8 12h8"/><path d="M12 9v6"/></svg></span><span class="lbl">整理</span></button>
      <button class="nav-btn" data-tab="storage"><span class="ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M3 7c0-1.7 4-3 9-3s9 1.3 9 3-4 3-9 3-9-1.3-9-3z"/><path d="M3 7v10c0 1.7 4 3 9 3s9-1.3 9-3V7"/><path d="M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/></svg></span><span class="lbl">系统</span></button>
      <button class="nav-btn" data-tab="health"><span class="ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2-5 4 10 2-5h6"/><path d="M12 21s-7-4.5-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 11c0 5.5-7 10-7 10z"/></svg></span><span class="lbl">体检</span></button>
      <button class="nav-btn" data-tab="about"><span class="ico"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 7.5v.5"/></svg></span><span class="lbl">关于</span></button>
    </nav>
    <div class="sidebar-foot">
      <div class="side-help" id="btnGuide">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7"/><path d="M12 16.5v.5"/></svg>
        使用指引
      </div>
      <div>隔离区：<b id="qstat">—</b></div>
      <div>v2.9.3 · 全部本地运行</div>
    </div>
  </aside>

  <main>
    <div class="head">
      <h1 id="title">清理</h1>
      <div class="sub" id="subtitle"></div>
      <div class="spacer"></div>
      <button class="btn sm" id="btnUndoLast" style="display:none">撤销上一批</button>
      <button class="btn sm" id="btnRescan" style="display:none">重新扫描</button>
      <button class="btn sm" id="btnRefreshApps" style="display:none">刷新列表</button>
      <button class="btn sm" id="btnRefreshStorage" style="display:none">刷新存储</button>
      <button class="btn sm" id="btnRefreshHarness" style="display:none">重新检测</button>
    </div>

    <div id="prog"><i></i></div>

    <div class="content">
      <!-- ================= 清理 ================= -->
      <div class="panel on" id="pan-clean">
        <div class="notice" id="permBox"></div>
        <div class="cards">
          <div class="card"><div class="k">待确认</div><div class="v" id="sPending">—</div></div>
          <div class="card"><div class="k">本次自动隔离</div><div class="v" id="sAuto">—</div></div>
          <div class="card"><div class="k">隔离区</div><div class="v" id="sQuar">—</div></div>
          <div class="card"><div class="k">扫描文件</div><div class="v" id="sFiles">—</div></div>
        </div>
        <div class="legend">
          <span>安全等级：</span>
          <span class="safety safe">可直接删</span>
          <span class="safety review">看一眼再删</span>
          <span class="safety risky">先确认</span>
          <span class="safety none">不删只归档</span>
          <span style="margin-left:6px">每项点「这是什么？能不能删？」有详细说明</span>
        </div>
        <div class="toolrow">
          <input id="cleanSearch" class="search" placeholder="搜索路径或说明…">
          <select id="cleanSort" class="sel">
            <option value="default">默认排序</option>
            <option value="size">按体积</option>
            <option value="name">按名称</option>
          </select>
          <button class="btn sm" id="btnExpandAll">全部展开</button>
          <span class="grow"></span>
          <span class="hint" id="cleanSum"></span>
        </div>
        <div id="groups"></div>
        <div id="quarantine"></div>
      </div>

      <!-- ================= 卸载软件 ================= -->
      <div class="panel" id="pan-uninstall">
        <div class="legend">
          <span>安全等级：</span>
          <span class="safety safe">可以删</span>
          <span class="safety caution">谨慎</span>
          <span class="safety unsafe">不要删</span>
          <span style="margin-left:6px">选中 App 后，右侧会显示「它是什么 / 能不能删 / 建议」</span>
        </div>
        <div class="unwrap">
          <div class="applist">
            <div class="search"><input id="appSearch" placeholder="搜索应用…"></div>
            <div class="apps" id="apps"></div>
          </div>
          <div class="detail" id="appDetail">
            <div class="empty">← 从左边选一个 App，查看它的残留文件</div>
          </div>
        </div>
      </div>

      <!-- ================= AI 工作台 ================= -->
      <div class="panel" id="pan-harness">
        <div class="aisec">
          <div class="aihead">
            <span class="t">AI 副产物（对话生成的文档）</span>
            <span class="meta" id="aiSum">正在扫描…</span>
            <span class="spacer"></span>
            <button class="btn sm" id="btnAiSelectRead">全选已读</button>
            <button class="btn sm" id="btnAiArchive">归档所选</button>
            <button class="btn sm del" id="btnAiClean">清理所选</button>
          </div>
          <div id="aiFiles"><div class="empty">正在扫描 AI 副产物…</div></div>
          <div class="note" style="margin-top:8px">
            判断「已读」用 Finder 的「上次使用」记录（没有记录不代表没看过）；<b>归档</b> = 移到 <code>~/Documents/AI产物/归档/年-月/</code>（可撤销），
            <b>清理</b> = 进隔离区（30 天内可撤销）。只处理文档，不碰代码和依赖。
          </div>
        </div>
        <div class="cards">
          <div class="card"><div class="k">检测到工具</div><div class="v" id="hTools">—</div></div>
          <div class="card"><div class="k">可安全释放</div><div class="v" id="hSafe">—</div></div>
          <div class="card"><div class="k">需确认</div><div class="v" id="hReview">—</div></div>
          <div class="card"><div class="k">会重新下载</div><div class="v" id="hRebuild">—</div></div>
        </div>
        <div class="hinfo">只读预览：先看清 AI 工具留下的数据和安全等级。勾选清理、工作区产物下一步开放。<br>
        会话历史和凭据标记为 <b>仅展示</b>，永远不会被清理。</div>
        <div class="legend">
          <span>安全等级：</span>
          <span class="safety safe">可清</span>
          <span class="safety review">需确认</span>
          <span class="safety rebuild">会重下</span>
          <span class="safety keep">仅展示🔒</span>
        </div>
        <div id="harnessTools"><div class="empty">正在检测…</div></div>
      </div>

      <!-- ================= 整理 ================= -->
      <div class="panel" id="pan-organize">
        <div class="orgbar">
          <button class="btn primary" id="btnPickFolder">选择文件夹…</button>
          <span class="orgpath" id="orgDir">未选择文件夹</span>
          <span class="spacer"></span>
          <div class="chips">
            <button class="chip on" data-org-rule="smart">智能分类</button>
            <button class="chip" data-org-rule="ext">按类型</button>
            <button class="chip" data-org-rule="date">按日期</button>
          </div>
          <button class="btn" id="btnOrgPreview">预览</button>
          <button class="btn primary" id="btnOrgOne">一键整理</button>
        </div>
        <div class="note" style="margin-bottom:10px">
          推荐先从 <code>~/Downloads</code> 开始（最乱）。只移动该文件夹的顶层文件，不递归、不碰隐藏文件；
          执行后显示在「整理记录」里，可撤销。敏感目录不会自动整理。
        </div>
        <div id="orgPlan"><div class="empty">选一个文件夹，点「预览」看看会怎么整理</div></div>
        <div id="orgBatches"></div>
      </div>

      <!-- ================= 存储 ================= -->
      <div class="panel" id="pan-storage">
        <div class="storage">
          <div class="donut-wrap">
            <div class="donut">
              <svg width="190" height="190" viewBox="0 0 190 190" id="donutSvg"></svg>
              <div class="ctr"><div><b id="stPct">—</b><span>已使用</span></div></div>
            </div>
            <div class="cap" id="stCap">—</div>
            <div class="stbar" id="stBar"></div>
            <div class="cap" id="stFree">—</div>
          </div>
          <div class="stcats">
            <div class="sthead">
              <span class="t">分类占用 <span class="hint" style="font-weight:400">（占已用空间）</span></span>
              <div style="display:flex;gap:8px">
                <button class="btn sm" id="btnExportStorage">导出为图片</button>
              </div>
            </div>
            <div id="stRows"><div class="empty">正在统计…</div></div>
            <div class="note" style="margin-top:10px">统计方式：系统总容量来自磁盘，分类按目录体积（du）计算；「系统与其他」= 已用 − 已知分类之和。</div>
          </div>
        </div>

        <!-- 内存 -->
        <div class="cards" style="margin-top:16px">
          <div class="card"><div class="k">物理内存</div><div class="v" id="memTotal">—</div></div>
          <div class="card"><div class="k">已用内存</div><div class="v" id="memUsed">—</div></div>
          <div class="card"><div class="k">已缓存文件</div><div class="v" id="memCached">—</div></div>
          <div class="card"><div class="k">内存压力</div><div class="v" id="memPressure">—</div></div>
        </div>
        <div class="hcard">
          <div class="hhead"><span class="nm">内存占用最高的 App</span>
            <span class="root" id="memSwap">Swap —</span>
            <span class="spacer" style="flex:1"></span>
            <button class="btn sm" id="btnMemRefresh">刷新</button>
            <button class="btn sm del" id="btnMemPurge">释放内存缓存（高级）</button>
          </div>
          <div class="note" id="memBreak" style="margin:0 0 8px">与「活动监视器」口径一致：已用 = App 内存 + 联动内存 + 压缩内存，不含已缓存文件。</div>
          <div id="memTop"><div class="empty">点「刷新」读取内存占用</div></div>
          <div class="mrow" id="msRow" style="border-top:1px solid var(--line2);margin-top:6px;padding-top:8px">
            <span class="nm" id="msText">自动清理内存插件：检测中…</span>
            <button class="btn sm" id="btnMsToggle" style="display:none">—</button>
            <button class="btn sm" id="btnMsRun" style="display:none">立即清理</button>
          </div>
          <div class="note" style="margin-top:8px">
            <b>已缓存文件是什么：</b>它们是文件内容在<b>物理内存</b>里的缓存（文件本身还在磁盘上），
            属于内存的一部分，但内存紧张时系统会立刻回收，不会“占着不放”；所以它单独显示、不计入已用。
            macOS 自己管理内存；「释放内存缓存」会强制清掉这些缓存，可能让部分 App 短暂变慢，通常不需要。
          </div>
        </div>

        <div class="hcard" id="memRecCard" style="margin-top:12px">
          <div class="hhead"><span class="nm">内存记录（开发抓包）</span>
            <span class="root" id="mrState">未开始</span>
            <span class="spacer" style="flex:1"></span>
            <select class="sel" id="mrInterval" style="height:26px">
              <option value="2">每 2 秒</option>
              <option value="5" selected>每 5 秒</option>
              <option value="10">每 10 秒</option>
              <option value="30">每 30 秒</option>
            </select>
            <button class="btn sm primary" id="btnMrStart">开始记录</button>
            <button class="btn sm" id="btnMrStop" style="display:none">停止</button>
            <button class="btn sm" id="btnMrReveal">在 Finder 显示</button>
          </div>
          <div class="note">只读采样：系统内存 + 各 App 组 RSS。适合记录 项目 多浏览器、Qoder 检查、项目后台、本地微调时的真实峰值；不参与清理。RSS 含共享内存，仅作对比。</div>
          <div id="mrStats" style="display:flex;flex-wrap:wrap;gap:16px;margin:8px 0 4px;font-size:12px;color:var(--ink2)"></div>
          <div id="mrSpark" style="margin:6px 0 8px;min-height:56px"></div>
          <div id="mrGroups"><div class="empty">开始记录后显示各 App 组峰值</div></div>
        </div>
      </div>

      <!-- ================= 电脑体检 ================= -->
      <div class="panel" id="pan-health">
        <div class="hcard" style="padding:20px">
          <div style="display:flex;align-items:center;gap:20px;flex-wrap:wrap">
            <div id="healthScore" style="font-size:56px;font-weight:700;line-height:1;color:var(--accent);font-variant-numeric:tabular-nums">—</div>
            <div style="min-width:200px">
              <div id="healthGrade" style="font-weight:600;font-size:17px">正在体检…</div>
              <div id="healthSummary" class="note" style="margin:4px 0 0">只读检查，不会修改文件</div>
            </div>
            <span class="spacer" style="flex:1"></span>
            <button class="btn sm" id="btnHealthRefresh">重新体检</button>
          </div>
          <div class="note" id="healthMeta" style="margin-top:10px"></div>
        </div>
        <div id="healthItems" style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:12px">
          <div class="empty">正在体检…</div>
        </div>
        <div class="note" style="margin-top:12px">
          只读检查：系统版本 / 内存 / 磁盘 / 电池 / 温度 / 稳定性 / 权限。不会修改、删除、安装或上传任何数据。
        </div>
      </div>

      <!-- ================= 关于 ================= -->
      <div class="panel" id="pan-about">
        <div class="about">
          <img class="logo" src="/icon.png" alt="">
          <h2>清理助手</h2>
          <div class="ver">v2.9.3 · 本地运行 · 无联网 · 无遥测</div>
        <div class="hinfo" style="margin-top:12px" id="permAbout">
          <b>权限</b><br>
          <span id="permFolders">文件夹访问：检测中…</span><br>
          完全磁盘访问：<span id="permStateAbout">检测中…</span><br>
          <span class="hint">文件夹权限给过一次就记住了，不用重复给；只有「完全磁盘访问」在重新编译/移动 App 后会失效。照片图库会被跳过，不需要相册权限。</span><br>
          <button class="btn sm" id="btnOpenFda">打开隐私设置</button>
        </div>
          <div class="box">
            <b>安全模型</b>
            <ul>
              <li>所有清理/卸载都是<b>先移到隔离区</b>（<code>~/清理隔离区/</code>），可一键撤销</li>
              <li>隔离满 30 天后才真正删除；你也可以手动「立即清空」</li>
              <li>敏感目录（private、项目、项目源码…）只提示，不自动动</li>
              <li>数据库 / 密钥 / .app / 符号链接永不作为删除候选</li>
              <li>网页服务只绑定 <code>127.0.0.1</code></li>
            </ul>
          </div>
          <div class="box">
            <b>数据位置</b>
            <ul>
              <li>程序：<code>~/Applications/清理助手.app</code></li>
              <li>后端：<code>~/Library/Application Support/副产物清理助手/</code></li>
              <li>隔离区：<code>~/清理隔离区/</code></li>
              <li>AI 产物：<code>~/Documents/AI产物/</code></li>
            </ul>
          </div>
          <div class="box">
            <b>卸载清理助手</b>
            <div class="hint">会把 App 和后端一起移到隔离区（不直接删），之后手动清空隔离区即可彻底移除。</div>
            <div style="margin-top:10px"><button class="btn danger" id="btnSelfUninstall">卸载清理助手</button></div>
          </div>
        </div>
      </div>
    </div>

    <!-- 底部操作条（清理页） -->
    <div class="actionbar hidden" id="actionbar">
      <span class="sel" id="selInfo">已选 0 项</span>
      <span class="spacer"></span>
      <button class="btn ghost" id="btnKeep">保留所选</button>
      <button class="btn primary" id="btnApply">清理所选</button>
      <button class="btn" id="btnDone">完成并关闭</button>
    </div>
  </main>
</div>
<div id="toast"></div>

  <!-- 使用指引 -->
  <div class="guide" id="guide" hidden>
    <div class="guide-box">
      <div class="guide-head">
        <span class="gstep" id="guideStep">1 / 5</span>
        <button class="gx" id="guideClose" title="关闭">✕</button>
      </div>
      <div class="guide-body" id="guideBody"></div>
      <div class="guide-foot">
        <div class="dots" id="guideDots"></div>
        <div class="gbtns">
          <button class="btn sm" id="guideSkip">跳过</button>
          <button class="btn sm" id="guidePrev">上一步</button>
          <button class="btn primary" id="guideNext">下一步</button>
        </div>
      </div>
    </div>
  </div>

<script>window.__TOKEN = "__TOKEN__";</script>
  <script>
/* ============================ 状态 ============================ */
const S = {
  tab: "clean",
  scanning: false,
  collapsed: {},     // kind -> bool
  lastKey: null,
  appsAt: 0,
  cleanQ: "",
  cleanSort: "default",
  storage: null,
  harness: null,
  storageAt: 0,
  data: null,        // /api/state
  selectedClean: new Set(),
  apps: null,        // /api/apps
  selectedApp: null, // path
  files: null,       // /api/app-files result
  selectedLeft: new Set(),
  autoHint: null,
};

const $ = (s, r=document) => r.querySelector(s);
const $$ = (s, r=document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function human(n){ n = n||0; const u=["B","KB","MB","GB","TB"]; let i=0;
  while(n>=1024 && i<u.length-1){ n/=1024; i++; } return (i? n.toFixed(n>=100?0:1) : Math.round(n)) + " " + u[i]; }
let toastTimer;
function toast(msg){ const t=$("#toast"); t.textContent=msg; t.classList.add("show");
  clearTimeout(toastTimer); toastTimer=setTimeout(()=>t.classList.remove("show"), 2600); }
async function api(path, body){
  const base = {"X-Cleaner-Token": window.__TOKEN || ""};
  const opt = body===undefined ? {headers: base}
    : {method:"POST", headers:Object.assign({}, base, {"Content-Type":"application/json"}), body:JSON.stringify(body)};
  try{
    const r = await fetch(path, opt);
    let j;
    try { j = await r.json(); } catch(e){ j = {ok:false, error:"bad json"}; }
    if(!j || typeof j !== "object") j = {ok:false, error:"bad response"};
    if(!j.ok && r.status >= 400){ try{ toast(j.error || ("请求失败 " + r.status)); }catch(e){} }
    return j;
  }catch(e){
    try{ toast("网络错误：" + e); }catch(_){}
    return {ok:false, error:String(e)};
  }
}
const KIND = {
  duplicate:"重复文件", big_file:"大文件（旧）", archive:"旧安装包 / 压缩包",
  screenshot:"旧截图与录屏", empty_dir:"空目录", organize:"Downloads 可归档",
  safe:"安全项（缓存 / 临时 / .DS_Store）", ai_doc:"AI 一次性文档"
};
const KIND_ORDER = ["safe","ai_doc","duplicate","big_file","archive","screenshot","empty_dir","organize"];
const KIND_META = {
  safe:{s:"safe",t:"可直接删",what:"缓存或系统垃圾文件（.DS_Store、__pycache__、*.pyc、临时文件）。它们由系统或程序自动生成，删掉会自动重建。",advice:"放心勾选，不影响任何数据。"},
  ai_doc:{s:"review",t:"看一眼再删",what:"AI 生成的一次性文档（报告、清单、方案、复盘等）。",advice:"扫一眼标题和日期，确认没用了再删；删了也在隔离区，可以撤销。"},
  duplicate:{s:"review",t:"留一份即可",what:"和另一个文件内容完全相同（逐字节一致）。",advice:"保留一份就够了；看说明里「保留：…」那条，删的是多余的那份。"},
  archive:{s:"review",t:"装完可删",what:"安装包或压缩包（.dmg/.pkg/.zip/.tar 等），一般是下载过的软件或资料。",advice:"软件装好、资料解开之后就没用了；以后要重装得重新下载。"},
  big_file:{s:"risky",t:"先确认",what:"体积很大、很久没动过的文件。可能是虚拟机镜像、视频素材、备份、数据集。",advice:"先点「在 Finder 显示」看看是什么，再决定删不删。"},
  screenshot:{s:"review",t:"看过可删",what:"截图或录屏文件。",advice:"记得内容、不用留证据的话就可以删。"},
  empty_dir:{s:"safe",t:"通常可删",what:"空文件夹，里面没有文件。",advice:"删了不影响数据；如果有软件说要用这个目录，先别删。"},
  organize:{s:"none",t:"不删，只归档",what:"Downloads 里很久没动的文件。",advice:"不会被删除，只会移动到 Downloads/归档/年-月/ 下面。"}
};
const LEFT_META = {
  "应用数据":{what:"App 用来存设置、账号、数据的目录。",advice:"卸载这个 App 后一般可以删；如果打算以后重装还想保留配置，先别勾。"},
  "缓存":{what:"App 的临时缓存，删了会自动重建。",advice:"可以删。"},
  "偏好设置":{what:"App 的设置项（窗口位置、偏好等）。",advice:"可以删。"},
  "日志":{what:"App 的运行日志。",advice:"可以删。"},
  "窗口状态":{what:"上次退出时的窗口位置/状态。",advice:"可以删。"},
  "沙盒容器":{what:"沙盒 App 的全部数据（可能包含文档、聊天记录、登录状态）。",advice:"⚠️ 谨慎：App 里还有没导出的内容时，先备份再删。"},
  "应用脚本":{what:"App 的脚本 / 自动化数据。",advice:"可以删。"},
  "网页存储":{what:"网页缓存和本地存储（含登录状态）。",advice:"可以删，重新登录即可。"},
  "WebKit 数据":{what:"WebKit 网页数据缓存。",advice:"可以删。"},
  "Cookie":{what:"Cookie（登录状态）。",advice:"可以删，之后要重新登录。"},
  "后台启动项":{what:"开机自启 / 后台常驻的配置。",advice:"建议勾选，否则会残留一个无效启动项。"},
  "共享容器":{what:"多个 App 共享的数据目录。",advice:"先确认没有其他 App 在用，再删。"}
};
function leftMeta(kind){
  if (LEFT_META[kind]) return LEFT_META[kind];
  if (kind.includes("系统级")) return {what:"系统级的共享文件。",advice:"需要管理员权限，清理助手不会动它。"};
  return {what:"App 相关的数据文件。",advice:"确认不再需要这个 App 后可以删。"};
}


/* ============================ 电脑体检 ============================ */
const HEALTH_LABEL = {good:"正常", warn:"注意", bad:"异常", na:"不适用"};
const HEALTH_COLOR = {good:"#3a7a4d", warn:"#a8761f", bad:"#b4452f", na:"var(--mute)"};
async function loadHealth(force){
  const d = await api("/api/health" + (force ? "?force=1" : ""));
  if(!d || !d.ok){ toast(d && d.error ? d.error : "体检失败"); return; }
  const score = Number(d.score || 0);
  const color = score >= 75 ? "#3a7a4d" : score >= 60 ? "#a8761f" : "#b4452f";
  $("#healthScore").textContent = String(score);
  $("#healthScore").style.color = color;
  $("#healthGrade").textContent = d.grade || "";
  $("#healthGrade").style.color = color;
  $("#healthSummary").textContent = d.summary || "";
  $("#healthMeta").textContent = `上次体检：${d.generated || "—"} · 用时 ${d.duration || 0}s`;
  const items = d.items || [];
  $("#healthItems").innerHTML = items.map(it=>{
    const c = HEALTH_COLOR[it.status] || "var(--mute)";
    const label = HEALTH_LABEL[it.status] || it.status;
    return `<div class="card" style="text-align:left;padding:14px">
      <div class="k" style="display:flex;align-items:center;gap:8px">${esc(it.name)}
        <span style="color:${c};font-size:11px;font-weight:600">● ${esc(label)}</span></div>
      <div class="v" style="font-size:15px;margin-top:4px">${esc(it.value || "")}</div>
      ${it.detail ? `<div class="note" style="margin:3px 0 0">${esc(it.detail)}</div>` : ""}
      ${it.advice ? `<div class="note" style="margin:5px 0 0;color:${c}">${esc(it.advice)}</div>` : ""}
    </div>`;
  }).join("") || `<div class="empty">没有体检项</div>`;
}
$("#btnHealthRefresh").onclick = () => loadHealth(true);

/* ============================ 导航 ============================ */
function setTab(tab){
  S.tab = tab;
  $$(".nav-btn").forEach(b=>b.classList.toggle("active", b.dataset.tab===tab));
  $$(".panel").forEach(p=>p.classList.remove("on"));
  $("#pan-"+tab).classList.add("on");
  $("#btnRescan").style.display = tab==="clean" ? "" : "none";
  $("#btnUndoLast").style.display = (tab==="clean" && (S.data?.quarantine||[]).length) ? "" : "none";
  $("#btnRefreshApps").style.display = tab==="uninstall" ? "" : "none";
  $("#btnRefreshStorage").style.display = tab==="storage" ? "" : "none";
  $("#btnRefreshHarness").style.display = tab==="harness" ? "" : "none";
  $("#actionbar").classList.toggle("hidden", tab!=="clean");
  const titles = {clean:"清理", uninstall:"卸载软件", harness:"AI 工作台", organize:"整理", storage:"系统", health:"电脑体检", about:"关于"};
  const st = $("#subtitle"); if(st) st.style.visibility = (tab==="clean") ? "visible" : "hidden";
  $("#title").textContent = titles[tab];
  if(tab==="clean"){
    if(S.booted) syncState(300);   // 每次回到清理页/隔离区都刷新一次
    renderClean();
  }
  if(tab==="uninstall"){ loadApps(); }
  if(tab==="harness"){ loadHarness(); }
  if(tab==="organize"){ loadOrgBatches(); }
  if(tab==="storage"){ loadStorage(); loadMemory(); loadMemsweep(); }
  if(tab==="health"){ loadHealth(false); }
  if(tab==="about"){ loadPermission(); }
}
$$(".nav-btn").forEach(b=>b.onclick=()=>setTab(b.dataset.tab));

/* ============================ 清理页 ============================ */
async function loadState(){
  const d = await api("/api/state");
  if(d && d.generated !== undefined){
    const oldScan = S.data && S.data.scan_id;
    if(oldScan && d.scan_id !== undefined && d.scan_id !== oldScan){
      S.selectedClean.clear();
    }
    S.data = d;
    setScanning(!!d.scanning);
  }
  renderClean();
  if(S.data && S.data.scanning) pollScan();
}
let lastSyncAt = 0;
async function syncState(minGap){
  const now = Date.now();
  if(now - lastSyncAt < (minGap || 700)) return;
  lastSyncAt = now;
  await loadState();
}
function setScanning(on){
  S.scanning = on;
  $("#prog").classList.toggle("on", on);
  const b = $("#btnRescan");
  b.disabled = on;
  b.textContent = on ? "扫描中…" : "重新扫描";
  if (typeof updateSel === "function") updateSel();
}
let scanPollTimer = null;
function pollScan(){
  if(scanPollTimer || !S.scanning) return;
  scanPollTimer = setTimeout(async ()=>{
    scanPollTimer = null;
    const d = await api("/api/state");
    if(d && d.generated !== undefined){
      const oldScan = S.data && S.data.scan_id;
      if(oldScan && d.scan_id !== undefined && d.scan_id !== oldScan){
        S.selectedClean.clear();
      }
      S.data = d;
      setScanning(!!d.scanning);
      renderClean();
    }
    if(S.scanning) pollScan();
    else toast("扫描完成");
  }, 900);
}
async function triggerScan(){
  if(S.scanning) return;
  setScanning(true);
  await api("/api/scan",{});
  pollScan();
}
function renderClean(){
  const d = S.data || {items:[]};
  let items = d.items || [];
  const qtext = (S.cleanQ || "").trim().toLowerCase();
  if(qtext) items = items.filter(it => (it.path||"").toLowerCase().includes(qtext) ||
                                       (it.reason||"").toLowerCase().includes(qtext));
  if($("#cleanSum")){
    $("#cleanSum").textContent = `共 ${items.length} 项 · 可回收 ${human(items.reduce((a,b)=>a+b.size,0))}`;
  }
  const key = `${d.generated}|${d.scan_id||""}|${items.length}|${!!d.scanning}|${(d.quarantine||[]).length}|${qtext}|${S.cleanSort}`;
  if(key === S.lastKey) return;
  S.lastKey = key;
  const auto = d.auto || {};
  const q = d.quarantine || [];

  $("#sPending").textContent = items.length;
  $("#sAuto").innerHTML = (auto.count||0) + (auto.count? `<small>${human(auto.bytes)}</small>`:"");
  const qBytes = q.reduce((a,b)=>a+(b.bytes||0),0);
  $("#sQuar").innerHTML = q.length + `<small>${human(qBytes)}</small>`;
  $("#sFiles").textContent = (d.files_scanned||0).toLocaleString();
  $("#qstat").textContent = q.length ? `${human(qBytes)} / ${q.length} 批` : "空";
  $("#navClean").textContent = items.length ? items.length : "";
  { const ub = $("#btnUndoLast"); if(ub && S.tab==="clean") ub.style.display = q.length ? "" : "none"; }
  $("#subtitle").textContent = d.generated ? `上次扫描 ${d.generated}` : "";
  $("#subtitle").style.visibility = (S.tab==="clean") ? "visible" : "hidden";

  // 权限提示
  const denied = d.perm_denied || [];
  const box = $("#permBox");
  if(denied.length){
    box.classList.add("show");
    box.innerHTML = `<b>⚠️ 有 ${denied.length} 个目录被 macOS 隐私保护挡住</b>，桌面/文稿/下载里的内容这次没扫到。<br>
      解决办法：系统设置 → 隐私与安全性 → 完全磁盘访问 → 把「清理助手」加进去并打开开关，再点「重新扫描」。`;
  } else box.classList.remove("show");

  // 分组
  const groups = {};
  for(const it of items){ (groups[it.kind] ||= []).push(it); }
  let html = "";
  let order = KIND_ORDER.slice();
  if(S.cleanSort === "size"){
    order.sort((a,b) => (groups[b]||[]).reduce((x,y)=>x+y.size,0) - (groups[a]||[]).reduce((x,y)=>x+y.size,0));
  } else if(S.cleanSort === "name"){
    order.sort((a,b) => String(KIND[a]||a).localeCompare(String(KIND[b]||b), "zh"));
  }
  for(const kind of order){
    const list = groups[kind]; if(!list || !list.length) continue;
    if(S.collapsed[kind] === undefined) S.collapsed[kind] = list.length > 40;
    const collapsed = S.collapsed[kind];
    html += `<div class="group ${collapsed?"collapsed":""}" data-kind="${kind}">
      <div class="group-head">
        <input type="checkbox" class="chkall" data-kind="${kind}">
        <span class="t">${KIND[kind]||kind}</span>
        <span class="meta">${list.length} 项 · ${human(list.reduce((a,b)=>a+b.size,0))}</span>
        <span class="spacer"></span><span class="caret">▾</span>
      </div><div class="rows">`;
    if(collapsed){
      html += `<div class="row" style="color:var(--mute)">点这里展开 ${list.length} 项</div>`;
    } else {
      let rows = list.slice();
      if(S.cleanSort === "size") rows.sort((a,b)=>b.size-a.size);
      else if(S.cleanSort === "name") rows.sort((a,b)=>String(a.path).localeCompare(String(b.path),"zh"));
      for(const it of rows){
        const checked = S.selectedClean.has(it.id) ? "checked" : "";
        const meta = KIND_META[it.kind] || KIND_META.safe;
        html += `<div class="row">
          <input type="checkbox" class="chk" data-id="${it.id}" ${checked}>
          <div class="body">
            <div class="p"><span class="safety ${meta.s}">${meta.t}</span> ${esc(it.path)}${it.sensitive?'<span class="tag sens">敏感</span>':""}</div>
            <div class="why">${esc(it.reason)}</div>
            <div class="expl"><span class="more" data-expl="${it.id}">这是什么？能不能删？</span>
              <span class="reveal" data-reveal="${esc(it.path)}">在 Finder 显示</span></div>
            <div class="body2" data-box="${it.id}" hidden></div>
          </div>
          <div class="sz">${human(it.size)}</div>
        </div>`;
      }
    }
    html += `</div></div>`;
  }
  if(!items.length) html = `<div class="group"><div class="empty">🎉 没有需要清理的东西</div></div>`;
  let qhtml = "";
  if(q.length){
    qhtml = `<div class="group"><div class="group-head"><span class="t">隔离区</span>
      <span class="meta">${q.length} 批 · ${human(qBytes)} · 30 天后自动真删</span>
      <span class="spacer"></span>
      <button class="btn sm del" data-empty="1" title="永久删除整个隔离区">清空隔离区</button></div>
      <div class="rows">` + q.slice().reverse().slice(0,12).map(b=>`
        <div class="row"><div class="body">
          <div class="p">${esc(b.batch)}</div>
          <div class="why">${esc(b.when)} · ${b.count} 项 · ${human(b.bytes)}</div>
        </div>
        <button class="btn sm del" data-del="${esc(b.batch)}" title="永久删除这批">删除</button>
        <button class="btn sm" data-undo="${esc(b.batch)}">撤销</button></div>`).join("") +
      `</div></div>`;
  }
  $("#groups").innerHTML = html;
  $("#quarantine").innerHTML = qhtml;
  $("#groups").onclick = onCleanClick;
  $("#quarantine").onclick = onCleanClick;
  updateSel();
}
async function onCleanClick(e){
  const dl = e.target.closest("[data-del]");
  if(dl){
    if(await askConfirm("永久删除这批隔离文件？\n删除后不可恢复（正常使用可以用「撤销」移回原处）。", {danger:true, ok:"永久删除"})){
      const r = await api("/api/purge",{batch: dl.dataset.del});
      toast(r.ok ? `已永久删除 ${r.count} 项（${human(r.bytes)}）` : "删除失败："+(r.error||""));
      await loadState();
    }
    return;
  }
  const emp = e.target.closest("[data-empty]");
  if(emp){
    const n = (S.data?.quarantine||[]).length;
    if(await askConfirm(`清空整个隔离区？\n共 ${n} 批文件会被永久删除，不可恢复。`, {danger:true, ok:"全部删除"})){
      const r = await api("/api/purge",{all:true});
      const extra = (r.errors && r.errors.length) ? `，${r.errors.length} 项失败` : "";
      toast(r.ok ? `已清空隔离区（${r.removed} 批 / ${human(r.bytes)}${extra}）`
                 : "清空失败："+(r.error||(r.errors||[]).join("；")));
      await loadState();
    }
    return;
  }
  const exp = e.target.closest(".more");
  if(exp){
    const id = exp.dataset.expl;
    const box = document.querySelector(`.body2[data-box="${id}"]`);
    if(box){
      const kind = (S.data.items.find(i=>i.id===id)||{}).kind || "safe";
      const m = KIND_META[kind] || KIND_META.safe;
      box.innerHTML = `<div class="row2"><b>它是什么：</b>${esc(m.what)}</div>
        <div class="row2"><b>能不能删：</b><span class="safety ${m.s}">${m.t}</span></div>
        <div class="row2"><b>建议：</b>${esc(m.advice)}</div>`;
      box.hidden = !box.hidden;
    }
    return;
  }
  const rv = e.target.closest("[data-reveal]");
  if(rv){ api("/api/reveal",{path: rv.dataset.reveal}); return; }
  const undo = e.target.closest("[data-undo]");
  if(undo){ undoBatch(undo.dataset.undo); return; }
  const head = e.target.closest(".group-head");
  if(head && e.target.tagName!=="INPUT"){
    const g = head.parentElement;
    const kind = g.dataset.kind;
    S.collapsed[kind] = !S.collapsed[kind];
    S.lastKey = null;
    renderClean();
    return;
  }
  const lazy = e.target.closest(".group.collapsed .rows");
  if(lazy){
    const g = lazy.closest(".group");
    S.collapsed[g.dataset.kind] = false;
    S.lastKey = null; renderClean(); return;
  }
  const all = e.target.closest("input.chkall");
  if(all){
    const kind = all.dataset.kind;
    const rows = $$(`.group[data-kind="${kind}"] input.chk`);
    rows.forEach(cb=>{ if(all.checked) S.selectedClean.add(cb.dataset.id); else S.selectedClean.delete(cb.dataset.id); });
    renderClean(); return;
  }
  const cb = e.target.closest("input.chk");
  if(cb){ cb.checked ? S.selectedClean.add(cb.dataset.id) : S.selectedClean.delete(cb.dataset.id); updateSel(); }
}
function updateSel(){
  const n = S.selectedClean.size;
  $("#selInfo").textContent = `已选 ${n} 项`;
  $("#btnApply").disabled = S.scanning || n===0;
  $("#btnKeep").disabled = S.scanning || n===0;
}
async function applySelected(){
  if(S.scanning){ toast("正在扫描，请等扫描完成再操作"); return; }
  const ids = [...S.selectedClean]; if(!ids.length) return;
  const action = {};
  for(const it of (S.data?.items||[])) action[it.id] = it.action;
  const org = ids.filter(i=>action[i]==="organize");
  const qtz = ids.filter(i=>action[i]!=="organize");
  const out = [];
  if(qtz.length){ const r = await api("/api/apply",{action:"quarantine",ids:qtz,scan_id:S.data?.scan_id});
    out.push(r.ok ? `已隔离 ${r.count} 项（${human(r.bytes)}）`
                  : "失败（已自动回滚）："+(r.error||"")); }
  if(org.length){ const r = await api("/api/apply",{action:"organize",ids:org,scan_id:S.data?.scan_id});
    out.push(r.ok ? `已归档 ${r.count} 项` : "失败："+(r.error||"")); }
  toast(out.join("；"));
  S.selectedClean.clear(); await loadState();
}
async function keepSelected(){
  const ids=[...S.selectedClean]; if(!ids.length) return;
  const r = await api("/api/apply",{action:"keep",ids,scan_id:S.data?.scan_id});
  toast(r.ok ? `已忽略 ${r.count} 项，以后不再提示` : "失败");
  S.selectedClean.clear(); await loadState();
}
async function undoBatch(batch){
  if(!await askConfirm("撤销这一批？文件会从隔离区移回原处。")) return;
  const r = await api("/api/undo",{batch});
  toast(r.ok ? `已恢复 ${r.restored} 项` : "失败："+(r.error||""));
  await loadState();
}
async function quitApp(){
  if(S.selectedClean.size && !await askConfirm("还有没提交的选择，直接关闭？")) return;
  // 原生 app：直接退出 App（会同时结束后端）
  if(window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.quit){
    window.webkit.messageHandlers.quit.postMessage({}); return;
  }
  await api("/api/quit",{});
  document.body.innerHTML = `<div style="display:grid;place-items:center;height:100vh;color:#9a9184;font-size:14px">
      清理助手已关闭，可以关掉这个窗口了。</div>`;
}

/* ============================ 卸载页 ============================ */
async function loadApps(force){
  if(!force && S.apps && Date.now() - S.appsAt < 60000){
    renderApps(); return;
  }
  $("#apps").innerHTML = Array.from({length:6},()=>`
    <div class="app-item"><div class="tile skel" style="width:34px;height:34px;border-radius:10px"></div>
      <div class="a-body"><div class="skel" style="width:55%;height:12px;margin-bottom:7px"></div>
      <div class="skel" style="width:35%;height:10px"></div></div></div>`).join("");
  const d = await api("/api/apps");
  S.apps = (d && d.apps) || [];
  S.appsAt = Date.now();
  renderApps();
  if(S.selectedApp) loadAppFiles(S.selectedApp);
}
function renderApps(){
  const q = ($("#appSearch").value||"").trim().toLowerCase();
  const list = (S.apps||[]).filter(a=>!q || a.name.toLowerCase().includes(q) || (a.bundle_id||"").toLowerCase().includes(q));
  $("#apps").innerHTML = list.map(a=>{
    const ds = a.desc || {};
    const safetyTag = (ds.safety && ds.safety !== "safe")
      ? `<span class="tag ${ds.safety==="unsafe"?"no":"caution"}">${ds.safety==="unsafe"?"不要删":"谨慎"}</span>` : "";
    const icon = `/api/app-icon?path=${encodeURIComponent(a.path)}`;
    return `<div class="app-item ${S.selectedApp===a.path?"on":""}" data-path="${esc(a.path)}" title="${esc(ds.what||"")}">
      <div class="tile"><span>${esc((a.name||"?")[0])}</span><img src="${icon}" alt="" onerror="this.remove()"></div>
      <div class="a-body">
        <div class="a-name">${esc(a.name)} ${a.system?'<span class="tag sys">系统</span>':""} ${safetyTag}</div>
        <div class="a-meta">${esc(a.version||"—")} · ${human(a.size)}</div>
      </div>
    </div>`;
  }).join("") || `<div class="empty">没有匹配的应用</div>`;
  $("#apps").onclick = e => {
    const row = e.target.closest(".app-item"); if(!row) return;
    S.selectedApp = row.dataset.path; S.selectedLeft.clear(); S.files=null;
    renderApps(); loadAppFiles(S.selectedApp);
  };
}
async function loadAppFiles(path){
  $("#appDetail").innerHTML = `<div class="empty">正在查找残留文件…</div>`;
  const d = await api("/api/app-files",{app:path});
  S.files = d;
  renderAppDetail();
}
function renderAppDetail(){
  const d = S.files;
  if(!d || !d.ok){ $("#appDetail").innerHTML = `<div class="empty">读取失败：${esc(d&&d.error||"")}</div>`; return; }
  const app = d.app || {};
  const left = d.leftovers || [];
  S.selectedLeft = new Set(left.filter(i=>!i.confidence || i.confidence==="bundleid").map(i=>i.path));

  const ds = app.desc || {};
  const dsLabel = ds.safety === "safe" ? "可以删" : ds.safety === "unsafe" ? "不要删" : "谨慎删除";
  const descCard = ds.what ? `
    <div class="appdesc">
      <div><b>它是什么：</b>${esc(ds.what)}</div>
      <div><b>能不能删：</b><span class="safety ${ds.safety||"caution"}">${dsLabel}</span></div>
      <div><b>建议：</b>${esc(ds.advice||"")}</div>
    </div>` : "";

  const warn = app.system ? `
    <div class="notice show" style="background:#fbf1dc;border-color:#e7d3a7;color:#7a5d1e;margin:10px 0">
      <b>⚠️ 这是 Apple 自带 App</b>：卸载需要输入 Mac 管理员密码。<br>
      · 可以删的通常是<b>单独下载</b>的 App（GarageBand、iMovie、Pages、Numbers、Keynote…）<br>
      · <b>不建议</b>删 Safari、系统组件类 App，可能影响系统功能<br>
      · 删掉后先进隔离区，仍然可以撤销
    </div>` : "";

  const rows = left.map(i=>`
    <div class="row">
      <input type="checkbox" class="chk" data-path="${esc(i.path)}" ${(!i.confidence || i.confidence==="bundleid")?"checked":""}>
      <div class="body">
        <div class="p">${esc(i.path)}</div>
        <div class="why">${esc(i.kind)} · ${esc(i.why)}${i.confidence && i.confidence!=="bundleid" ? ' <span class="tag sens">同名匹配，可能是别的程序的目录</span>' : ""}${i.admin?' <span class="tag sens">需要管理员</span>':""}</div>
        <div class="expl"><span class="more-left" data-kind="${esc(i.kind)}">这是什么？能不能删？</span>
          <span class="reveal" data-reveal="${esc(i.path)}">在 Finder 显示</span></div>
        <div class="body2" hidden></div>
      </div>
      <div class="sz">${human(i.size)}</div>
    </div>`).join("");

  const total = (app.size||0) + left.reduce((a,b)=>a+b.size,0);
  $("#appDetail").innerHTML = `
    <div class="dhead"><div class="tile">${esc((app.name||"?")[0])}</div>
      <div><h2>${esc(app.name)}</h2>
      <div class="dmeta">${esc(app.bundle_id||"—")} · 版本 ${esc(app.version||"—")} · ${human(app.size)}${app.system?" · Apple 自带":""}</div></div></div>
    ${descCard}
    ${warn}
    <div class="warn">卸载 = 把 App 和勾选的残留一起移到隔离区（可撤销），不会立刻删除。</div>
    <div class="lef">
      <div class="row" style="padding-left:0"><input type="checkbox" class="chk" data-path="__APP__" checked>
        <div class="body"><div class="p">${esc(app.path)}</div><div class="why">App 本体</div></div>
        <div class="sz">${human(app.size)}</div></div>
      ${rows || `<div class="empty">没找到残留文件</div>`}
    </div>
    <div class="actions">
      <button class="btn ${app.system?"danger":"primary"}" id="btnUninstall">${app.system?"仍然卸载（需要管理员密码）":"卸载（移到隔离区）"}</button>
      <span class="hint">${app.system?"会移到隔离区，可撤销":"共 "+human(total)+"，可以在隔离区撤销"}</span>
    </div>`;

  $("#appDetail").onclick = e => {
    const cb = e.target.closest("input.chk");
    if(cb){ cb.checked ? S.selectedLeft.add(cb.dataset.path) : S.selectedLeft.delete(cb.dataset.path); return; }
    const ml = e.target.closest(".more-left");
    if(ml){
      const body = ml.closest(".body").querySelector(".body2");
      if(body){
        const m = leftMeta(ml.dataset.kind);
        body.innerHTML = `<div class="row2"><b>它是什么：</b>${esc(m.what)}</div>
          <div class="row2"><b>建议：</b>${esc(m.advice)}</div>`;
        body.hidden = !body.hidden;
      }
      return;
    }
    const rv = e.target.closest("[data-reveal]");
    if(rv){ api("/api/reveal",{path: rv.dataset.reveal}); return; }
  };
  $("#btnUninstall").onclick = doUninstall;
}

async function doUninstall(){
  const app = S.files?.app; if(!app) return;
  const paths = [...S.selectedLeft].filter(p=>p!=="__APP__");
  const extra = app.system
    ? `\n\n⚠️ 这是 Apple 自带 App，删除后可能影响系统功能。\n需要输入管理员密码，删除后先进隔离区、仍可撤销。`
    : "";
  if(!await askConfirm(`确定卸载「${app.name}」？\nApp 和 ${paths.length} 项残留会移到隔离区（可撤销）。${extra}`, {danger:true, ok:"确定卸载"})) return;
  const appCb = document.querySelector('input.chk[data-path="__APP__"]');
  const includeApp = appCb ? !!appCb.checked : true;
  if(!includeApp && !paths.length){ toast("至少勾选 App 本体或一项残留"); return; }
  const r = await api("/api/uninstall",{app: app.path, items: paths,
    include_app: includeApp, force: !!app.system});
  if(r.ok){
    toast(`已卸载 ${r.app}（${r.count} 项 / ${human(r.bytes)}）—— 可在隔离区撤销`);
    S.selectedApp = null; S.files=null; S.selectedLeft.clear();
    await loadApps(true);
    $("#appDetail").innerHTML = `<div class="empty">✅ 已卸载「${esc(app.name)}」，已移到隔离区。<br>
      可在「清理」页的隔离区里撤销。</div>`;
  } else toast("卸载失败："+(r.error||""));
}

/* ============================ 确认弹层 ============================ */
function askConfirm(message, opts){
  opts = opts || {};
  return new Promise(resolve => {
    const overlay = document.createElement("div");
    overlay.className = "ask";
    overlay.innerHTML = `<div class="ask-box">
      <div class="ask-msg">${esc(message)}</div>
      <div class="ask-btns">
        <button class="btn sm" data-r="0">取消</button>
        <button class="btn ${opts.danger ? "del" : "primary"}" data-r="1">${esc(opts.ok || "确定")}</button>
      </div></div>`;
    document.body.appendChild(overlay);
    const done = (val) => {
      overlay.remove();
      document.removeEventListener("keydown", onKey);
      resolve(val);
    };
    const onKey = (e) => { if(e.key === "Escape") done(false); };
    overlay.addEventListener("click", (e) => {
      if(e.target === overlay) return done(false);
      const b = e.target.closest("[data-r]");
      if(b) done(b.dataset.r === "1");
    });
    document.addEventListener("keydown", onKey);
  });
}

/* ============================ 使用指引 ============================ */
const GUIDE = [
  {icon:"🧹", title:"欢迎使用清理助手", desc:`
    <p>它帮你做三件事：<b>清理垃圾</b>、<b>卸载软件</b>、<b>看存储空间</b>。全部在本机运行，不联网、不上传。</p>
    <ul>
      <li>所有清理和卸载都是<b>先移到隔离区</b>，可以撤销</li>
      <li>敏感目录只会提示，不会自动动</li>
      <li>不确定的文件，每条都能点开看「这是什么」</li>
    </ul>`},
  {icon:"🗂", title:"清理页：勾选 → 清理", desc:`
    <p>扫描结果按类别分组，比如「安全项」「重复文件」「大文件」「旧安装包」。</p>
    <ul>
      <li>每项下面有 <b>「这是什么？能不能删？」</b>，点开有解释</li>
      <li>勾选要清的 → 点右下角「<b>清理所选</b>」</li>
      <li>不想动它，选「保留所选」，以后不再提示</li>
    </ul>
    <div class="tip">顶部工具条可以搜索、按体积排序、全部展开；右上角「撤销上一批」可以反悔。隔离区里每一批也能点「删除」提前永久删除。</div>`},
  {icon:"📦", title:"卸载软件：连残留一起清", desc:`
    <p>左边选 App，右边列出它可能留下的所有东西：App 本体、数据、缓存、偏好设置、后台启动项…</p>
    <ul>
      <li>每条都写了判定原因，<b>只按 Bundle ID 匹配的默认勾选</b></li>
      <li>「同名匹配」的会标黄、默认不勾，避免误伤别的程序</li>
      <li>系统 App 也能卸载，会要求输入管理员密码，删完仍在隔离区可撤销</li>
    </ul>`},
  {icon:"🤖", title:"AI 工作台：看明白 AI 留下的数据", desc:`
    <p>自动识别 DSH / Codex CLI / Claude Code / Cursor / Gemini CLI，按类别统计体积。</p>
    <ul>
      <li>绿标「可清」：缓存、日志，删了会自动重建</li>
      <li>黄标「需确认」：会话附件、工具输出，先看看再决定</li>
      <li>蓝标「会重下」：运行时，删了下启动会重新下载</li>
      <li>灰标「仅展示」：会话历史和凭据，<b>永远不会被清理</b></li>
    </ul>
    <div class="tip">顶部「AI 副产物」区可以归档或隔离对话产出的文档（md/pdf 等）；工具数据区当前是只读预览。不碰代码和依赖。</div>`},
  {icon:"💾", title:"存储页：一眼看清空间用在哪", desc:`
    <ul>
      <li>圆环图 + 分类列表：应用程序、资源库、图片、文稿…</li>
      <li>「导出为图片」会生成一张存储报告图片，存到 <b>~/Documents/AI产物/</b></li>
      <li>想清理就直接切回「清理」页</li>
    </ul>`},
  {icon:"🛡", title:"安全须知", desc:`
    <ul>
      <li><b>永不直接删除</b>：清理/卸载都先进隔离区，30 天后才真删</li>
      <li>隔离区每一批都能「撤销」，文件会回到原位（含权限和属主）</li>
      <li>想立刻腾空间：隔离区每批点「<b>删除</b>」，或点「<b>清空隔离区</b>」（不可恢复）</li>
      <li>如果提示权限不足：系统设置 → 隐私与安全性 → <b>完全磁盘访问</b> → 勾选「清理助手」</li>
      <li>有看不懂的随时点侧边栏「使用指引」再看一遍</li>
    </ul>`}
];
let guideIdx = 0;
function openGuide(idx){
  guideIdx = idx || 0;
  renderGuide();
  $("#guide").hidden = false;
}
function closeGuide(seen){
  $("#guide").hidden = true;
  if(seen !== false){ uiState.guide_seen = true; api("/api/ui-state", {guide_seen: true}); }
}
function renderGuide(){
  const g = GUIDE[guideIdx];
  $("#guideStep").textContent = `${guideIdx + 1} / ${GUIDE.length}`;
  $("#guideBody").innerHTML = `<div class="gicon">${g.icon}</div>
    <h2>${g.title}</h2>${g.desc}`;
  $("#guideDots").innerHTML = GUIDE.map((_, i) =>
    `<i class="${i===guideIdx?"on":""}"></i>`).join("");
  $("#guidePrev").style.visibility = guideIdx === 0 ? "hidden" : "visible";
  $("#guideNext").textContent = guideIdx === GUIDE.length - 1 ? "开始使用" : "下一步";
}
$("#btnGuide").onclick = () => openGuide(0);
$("#guideClose").onclick = () => closeGuide();
$("#guideSkip").onclick = () => closeGuide();
$("#guidePrev").onclick = () => { if(guideIdx > 0){ guideIdx--; renderGuide(); } };
$("#guideNext").onclick = () => {
  if(guideIdx < GUIDE.length - 1){ guideIdx++; renderGuide(); }
  else closeGuide();
};
document.addEventListener("keydown", e => {
  if($("#guide").hidden) return;
  if(e.key === "Escape") closeGuide();
  if(e.key === "ArrowRight") $("#guideNext").click();
  if(e.key === "ArrowLeft") $("#guidePrev").click();
});

/* ============================ 整理 ============================ */
let orgDirPath = "", orgRule = "smart", orgPlanData = null;
let uiState = {guide_seen: false, org_last_dir: ""};
async function loadOrgBatches(){
  const d = await api("/api/organize/batches");
  if(!d || !d.ok) return;
  const bs = d.batches || [];
  const box = $("#orgBatches");
  if(!box) return;
  if(!bs.length){ box.innerHTML = ""; return; }
  box.innerHTML = `<div class="hcard" style="margin-top:14px"><div class="hhead"><span class="nm">整理记录</span>
    <span class="root">${bs.length} 批</span></div>
    ${bs.map(b=>`<div class="hrow"><span class="safety safe">已整理</span>
      <span class="lb">${esc(b.count)} 项</span>
      <span class="sz2">${human(b.bytes)}</span>
      <span class="why">${esc(b.dir)} · ${esc(b.when)}</span>
      <button class="btn sm" data-org-undo="${esc(b.batch)}">撤销</button>
      <button class="btn sm del" data-org-discard="${esc(b.batch)}">删除记录</button></div>`).join("")}
  </div>`;
  box.onclick = async e => {
    const u = e.target.closest("[data-org-undo]");
    if(u){
      if(!await askConfirm("撤销这次整理？文件会全部移回原位。")) return;
      const r = await api("/api/organize/undo", {batch: u.dataset.orgUndo});
      toast(r.ok ? `已撤销，恢复 ${r.restored} 个文件` : "撤销失败：" + (r.error||""));
      await loadOrgBatches();
      return;
    }
    const d = e.target.closest("[data-org-discard]");
    if(d){
      if(!await askConfirm("只删除这条整理记录？文件不会被移回，也不再能撤销。", {danger:true, ok:"删除记录"})) return;
      const r = await api("/api/organize/discard", {batch: d.dataset.orgDiscard});
      toast(r.ok ? "记录已删除（文件保持现状）" : "删除失败：" + (r.error||""));
      await loadOrgBatches();
    }
  };
}
async function pickOrgFolder(){
  toast("请在弹窗里选择文件夹…");
  const r = await api("/api/pick-folder", {});
  if(!r || !r.ok){ toast("没有选择文件夹"); return; }
  orgDirPath = r.dir; orgPlanData = null;
  api("/api/ui-state", {org_last_dir: r.dir});
  $("#orgDir").textContent = r.dir;
  $("#orgPlan").innerHTML = `<div class="empty">已选择，点「预览」查看整理计划</div>`;
}
async function previewOrg(){
  if(!orgDirPath){ toast("先点「选择文件夹」"); return; }
  $("#orgPlan").innerHTML = `<div class="empty">正在生成计划…</div>`;
  const d = await api(`/api/organize/plan?dir=${encodeURIComponent(orgDirPath)}&rule=${orgRule}`);
  if(!d || !d.ok){
    $("#orgPlan").innerHTML = `<div class="empty">预览失败：${esc(d&&d.error||"")}</div>`;
    return;
  }
  orgPlanData = d;
  if(!d.count){
    $("#orgPlan").innerHTML = `<div class="hcard"><div class="empty">这个文件夹顶层没有需要整理的文件（隐藏文件和子文件夹会被跳过）</div></div>`;
    return;
  }
  const groups = d.groups.map(g=>`
    <div class="ogroup"><div class="gh"><span class="f">${esc(g.folder)}/</span>
      <span class="c">${g.count} 个</span><span class="b">${human(g.bytes)}</span></div>
      <details><summary>查看文件</summary>
        ${g.files.map(f=>`<div class="fl">${esc(f)}</div>`).join("")}</details>
    </div>`).join("");
  $("#orgPlan").innerHTML = `<div class="hcard">
    <div class="hhead"><span class="nm">整理计划</span>
      <span class="root">${esc(d.dir)}</span>
      <span class="sz">${d.count} 个文件 · ${human(d.bytes)}</span></div>
    ${groups}
    <div class="hrow" style="border-top:1px solid var(--line2);margin-top:6px;padding-top:8px">
      <span class="why">将移动到 ${d.groups.length} 个子文件夹${d.skipped.length?"，跳过 "+d.skipped.length+" 个隐藏/特殊文件":""}</span>
      <span class="spacer" style="flex:1"></span>
      <button class="btn primary" id="btnOrgApply">执行整理</button>
    </div>
  </div>`;
  $("#btnOrgApply").onclick = applyOrg;
}
async function applyOrg(){
  if(!orgPlanData || !orgPlanData.count){ toast("没有可整理的文件"); return; }
  if(!await askConfirm(`开始整理「${orgDirPath}」？\n${orgPlanData.count} 个文件会移进子文件夹，可撤销。`, {ok:"开始整理"})) return;
  const d = await api("/api/organize/apply", {dir: orgDirPath, rule: orgRule});
  toast(d.ok ? `已整理 ${d.count} 个文件（${human(d.bytes)}）` : "整理失败：" + (d.error||""));
  orgPlanData = null;
  $("#orgPlan").innerHTML = `<div class="empty">完成，点「预览」可再次整理</div>`;
  await loadOrgBatches();
}
async function oneClickOrganize(){
  if(!orgDirPath){
    if(!await askConfirm("还没有选择文件夹，去选一个？", {ok:"选择文件夹"})) return;
    await pickOrgFolder();
    if(!orgDirPath) return;
  }
  if(!await askConfirm(`一键整理「${orgDirPath}」？\n会按智能分类把顶层文件移进子文件夹（可撤销）。`, {ok:"开始整理"})) return;
  const d = await api("/api/organize/apply", {dir: orgDirPath, rule: "smart"});
  toast(d.ok ? `已整理 ${d.count} 个文件（${human(d.bytes)}）` : "整理失败：" + (d.error||""));
  orgPlanData = null;
  $("#orgPlan").innerHTML = `<div class="empty">完成，可点「预览」查看，或在下方「整理记录」里撤销</div>`;
  await loadOrgBatches();
}
$("#btnPickFolder").onclick = pickOrgFolder;
$("#btnOrgOne").onclick = oneClickOrganize;
$("#btnOrgPreview").onclick = previewOrg;
$$("[data-org-rule]").forEach(b => b.onclick = () => {
  orgRule = b.dataset.orgRule;
  $$("[data-org-rule]").forEach(x => x.classList.toggle("on", x === b));
  if(orgDirPath) previewOrg();
});

/* ============================ AI 副产物 ============================ */
let aiFilesData = null;
const aiSelected = new Set();

async function loadAiArtifacts(force){
  const d = await api("/api/ai-artifacts" + (force ? "?force=1" : ""));
  if(!d || !d.ok){
    $("#aiFiles").innerHTML = `<div class="empty">扫描失败：${esc(d&&d.error||"")}</div>`;
    return;
  }
  aiFilesData = d;
  aiSelected.clear();
  const now = Date.now() / 1000;
  for(const f of d.files){
    const ageDays = (now - f.mtime) / 86400;
    if(f.read && ageDays >= 3) aiSelected.add(f.path);   // 默认勾"已读且 3 天以上"
  }
  renderAiArtifacts();
}
function renderAiArtifacts(){
  const d = aiFilesData;
  if(!d) return;
  $("#aiSum").textContent = `共 ${d.total} 个 · ${human(d.bytes)} · 有使用记录 ${d.read_count} / 无记录 ${d.total - d.read_count}`;
  if(!d.files.length){
    $("#aiFiles").innerHTML = `<div class="empty">没有找到 AI 生成的一次性文档（md/pdf 等）</div>`;
    return;
  }
  $("#aiFiles").innerHTML = d.files.map(f => {
    const dt = new Date(f.mtime * 1000);
    const date = `${dt.getMonth()+1}-${String(dt.getDate()).padStart(2,"0")}`;
    const checked = aiSelected.has(f.path) ? "checked" : "";
    return `<div class="airow">
      <input type="checkbox" class="ai-chk" data-path="${esc(f.path)}" ${checked}>
      <span class="aibadge ${f.read ? "read" : "unread"}">${f.read ? "已读" : "无记录"}</span>
      <span class="nm" title="${esc(f.display)}">${esc(f.display)}</span>
      <span class="sz">${human(f.size)}</span>
      <span class="dt">${date}</span>
      <span class="reveal" data-reveal="${esc(f.path)}">显示</span>
    </div>`;
  }).join("");
  $("#aiFiles").onclick = e => {
    const cb = e.target.closest(".ai-chk");
    if(cb){ cb.checked ? aiSelected.add(cb.dataset.path) : aiSelected.delete(cb.dataset.path); return; }
    const rv = e.target.closest("[data-reveal]");
    if(rv){ api("/api/reveal", {path: rv.dataset.reveal}); return; }
  };
}
$("#btnAiSelectRead").onclick = () => {
  if(!aiFilesData) return;
  const now = Date.now() / 1000;
  for(const f of aiFilesData.files){
    if(f.read && (now - f.mtime) / 86400 >= 3) aiSelected.add(f.path);
  }
  renderAiArtifacts();
};
$("#btnAiArchive").onclick = async () => {
  const paths = [...aiSelected];
  if(!paths.length){ toast("先勾选要归档的文件"); return; }
  if(!await askConfirm(`把 ${paths.length} 个文档归档到「AI产物/归档/年-月/」？\n文件还在，可撤销。`, {ok:"归档"})) return;
  const r = await api("/api/ai-artifacts/archive", {paths});
  toast(r.ok ? `已归档 ${r.count} 个（${human(r.bytes)}）→ ${r.dir}` : "归档失败：" + (r.error||""));
  await loadAiArtifacts();
};
$("#btnAiClean").onclick = async () => {
  const paths = [...aiSelected];
  if(!paths.length){ toast("先勾选要清理的文件"); return; }
  if(!await askConfirm(`把 ${paths.length} 个文档移到隔离区？\n30 天内都能撤销。`, {danger:true, ok:"移到隔离区"})) return;
  const r = await api("/api/ai-artifacts/clean", {paths});
  toast(r.ok ? `已隔离 ${r.count} 个（${human(r.bytes)}）` : "清理失败：" + (r.error||""));
  await loadAiArtifacts();
  await loadState();
};

/* ============================ AI 工作台 ============================ */
const SAFETY_LABEL = {safe:"可清", review:"需确认", rebuild:"会重下", keep:"仅展示"};
let harnessAt = 0;
async function loadHarness(force){
  if(!force && S.harness && Date.now() - harnessAt < 60000){ renderHarness(); return; }
  $("#harnessTools").innerHTML = `<div class="empty">正在检测 AI 工具…</div>`;
  const d = await api("/api/harness" + (force ? "?force=1" : ""));
  if(!d || !d.ok){
    $("#harnessTools").innerHTML = `<div class="empty">检测失败：${esc(d&&d.error||"")}</div>`;
    return;
  }
  S.harness = d; harnessAt = Date.now();
  renderHarness();
  loadAiArtifacts();
}
function renderHarness(){
  const d = S.harness; if(!d) return;
  const installed = (d.tools || []).filter(t => t.installed);
  const t = d.totals || {};
  $("#hTools").textContent = installed.length;
  $("#hSafe").textContent = human(t.safe || 0);
  $("#hReview").textContent = human(t.review || 0);
  $("#hRebuild").textContent = human(t.rebuild || 0);
  if(!installed.length){
    $("#harnessTools").innerHTML = `<div class="empty">没有检测到已知的 AI 工具（DSH / Codex CLI / Claude Code / Cursor / Gemini CLI）</div>`;
    return;
  }
  $("#harnessTools").innerHTML = installed.map(tool => {
    const rows = (tool.items || []).map(i => `
      <div class="hrow ${i.safety === "keep" ? "locked" : ""}">
        <span class="safety ${i.safety}">${SAFETY_LABEL[i.safety] || i.safety}</span>
        <span class="lb">${esc(i.label)}</span>
        <span class="sz2">${human(i.size)}</span>
        <span class="why">${esc(i.why)}</span>
        ${i.safety === "keep" ? '<span style="color:var(--mute)">🔒</span>' : ""}
      </div>`).join("");
    const sess = (tool.sessions || []).length ? `
      <details class="hsess">
        <summary>会话按工作区（仅展示）· ${tool.sessions.length} 个</summary>
        ${tool.sessions.map(s => `
          <div class="srow"><span class="n">${esc(s.name)}</span><span class="v">${human(s.size)}</span></div>`).join("")}
      </details>` : "";
    const safeItems = (tool.items || []).filter(i => i.safety === "safe" && i.size > 0);
    const safeBytes = safeItems.reduce((a,b)=>a+b.size, 0);
    const cleanBtn = safeItems.length
      ? `<button class="btn sm" data-hclean="${esc(tool.id)}" data-hkeys="${esc(safeItems.map(i=>i.key).join(","))}">清理安全项（${human(safeBytes)}）</button>` : "";
    return `<div class="hcard">
      <div class="hhead"><span class="nm">${esc(tool.name)}</span>
        <span class="root">${esc(tool.root)}</span>
        <span class="sz">${human(tool.total)}</span> ${cleanBtn}</div>
      <div class="hrows">${rows || '<div class="empty">无数据</div>'}</div>
      ${sess}
    </div>`;
  }).join("");
  $("#harnessTools").onclick = async e => {
    const b = e.target.closest("[data-hclean]");
    if(!b) return;
    if(!await askConfirm("把缓存/日志等「可清」项移到隔离区？\n会话、凭据、运行时不会被清理，30 天内可撤销。", {ok:"清理安全项"})) return;
    const keys = (b.dataset.hkeys || "").split(",").filter(Boolean);
    const r = await api("/api/harness/clean", {tool: b.dataset.hclean, keys});
    toast(r.ok ? `已清理 ${r.count} 项（${human(r.bytes)}）` : "失败：" + (r.error||""));
    await loadHarness(true);
    await loadState();
  };
}
$("#btnRefreshHarness").onclick = () => { loadHarness(true); loadAiArtifacts(true); };

/* ============================ 存储 ============================ */
async function loadStorage(force){
  if(!force && S.storage && Date.now() - S.storageAt < 60000){ renderStorage(); return; }
  $("#stRows").innerHTML = `<div class="empty">正在统计磁盘…</div>`;
  const d = await api("/api/storage");
  if(!d || !d.ok){
    $("#stRows").innerHTML = `<div class="empty">读取失败：${esc(d&&d.error||"")}</div>`;
    return;
  }
  S.storage = d; S.storageAt = Date.now();
  renderStorage();
}
function renderStorage(){
  const d = S.storage; if(!d) return;
  const total = d.total || 1;
  const cats = d.categories || [];
  const used = Math.max(d.used, 1);
  const R = 80, C = 2 * Math.PI * R, CX = 95, CY = 95;
  let off = 0, segs = "";
  for(const c of cats){
    const frac = c.bytes / used;
    const dash = Math.max(0, frac * C);
    segs += `<circle r="${R}" cx="${CX}" cy="${CY}" fill="none" stroke="${c.color}" stroke-width="26"
      stroke-dasharray="${dash.toFixed(2)} ${(C-dash).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}"
      transform="rotate(-90 ${CX} ${CY})"/>`;
    off += dash;
  }
  $("#donutSvg").innerHTML = `<circle r="${R}" cx="${CX}" cy="${CY}" fill="none" stroke="var(--line2)" stroke-width="26"/>` + segs;
  $("#stPct").textContent = human(d.used);
  $("#stPct").style.fontSize = "20px";
  $("#stCap").textContent = `总容量 ${human(d.total)} · 可用 ${human(d.free)}`;
  $("#stFree").textContent = `已用 ${d.percent}%`;
  $("#stBar").innerHTML =
    `<i style="width:${Math.min(100, d.percent).toFixed(2)}%;background:var(--accent)" title="已用 ${human(d.used)}"></i>` +
    `<i style="width:${Math.max(0, 100-d.percent).toFixed(2)}%;background:var(--line2)" title="可用 ${human(d.free)}"></i>`;
  if(d.truncated){
    $("#stRows").innerHTML = `<div class="note" style="margin-bottom:6px">部分目录文件过多（>20 万），体积为前 20 万个文件的合计，实际可能更大</div>`;
  }
  $("#stRows").innerHTML += cats.map(c=>{
    const pc = c.bytes / used * 100;
    return `<div class="strow"><span class="dot" style="background:${c.color}"></span>
      <span class="nm">${esc(c.name)}</span>
      <span class="b"><i style="width:${pc.toFixed(1)}%;background:${c.color}"></i></span>
      <span class="v">${human(c.bytes)}</span><span class="pc">${pc.toFixed(1)}%</span></div>`;
  }).join("") + (d.photos_skipped
    ? `<div class="note" style="margin-top:8px">照片图库受系统保护，未计入统计（不会请求相册权限）</div>` : "");
}
async function loadMemory(){
  const d = await api("/api/memory");
  if(!d || !d.ok) return;
  const G = 1024*1024*1024;
  const fmt = b => b >= G ? (b/G).toFixed(1)+" GB" : (b/1048576).toFixed(0)+" MB";
  $("#memTotal").textContent = fmt(d.total);
  $("#memUsed").textContent = `${fmt(d.used)} · ${d.percent}%`;
  $("#memCached").textContent = fmt(d.cached);
  const br = $("#memBreak");
  if(br) br.textContent = `App 内存 ${fmt(d.app)} · 联动内存 ${fmt(d.wired)} · 压缩内存 ${fmt(d.compressed)} · 空闲 ${fmt(d.free)} · Swap ${fmt(d.swap_used)}`;
  const p = $("#memPressure");
  const label = {normal:"正常 ●", warn:"偏高 ▲", critical:"紧张 ▲▲", unknown:"未知"}[d.pressure] || d.pressure;
  p.textContent = label;
  p.style.color = d.pressure==="normal" ? "#3a7a4d" : d.pressure==="unknown" ? "var(--mute)" : "#a8513c";
  $("#memSwap").textContent = `Swap ${fmt(d.swap_used)} / ${fmt(d.swap_total)}`;
  $("#memTop").innerHTML = (d.top||[]).map(x=>`
    <div class="mrow"><span class="nm">${esc(x.name)}</span>
      <span class="v">${fmt(x.rss)}</span></div>`).join("") || `<div class="empty">读取不到进程占用</div>`;
  loadMemRecorder();
}

/* ============================ 内存记录器 ============================ */
let mrTimer = null;
const fmtRec = b => b >= 1024**3 ? (b/1024**3).toFixed(1)+" GB" : (b/1024**2).toFixed(0)+" MB";
async function loadMemRecorder(){
  const d = await api("/api/memory/recorder");
  if(!d || !d.ok) return;
  const p = d.peaks || {};
  const st = $("#mrState");
  if(st){
    st.textContent = d.running ? `记录中 · ${d.samples} 个采样` : (d.samples ? `已停止 · ${d.samples} 个采样` : "未开始");
    st.style.color = d.running ? "#3a7a4d" : "var(--mute)";
  }
  const start = $("#btnMrStart"), stop = $("#btnMrStop");
  if(start) start.style.display = d.running ? "none" : "";
  if(stop) stop.style.display = d.running ? "" : "none";
  const stat = (k,v) => `<span><span style="color:var(--mute)">${k}</span> <b style="font-variant-numeric:tabular-nums">${v}</b></span>`;
  const stats = $("#mrStats");
  if(stats) stats.innerHTML = [
    stat("峰值已用", fmtRec(p.used||0)), stat("峰值压缩", fmtRec(p.compressed||0)),
    stat("峰值 Swap", fmtRec(p.swap||0)), stat("最低空闲", fmtRec(p.free_min||0)),
    stat("记录时长", d.running ? (d.duration >= 60 ? Math.round(d.duration/60)+" 分钟" : d.duration+" 秒") : "—")
  ].join("");
  const hist = d.history || [];
  const spark = $("#mrSpark");
  if(spark){
    if(hist.length > 1){
      const vals = hist.map(x=>x.used);
      const lo = Math.min(...vals), hi = Math.max(...vals), span = Math.max(1, hi - lo);
      const W = 520, H = 56, step = W/(vals.length-1);
      const yFor = v => (H - 7 - ((v - lo) / span) * (H - 14)).toFixed(1);
      const path = vals.map((v,i)=>`${i?"L":"M"}${(i*step).toFixed(1)},${yFor(v)}`).join(" ");
      const area = `${path} L${W},${H} L0,${H} Z`;
      spark.innerHTML = `<svg width="100%" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="display:block;overflow:visible">
        <path d="${area}" fill="var(--accent)" opacity="0.10"></path>
        <path d="${path}" fill="none" stroke="var(--accent)" stroke-width="1.8" stroke-linejoin="round"></path>
        <line x1="0" y1="${H}" x2="${W}" y2="${H}" stroke="var(--line)" stroke-width="1"></line></svg>
        <div style="display:flex;justify-content:space-between;font-size:10.5px;color:var(--mute)"><span>${fmtRec(lo)}</span><span>最近 ${hist.length} 个采样</span><span>${fmtRec(hi)}</span></div>`;
    } else {
      spark.innerHTML = `<div class="empty" style="padding:12px 0">${d.running ? "等待第一个采样…" : "开始记录后显示曲线"}</div>`;
    }
  }
  const groups = $("#mrGroups");
  if(groups){
    const gs = (p.groups || []).slice(0, 10);
    groups.innerHTML = gs.length
      ? gs.map((g,i)=>`<div class="mrow"><span class="nm">${i+1}. ${esc(g.name)}</span><span class="v">${fmtRec(g.rss)}</span></div>`).join("")
      : `<div class="empty">开始记录后显示各 App 组峰值</div>`;
  }
  clearTimeout(mrTimer);
  if(d.running && S.tab === "storage") mrTimer = setTimeout(loadMemRecorder, 2500);
}
$("#btnMrStart").onclick = async () => {
  const iv = Number($("#mrInterval").value) || 5;
  const r = await api("/api/memory/recorder/start", {interval: iv});
  toast(r.ok ? `开始记录内存（每 ${iv} 秒）` : "启动失败：" + (r.error||""));
  await loadMemRecorder();
};
$("#btnMrStop").onclick = async () => {
  const r = await api("/api/memory/recorder/stop", {});
  toast(r.ok ? "已停止记录" : "停止失败：" + (r.error||""));
  await loadMemRecorder();
};
$("#btnMrReveal").onclick = async () => {
  const d = await api("/api/memory/recorder");
  if(d && d.path){ await api("/api/reveal", {path: d.path}); }
};

async function loadMemsweep(){
  const d = await api("/api/memsweep");
  const txt = $("#msText"), tg = $("#btnMsToggle"), run = $("#btnMsRun");
  if(!txt || !d) return;
  if(!d.installed){
    txt.textContent = "自动清理内存插件：未安装（可选，本机没有 memsweep）";
    tg.style.display = "none"; run.style.display = "none";
    return;
  }
  const mins = d.interval ? `每 ${Math.round(d.interval/60)} 分钟` : "未设置间隔";
  const state = d.loaded ? (d.running ? "运行中" : "已启用") : "已停用";
  const last = d.last_run ? ` · 最近运行 ${d.last_run}` : (d.last_time ? ` · 最近清理 ${d.last_time}` : "");
  txt.textContent = `自动清理内存插件：${state} · ${mins}${last}`;
  tg.textContent = d.loaded ? "停用" : "启用";
  tg.style.display = ""; run.style.display = "";
  tg.onclick = async () => {
    const want = !d.loaded;
    if(!await askConfirm(want ? "启用自动清理内存插件？\n会每 30 分钟清理一次可自愈的辅助进程。" : "停用自动清理内存插件？")) return;
    const r = await api("/api/memsweep/toggle", {enabled: want});
    toast(r.ok ? (want ? "已启用" : "已停用") : "操作失败：" + (r.error||""));
    await loadMemsweep();
  };
  run.onclick = async () => {
    if(!await askConfirm("立即运行一次内存清理？\n只会清理白名单里的可自愈辅助进程。", {ok:"立即清理"})) return;
    toast("正在清理…");
    const r = await api("/api/memsweep/run", {});
    toast(r.ok ? "清理完成（日志已更新）" : "失败：" + (r.error||""));
    await loadMemsweep();
  };
}
$("#btnMemRefresh").onclick = () => { loadMemory(); loadMemsweep(); };
$("#btnMemPurge").onclick = async () => {
  if(!await askConfirm("强制释放内存缓存？\n\nmacOS 通常不需要这样做；它会清掉文件缓存，可能让部分 App 短暂变慢。需要管理员密码。", {danger:true, ok:"仍要释放"})) return;
  toast("正在释放…（可能要输入管理员密码）");
  const r = await api("/api/memory/purge", {});
  toast(r.ok ? "已释放内存缓存" : "失败：" + (r.error||""));
  await loadMemory();
};
$("#btnRefreshStorage").onclick = () => loadStorage(true);
$("#btnExportStorage").onclick = async () => {
  toast("正在生成图片…");
  const r = await api("/api/storage/export");
  toast(r.ok ? "图片已生成，并在 Finder 里显示" : "失败：" + (r.error||""));
};

/* ============================ 关于 ============================ */
async function loadPermission(){
  const r = await api("/api/permission");
  const el = $("#permStateAbout"), fe = $("#permFolders");
  if(!el) return;
  if(!r || !r.ok){ el.textContent = "检测失败"; return; }
  el.textContent = r.fda === true ? "已授权 ✅" : r.fda === false ? "未授权（可选，需要更完整扫描时再开）" : "未知";
  el.style.color = r.fda === true ? "#3a7a4d" : r.fda === false ? "#8a6a1f" : "var(--mute)";
  if(fe && r.folders){
    const mark = v => v === true ? "✅" : v === false ? "❌" : "—";
    fe.textContent = `文件夹访问：桌面 ${mark(r.folders.desktop)} · 文稿 ${mark(r.folders.documents)} · 下载 ${mark(r.folders.downloads)}`;
    fe.style.color = "var(--ink2)";
  }
}
$("#btnOpenFda").onclick = async () => { await api("/api/open-settings", {pane: "fda"}); toast("已打开系统设置，把「清理助手」加进完全磁盘访问"); };
$("#btnSelfUninstall").onclick = async () => {
  if(!await askConfirm("卸载清理助手？\nApp 和后端会一起移到隔离区，之后清空隔离区即可彻底删除。", {danger:true, ok:"确定卸载"})) return;
  const r = await api("/api/self-uninstall",{});
  if(!r || !r.ok){ toast((r && r.error) || "卸载失败"); return; }
  document.body.innerHTML = `<div style="display:grid;place-items:center;height:100vh;color:#9a9184;font-size:14px;line-height:2">
    清理助手已卸载，App 已移到隔离区。<br>这个窗口可以关掉了。Dock 上的图标请右键移除。</div>`;
};

/* ============================ 绑定 ============================ */
$("#btnApply").onclick = applySelected;
$("#btnKeep").onclick = keepSelected;
$("#btnDone").onclick = quitApp;
$("#btnRescan").onclick = () => { toast("正在重新扫描…"); triggerScan(); };
let cleanSearchTimer = null;
$("#cleanSearch").oninput = () => {
  clearTimeout(cleanSearchTimer);
  cleanSearchTimer = setTimeout(()=>{ S.cleanQ = $("#cleanSearch").value; S.lastKey=null; renderClean(); }, 150);
};
$("#cleanSort").onchange = () => { S.cleanSort = $("#cleanSort").value; S.lastKey=null; renderClean(); };
$("#btnExpandAll").onclick = () => {
  const anyCollapsed = (S.data?.items||[]).some(it => S.collapsed[it.kind]);
  for(const k of Object.keys(S.collapsed)) S.collapsed[k] = !anyCollapsed;
  $("#btnExpandAll").textContent = anyCollapsed ? "全部收起" : "全部展开";
  S.lastKey = null; renderClean();
};
$("#btnUndoLast").onclick = () => {
  const q = S.data?.quarantine || [];
  if(!q.length) return;
  undoBatch(q[q.length-1].batch);
};
$("#btnRefreshApps").onclick = () => loadApps(true);
let searchTimer = null;
$("#appSearch").oninput = () => { clearTimeout(searchTimer); searchTimer = setTimeout(renderApps, 150); };
document.addEventListener("keydown", e=>{
  if(e.key==="Escape" && S.tab==="uninstall"){ S.selectedApp=null; S.files=null; renderApps();
    $("#appDetail").innerHTML = `<div class="empty">← 从左边选一个 App，查看它的残留文件</div>`; }
});

/* 启动 */
(async function(){
  const h = (location.hash||"").replace("#","");
  setTab(["clean","uninstall","harness","organize","storage","about"].includes(h) ? h : "clean");
  await loadState();
  S.booted = true;
  try{
    const us = await api("/api/ui-state");
    if(us && us.ok){
      uiState = us;
      if(us.org_last_dir && !orgDirPath){
        orgDirPath = us.org_last_dir;
        const el = $("#orgDir"); if(el) el.textContent = orgDirPath;
      }
    }
  }catch(e){}
  // 上次扫描超过 60 秒就在后台自动重扫一次
  try{
    const g = (S.data && S.data.generated) ? new Date(S.data.generated.replace(/-/g,"/")) : null;
    if(!S.data || !S.data.scanning){
      if(!g || (Date.now() - g.getTime()) > 60000) triggerScan();
    }
  }catch(e){}
  if(orgDirPath){ const el = $("#orgDir"); if(el) el.textContent = orgDirPath; }
  // 第一次打开时自动弹出使用指引
  if(!uiState.guide_seen){
    setTimeout(()=>{ if($("#guide").hidden) openGuide(0); }, 900);
  }
  // 窗口重新获得焦点时刷新一次
  window.addEventListener("focus", ()=>{ if(S.tab==="clean" && !S.scanning) syncState(700); });
  document.addEventListener("visibilitychange", ()=>{
    if(!document.hidden && S.tab==="clean" && !S.scanning) syncState(700);
  });
})();
window.addEventListener("hashchange", ()=>{
  const h = (location.hash||"").replace("#","");
  if(["clean","uninstall","harness","organize","storage","health","about"].includes(h)) setTab(h);
});
</script>
</body>
</html>
"""


def build_page_data(ctx: Ctx):
    pending = ctx.pending()
    batches = ctx.batches()
    q = []
    qrows = [b for b in batches
             if (b.get("kind") or "manual") in _TX_QUARANTINE_KINDS]
    for b in qrows[-20:]:
        q.append({"batch": b["batch"], "when": b["when"], "count": b.get("count", 0),
                  "bytes": b.get("bytes", 0), "kind": b.get("kind", "")})
    data = {"generated": pending.get("generated"),
            "scan_id": pending.get("scan_id", ""),
            "scanning": scan_running(),
            "scan_seconds": pending.get("scan_seconds", 0),
            "files_scanned": pending.get("files_scanned", 0),
            "perm_denied": pending.get("perm_denied", []),
            "auto": pending.get("auto"),
            "items": pending.get("items", []),
            "quarantine": q}
    return data


class Handler(BaseHTTPRequestHandler):
    ctx: Ctx = None  # type: ignore

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    token = None

    def _local(self):
        return self.client_address[0] in ("127.0.0.1", "::1")

    def _port(self):
        try:
            return self.server.server_address[1]
        except Exception:  # noqa: BLE001
            return 0

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        port = self._port()
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
        return host in allowed

    def _origin_ok(self):
        if (self.headers.get("Sec-Fetch-Site") or "").lower() == "cross-site":
            return False
        port = self._port()
        origin = (self.headers.get("Origin") or "").rstrip("/")
        if origin:
            return origin in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
        ref = self.headers.get("Referer") or ""
        if ref:
            return any(ref.startswith(x) for x in
                       (f"http://127.0.0.1:{port}/", f"http://localhost:{port}/"))
        return True

    def _deny(self, why):
        self.send_response(403)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        body = json.dumps({"ok": False, "error": why}, ensure_ascii=False).encode("utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send(self, body: bytes, ctype="text/html; charset=utf-8"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if not self._local():
            self.send_error(403); return
        if not self._host_ok() or not self._origin_ok():
            self._deny("拒绝跨站/非本机请求"); return
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            html = PAGE.replace("__TOKEN__", self.token or "")
            self._send(html.encode("utf-8"))
        elif path == "/api/app-icon":
            from urllib.parse import parse_qs
            target = (parse_qs(urlparse(self.path).query).get("path") or [""])[0]
            data = app_icon_png(self.ctx, target)
            if data:
                self._send(data, "image/png")
            else:
                self.send_error(404)
        elif path == "/icon.png":
            icon = Path(__file__).resolve().parent / "icon.png"
            if icon.is_file():
                self._send(icon.read_bytes(), "image/png")
            else:
                self.send_error(404)
        elif path == "/api/state":
            self._json(build_page_data(self.ctx))
        elif path == "/api/ping":
            # 只有带正确 token 的本机调用才回传 token；避免任意本机进程直接拿走
            supplied = self.headers.get("X-Cleaner-Token") or ""
            if self.token and supplied != self.token:
                self._json({"ok": True, "app": "cleaner"})
            else:
                self._json({"ok": True, "app": "cleaner",
                            "token": self.token or ""})
        elif path == "/api/ui-state":
            try:
                self._json(ui_state(self.ctx))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/memsweep":
            try:
                self._json(memsweep_status(self.ctx))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/memory":
            try:
                self._json(memory_info(self.ctx))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/memory/recorder":
            try:
                self._json(mem_recorder_status(self.ctx))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/health":
            try:
                from urllib.parse import parse_qs
                qs = parse_qs(urlparse(self.path).query)
                force = (qs.get("force") or ["0"])[0] in ("1", "true", "yes")
                self._json(health_check(self.ctx, force=force))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/organize/plan":
            try:
                from urllib.parse import parse_qs
                qs = parse_qs(urlparse(self.path).query)
                self._json(organize_plan(self.ctx, (qs.get("dir") or [""])[0],
                                         (qs.get("rule") or ["ext"])[0]))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/organize/batches":
            self._json({"ok": True, "batches": organize_batches(self.ctx)})
        elif path == "/api/permission":
            try:
                self._json(permission_status(self.ctx))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/ai-artifacts":
            try:
                from urllib.parse import parse_qs
                force = parse_qs(urlparse(self.path).query).get("force", ["0"])[0] == "1"
                self._json(ai_artifacts(self.ctx, force=force))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/harness":
            try:
                from urllib.parse import parse_qs
                force = parse_qs(urlparse(self.path).query).get("force", ["0"])[0] == "1"
                self._json(harness_report(self.ctx, force=force))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/storage":
            try:
                self._json(storage_info(self.ctx))
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/storage/export":
            supplied = self.headers.get("X-Cleaner-Token") or ""
            if self.token and supplied != self.token:
                self._deny("缺少或错误的客户端令牌"); return
            try:
                self._json({"ok": True, "path": export_storage_image(self.ctx)})
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        elif path == "/api/apps":
            try:
                self._json({"ok": True, "apps": list_installed_apps(self.ctx)})
            except Exception as exc:  # noqa: BLE001
                self._json({"ok": False, "error": str(exc)}, 500)
        else:
            self.send_error(404)

    def _self_uninstall(self) -> bool:
        """把 App bundle 移到隔离区（统一事务层）。返回是否真的卸载成功。"""
        try:
            app_bundle = app_bundle_from(Path(__file__).resolve())
            if app_bundle is None:
                self._json({"ok": False, "error": "当前是命令行运行，没有可卸载的 App；"
                                                  "直接删除 cleaner.py 所在目录即可"})
                return False
            bid = _batch_id("self-uninstall")
            bdir = self.ctx.quarantine_dir / bid
            files = bdir / "files"
            files.mkdir(parents=True, exist_ok=False)
            dst = files / app_bundle.name
            r = tx_commit(self.ctx, "self-uninstall", bid,
                          [{"src": app_bundle, "dst": dst, "size": 0}],
                          bdir / "manifest.json", label="卸载清理助手",
                          cleanup_root=bdir, journal_path=bdir / "journal.json",
                          admin_ok=False)
            if not r.get("ok"):
                shutil.rmtree(bdir, ignore_errors=True)
                self._json({"ok": False,
                            "error": r.get("error") or "没有权限移动 App，请手动删除"}, 500)
                return False
            self.ctx.log(f"self-uninstall: moved {app_bundle} -> {dst}")
            (self.ctx.state_dir / "SELF_UNINSTALLED").write_text(now_str(), encoding="utf-8")
            self._json({"ok": True, "msg": "已卸载，App 已移到隔离区；请关闭窗口"})
            return True
        except Exception as exc:  # noqa: BLE001
            self.ctx.log(f"self-uninstall failed: {exc}")
            try:
                self._json({"ok": False, "error": str(exc)}, 500)
            except Exception:  # noqa: BLE001
                pass
            return False

    def _start_exit_if_uninstalled(self) -> bool:
        """只有真正卸载成功才启动退出线程；返回是否启动了退出。"""
        import threading
        if self._self_uninstall():
            threading.Thread(target=self._exit_after_uninstall, daemon=True).start()
            return True
        return False

    def _exit_after_uninstall(self):
        try:
            time.sleep(0.6)
            self.server.shutdown()
        finally:
            os._exit(0)

    def do_POST(self):  # noqa: N802
        if not self._local():
            self.send_error(403); return
        if not self._host_ok() or not self._origin_ok():
            self._deny("拒绝跨站/非本机请求"); return
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._deny("Content-Type 必须是 application/json"); return
        if self.token and self.headers.get("X-Cleaner-Token") != self.token:
            self._deny("缺少或错误的客户端令牌"); return
        path = urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except Exception:  # noqa: BLE001
            self._json({"ok": False, "error": "bad json"}, 400); return
        if not isinstance(payload, dict):
            self._json({"ok": False, "error": "请求体必须是 JSON 对象"}, 400); return
        try:
            if path == "/api/apply":
                ids = payload.get("ids") or []
                action = payload.get("action") or "quarantine"
                scan_id = payload.get("scan_id")
                if not isinstance(ids, list) or not isinstance(action, str) or \
                        (scan_id is not None and not isinstance(scan_id, str)):
                    self._json({"ok": False, "error": "apply 参数类型错误"}, 400); return
                res = apply_items(self.ctx, ids, action, scan_id)
            elif path == "/api/undo":
                res = undo_batch(self.ctx, payload.get("batch"))
            elif path == "/api/purge":
                if payload.get("all"):
                    res = empty_quarantine(self.ctx)
                elif payload.get("batch"):
                    res = purge_batch(self.ctx, payload["batch"])
                else:
                    res = purge(self.ctx)
            elif path == "/api/ui-state":
                res = ui_state_save(self.ctx, payload)
            elif path == "/api/memsweep/toggle":
                res = memsweep_toggle(self.ctx, bool(payload.get("enabled")))
            elif path == "/api/memsweep/run":
                res = memsweep_run(self.ctx)
            elif path == "/api/memory/purge":
                res = memory_purge(self.ctx)
            elif path == "/api/memory/recorder/start":
                try:
                    iv = float(payload.get("interval") or 5)
                except (TypeError, ValueError):
                    iv = 5.0
                res = mem_recorder_start(self.ctx, iv)
            elif path == "/api/memory/recorder/stop":
                res = mem_recorder_stop(self.ctx)
            elif path == "/api/harness/clean":
                res = harness_clean(self.ctx, payload.get("tool") or "",
                                    payload.get("keys") or [])
            elif path == "/api/organize/apply":
                res = organize_apply(self.ctx, payload.get("dir") or "",
                                     payload.get("rule") or "ext")
            elif path == "/api/organize/discard":
                res = tx_discard(self.ctx, payload.get("batch") or "")
            elif path == "/api/organize/undo":
                res = organize_undo(self.ctx, payload.get("batch") or "")
            elif path == "/api/pick-folder":
                pth = pick_folder_dialog()
                res = ({"ok": True, "dir": pth} if pth
                       else {"ok": False, "error": "没有选择文件夹"})
            elif path == "/api/open-settings":
                pane = (payload.get("pane") or "fda").lower()
                urls = {
                    "fda": "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
                    "security": "x-apple.systempreferences:com.apple.preference.security",
                }
                subprocess.run(["/usr/bin/open", urls.get(pane, urls["security"])],
                               capture_output=True, timeout=10)
                res = {"ok": True}
            elif path == "/api/ai-artifacts/archive":
                res = ai_archive(self.ctx, payload.get("paths") or [])
            elif path == "/api/ai-artifacts/clean":
                paths = []
                for raw in payload.get("paths") or []:
                    pp = Path(str(raw)).expanduser()
                    if pp.is_symlink():
                        continue
                    try:
                        pp = pp.resolve()
                    except OSError:
                        pass
                    if pp.is_file() and is_under(pp, [self.ctx.home]):
                        paths.append({"path": str(pp)})
                if not paths:
                    self._json({"ok": False, "error": "没有可清理的文件"}); return
                batch = quarantine_batch(self.ctx, paths, kind="ai-doc",
                                         label="AI 副产物清理")
                res = ({"ok": False, "error": batch["error"]} if batch.get("error")
                       else {"ok": True, "batch": batch["batch"],
                             "count": batch.get("count", 0), "bytes": batch.get("bytes", 0)})
            elif path == "/api/ai-artifacts/discard":
                res = tx_discard(self.ctx, payload.get("batch") or "")
            elif path == "/api/ai-artifacts/undo":
                res = ai_undo(self.ctx, payload.get("batch") or "")
            elif path == "/api/reveal":
                raw_target = payload.get("path")
                if not isinstance(raw_target, str):
                    self._json({"ok": False, "error": "path 必须是字符串"}, 400); return
                target = raw_target.strip()
                if not target or not os.path.exists(target):
                    self._json({"ok": False, "error": "路径不存在"}, 400); return
                rp = os.path.realpath(target)
                home = os.path.realpath(str(self.ctx.home))
                if not (rp == home or rp.startswith(home + os.sep) or rp.startswith("/Applications/")):
                    self._json({"ok": False, "error": "拒绝访问"}, 403); return
                subprocess.run(["/usr/bin/open", "-R", rp], capture_output=True, timeout=10)
                self._json({"ok": True})
                return
            elif path == "/api/scan":
                started = start_scan_async(self.ctx)
                self._json({"ok": True, "started": started, "scanning": True})
                return
            elif path == "/api/app-files":
                try:
                    self._json({"ok": True, **find_app_leftovers(payload.get("app") or "", self.ctx.home)})
                except Exception as exc:  # noqa: BLE001
                    self._json({"ok": False, "error": str(exc)}, 500)
                return
            elif path == "/api/uninstall":
                try:
                    res = uninstall_app(self.ctx, payload.get("app") or "",
                                        payload.get("items") or [],
                                        include_app=bool(payload.get("include_app", True)),
                                        force=bool(payload.get("force", False)))
                    self._json(res)
                except Exception as exc:  # noqa: BLE001
                    self._json({"ok": False, "error": str(exc)}, 500)
                return
            elif path == "/api/self-uninstall":
                self._start_exit_if_uninstalled()
                return
            elif path == "/api/quit":
                import threading
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                self._json({"ok": True})
                return
            else:
                self._json({"ok": False, "error": "not found"}, 404); return
            self._json(res)
        except (TypeError, ValueError) as exc:
            self.ctx.log(f"api bad request {path}: {exc}")
            self._json({"ok": False, "error": "参数类型错误"}, 400)
        except Exception as exc:  # noqa: BLE001
            self.ctx.log(f"api error {path}: {exc}")
            self._json({"ok": False, "error": str(exc)}, 500)


def serve_review(ctx: Ctx, port=None, open_browser=True, scan_first=False):
    global _SERVER_TOKEN
    port = int(port) if port is not None else int(ctx.config.get("review_port", 8890))
    _SERVER_TOKEN = os.environ.get("CLEANER_TOKEN") or secrets.token_hex(16)
    Handler.ctx = ctx
    Handler.token = _SERVER_TOKEN
    try:
        recover_incomplete(ctx)
    except Exception as exc:  # noqa: BLE001
        ctx.log(f"recover failed: {exc}")
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    port = srv.server_address[1]
    print(f"CLEANER_PORT={port}", flush=True)

    # 父进程管道看门狗：外壳退出/被 SIGKILL 时 stdin 读到 EOF → 后端主动退出
    if os.environ.get("CLEANER_WATCH_STDIN") == "1":
        def _watch_stdin():
            try:
                sys.stdin.buffer.read(1)
            except Exception:  # noqa: BLE001
                pass
            ctx.log("父进程管道已关闭，后端主动退出")
            os._exit(0)
        threading.Thread(target=_watch_stdin, daemon=True).start()

    parent_pid = None
    try:
        if os.environ.get("CLEANER_PARENT_PID"):
            parent_pid = int(os.environ["CLEANER_PARENT_PID"])
    except ValueError:
        parent_pid = None

    def _watch_parent():
        while True:
            time.sleep(2)
            if parent_pid:
                try:
                    os.kill(parent_pid, 0)
                except OSError:
                    ctx.log("父进程(清理助手)已退出，后端主动退出")
                    os._exit(0)

    if parent_pid:
        threading.Thread(target=_watch_parent, daemon=True).start()
    if scan_first:
        print("后台扫描中…（页面会立即打开）")
        start_scan_async(ctx)
    url = f"http://127.0.0.1:{port}/"
    print(f"清理审核页：{url}")
    print("（Ctrl+C 退出；确认操作在网页里点）")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n已退出")
    finally:
        srv.server_close()




# --------------------------------------------------------------------------
# App 说明 + 图标
# --------------------------------------------------------------------------
APP_DESC = {
    "com.apple.garageband10": ("Apple 的音乐创作 App（GarageBand），带音色库和示例工程。",
                               "可以删；需要时在 App Store 免费重新下载。", "safe"),
    "com.apple.imovieapp": ("Apple 的视频剪辑 App（iMovie）。",
                            "可以删；App Store 可免费重新下载。", "safe"),
    "com.apple.keynote": ("Apple 的演示文稿软件（Keynote，iWork 套件之一）。",
                          "可以删；iWork 套件可在 App Store 重新下载。", "safe"),
    "com.apple.pages": ("Apple 的文字处理软件（Pages，iWork 套件之一）。",
                        "可以删；iWork 套件可在 App Store 重新下载。", "safe"),
    "com.apple.numbers": ("Apple 的表格软件（Numbers，iWork 套件之一）。",
                          "可以删；iWork 套件可在 App Store 重新下载。", "safe"),
    "com.apple.pixelmator": ("Pixelmator Pro 图像编辑软件（现属 Apple）。",
                             "可以删；Mac App Store 可重新下载。", "safe"),
    "com.apple.safari": ("macOS 自带的浏览器，属于系统组件。",
                         "不建议删除，可能影响系统功能。", "unsafe"),
    "com.apple.dt.xcode": ("Xcode，Apple 的开发工具，通常占用很大空间。",
                           "不做开发可以删；以后要重装比较费时间。", "caution"),
    "ai.deepseek.dsh.desktop.next": ("当前助手（DSH）运行的 App。",
                                     "不要卸载，否则这个助手会停止工作。", "unsafe"),
    "local.cleaner.app": ("就是清理助手自己。",
                               "请在「关于」页用「卸载清理助手」。", "unsafe"),
    "com.microsoft.word": ("Microsoft Word，文档编辑软件。",
                           "需要看/编辑 Word 文档就保留；卸载后要重装 Office。", "caution"),
    "com.microsoft.powerpoint": ("Microsoft PowerPoint，演示文稿软件。",
                                 "需要做 PPT 就保留；卸载后要重装 Office。", "caution"),
    "com.microsoft.excel": ("Microsoft Excel。需要处理表格就保留。", "卸载后要重装 Office。", "caution"),
    "com.tencent.qq": ("腾讯 QQ 客户端。", "不用了可以卸载，聊天记录会一起清掉。", "caution"),
}


def app_description(bid: str, name: str = "") -> dict:
    """返回 App 的「这是什么 / 能不能删 / 建议」。"""
    b = (bid or "").lower()
    n = (name or "")
    if b in APP_DESC:
        what, advice, safety = APP_DESC[b]
        return {"what": what, "advice": advice, "safety": safety}
    for prefix, (what, advice, safety) in APP_DESC.items():
        if prefix.endswith(".*") and b.startswith(prefix[:-1]):
            return {"what": what, "advice": advice, "safety": safety}
    if b.startswith("com.apple."):
        return {"what": "Apple 自带的 App 或系统组件。",
                "advice": "先确认用不到再删；系统组件删除可能影响系统功能。",
                "safety": "caution"}
    if b.startswith("com.microsoft."):
        return {"what": "Microsoft Office 组件。",
                "advice": "还要编辑 Office 文档就保留；卸载后需重新安装。",
                "safety": "caution"}
    if n.lower().startswith("dsh"):
        return {"what": "助手工具的运行 App。", "advice": "建议保留。", "safety": "caution"}
    return {"what": "第三方 App。", "advice": "确认不再使用后可卸载；残留会一起移到隔离区。",
            "safety": "safe"}


_ICON_LOCK = threading.Lock()
_ICON_LOCKS = {}
_ICON_LOCKS_GUARD = threading.Lock()


def app_icon_png(ctx: Ctx, app_path: str):
    """把 App 的图标转成 128px PNG（带缓存）。找不到返回 None。"""
    try:
        app = Path(app_path).expanduser().resolve()
        allowed = ("/Applications/", str(ctx.home / "Applications") + "/")
        if not any(str(app).startswith(a) for a in allowed) or not app.is_dir():
            return None
        try:
            mtime = app.stat().st_mtime
        except OSError:
            mtime = 0
        cache_dir = ctx.state_dir / "icon_cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        key = hashlib.md5(("%s|%s" % (app, mtime)).encode("utf-8")).hexdigest()[:16]
        cached = cache_dir / (key + ".png")
        if cached.is_file() and cached.stat().st_size > 0:
            return cached.read_bytes()

        # 找图标源文件
        info = {}
        try:
            info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
        except Exception:  # noqa: BLE001
            info = {}
        res = app / "Contents/Resources"
        names = [info.get("CFBundleIconFile"), info.get("CFBundleIconName"),
                 app.stem, "AppIcon", "icon"]
        candidates = []
        res_resolved = res.resolve()
        for nm in names:
            if not nm or "/" in str(nm) or ".." in str(nm):
                continue                      # M16：拒绝 ../ 与路径分隔符
            for suffix in ("", ".icns", ".png"):
                p2 = res / (str(nm) + suffix)
                try:
                    if p2.is_file() and p2.resolve().is_relative_to(res_resolved):
                        candidates.append(p2)
                except (OSError, ValueError):
                    continue
            iconset = res / (nm + ".iconset")
            if iconset.is_dir():
                candidates.append(iconset)
        if not candidates and res.is_dir():
            icns = sorted(res.glob("*.icns"))
            candidates = icns[:1]
            if not candidates:
                pngs = sorted(res.glob("*.png"))
                candidates = pngs[:1]
        if not candidates:
            return None
        src = candidates[0]
        if src.is_dir():
            pngs = sorted(src.glob("*.png"), key=lambda x: -len(x.name))
            if not pngs:
                return None
            src = pngs[0]
        if cached.is_file():
            return cached.read_bytes()
        with _ICON_LOCKS_GUARD:
            key_lock = _ICON_LOCKS.setdefault(key, threading.Lock())
        with key_lock:                       # M16：只锁同一个 App，sips 不再全局串行
            if cached.is_file():
                return cached.read_bytes()
            tmp_out = cache_dir / (key + ".tmp.png")   # M16：临时文件 + 原子替换
            subprocess.run(["/usr/bin/sips", "-s", "format", "png", "-Z", "128",
                            str(src), "--out", str(tmp_out)],
                           capture_output=True, timeout=20)
            if tmp_out.is_file() and tmp_out.stat().st_size > 0:
                try:
                    os.replace(tmp_out, cached)
                except OSError:
                    return tmp_out.read_bytes()
                return cached.read_bytes()
        return None
    except Exception:  # noqa: BLE001
        return None




# --------------------------------------------------------------------------
# UI 状态持久化（引导已读、上次整理目录等）
# 动态端口会让 localStorage 按 origin 隔离，所以状态必须存在后端。
# --------------------------------------------------------------------------
def _ui_state_path(ctx: Ctx) -> Path:
    return ctx.state_dir / "ui_state.json"


def ui_state(ctx: Ctx) -> dict:
    st = _load_json(_ui_state_path(ctx), {})
    if not isinstance(st, dict):
        st = {}
    out = {"guide_seen": bool(st.get("guide_seen")),
           "org_last_dir": str(st.get("org_last_dir") or "")}
    return {"ok": True, **out}


def ui_state_save(ctx: Ctx, payload: dict) -> dict:
    with ctx._lock:
        st = _load_json(_ui_state_path(ctx), {})
        if not isinstance(st, dict):
            st = {}
        if "guide_seen" in payload:
            st["guide_seen"] = bool(payload["guide_seen"])
        if "org_last_dir" in payload:
            st["org_last_dir"] = str(payload["org_last_dir"] or "")
        _save_json(_ui_state_path(ctx), st)
    return ui_state(ctx)


# --------------------------------------------------------------------------
# 权限状态（完全磁盘访问）
# --------------------------------------------------------------------------
def permission_status(ctx: Ctx) -> dict:
    """检测完全磁盘访问 + 桌面/文稿/下载 的授权状态。"""
    home = ctx.home

    def can_list(p: Path):
        try:
            if not p.exists():
                return None
            with os.scandir(p) as it:
                next(it, None)
            return True
        except PermissionError:
            return False
        except OSError:
            return None

    # macOS 27 起用户级 TCC.db 已不存在，只剩系统级 /Library/.../TCC.db。
    # 对系统 TCC.db 用 os.access 判断：不需要打开文件，不会触发 TCC 弹窗，
    # 有完全磁盘访问时返回 True，没有时返回 False。
    user_tcc = home / "Library/Application Support/com.apple.TCC/TCC.db"
    sys_tcc = Path("/Library/Application Support/com.apple.TCC/TCC.db")
    granted = None
    if user_tcc.exists():
        try:
            with open(user_tcc, "rb") as f:
                f.read(1)
            granted = True
        except PermissionError:
            granted = False
        except OSError:
            granted = False
    elif sys_tcc.exists():
        try:
            is_real = home.resolve() == Path.home().resolve()
        except OSError:
            is_real = False
        if is_real:
            try:
                granted = bool(os.access(sys_tcc, os.R_OK))
            except OSError:
                granted = None
    try:
        is_real_home = home.resolve() == Path.home().resolve()
    except OSError:
        is_real_home = False
    if is_real_home and granted is not True:
        # 未确认完全磁盘访问时不 scandir 受保护目录：会触发 TCC 弹窗并阻塞请求
        folders = {"desktop": None, "documents": None, "downloads": None}
        note = "未确认完全磁盘访问时不做文件夹探测（避免反复弹权限窗）"
    else:
        folders = {
            "desktop": can_list(home / "Desktop"),
            "documents": can_list(home / "Documents"),
            "downloads": can_list(home / "Downloads"),
        }
        note = "照片图库会被跳过，不需要相册权限"
    return {"ok": True, "fda": granted, "folders": folders,
            "photos_needed": False, "note": note}





# --------------------------------------------------------------------------
# 自动清理内存插件（memsweep）集成
# --------------------------------------------------------------------------
MEMS_WEEP_LABEL = "local.cleaner.memsweep"


def _memsweep_paths(ctx: Ctx):
    home = ctx.home
    label = ctx.config.get("memsweep_label") or MEMS_WEEP_LABEL
    plist = home / "Library/LaunchAgents" / (label + ".plist")
    script = home / "Library/Application Support/memsweep/memsweep.py"
    log = home / ".memsweep/memsweep.log"
    return plist, script, log


def _launchctl_loaded(label: str):
    try:
        out = subprocess.run(["/bin/launchctl", "list"], capture_output=True,
                             text=True, timeout=10).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[2] == label:
                pid = parts[0]
                return {"loaded": True, "running": pid != "-", "pid": pid}
    except Exception:  # noqa: BLE001
        pass
    return {"loaded": False, "running": False, "pid": None}


def memsweep_status(ctx: Ctx) -> dict:
    plist, script, log = _memsweep_paths(ctx)
    installed = plist.exists() or script.exists()
    label = ctx.config.get("memsweep_label") or MEMS_WEEP_LABEL
    st = {"ok": True, "installed": installed, "label": label,
          "plist": str(plist), "script": str(script), "log": str(log),
          "interval": None, "loaded": False, "running": False,
          "last_lines": [], "last_time": "", "last_killed": None}
    if plist.exists():
        try:
            import plistlib
            data = plistlib.loads(plist.read_bytes())
            st["interval"] = data.get("StartInterval")
            st["run_at_load"] = bool(data.get("RunAtLoad"))
        except Exception:  # noqa: BLE001
            pass
    st.update(_launchctl_loaded(label))
    out_log = log.parent / "launchd.out.log"
    if out_log.is_file():
        try:
            ol = out_log.read_text(encoding="utf-8", errors="ignore").splitlines()
            import re as _re
            for line in reversed(ol):
                m = _re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line)
                if m:
                    st["last_run"] = m.group(1)
                    break
        except OSError:
            pass
    if log.is_file():
        try:
            lines = log.read_text(encoding="utf-8", errors="ignore").splitlines()
            st["last_lines"] = lines[-5:]
            for line in reversed(lines):
                if line.strip():
                    st["last_time"] = line[:19]
                    break
            import re as _re
            k = 0
            for line in lines[-100:]:
                if "killed" in line:
                    k += 1
            st["last_killed"] = k
        except OSError:
            pass
    return st


def memsweep_toggle(ctx: Ctx, enabled: bool) -> dict:
    plist, _script, _log = _memsweep_paths(ctx)
    if not plist.exists():
        return {"ok": False, "error": "没有找到 memsweep 的 LaunchAgent"}
    label = ctx.config.get("memsweep_label") or MEMS_WEEP_LABEL
    uid = os.getuid()
    domain = f"gui/{uid}"
    cmds = []
    if enabled:
        cmds = [["/bin/launchctl", "bootout", f"{domain}/{label}"],
                ["/bin/launchctl", "bootstrap", domain, str(plist)],
                ["/bin/launchctl", "enable", f"{domain}/{label}"]]
    else:
        cmds = [["/bin/launchctl", "bootout", f"{domain}/{label}"]]
    err = ""
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if r.returncode != 0 and cmd[1] == "bootstrap":
                err = (r.stderr or r.stdout or "").strip()[:300]
        except Exception as exc:  # noqa: BLE001
            err = str(exc)
    if err:
        return {"ok": False, "error": err}
    ctx.log(f"memsweep {'enabled' if enabled else 'disabled'}")
    return {"ok": True, "enabled": enabled}


def memsweep_run(ctx: Ctx) -> dict:
    _plist, script, _log = _memsweep_paths(ctx)
    if not script.is_file():
        return {"ok": False, "error": "没有找到 memsweep.py"}
    try:
        r = subprocess.run(["/usr/bin/python3", str(script), "sweep", "--apply"],
                           capture_output=True, text=True, timeout=180)
        out = (r.stdout or "")[-500:]
        ctx.log("memsweep run: " + out.replace("\n", " ")[:200])
        return {"ok": r.returncode == 0, "output": out,
                "error": None if r.returncode == 0 else (r.stderr or "")[-300:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


# --------------------------------------------------------------------------
# 内存状态（只读）+ 高级操作
# --------------------------------------------------------------------------
def _parse_vm_stat(out: str):
    """解析 vm_stat 输出，兼容 page size 行存在/缺失、值带引号/句点等格式。"""
    page = 4096
    st = {}
    for line in (out or "").splitlines():
        if "page size of" in line:
            try:
                page = int(line.split("page size of")[1].split("bytes")[0].strip())
            except Exception:  # noqa: BLE001
                pass
        if ":" in line:
            k, v = line.split(":", 1)
            try:
                st[k.strip().strip('"')] = int(v.strip().rstrip("."))
            except ValueError:
                pass
    return page, st


def memory_info(ctx: Ctx) -> dict:
    """内存状态：口径与「活动监视器」一致。
    已用 = App 内存(匿名页) + 联动内存(wired) + 压缩内存；
    缓存文件单独列出，不计入已用。"""
    total = 0
    try:
        total = int(subprocess.run(["/usr/sbin/sysctl", "-n", "hw.memsize"],
                                   capture_output=True, text=True, timeout=5).stdout.strip())
    except Exception:  # noqa: BLE001
        pass
    page = 4096
    st = {}
    try:
        out = subprocess.run(["/usr/bin/vm_stat"], capture_output=True, text=True, timeout=5).stdout
        page, st = _parse_vm_stat(out)
    except Exception:  # noqa: BLE001
        pass
    app_mem = st.get("Anonymous pages", 0) * page
    wired = st.get("Pages wired down", 0) * page
    compressed = st.get("Pages occupied by compressor", 0) * page
    cached = st.get("File-backed pages", 0) * page
    free = (st.get("Pages free", 0) + st.get("Pages speculative", 0)) * page
    used = app_mem + wired + compressed
    percent = round(used / total * 100, 1) if total else 0
    pressure = "unknown"
    try:
        out = subprocess.run(["/usr/bin/memory_pressure"], capture_output=True,
                             text=True, timeout=8).stdout
        import re as _re
        m = _re.search(r"free percentage:\s*(\d+)%", out)
        if m:
            fp = int(m.group(1))
            pressure = "normal" if fp >= 40 else ("warn" if fp >= 20 else "critical")
    except Exception:  # noqa: BLE001
        pass
    swap_total = swap_used = 0
    try:
        out = subprocess.run(["/usr/sbin/sysctl", "-n", "vm.swapusage"],
                             capture_output=True, text=True, timeout=5).stdout
        import re as _re
        def _mb(m):
            if not m:
                return 0
            return int(float(m.group(1)) * (1024 if m.group(2) == "G" else 1) * 1048576)
        swap_total = _mb(_re.search(r"total = ([\d.]+)([MG])", out))
        swap_used = _mb(_re.search(r"used = ([\d.]+)([MG])", out))
    except Exception:  # noqa: BLE001
        pass
    top = []
    try:
        out = subprocess.run(["/bin/ps", "-Ao", "rss=,comm=", "-r"],
                             capture_output=True, text=True, timeout=8).stdout
        for line in out.splitlines()[:10]:
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            try:
                rss = int(parts[0]) * 1024
            except ValueError:
                continue
            top.append({"name": os.path.basename(parts[1]), "rss": rss})
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, "total": total, "used": used, "free": free, "cached": cached,
            "app": app_mem, "wired": wired, "compressed": compressed,
            "percent": percent, "pressure": pressure,
            "swap_total": swap_total, "swap_used": swap_used,
            "top": top[:8], "generated": now_str()}


def memory_purge(ctx: Ctx) -> dict:
    """高级：强制释放文件缓存（会短暂影响性能，macOS 通常不需要）。"""
    ok, err = _run_admin("/usr/bin/purge")
    ctx.log(f"memory purge: {'ok' if ok else err}")
    return {"ok": ok, "error": None if ok else err}




# --------------------------------------------------------------------------
# 电脑体检（只读）：系统/内存/磁盘/电池/温度/稳定性/权限
# --------------------------------------------------------------------------
_HEALTH_LOCK = threading.Lock()
_HEALTH_CACHE = {"at": 0.0, "data": None}


def _health_cmd(argv, timeout=10):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception:  # noqa: BLE001
        return ""


def _health_battery():
    """读取电池健康；台式机/无电池返回 na。"""
    out = _health_cmd(["/usr/sbin/system_profiler", "SPPowerDataType"], timeout=12)
    if not out:
        return {"status": "na", "value": "没有读到电池信息", "detail": ""}
    cycle = None
    condition = ""
    capacity = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Cycle Count:"):
            try: cycle = int(re.sub(r"[^0-9]", "", line.split(":", 1)[1]) or 0)
            except ValueError: pass
        elif line.startswith("Condition:"):
            condition = line.split(":", 1)[1].strip()
        elif line.startswith("Maximum Capacity:"):
            try: capacity = int(re.sub(r"[^0-9]", "", line.split(":", 1)[1]) or 0)
            except ValueError: pass
    if cycle is None and not condition:
        return {"status": "na", "value": "没有电池（台式机）", "detail": ""}
    status = "good"
    if condition.lower() not in ("normal", "正常") or (capacity is not None and capacity < 80):
        status = "warn"
    if (capacity is not None and capacity < 60) or condition.lower() in ("service", "维修"):
        status = "bad"
    parts = []
    if cycle is not None: parts.append("循环 %d 次" % cycle)
    if condition: parts.append("状态 %s" % condition)
    if capacity is not None: parts.append("最大容量 %d%%" % capacity)
    return {"status": status, "value": " · ".join(parts) or "电池信息", "detail": ""}


def _health_crashes(ctx: Ctx):
    d = ctx.home / "Library/Logs/DiagnosticReports"
    since = time.time() - 7 * 86400
    ips, jetsam = [], []
    try:
        for p in d.glob("*.ips"):
            try:
                if p.stat().st_mtime < since:
                    continue
            except OSError:
                continue
            name = p.name
            if name.startswith(("SFA-", "Analytics", "proactive_event_tracker")):
                continue
            ips.append(p)
            if "Jetsam" in name:
                jetsam.append(p)
    except OSError:
        pass
    n = len(ips)
    if n == 0:
        status = "good"
    elif n <= 2 and not jetsam:
        status = "warn"
    elif n <= 5:
        status = "warn"
    else:
        status = "bad"
    detail = "近 7 天崩溃/内存事件 %d 个" % n
    if jetsam:
        detail += "（含 %d 个内存压力事件）" % len(jetsam)
    return {"status": status, "value": ("近 7 天无崩溃记录" if n == 0 else detail), "detail": ""}


def _health_build(ctx: Ctx) -> dict:
    t0 = time.time()
    items = []

    # ---- 系统 ----
    prod = _health_cmd(["/usr/bin/sw_vers", "-productVersion"])
    build = _health_cmd(["/usr/bin/sw_vers", "-buildVersion"])
    model = _health_cmd(["/usr/sbin/sysctl", "-n", "hw.model"])
    chip = _health_cmd(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"])
    boot = _health_cmd(["/usr/sbin/sysctl", "-n", "kern.boottime"])
    up = ""
    m = re.search(r"sec\s*=\s*(\d+)", boot or "")
    if m:
        sec = max(0, int(time.time()) - int(m.group(1)))
        up = "%d 天 %d 小时" % (sec // 86400, (sec % 86400) // 3600)
    items.append({"key": "system", "name": "系统", "status": "good",
                  "value": ("macOS %s%s" % (prod or "?", "（%s）" % build if build else "")),
                  "detail": " · ".join(x for x in [chip, model, ("已运行 " + up) if up else ""] if x),
                  "advice": ""})

    # ---- 内存 ----
    try:
        mem = memory_info(ctx)
    except Exception:  # noqa: BLE001
        mem = {}
    used = int(mem.get("used", 0) or 0)
    total = int(mem.get("total", 0) or 0)
    swap = int(mem.get("swap_used", 0) or 0)
    pressure = mem.get("pressure", "unknown")
    mem_status = "good"
    if pressure in ("warn", "critical") or swap > 256 * 1024 * 1024:
        mem_status = "warn"
    if pressure == "critical" or swap > 2 * 1024 * 1024 * 1024:
        mem_status = "bad"
    mem_advice = ""
    if mem_status != "good":
        mem_advice = "关闭不用的重型 App（Pixelmator/Qoder/多浏览器），或在「系统」页开启内存记录观察峰值。"
    items.append({"key": "memory", "name": "内存", "status": mem_status,
                  "value": "%s / %s · 压力%s" % (human(used), human(total),
                                                  {"normal": "正常", "warn": "偏高", "critical": "紧张"}.get(pressure, "未知")),
                  "detail": "缓存 %s · Swap %s" % (human(mem.get("cached", 0)), human(swap)),
                  "advice": mem_advice})

    # ---- 磁盘 ----
    try:
        du = shutil.disk_usage("/")
        free_pct = (du.free / du.total * 100) if du.total else 0
        disk_status = "good"
        if free_pct < 10: disk_status = "bad"
        elif free_pct < 20: disk_status = "warn"
        disk_advice = ""
        if disk_status != "good":
            disk_advice = "到「清理」页处理大文件/旧安装包；重要数据先备份到外置盘或 NAS。"
        items.append({"key": "disk", "name": "磁盘", "status": disk_status,
                      "value": "可用 %s / %s（%.0f%%）" % (human(du.free), human(du.total), free_pct),
                      "detail": "已用 %s" % human(du.used), "advice": disk_advice})
    except OSError:
        items.append({"key": "disk", "name": "磁盘", "status": "na",
                      "value": "读取失败", "detail": "", "advice": ""})

    # ---- CPU / 负载 ----
    try:
        load1 = os.getloadavg()[0]
    except OSError:
        load1 = 0.0
    cores = os.cpu_count() or 1
    ratio = load1 / max(1, cores)
    proc_count = 0
    try:
        ps = subprocess.run(["/bin/ps", "-ax"], capture_output=True, text=True, timeout=8).stdout
        proc_count = max(0, len(ps.splitlines()) - 1)
    except Exception:  # noqa: BLE001
        pass
    cpu_status = "good"
    if ratio > 1.0 or proc_count > 1200:
        cpu_status = "warn"
    if ratio > 1.6 or proc_count > 1600:
        cpu_status = "bad"
    items.append({"key": "cpu", "name": "CPU / 负载", "status": cpu_status,
                  "value": "负载 %.2f / %d 核（%.0f%%）" % (load1, cores, min(999, ratio * 100)),
                  "detail": "当前进程约 %d 个" % proc_count if proc_count else "",
                  "advice": "负载持续偏高时，先看「系统」页内存排行，关掉不用的 App。" if cpu_status != "good" else ""})

    # ---- 电池 ----
    bat = _health_battery()
    items.append({"key": "battery", "name": "电池", "status": bat["status"],
                  "value": bat["value"], "detail": bat.get("detail", ""),
                  "advice": "电池最大容量偏低时建议预约 Apple 检测。" if bat["status"] == "bad" else ""})

    # ---- 温度 ----
    therm = _health_cmd(["/usr/bin/pmset", "-g", "therm"], timeout=8)
    low = (therm or "").lower()
    thermal_status = "good"
    if low and "no thermal warning" not in low:
        thermal_status = "warn"
    if "critical" in low or ("performance warning level has been recorded" in low
                             and "no performance warning" not in low):
        thermal_status = "bad"
    items.append({"key": "thermal", "name": "温度", "status": thermal_status,
                  "value": "无热警告" if thermal_status == "good" else "近期有热警告/降频",
                  "detail": "pmset 热状态只读检查", "advice": "热警告反复出现时检查通风、后台大任务和电池状态。" if thermal_status != "good" else ""})

    # ---- 稳定性 ----
    crash = _health_crashes(ctx)
    items.append({"key": "stability", "name": "稳定性", "status": crash["status"],
                  "value": crash["value"], "detail": crash["detail"],
                  "advice": "反复出现同名崩溃时，导出诊断报告并针对该 App 排查。" if crash["status"] != "good" else ""})

    # ---- 权限 ----
    try:
        perm = permission_status(ctx)
        fda = perm.get("fda")
    except Exception:  # noqa: BLE001
        fda = None
    perm_status = "good" if fda is True else ("warn" if fda is False else "na")
    items.append({"key": "permission", "name": "权限", "status": perm_status,
                  "value": "完全磁盘访问已开启" if fda is True else ("完全磁盘访问未开启" if fda is False else "未确认"),
                  "detail": "开启后才能完整扫描桌面/文稿/下载；照片图库不会被读取。",
                  "advice": "系统设置 → 隐私与安全性 → 完全磁盘访问，添加清理助手并打开。" if fda is False else ""})

    # ---- 评分 ----
    weights = {"memory": 25, "disk": 25, "cpu": 10, "battery": 12,
               "thermal": 8, "stability": 12, "permission": 8}
    value = {"good": 100, "warn": 60, "bad": 25, "na": None}
    num = den = 0
    for it in items:
        w = weights.get(it["key"], 0)
        v = value.get(it["status"])
        if w and v is not None:
            num += w * v
            den += w
    score = round(num / den) if den else 100
    if score >= 90: grade = "优秀"
    elif score >= 75: grade = "良好"
    elif score >= 60: grade = "注意"
    else: grade = "需要处理"
    bad = [it["name"] for it in items if it["status"] in ("bad", "warn") and it["key"] != "system"]
    if bad:
        summary = "整体%s；建议关注：%s。" % (grade, "、".join(bad[:4]))
    else:
        summary = "整体%s，没有发现明显异常。" % grade
    return {"ok": True, "score": score, "grade": grade, "summary": summary,
            "items": items, "generated": now_str(),
            "duration": round(time.time() - t0, 2)}


def health_check(ctx: Ctx, force=False) -> dict:
    with _HEALTH_LOCK:
        if not force and _HEALTH_CACHE["data"] is not None and time.time() - _HEALTH_CACHE["at"] < 60:
            return _HEALTH_CACHE["data"]
    data = _health_build(ctx)
    with _HEALTH_LOCK:
        _HEALTH_CACHE["at"] = time.time()
        _HEALTH_CACHE["data"] = data
    return data


# --------------------------------------------------------------------------
# 内存记录器（只读采样：系统内存 + 各 App 组 RSS）
# --------------------------------------------------------------------------
_MEM_REC_LOCK = threading.RLock()
_MEM_REC = {
    "running": False, "thread": None, "stop": None,
    "interval": 5.0, "started": 0.0, "samples": 0,
    "last": None, "history": [], "peaks": {},
    "path": None, "error": "",
}
_APP_BUNDLE_RE = re.compile(r"/([^/]+\.app)/")


def _mem_group_name(comm: str) -> str:
    m = _APP_BUNDLE_RE.search(comm or "")
    if m:
        return m.group(1)[:-4]          # 去掉 .app，同一 App 的所有 Helper 归一组
    base = os.path.basename(comm or "")
    return base or "unknown"


def _mem_process_groups(ps_text: str):
    groups = {}
    for line in (ps_text or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        try:
            rss = int(parts[0]) * 1024
        except ValueError:
            continue
        name = _mem_group_name(parts[1])
        groups[name] = groups.get(name, 0) + rss
    return sorted(groups.items(), key=lambda kv: -kv[1])


def _mem_rec_sample(ctx: Ctx) -> dict:
    info = memory_info(ctx)
    try:
        ps_out = subprocess.run(["/bin/ps", "-Ao", "rss=,comm="],
                                capture_output=True, text=True, timeout=10).stdout
    except Exception:  # noqa: BLE001
        ps_out = ""
    groups = [{"name": n, "rss": r} for n, r in _mem_process_groups(ps_out)[:12]]
    return {"t": time.time(), "when": now_str(),
            "total": info.get("total", 0), "used": info.get("used", 0),
            "app": info.get("app", 0), "wired": info.get("wired", 0),
            "compressed": info.get("compressed", 0), "cached": info.get("cached", 0),
            "free": info.get("free", 0), "swap": info.get("swap_used", 0),
            "pressure": info.get("pressure", "unknown"), "groups": groups}


def _mem_rec_apply(sample: dict):
    with _MEM_REC_LOCK:
        if not _MEM_REC["running"]:
            return
        _MEM_REC["samples"] += 1
        _MEM_REC["last"] = sample
        hist = _MEM_REC["history"]
        hist.append({"t": sample["t"], "used": sample["used"], "cached": sample["cached"],
                     "swap": sample["swap"], "pressure": sample["pressure"]})
        if len(hist) > 180:
            del hist[:len(hist) - 180]
        p = _MEM_REC["peaks"]
        p["used"] = max(p.get("used", 0), sample["used"])
        p["compressed"] = max(p.get("compressed", 0), sample["compressed"])
        p["swap"] = max(p.get("swap", 0), sample["swap"])
        p["free_min"] = min(p.get("free_min", sample["free"]), sample["free"])
        pg = p.setdefault("groups", {})
        for g in sample["groups"]:
            pg[g["name"]] = max(pg.get(g["name"], 0), g["rss"])
        if len(pg) > 60:
            top = sorted(pg.items(), key=lambda kv: -kv[1])[:60]
            p["groups"] = dict(top)
        path = _MEM_REC.get("path")
        if path:
            try:
                with open(path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(sample, ensure_ascii=False) + "\n")
                if os.path.getsize(path) > 20 * 1024 * 1024:
                    os.replace(path, path + ".1")
            except OSError:
                pass


def _mem_rec_loop(ctx: Ctx, interval: float):
    stop = _MEM_REC.get("stop")
    while True:
        try:
            _mem_rec_apply(_mem_rec_sample(ctx))
        except Exception as exc:  # noqa: BLE001
            with _MEM_REC_LOCK:
                _MEM_REC["error"] = str(exc)[:200]
        if stop is not None and stop.wait(interval):
            break


def mem_recorder_status(ctx: Ctx) -> dict:
    with _MEM_REC_LOCK:
        running = bool(_MEM_REC["running"])
        started = _MEM_REC["started"] or 0
        peaks = dict(_MEM_REC["peaks"])
        peaks["groups"] = [{"name": n, "rss": r} for n, r in
                           sorted((peaks.get("groups") or {}).items(), key=lambda kv: -kv[1])[:12]]
        path = _MEM_REC.get("path") or str(ctx.state_dir / "memory_samples.jsonl")
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        return {"ok": True, "running": running, "interval": _MEM_REC["interval"],
                "started": started, "duration": int(time.time() - started) if running and started else 0,
                "samples": _MEM_REC["samples"], "peaks": peaks,
                "current": _MEM_REC["last"], "history": list(_MEM_REC["history"]),
                "path": path, "size": size, "error": _MEM_REC["error"]}


def mem_recorder_start(ctx: Ctx, interval=5.0) -> dict:
    with _MEM_REC_LOCK:
        if _MEM_REC["running"]:
            return mem_recorder_status(ctx)
        try:
            interval = max(1.0, min(30.0, float(interval or 5)))
        except (TypeError, ValueError):
            interval = 5.0
        stop = threading.Event()
        path = str(ctx.state_dir / "memory_samples.jsonl")
        _MEM_REC.update({"running": True, "stop": stop, "interval": interval,
                         "started": time.time(), "samples": 0, "last": None,
                         "history": [], "peaks": {}, "path": path, "error": ""})
        t = threading.Thread(target=_mem_rec_loop, args=(ctx, interval), daemon=True)
        _MEM_REC["thread"] = t
        t.start()
    ctx.log(f"memory recorder started: interval={interval}s path={path}")
    return mem_recorder_status(ctx)


def mem_recorder_stop(ctx: Ctx) -> dict:
    with _MEM_REC_LOCK:
        stop = _MEM_REC.get("stop")
        if stop is not None:
            stop.set()
        _MEM_REC["running"] = False
        _MEM_REC["thread"] = None
        _MEM_REC["stop"] = None
    ctx.log("memory recorder stopped")
    return mem_recorder_status(ctx)


# --------------------------------------------------------------------------
# 整理：把任意文件夹里的文件按类型/日期归到子文件夹（可撤销）
# --------------------------------------------------------------------------
EXT_GROUPS = [
    ("图片", {".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".bmp", ".svg", ".tiff"}),
    ("文档", {".md", ".txt", ".pdf", ".doc", ".docx", ".rtf", ".pages", ".epub"}),
    ("表格", {".xls", ".xlsx", ".csv", ".numbers"}),
    ("演示", {".ppt", ".pptx", ".key"}),
    ("压缩包", {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz"}),
    ("安装包", {".dmg", ".pkg", ".mpkg", ".iso"}),
    ("音视频", {".mp3", ".m4a", ".wav", ".flac", ".aac", ".mp4", ".mov", ".mkv", ".avi"}),
    ("代码", {".py", ".js", ".ts", ".sh", ".html", ".css", ".json", ".yaml", ".yml", ".toml"}),
]


_SCREEN_RE = None


def _smart_category(name: str) -> str:
    """把文件分到更贴近日常的类别：截图 / AI文档 / 文档 / 图片 / 音视频 / 压缩包 / 安装包 / 表格 / 演示 / 代码 / 其他。"""
    import re as _re
    n = name.lower()
    if _re.match(r"^(screen shot|screenshot|截屏|屏幕快照|cleanshot)", n):
        return "截图"
    suf = Path(name).suffix.lower()
    if suf in (".dmg", ".pkg", ".mpkg", ".iso"):
        return "安装包"
    if suf in (".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz"):
        return "压缩包"
    hints = ("报告", "清单", "汇总", "总结", "分析", "记录", "方案", "计划",
             "体检", "复检", "迁移", "草稿", "建议", "备忘", "复盘")
    if any(h in name for h in hints) and suf in (".md", ".pdf", ".docx", ".pptx", ".xlsx", ".txt"):
        return "AI文档"
    return _ext_group(suf)


def _ext_group(suffix: str) -> str:
    low = suffix.lower()
    for name, exts in EXT_GROUPS:
        if low in exts:
            return name
    return "其他"


def _organize_target(base: Path, rule: str, name: str, mtime: float) -> str:
    if rule == "date":
        return time.strftime("%Y-%m", time.localtime(mtime))
    if rule == "smart":
        return _smart_category(name)
    return _ext_group(Path(name).suffix)


def _organize_guard(base: Path, ctx: Ctx):
    if not base.exists() or not base.is_dir():
        raise RuntimeError("文件夹不存在")
    if base == ctx.home or str(base) == "/":
        raise RuntimeError("请选择一个具体文件夹（不能是家目录或磁盘根目录）")
    # N7：白名单——必须落在扫描范围内（家目录或 roots）
    allowed = [ctx.home] + list(ctx.roots or [])
    if not is_under(base, allowed):
        raise RuntimeError("只能整理扫描范围内的目录：%s" % base)
    if is_under(base, [ctx.quarantine_dir]):
        raise RuntimeError("不能在隔离区里整理")
    if is_under(base, ctx.sensitive):
        raise RuntimeError("这是敏感目录，只做提示、不自动整理")
    # H2：系统/应用目录禁止整理（否则可远程打散 ~/Library 配置）
    blocked = [Path("/Library"), Path("/Applications"), Path("/System"),
               Path("/usr"), Path("/bin"), Path("/sbin"), Path("/etc"),
               ctx.home / "Library", ctx.home / "Applications"]
    for b in blocked:
        if _under_dir(base, b):
            raise RuntimeError("不能整理系统/应用/Library 目录：%s" % base)


def organize_plan(ctx: Ctx, dir_path: str, rule: str = "ext") -> dict:
    """生成整理计划：只处理该文件夹顶层文件，不递归、不碰隐藏/符号链接。"""
    raw = str(dir_path or "").strip()
    if not raw:
        return {"ok": False, "error": "请先选择一个具体文件夹"}
    base = Path(os.path.expanduser(raw)).resolve()
    try:
        _organize_guard(base, ctx)
    except RuntimeError as exc:
        return {"ok": False, "error": str(exc)}
    rule = rule if rule in ("ext", "date", "smart") else "ext"
    moves, skipped = [], []
    groups = {}
    used = set()
    try:
        entries = sorted(base.iterdir(), key=lambda p: p.name.lower())
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    for p in entries:
        try:
            if p.is_symlink() or not p.is_file() or p.name.startswith("."):
                continue
            folder = _organize_target(base, rule, p.name, p.stat().st_mtime)
            target_dir = base / folder
            if p.parent != base:
                continue
            # 目标分类目录本身可能是符号链接：不能把文件移出所选目录
            try:
                if target_dir.is_symlink():
                    skipped.append(p.name)
                    continue
                base_rp = Path(os.path.realpath(str(base)))
                target_rp = Path(os.path.realpath(str(target_dir)))
                if target_rp != base_rp and not str(target_rp).startswith(str(base_rp) + os.sep):
                    skipped.append(p.name)
                    continue
            except OSError:
                skipped.append(p.name)
                continue
            dst = target_dir / p.name
            key = str(dst)
            if key in used:
                continue
            dst_parent = target_dir
            if dst.exists():
                stem, suf = p.stem, p.suffix
                i = 1
                while True:
                    cand = dst_parent / f"{stem}-{i}{suf}"
                    if not cand.exists() and str(cand) not in used:
                        dst = cand
                        break
                    i += 1
            used.add(str(dst))
            moves.append({"src": str(p), "dst": str(dst),
                          "size": p.stat().st_size, "folder": folder})
            g = groups.setdefault(folder, {"folder": folder, "count": 0, "bytes": 0,
                                           "files": []})
            g["count"] += 1
            g["bytes"] += p.stat().st_size
            g["files"].append(p.name)
        except OSError:
            skipped.append(p.name)
    return {"ok": True, "dir": str(base), "rule": rule,
            "moves": moves,
            "groups": sorted(groups.values(), key=lambda g: -g["count"]),
            "skipped": skipped,
            "count": len(moves),
            "bytes": sum(m["size"] for m in moves)}


def _organize_apply_impl(ctx: Ctx, dir_path: str, rule: str = "ext") -> dict:
    plan = organize_plan(ctx, dir_path, rule)
    if not plan.get("ok"):
        return {"ok": False, "error": plan.get("error")}
    moves = []
    for m in plan["moves"]:
        dst = Path(m["dst"])
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            while dst.exists():
                dst = dst.with_name(dst.stem + "-%d" % (int(time.time() * 1000) % 100000) + dst.suffix)
        except OSError:
            pass
        moves.append({"src": m["src"], "dst": dst, "size": m.get("size")})
    if not moves:
        return {"ok": False, "error": "没有需要整理的文件"}
    bid = _batch_id("organize")
    manifest = ctx.state_dir / "organize" / f"{bid}.json"
    r = tx_commit(ctx, "organize", bid, moves, manifest, label="整理",
                  journal_path=ctx.state_dir / "organize" / f"{bid}.journal",
                  admin_ok=False, extra={"dir": plan["dir"], "rule": plan["rule"]})
    if not r.get("ok"):
        return {"ok": False, "error": r.get("error", "整理失败")}
    return {"ok": True, "batch": bid, "count": r["count"], "bytes": r["bytes"],
            "dir": plan["dir"], "groups": len(plan["groups"])}


def _organize_undo_impl(ctx: Ctx, batch_id: str) -> dict:
    return tx_undo(ctx, batch_id)


def organize_undo(ctx: Ctx, batch_id: str) -> dict:
    with _QUARANTINE_LOCK:
        return _organize_undo_impl(ctx, batch_id)


def organize_apply(ctx: Ctx, dir_path: str, rule: str = "ext") -> dict:
    with _QUARANTINE_LOCK:
        return _organize_apply_impl(ctx, dir_path, rule)


def ai_undo(ctx: Ctx, batch_id: str) -> dict:
    with _QUARANTINE_LOCK:
        return _ai_undo_impl(ctx, batch_id)


def ai_archive(ctx: Ctx, paths) -> dict:
    with _QUARANTINE_LOCK:
        return _ai_archive_impl(ctx, paths)


def organize_batches(ctx: Ctx) -> list:
    rows = [r for r in _tx_rows(ctx) if r.get("kind") == "organize"]
    return list(reversed(rows))[:20]


def pick_folder_dialog() -> str:
    """弹出 macOS 原生选择文件夹对话框，返回路径（取消返回空）。"""
    script = 'POSIX path of (choose folder with prompt "选择要整理的文件夹")'
    try:
        r = subprocess.run(["/usr/bin/osascript", "-e", script],
                           capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            return ""
        return (r.stdout or "").strip().rstrip("/")
    except Exception:  # noqa: BLE001
        return ""


# --------------------------------------------------------------------------
# AI 工作台：已知 AI 工具的数据目录体检（只读）
# --------------------------------------------------------------------------
# safety: safe=可清（缓存/日志），review=想清楚（附件/输出），
#         rebuild=可删但会重新下载，keep=只展示（会话/凭据/配置）
HARNESSES = [
    {
        "id": "dsh", "name": "DSH", "root": "~/.dsh",
        "bundle_ids": ["ai.deepseek.desktop.next", "ai.deepseek.dsh"],
        "sessions_subdir": "sessions",
        "items": [
            ("runtimes", "运行环境", "dsh-runtimes", "rebuild",
             "Python/Node 运行时，删了下次启动会重新下载"),
            ("attachments", "会话附件", "attachments", "review",
             "聊天里贴过的图片/文件"),
            ("cache", "缓存", "cache", "safe", "临时缓存，删了会自动重建"),
            ("sessions", "会话历史", "sessions", "keep", "按工作区保存的对话记录"),
            ("electron", "Electron 缓存", "electron-user-data", "safe", "Code Cache / GPUCache 等"),
            ("logs", "日志", "logs", "safe", "运行日志"),
            ("office", "Office 输出", "office-kit", "review", "Office 工具生成的输出文件"),
            ("storages", "内部存储", "storages", "keep", "应用内部存储"),
            ("credentials", "凭据/配置", ".credentials.yaml", "keep", "登录凭据，绝对别删"),
        ],
    },
    {
        "id": "codex", "name": "Codex CLI", "root": "~/.codex",
        "bundle_ids": [],
        "sessions_subdir": "sessions",
        "items": [
            ("sessions", "会话历史", "sessions", "keep", "对话记录（jsonl）"),
            ("log", "日志", "log", "safe", "运行日志"),
            ("history", "命令历史", "history.jsonl", "keep", "命令历史"),
            ("config", "配置/凭据", "config.toml", "keep", "配置与凭据"),
        ],
    },
    {
        "id": "claude", "name": "Claude Code", "root": "~/.claude",
        "bundle_ids": [],
        "sessions_subdir": "projects",
        "items": [
            ("projects", "会话记录", "projects", "keep", "按项目保存的对话记录"),
            ("shell", "Shell 快照", "shell-snapshots", "safe", "临时 shell 快照"),
            ("statsig", "功能缓存", "statsig", "safe", "功能开关缓存"),
            ("todos", "待办记录", "todos", "review", "任务记录"),
        ],
    },
    {
        "id": "cursor", "name": "Cursor", "root": "~/Library/Application Support/Cursor",
        "bundle_ids": [],
        "sessions_subdir": "User/workspaceStorage",
        "items": [
            ("cache", "缓存", "Cache", "safe", "Electron 缓存"),
            ("cacheddata", "代码缓存", "CachedData", "safe", "代码索引缓存"),
            ("logs", "日志", "logs", "safe", "运行日志"),
            ("workspace", "工作区数据", "User/workspaceStorage", "review", "每个工作区的索引/状态"),
            ("extensions", "扩展", "~/.cursor/extensions", "keep", "已安装的扩展"),
        ],
    },
    {
        "id": "gemini", "name": "Gemini CLI", "root": "~/.gemini",
        "bundle_ids": [],
        "sessions_subdir": "tmp",
        "items": [
            ("tmp", "临时文件", "tmp", "safe", "临时文件"),
            ("history", "历史", "history", "keep", "命令历史"),
            ("settings", "配置", "settings.json", "keep", "配置与凭据"),
        ],
    },
]

_HARNESS_CACHE = {"at": 0.0, "data": None}
_HARNESS_LOCK = threading.Lock()


def _harness_path(base: Path, rel: str, home: Path) -> Path:
    if rel.startswith("~/"):
        return Path(home) / rel[2:]
    return base / rel


def _decode_session_name(name: str) -> str:
    """DSH 的会话目录名是编码过的路径：--Users-foo-Desktop-~5C0F~6EE1--"""
    raw = name.strip("-")
    raw = re.sub(r"~([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), raw)
    return raw.replace("-", "/")


def _session_list(dir_path: Path, limit: int = 10) -> list:
    rows = []
    try:
        if not dir_path.is_dir():
            return rows
        for d in dir_path.iterdir():
            if not d.is_dir():
                continue
            rows.append({"name": _decode_session_name(d.name), "dir": str(d),
                         "size": _du_size(d), "mtime": d.stat().st_mtime})
    except OSError:
        return rows
    rows.sort(key=lambda x: -x["size"])
    return rows[:limit]


def harness_report(ctx: Ctx, force: bool = False) -> dict:
    with _HARNESS_LOCK:
        if not force and _HARNESS_CACHE["data"] and time.time() - _HARNESS_CACHE["at"] < 120:
            return _HARNESS_CACHE["data"]

    tools = []
    totals = {"safe": 0, "review": 0, "rebuild": 0, "keep": 0}
    for h in HARNESSES:
        root = Path(os.path.expanduser(h["root"].replace("~", str(ctx.home))))
        installed = root.exists()
        items = []
        if installed:
            for key, label, rel, safety, why in h["items"]:
                p = _harness_path(root, rel, ctx.home)
                size = _du_size(p) if p.exists() else 0
                mtime = p.stat().st_mtime if p.exists() else 0
                items.append({"key": key, "label": label, "size": size,
                              "mtime": mtime, "safety": safety, "why": why,
                              "display": str(p).replace(str(ctx.home), "~")})
                totals[safety] += size
        sessions = []
        sub = h.get("sessions_subdir")
        if installed and sub:
            sessions = _session_list(root / sub, 10)
        tools.append({"id": h["id"], "name": h["name"],
                      "installed": installed,
                      "root": str(root).replace(str(ctx.home), "~"),
                      "total": sum(i["size"] for i in items),
                      "items": items, "sessions": sessions,
                      "session_dir": sub or ""})
    tools.sort(key=lambda t: (not t["installed"], -t["total"]))
    data = {"ok": True, "tools": tools, "totals": totals, "generated": now_str()}
    with _HARNESS_LOCK:
        _HARNESS_CACHE["at"] = time.time()
        _HARNESS_CACHE["data"] = data
    return data



# --------------------------------------------------------------------------
# AI 副产物：对话生成的文档（md/pdf/docx...）识别、归档、清理
# --------------------------------------------------------------------------
AI_DOC_EXTS = {".md", ".pdf", ".docx", ".pptx", ".xlsx", ".txt", ".rtf",
               ".html", ".csv", ".pages", ".numbers", ".key", ".png", ".jpg", ".jpeg"}
_AI_BATCHES = "ai_batches.json"


def _ai_candidate(p: Path, ctx: Ctx, ai_dir: Path, checked: bool = False) -> bool:
    try:
        if p.is_symlink() or not p.is_file():
            return False
        if p.suffix.lower() not in AI_DOC_EXTS:
            return False
        if p.name.startswith(".") or p.name.lower().startswith("readme"):
            return False
        if any(str(p).lower().find(x) >= 0 for x in _PHOTO_SUFFIXES):
            return False
        if "归档" in str(p):
            return False
        # checked=True 只表示“目录遍历时已做过一次过滤”，不能据此丢掉 loose dirs
        if is_under(p, ctx.sensitive):
            return False
        if is_under(p, [ctx.quarantine_dir]):
            return False
        if is_under(p, [ai_dir]):
            return True
        hints = tuple(ctx.config.get("ai_md_name_hints") or [])
        return bool(hints) and any(h in p.name for h in hints)
    except OSError:
        return False


_AI_CACHE = {"key": None, "at": 0.0, "data": None}
_AI_LOCK = threading.Lock()


def ai_artifacts(ctx: Ctx, force: bool = False) -> dict:
    """列出 AI 对话产生的文档副产物，并标记是否已读（Finder 上次使用时间）。"""
    key = str(ctx.home)
    with _AI_LOCK:
        if (not force and _AI_CACHE["data"] and _AI_CACHE["key"] == key
                and time.time() - _AI_CACHE["at"] < 120):
            return _AI_CACHE["data"]
        data = _scan_ai_artifacts(ctx)
        _AI_CACHE["key"] = key
        _AI_CACHE["at"] = time.time()
        _AI_CACHE["data"] = data
        return data


def _scan_ai_artifacts(ctx: Ctx) -> dict:
    home = ctx.home
    ai_dir = Path(os.path.expanduser(str(ctx.config.get("ai_artifact_dir") or "~/Documents/AI产物")))
    if not ai_dir.is_absolute():
        ai_dir = home / ai_dir
    ai_dir = ai_dir.resolve()

    # 扫描根：AI 产物目录深扫；其余目录只扫两层，且去掉被包含的根
    scan_roots = [(ai_dir, 6)]
    loose = []
    for r in ctx.config.get("ai_loose_dirs") or []:
        rp = Path(os.path.expanduser(str(r).replace("~", str(home))))
        try:
            rp = rp.resolve()
        except OSError:
            continue
        if not rp.is_dir():
            continue
        if rp == ai_dir or (ai_dir in rp.parents):
            continue            # 已包含 AI 目录
        loose.append(rp)
    for rp in loose:
        if any(other == rp or other in rp.parents for other, _ in scan_roots):
            continue            # 被更深的根包含
        if any(rp in other.parents or rp == other for other in loose if other != rp):
            continue            # 重复/被包含
        scan_roots.append((rp, 2))

    candidates = []
    seen = set()
    sens_norm = [_norm_one(str(x)) for x in ctx.sensitive]
    q_norm = _norm_one(str(ctx.quarantine_dir))

    def _pruned_dir(d: Path) -> bool:
        dn = _norm_one(str(d))
        return dn == q_norm or dn.startswith(q_norm + os.sep) or \
            any(dn == s or dn.startswith(s + os.sep) for s in sens_norm)

    for base, max_depth in scan_roots:
        try:
            for dirpath, dirnames, filenames in os.walk(base):
                depth = str(dirpath).count(os.sep) - str(base).count(os.sep)
                if depth >= max_depth:
                    dirnames[:] = []
                dirnames[:] = [d for d in dirnames
                               if d not in ctx.prune_names and not d.startswith(".")
                               and not _pruned_dir(Path(dirpath) / d)]
                for fn in filenames:
                    fp = Path(dirpath) / fn
                    if str(fp) in seen:
                        continue
                    if not _ai_candidate(fp, ctx, ai_dir, checked=True):
                        continue
                    seen.add(str(fp))
                    candidates.append(fp)
                    if len(candidates) >= 500:
                        break
                if len(candidates) >= 500:
                    break
        except OSError:
            continue
        if len(candidates) >= 500:
            break

    def stamp(fp: Path):
        try:
            st = fp.stat()
        except OSError:
            return None
        return {"path": str(fp), "display": str(fp).replace(str(home), "~"),
                "name": fp.name, "size": st.st_size, "mtime": st.st_mtime,
                "last_used": _last_used_ts(fp)}

    files = []
    if candidates:
        workers = min(8, max(2, len(candidates)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for item in ex.map(stamp, candidates):
                if item:
                    lu = item.get("last_used")
                    item["read"] = bool(lu and lu > item["mtime"] + 60)
                    files.append(item)
    files.sort(key=lambda f: (not f["read"], -f["mtime"]))
    return {"ok": True, "files": files,
            "total": len(files),
            "read_count": sum(1 for f in files if f["read"]),
            "bytes": sum(f["size"] for f in files),
            "generated": now_str()}


def harness_clean(ctx: Ctx, tool_id: str, keys) -> dict:
    """只允许清理 safety == 'safe' 的项（缓存/日志/Electron 缓存），其他一律拒绝。"""
    h = next((x for x in HARNESSES if x["id"] == tool_id), None)
    if not h:
        return {"ok": False, "error": "未知工具"}
    root = Path(os.path.expanduser(h["root"].replace("~", str(ctx.home))))
    items = {key: (label, rel, safety) for key, label, rel, safety, _why in h["items"]}
    paths = []
    for key in keys or []:
        label, rel, safety = items.get(key, (None, None, None))
        if safety != "safe":
            continue                       # 只清 safe，review/rebuild/keep 一律拒绝
        p = _harness_path(root, rel, ctx.home)
        if p.exists():
            paths.append({"path": str(p)})
    if not paths:
        return {"ok": False, "error": "没有可安全清理的项"}
    batch = quarantine_batch(ctx, paths, kind="ai-tool", label="AI 工具缓存清理")
    if batch.get("error"):
        return {"ok": False, "error": batch["error"]}
    return {"ok": True, "batch": batch["batch"], "count": batch.get("count", 0),
            "bytes": batch.get("bytes", 0)}


def _ai_batches_path(ctx: Ctx) -> Path:
    return ctx.state_dir / _AI_BATCHES


def _ai_archive_dir(ctx: Ctx) -> Path:
    base = Path(os.path.expanduser(str(ctx.config.get("ai_artifact_dir") or "~/Documents/AI产物")))
    if not base.is_absolute():
        base = ctx.home / base
    return base / "归档" / time.strftime("%Y-%m")


def _ai_archive_impl(ctx: Ctx, paths) -> dict:
    """把选中的 AI 文档归档到 ~/Documents/AI产物/归档/年-月/（可撤销）。"""
    dest_root = _ai_archive_dir(ctx)
    dest_root.mkdir(parents=True, exist_ok=True)
    bid = _batch_id("ai-archive")
    moves = []
    for raw in paths or []:
        src = Path(raw).expanduser()
        if src.is_symlink():
            continue
        try:
            src = src.resolve()
        except OSError:
            pass
        if not src.is_file():
            continue
        if not is_under(src, [ctx.home]):
            continue
        dst = dest_root / src.name
        i = 1
        while dst.exists():
            dst = dest_root / f"{src.stem}-{i}{src.suffix}"
            i += 1
        moves.append({"src": src, "dst": dst, "size": None})
    if not moves:
        return {"ok": False, "error": "没有可归档的文件"}
    manifest = ctx.state_dir / "ai_archive" / f"{bid}.json"
    r = tx_commit(ctx, "ai-archive", bid, moves, manifest, label="AI 副产物归档",
                  journal_path=ctx.state_dir / "ai_archive" / f"{bid}.journal",
                  admin_ok=False, extra={"dir": str(dest_root)})
    if not r.get("ok"):
        return {"ok": False, "error": r.get("error", "归档失败")}
    return {"ok": True, "batch": bid, "count": r["count"], "bytes": r["bytes"],
            "dir": str(dest_root).replace(str(ctx.home), "~")}


def _ai_undo_impl(ctx: Ctx, batch_id: str) -> dict:
    """撤销一次 AI 副产物归档。"""
    return tx_undo(ctx, batch_id)


# --------------------------------------------------------------------------
# 存储状况
# --------------------------------------------------------------------------
_STORAGE_CACHE = {"at": 0.0, "data": None}
_STORAGE_LOCK = threading.Lock()
STORAGE_COLORS = {
    "应用程序": "#7a6244",
    "文稿": "#a8834f",
    "下载": "#c49a5f",
    "桌面": "#d4b483",
    "图片": "#8f9a6b",
    "音乐": "#b06a4f",
    "影片": "#8a6f8f",
    "资源库与缓存": "#9b8a73",
    "系统与其他": "#c9c2b4",
}


def _df_root():
    try:
        common = ["/bin/df", "-k", "/System/Volumes/Data"]
        out = subprocess.run(common, capture_output=True, text=True, timeout=10).stdout
        line = out.strip().splitlines()[-1].split()
        total = int(line[1]) * 1024
        used = int(line[2]) * 1024
        free = int(line[3]) * 1024
        return total, used, free
    except Exception:  # noqa: BLE001
        st = os.statvfs("/")
        total = st.f_blocks * st.f_frsize
        free = st.f_bavail * st.f_frsize
        return total, total - free, free


def storage_info(ctx: Ctx, force: bool = False) -> dict:
    with _STORAGE_LOCK:
        if not force and _STORAGE_CACHE["data"] and time.time() - _STORAGE_CACHE["at"] < 120:
            return _STORAGE_CACHE["data"]
    total, used, free = _df_root()
    home = ctx.home
    _DIR_SIZE_TRUNCATED.clear()
    try:
        fda_ok = permission_status(ctx).get("fda")
    except Exception:  # noqa: BLE001
        fda_ok = None
    try:
        is_real_home = home.resolve() == Path.home().resolve()
    except OSError:
        is_real_home = False
    groups = [
        ("应用程序", ["/Applications", str(home / "Applications")]),
        ("文稿", [str(home / "Documents")]),
        ("下载", [str(home / "Downloads")]),
        ("桌面", [str(home / "Desktop")]),
        ("图片", [str(home / "Pictures")]),
        ("音乐", [str(home / "Music")]),
        ("影片", [str(home / "Movies")]),
        ("资源库与缓存", [str(home / "Library")]),
    ]

    def size_of(paths):
        total = 0
        for p in paths:
            if not os.path.exists(p):
                continue
            # 照片图库受 TCC 保护：只统计目录本身，不进去读，避免弹相册权限
            if p.endswith("Pictures") or p.endswith("Library"):
                total += _dir_size_no_protected(p)
            else:
                total += _du_size(p)
        return total

    limited = (fda_ok is False) or (fda_ok is None and is_real_home)
    if limited:
        # 没有 FDA 时 du 这些目录会触发 TCC 弹窗，只统计不需要授权的部分
        protected = {"文稿", "下载", "桌面", "图片", "音乐", "影片", "资源库与缓存"}
        groups = [g for g in groups if g[0] not in protected]
    cats = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        sizes = list(ex.map(size_of, [paths for _, paths in groups]))
    known = 0
    for (name, _paths), size in zip(groups, sizes):  # noqa: B905
        known += size
        cats.append({"name": name, "bytes": size, "color": STORAGE_COLORS.get(name, "#bbbbbb")})
    other = max(0, used - known)
    cats.append({"name": "系统与其他", "bytes": other, "color": STORAGE_COLORS["系统与其他"]})
    cats = [c for c in cats if c["bytes"] > 0]
    cats.sort(key=lambda c: -c["bytes"])
    data = {"ok": True, "total": total, "used": used, "free": free,
            "percent": round(used / total * 100, 1) if total else 0,
            "photos_skipped": _has_photos_library(home) if not limited else False,
            "limited": limited,
            "truncated": len(_DIR_SIZE_TRUNCATED),
            "categories": cats, "generated": now_str()}
    with _STORAGE_LOCK:
        _STORAGE_CACHE["at"] = time.time()
        _STORAGE_CACHE["data"] = data
    return data


def storage_svg(data: dict) -> str:
    """把存储状况画成一张 SVG 图片（可导出/打开）。"""
    W, H = 900, 560
    total, used, free = data["total"], data["used"], data["free"]
    pct = data["percent"]
    cats = data["categories"]
    R, CX, CY = 130, 210, 250
    circ = 2 * 3.141592653589793 * R
    used = max(used, 1)
    parts = []
    offset = 0.0
    for c in cats:
        frac = (c["bytes"] / used) if used else 0
        dash = max(0.0, frac * circ)
        parts.append(
            f'<circle r="{R}" cx="{CX}" cy="{CY}" fill="none" stroke="{c["color"]}" '
            f'stroke-width="46" stroke-dasharray="{dash:.2f} {circ-dash:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {CX} {CY})"/>'
        )
        offset += dash
    legend = []
    y = 150
    for c in cats:
        p = c["bytes"] / used * 100 if used else 0
        legend.append(
            f'<rect x="430" y="{y-11}" width="14" height="14" rx="4" fill="{c["color"]}"/>'
            f'<text x="454" y="{y+1}" font-size="15" fill="#2b2722">{c["name"]}</text>'
            f'<text x="640" y="{y+1}" font-size="15" fill="#8a8278">{human(c["bytes"])}</text>'
            f'<text x="770" y="{y+1}" font-size="15" fill="#8a8278">{p:.1f}%</text>'
        )
        y += 34
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#fbf9f4"/><stop offset="1" stop-color="#f1ece2"/></linearGradient></defs>
<rect width="{W}" height="{H}" rx="24" fill="url(#bg)"/>
<text x="40" y="56" font-size="24" font-weight="600" fill="#2b2722">电脑存储状况</text>
<text x="40" y="82" font-size="14" fill="#8a8278">生成时间 {data["generated"]} · 本机数据，未上传</text>
<g>{''.join(parts)}</g>
<text x="{CX}" y="{CY-6}" text-anchor="middle" font-size="26" font-weight="700" fill="#2b2722">{human(used)}</text>
<text x="{CX}" y="{CY+18}" text-anchor="middle" font-size="13" fill="#8a8278">已使用</text>
<text x="40" y="430" font-size="14" fill="#2b2722">总容量 <tspan font-weight="700">{human(total)}</tspan> 　·　
已用 <tspan font-weight="700">{human(used)}</tspan>（{pct:.1f}%）　·　 可用 <tspan font-weight="700">{human(free)}</tspan></text>
<text x="40" y="458" font-size="12" fill="#9a9184">副产物清理助手 · 点「清理」可回收部分空间</text>
{''.join(legend)}
</svg>"""


def export_storage_image(ctx: Ctx) -> str:
    data = storage_info(ctx, force=True)
    out_dir = ctx.home / "Documents" / "AI产物"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"存储状况-{datetime.now().strftime('%Y%m%d-%H%M%S')}.svg"
    path.write_text(storage_svg(data), encoding="utf-8")
    subprocess.run(["/usr/bin/open", "-R", str(path)], capture_output=True, timeout=10)
    return str(path)


# --------------------------------------------------------------------------
# 应用卸载器（App Uninstaller）
# --------------------------------------------------------------------------
APP_DIRS = ["/Applications", str(Path.home() / "Applications")]
SYSTEM_PREFIXES = ("com.apple.",)
SKIP_APP_NAMES = {"Safari.app", "Utilities", "DSH NEXT.app"}


_DIR_SIZE_TRUNCATED = set()


def _dir_size(p: Path, cap_files: int = 200000) -> int:
    total = 0
    n = 0
    try:
        if p.is_symlink() or p.is_file():
            return p.stat().st_size
    except OSError:
        return 0
    for dp, _dns, fns in os.walk(p):
        for fn in fns:
            n += 1
            if n > cap_files:
                try:
                    _DIR_SIZE_TRUNCATED.add(str(p))
                except Exception:  # noqa: BLE001
                    pass
                return total
            try:
                total += os.path.getsize(os.path.join(dp, fn))
            except OSError:
                pass
    return total


def _last_used_ts(path: Path):
    """读 Finder 记录的「上次使用时间」；读不到返回 None。"""
    try:
        r = subprocess.run(["/usr/bin/mdls", "-name", "kMDItemLastUsedDate", "-raw", str(path)],
                           capture_output=True, text=True, timeout=5)
        txt = (r.stdout or "").strip()
        if not txt or txt in ("(null)", "null"):
            return None
        from datetime import datetime
        return datetime.strptime(txt, "%Y-%m-%d %H:%M:%S %z").timestamp()
    except Exception:  # noqa: BLE001
        return None


_PHOTO_SUFFIXES = (".photoslibrary", ".photolibrary")
_TCC_PRIVATE_DIRS = {"Mail", "Messages", "AddressBook", "Calendars"}


def _dir_size_no_protected(p) -> int:
    """算目录体积，但跳过照片图库与 Mail/Messages 等受系统隐私保护的子目录。"""
    total = 0
    try:
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = [d for d in dirnames
                           if not d.lower().endswith(_PHOTO_SUFFIXES)
                           and d not in _TCC_PRIVATE_DIRS]
            for fn in filenames:
                try:
                    total += os.path.getsize(os.path.join(dirpath, fn))
                except OSError:
                    pass
    except OSError:
        pass
    return total


def _has_photos_library(home: Path) -> bool:
    try:
        return any(d.lower().endswith(_PHOTO_SUFFIXES)
                   for d in os.listdir(home / "Pictures"))
    except OSError:
        return False


def _du_size(p) -> int:
    """用系统 du 快速算体积（比 Python 遍历快），失败再退回 Python。"""
    try:
        out = subprocess.run(["/usr/bin/du", "-sk", str(p)],
                             capture_output=True, text=True, timeout=120).stdout.strip()
        if out:
            return int(out.split()[0]) * 1024
    except Exception:  # noqa: BLE001
        pass
    return _dir_size(Path(p))


def _read_app_info(app: Path) -> dict:
    info = {}
    for name in ("Contents/Info.plist", "Contents/version.plist"):
        f = app / name
        if f.is_file():
            try:
                info.update(plistlib.loads(f.read_bytes()))
            except Exception:  # noqa: BLE001
                pass
    return info


def _app_bundle_info(app: Path) -> dict:
    info = _read_app_info(app)
    bid = (info.get("CFBundleIdentifier") or "").strip()
    name = (info.get("CFBundleDisplayName") or info.get("CFBundleName")
            or info.get("CFBundleExecutable") or app.stem).strip()
    ver = (info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "").strip()
    system = bid.startswith(SYSTEM_PREFIXES) or app.name in SKIP_APP_NAMES
    desc = app_description(bid, name)
    return {"path": str(app), "name": name, "bundle_id": bid, "version": ver,
            "system": system, "size": _du_size(app), "desc": desc}


_APP_SIZE_LOCK = threading.Lock()


def list_installed_apps(ctx=None) -> list:
    """列出 App。体积缓存按「App 包 mtime」失效，并行计算。"""
    cache_path = (ctx.state_dir / "apps_cache.json") if ctx else None
    cache = _load_json(cache_path, {}) if cache_path else {}

    paths = []
    seen = set()
    for d in APP_DIRS:
        base = Path(d)
        if not base.is_dir():
            continue
        try:
            entries = sorted(base.iterdir(), key=lambda x: x.name.lower())
        except OSError:
            continue
        for p in entries:
            if p.suffix != ".app" or p.is_symlink() or str(p) in seen:
                continue
            seen.add(str(p))
            paths.append(p)

    def one(p: Path):
        info = _app_bundle_info_fast(p)
        mtime = 0.0
        try:
            mtime = p.stat().st_mtime
        except OSError:
            pass
        c = cache.get(str(p))
        if c and abs(c.get("mtime", 0) - mtime) < 1e-6:
            size = c.get("size", 0)
        else:
            size = _du_size(p)
            with _APP_SIZE_LOCK:
                cache[str(p)] = {"mtime": mtime, "size": size}
        info["size"] = size
        return info

    workers = min(8, max(2, len(paths)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        apps = list(ex.map(one, paths))
    if cache_path:
        _save_json(cache_path, cache)
    apps.sort(key=lambda a: (a["system"], a["name"].lower()))
    return apps


def glob_escape(s: str) -> str:
    try:
        import glob as _g
        return _g.escape(s)
    except Exception:  # noqa: BLE001
        return re.sub(r"([*?\[\]])", r"\\\1", s)


def _app_bundle_info_fast(app: Path) -> dict:
    info = _read_app_info(app)
    bid = (info.get("CFBundleIdentifier") or "").strip()
    name = (info.get("CFBundleDisplayName") or info.get("CFBundleName")
            or info.get("CFBundleExecutable") or app.stem).strip()
    ver = (info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "").strip()
    desc = app_description(bid, name)
    return {"path": str(app), "name": name, "bundle_id": bid, "version": ver,
            "system": bid.startswith(SYSTEM_PREFIXES) or app.name in SKIP_APP_NAMES,
            "size": 0, "desc": desc}


LEFT_SCOPE = [
    ("~/Library/Application Support", "应用数据"),
    ("~/Library/Caches", "缓存"),
    ("~/Library/Preferences", "偏好设置"),
    ("~/Library/Preferences/ByHost", "偏好设置"),
    ("~/Library/Logs", "日志"),
    ("~/Library/Saved Application State", "窗口状态"),
    ("~/Library/Containers", "沙盒容器"),
    ("~/Library/Application Scripts", "应用脚本"),
    ("~/Library/HTTPStorages", "网页存储"),
    ("~/Library/WebKit", "WebKit 数据"),
    ("~/Library/Cookies", "Cookie"),
    ("~/Library/LaunchAgents", "后台启动项"),
    ("~/Library/Group Containers", "共享容器"),
    ("/Library/Application Support", "系统级数据（需管理员）"),
    ("/Library/Preferences", "系统级偏好（需管理员）"),
    ("/Library/Logs", "系统级日志（需管理员）"),
    ("/Library/LaunchAgents", "系统级启动项（需管理员）"),
    ("/Library/LaunchDaemons", "系统级守护进程（需管理员）"),
]


def find_app_leftovers(app_path: str, home=None) -> dict:
    app = Path(app_path).expanduser().resolve()
    if not app.name.endswith(".app") or not app.is_dir():
        raise RuntimeError("不是一个 App：%s" % app_path)
    info = _app_bundle_info(app)
    bid = info.get("bundle_id") or ""
    if not re.match(r"^[A-Za-z0-9._-]{1,155}$", bid):
        bid = ""                                    # H3：恶意 App 的 Bundle ID 不参与 glob/匹配
    name = info.get("name") or app.stem
    stem = app.stem
    names = {name, stem}
    if bid:
        names.add(bid)

    found = {}

    def consider(p: Path, kind: str, why: str, admin: bool, confidence: str = "bundleid"):
        try:
            rp = p.expanduser()
            if not rp.exists() and not rp.is_symlink():
                return
            key = str(rp)
            if key in found:
                return
            found[key] = {"path": key, "kind": kind, "size": 0, "why": why,
                          "admin": admin, "confidence": confidence}
        except OSError:
            pass

    import glob as _glob
    hbase = Path(home).expanduser() if home else Path.home()
    for scope, kind in LEFT_SCOPE:
        if scope.startswith("~/"):
            base = hbase / scope[2:]
        else:
            base = Path(scope)
        if not base.is_dir():
            continue
        admin = scope.startswith("/Library")
        try:
            entries = list(base.iterdir())
        except OSError:
            continue
        low_names = {n.lower() for n in names if n}
        for e in entries:
            en = e.name
            el = en.lower()
            match = False
            why = ""
            if kind in ("应用数据",) and el in low_names:
                match, why = True, "目录名与 App 名称一致"
            elif bid and el == bid.lower():
                match, why = True, "名称与 Bundle ID 一致"
            elif bid and el.startswith(bid.lower()):
                match, why = True, "以 Bundle ID 开头"
            elif bid and ("." + bid.lower()) in el:
                match, why = True, "包含 Bundle ID"
            elif bid and kind == "共享容器" and bid.lower() in el:
                match, why = True, "共享容器里包含 Bundle ID"
            elif kind in ("缓存", "偏好设置", "网页存储", "WebKit 数据", "Cookie") and bid:
                if el.startswith(bid.lower()):
                    match, why = True, "以 Bundle ID 开头"
            elif kind == "后台启动项" and el.endswith(".plist"):
                try:
                    txt = e.read_text(errors="ignore")
                except OSError:
                    txt = ""
                def _name_hit(t: str, n: str) -> bool:
                    if not n:
                        return False
                    if bid and n == bid:
                        return n in t
                    if len(n) < 4:
                        return False
                    return re.search(r"(?<![A-Za-z0-9])" + re.escape(n) + r"(?![A-Za-z0-9])",
                                     t, re.I) is not None
                if (bid and re.search(r"(?<![A-Za-z0-9.])" + re.escape(bid) + r"(?![A-Za-z0-9.])", txt)) or any(_name_hit(txt, n) for n in names):
                    match, why = True, "启动项里引用了这个 App"
            if match:
                conf = "name" if "名称一致" in why else "bundleid"
                consider(e, kind, why, admin, conf)

    # 额外的通配：缓存 / 日志 / cookie 常见变体
    for pat, kind, why in (
        ("Library/Caches/%s*" % (glob_escape(bid) or "__none__"), "缓存", "缓存目录名以 Bundle ID 开头"),
        ("Library/Cookies/%s*" % (glob_escape(bid) or "__none__"), "Cookie", "Cookie 以 Bundle ID 开头"),
        ("Library/HTTPStorages/%s*" % (glob_escape(bid) or "__none__"), "网页存储", "WebStorage 以 Bundle ID 开头"),
        ("Library/LaunchAgents/*%s*.plist" % (glob_escape(bid) or "__none__"), "后台启动项", "启动项名含 Bundle ID"),
        ("Library/Group Containers/*%s*" % (glob_escape(bid) or "__none__"), "共享容器", "共享容器名含 Bundle ID"),
    ):
        for m in _glob.glob(str(hbase / pat)):
            consider(Path(m), kind, why, False, "bundleid")

    # 并行计算残留体积
    if found:
        keys = list(found)
        workers = min(8, max(2, len(keys)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for k, sz in zip(keys, ex.map(lambda kk: _du_size(Path(kk)), keys)):  # noqa: B905
                found[k]["size"] = sz
    items = sorted(found.values(), key=lambda x: (x["admin"], -x["size"]))
    # 归类说明
    return {"app": info, "leftovers": items,
            "total_leftover": sum(i["size"] for i in items)}


def uninstall_app(ctx, app_path: str, selected_paths: list, include_app: bool = True,
                  force: bool = False):
    app = Path(app_path).expanduser().resolve()
    if not app.name.endswith(".app") or not app.is_dir():
        raise RuntimeError("不是一个 App：%s" % app_path)
    if app.resolve().parent not in [Path("/Applications").resolve(),
                                    (ctx.home / "Applications").resolve()]:
        raise RuntimeError("只支持卸载 /Applications 或 ~/Applications 里的 App")
    info = _app_bundle_info(app)
    if info["bundle_id"].startswith("ai.deepseek") or app.name in ("DSH NEXT.app",):
        raise RuntimeError("这个 App 是当前助手正在用的，不能在这里卸载")
    if app.resolve() == (ctx.home / "Applications/清理助手.app").resolve():
        raise RuntimeError("卸载清理助手请用「关于」页的「卸载清理助手」")
    # H5：硬拒绝清单不因 force 放宽
    hard_block_names = {"Safari.app", "Utilities", "System Settings.app"}
    hard_block_bids = {"com.apple.safari", "com.apple.systempreferences"}
    if app.name in hard_block_names or info["bundle_id"].lower() in hard_block_bids:
        raise RuntimeError("这是系统核心组件，清理助手不提供卸载")
    if info["system"] and not force:
        raise RuntimeError("这是 Apple 自带 App，需要二次确认（force）")

    entries = []
    if include_app:
        entries.append({"path": str(app), "size": info["size"]})
    for raw in selected_paths or []:
        p = Path(raw).expanduser()
        try:
            p = p.resolve()
        except OSError:
            pass
        if not p.exists():
            continue
        # 安全检查：只允许 home 与 /Library 下、且不是 app 本身（先 resolve 再判定，C3）
        if not (is_under(p, [ctx.home]) or is_under(p, [Path("/Library")])):
            raise RuntimeError("拒绝卸载系统路径：%s" % p)
        if p == app:
            continue
        entries.append({"path": str(p), "size": _du_size(p)})

    if not entries:
        raise RuntimeError("没有选择任何要卸载的内容")
    batch = quarantine_batch(ctx, entries, kind="uninstall",
                             label="卸载 %s" % info["name"])
    if batch.get("error"):
        return {"ok": False, "error": batch["error"]}
    return {"ok": True, "batch": batch["batch"], "app": info["name"],
            "count": batch.get("count", 0), "bytes": batch.get("bytes", 0)}


# --------------------------------------------------------------------------
# launchd
# --------------------------------------------------------------------------
def plist_path():
    return Path.home() / "Library/LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def install_launchd(ctx: Ctx, hour=3, minute=30):
    p = plist_path()
    py = sys.executable
    script = str(Path(__file__).resolve())
    state = ctx.state_dir
    hour = max(0, min(23, int(hour)))
    minute = max(0, min(59, int(minute)))
    data = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": [py, script, "scan"],
        "StartCalendarInterval": {"Hour": hour, "Minute": minute},
        "RunAtLoad": False,
        "StandardOutPath": str(state / "launchd.log"),
        "StandardErrorPath": str(state / "launchd.log"),
    }
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(plistlib.dumps(data))
    uid = os.getuid()
    errors = []
    for cmd in (["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"],
                ["launchctl", "bootstrap", f"gui/{uid}", str(p)],
                ["launchctl", "enable", f"gui/{uid}/{LAUNCHD_LABEL}"]):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if r.returncode != 0 and cmd[1] == "bootstrap":
                errors.append((r.stderr or r.stdout or "").strip()[:200])
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))
    if errors:
        raise RuntimeError("安装定时任务失败：" + "；".join(errors))
    return p


def uninstall_launchd():
    p = plist_path()
    uid = os.getuid()
    try:
        subprocess.run(["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"],
                       capture_output=True, timeout=15)
    except Exception:  # noqa: BLE001
        pass
    if p.exists():
        p.unlink()
    return p


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def cmd_scan(ctx, args):
    pending = do_scan(ctx, dry_run=args.dry_run)
    auto = pending.get("auto") or {}
    print(f"扫描完成：{pending['files_scanned']} 个文件，"
          f"{pending['scan_seconds']}s")
    print(f"  自动隔离：{auto.get('count', 0)} 项 / {human(auto.get('bytes', 0))}"
          f"{'（dry-run，未动）' if args.dry_run else ''}")
    print(f"  待确认：{len(pending['items'])} 项（运行 review 查看）")
    kinds = {}
    for it in pending["items"]:
        kinds[it["kind"]] = kinds.get(it["kind"], 0) + 1
    if kinds:
        print("  分类：" + "  ".join(f"{k}={v}" for k, v in kinds.items()))
    if args.dry_run:
        print("\n前 15 项自动隔离预览：")
        for it in (auto.get("items") or [])[:15]:
            print(f"  - {it['path']}  ({human(it['size'])})")
    denied = sorted(set(getattr(ctx, "perm_denied", []) or []))
    if denied:
        print(f"\n⚠️ 有 {len(denied)} 个目录无法访问（被 macOS 隐私保护拦住）：")
        for d in denied[:6]:
            print(f"   - {d}")
        print("   要在定时任务里也扫到这些目录，需要给 /usr/bin/python3 授权「完全磁盘访问」。")
    print(f"\n报告：{ctx.state_dir}/reports/{today_str()}.md")


def cmd_review(ctx, args):
    need_scan = args.rescan or not ctx.pending_file.exists()
    serve_review(ctx, port=args.port, open_browser=not args.no_open, scan_first=need_scan)


def cmd_apply(ctx, args):
    ids = [s.strip() for s in (args.ids or "").split(",") if s.strip()]
    print(json.dumps(apply_items(ctx, ids, args.action), ensure_ascii=False))


def cmd_undo(ctx, args):
    print(json.dumps(undo_batch(ctx, args.batch), ensure_ascii=False))


def cmd_purge(ctx, args):
    print(json.dumps(purge(ctx, args.days), ensure_ascii=False))


def cmd_status(ctx, args):
    p = ctx.pending()
    batches = ctx.batches()
    auto = p.get("auto") or {}
    last = ctx._read_json(ctx.last_scan_file, {})
    qsize = sum(b.get("bytes", 0) for b in batches)
    print("副产物清理助手 · 状态")
    print(f"  上次扫描：{last.get('when', '从未')}")
    print(f"  待确认：{len(p.get('items', []))} 项")
    print(f"  本次自动隔离：{auto.get('count', 0)} 项 / {human(auto.get('bytes', 0))}")
    print(f"  隔离区：{len(batches)} 批 / {human(qsize)}  → {ctx.quarantine_dir}")
    print(f"  状态目录：{ctx.state_dir}")
    print(f"  定时任务：{'已安装 ' + str(plist_path()) if plist_path().exists() else '未安装'}")


def cmd_doctor(ctx, args):
    """检查定时任务能不能访问各个目录（macOS 隐私保护诊断）。"""
    home = ctx.home
    targets = [("家目录", home), ("桌面", home / "Desktop"), ("文稿", home / "Documents"),
               ("下载", home / "Downloads"), ("音乐", home / "Music"),
               ("图片", home / "Pictures"), ("影片", home / "Movies"),
               ("Library", home / "Library")]
    print("目录访问检查（注意：这里用的是当前终端身份；")
    print("定时任务是 launchd 身份，权限可能更严，以定时任务日志为准）：")
    denied = []
    for name, p in targets:
        if not p.exists():
            print(f"  - {name:6s} 不存在")
            continue
        try:
            with os.scandir(p) as it:
                next(it, None)
            print(f"  ✅ {name:6s} {p}")
        except PermissionError:
            denied.append(p)
            print(f"  ❌ {name:6s} {p}  ← 被隐私保护拦住")
        except OSError as exc:
            print(f"  ⚠️ {name:6s} {p}  ({exc})")
    print()
    if denied:
        print("要让每天 03:30 的定时任务也能扫这些目录，二选一：")
        print("  A. 一次性授权（推荐，1 分钟）：")
        print("     系统设置 → 隐私与安全性 → 完全磁盘访问 → 点 + → Command+Shift+G")
        print("     输入：/Library/Developer/CommandLineTools/usr/bin/python3 → 打开并开启开关")
        print("     授权后跑：launchctl kickstart -k gui/%d/local.cleaner.schedule" % os.getuid())
        print("     再跑本命令确认 ❌ 消失。")
        print("  B. 不授权：定时任务只清非保护区域；桌面/文稿/下载请手动在终端跑：")
        print("     python3 %s scan && python3 %s review" % (APP_DIR / "cleaner.py", APP_DIR / "cleaner.py"))
    else:
        print("全部可访问：定时任务可以覆盖所有目录。")


def cmd_install(ctx, args):
    p = install_launchd(ctx, hour=args.hour, minute=args.minute)
    print(f"已安装定时任务：{p}")
    print(f"  每天 {args.hour:02d}:{args.minute:02d} 自动扫描（自动隔离安全项 + 生成待确认队列）")
    print(f"  日志：{ctx.state_dir}/launchd.log")
    print("  卸载：python3 cleaner.py uninstall")


def cmd_uninstall(ctx, args):
    p = uninstall_launchd()
    print(f"已卸载定时任务（{p}）")


def main(argv=None):
    ap = argparse.ArgumentParser(description="副产物清理助手")
    ap.add_argument("--root", action="append", help="覆盖扫描根目录（可多次，测试用）")
    ap.add_argument("--state-dir", help="覆盖状态目录（测试用）")
    ap.add_argument("--quarantine-dir", help="覆盖隔离区目录（测试用）")
    ap.add_argument("--config", help="用自定义 config.json")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("scan", help="扫描并自动隔离安全项")
    p.add_argument("--dry-run", action="store_true", help="只看不动")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("review", help="打开本地网页逐项确认")
    p.add_argument("--port", type=int)
    p.add_argument("--no-open", action="store_true")
    p.add_argument("--rescan", action="store_true", help="先重新扫描")
    p.set_defaults(func=cmd_review)

    p = sub.add_parser("apply", help="命令行确认清理")
    p.add_argument("--ids", required=True, help="如 i0001,i0003")
    p.add_argument("--action", default="quarantine",
                   choices=["quarantine", "organize", "keep"])
    p.set_defaults(func=cmd_apply)

    p = sub.add_parser("undo", help="撤销一批（默认最近一批）")
    p.add_argument("--batch")
    p.set_defaults(func=cmd_undo)

    p = sub.add_parser("purge", help="删除超过保留天数的隔离内容")
    p.add_argument("--days", type=int)
    p.set_defaults(func=cmd_purge)

    p = sub.add_parser("status", help="看状态")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("doctor", help="检查隐私权限（哪些目录扫不到）")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("install", help="安装每日定时任务")
    p.add_argument("--hour", type=int, default=3)
    p.add_argument("--minute", type=int, default=30)
    p.set_defaults(func=cmd_install)

    p = sub.add_parser("uninstall", help="卸载定时任务")
    p.set_defaults(func=cmd_uninstall)

    args = ap.parse_args(argv)
    try:
        ctx = Ctx(args)
    except Exception as exc:  # noqa: BLE001
        print(f"初始化失败：{exc}", file=sys.stderr)
        return 2
    try:
        args.func(ctx, args)
    except KeyboardInterrupt:
        print("\n已中断")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
