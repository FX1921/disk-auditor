#!/usr/bin/env python3
"""Read-only disk audit. NEVER deletes, moves, or modifies scanned files.

Modes (user-specified 2026-12-15):
  quick : metadata only (size/type/age) + importance first-pass. Minutes.
  deep  : quick + content sniff/hash only for large or uncertain files.
  full  : hash every non-sensitive file for duplicates; slowest.

Safety invariants:
  - Sensitive paths (keys, credentials, Documents, .ssh, wallets) are
    classified KEEP_NEVER_TOUCH and their contents are never read,
    even in full mode.
  - Symlinks / Windows junctions (reparse points) are recorded, not followed,
    so junctioned-to-D folders are not double-counted on C.
  - Output is a report only. Deletion requires a separate, user-approved step.
"""
import argparse, csv, hashlib, json, os, sys, time
from collections import defaultdict
from pathlib import Path

SENSITIVE_HINTS = ("credential", "private-key", "private_key", ".ssh", "wallet",
                   "keystore", ".pem", ".key", "id_rsa", "id_ed25519", "password",
                   "private-credentials", ".gnupg", ".aws")
# Codex review 2026-12-16: cache matching must be whole path components,
# never substrings ("catalog"/"dialog"/"login" must not hit "log").
CACHE_COMPONENTS = {"cache", "caches", "temp", "tmp", "crashdumps", "shadercache",
                    "gpucache", "code cache", "npm-cache", "__pycache__",
                    "cache_data", "codecache"}
SYSTEM_FILES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys", "memory.dmp"}
CREATIVE_APP_COMPONENTS = {"douyinar"}  # 像塑: drafts/assets may live under Cache
CACHE_EXTS = {".tmp", ".log", ".dmp", ".etl", ".cache"}
MODEL_EXTS = {".gguf", ".safetensors", ".bin", ".pt", ".pth", ".onnx"}
CODE_EXTS = {".py", ".js", ".ts", ".rs", ".go", ".md", ".json", ".toml", ".yaml", ".yml"}
MEDIA_EXTS = {".jpg", ".jpeg", ".png", ".mp4", ".mov", ".mp3", ".wav", ".webp"}
ARCHIVE_EXTS = {".zip", ".7z", ".rar", ".tar", ".gz", ".iso", ".img"}


def is_reparse(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
        st = p.lstat()
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except OSError:
        return False


def classify(path: Path, size: int, age_days: float):
    low = str(path).lower().replace("\\", "/")
    parts = [x for x in Path(low).parts]
    partset = set(parts)
    ext = path.suffix.lower()
    name = path.name.lower()
    # Priority per Codex review: sensitive > system > protected trees
    # (.codex/.git/browser profile/creative apps) > models > code/session
    # > archive/media > whitelisted cache > big > review.
    if any(h in low for h in SENSITIVE_HINTS) or "documents" in partset:
        return "KEEP_NEVER_TOUCH", "密钥/凭据/文档路径，内容不读、永不自动清"
    if name in SYSTEM_FILES:
        return "SYSTEM_RESERVED", "系统保留文件，只统计大小，不读内容"
    if ".codex" in partset:
        sub = next((x for x in ("sessions", "archived_sessions", "history",
                                "log", "logs", "cache", "skills", "prompts")
                    if x in partset), "other")
        return "REVIEW_CODEX_" + sub.upper(), ".codex 整树保护，逐项标注，不默认删"
    if ".git" in partset:
        return "KEEP", "代码仓库内部文件"
    if partset & CREATIVE_APP_COMPONENTS:
        return "REVIEW_CREATIVE_APP", "创作应用数据（像塑），草稿素材可能在缓存目录，整树人工判"
    if ("user data" in partset or "profiles" in partset) and \
            partset & {"chrome", "edge", "firefox", "brave", "chromium"}:
        return "REVIEW_BROWSER_PROFILE", "浏览器 profile，登录态/扩展/离线数据，不默认清"
    model_ctx = bool(partset & {"models", "model", ".ollama", "ollama",
                                "huggingface", "hub", "blobs", "gguf"})
    if (ext in MODEL_EXTS and size > 100 * 1024**2) or \
            (model_ctx and size > 100 * 1024**2 and ext in MODEL_EXTS | {""}):
        return "REVIEW_BIG_MODEL", "大模型文件/分片，是否保留由用户拍板"
    if ext in CODE_EXTS:
        return "REVIEW_CODE_OR_SESSION", "代码/会话记录，逐个标清再判，不默认删"
    if ext in ARCHIVE_EXTS and size > 200 * 1024**2:
        return "REVIEW_BIG_ARCHIVE", "大压缩包/镜像，可能可删或移D盘"
    if ext in MEDIA_EXTS and size > 100 * 1024**2:
        return "REVIEW_BIG_MEDIA", "大媒体文件，深扫看内容再判"
    if (partset & CACHE_COMPONENTS) or ext in CACHE_EXTS:
        if age_days > 7:
            return "SAFE_CACHE_CANDIDATE", "白名单缓存目录/临时文件且超过7天未动"
        return "REVIEW_CACHE_RECENT", "缓存/临时/日志但最近在用"
    if size > 1024**3:
        return "REVIEW_OVER_1GB", "单文件超过1GB，必须人工看"
    if "appdata" in partset:
        return "REVIEW_APP_DATA", "AppData 应用数据，人工判"
    return "REVIEW", "未分类，汇总后人工判"


def sha256_head(p: Path, full: bool) -> str:
    h = hashlib.sha256()
    try:
        with p.open("rb") as f:
            if full:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            else:  # head+tail sample for deep mode
                h.update(f.read(1024 * 1024))
                f.seek(0, os.SEEK_END)
                if f.tell() > 1024 * 1024:
                    f.seek(-1024 * 1024, os.SEEK_END)
                    h.update(f.read(1024 * 1024))
    except OSError:
        return ""
    return h.hexdigest()


def scan(roots, mode, deep_min_mb):
    now = time.time()
    rows, errors = [], []
    for root in roots:
        def _onerr(e):
            errors.append({"path": getattr(e, "filename", "?") or "?", "error": "walk: " + str(e)})
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_onerr):
            d = Path(dirpath)
            # Do not descend into junctions/symlinks (avoid C/D double count)
            dirnames[:] = [x for x in dirnames if not is_reparse(d / x)]
            for name in filenames:
                p = d / name
                try:
                    if is_reparse(p):
                        continue
                    st = p.stat()
                except OSError as e:
                    errors.append({"path": str(p), "error": str(e)})
                    continue
                age = (now - st.st_mtime) / 86400
                verdict, reason = classify(p, st.st_size, age)
                digest = ""
                if verdict not in ("KEEP_NEVER_TOUCH", "SYSTEM_RESERVED", "KEEP") and not verdict.startswith("REVIEW_CODEX"):
                    if mode == "full":
                        digest = sha256_head(p, full=True)
                    elif mode == "deep" and st.st_size >= deep_min_mb * 1024**2:
                        digest = sha256_head(p, full=False)
                rows.append({"path": str(p), "size": st.st_size,
                             "age_days": round(age, 1), "verdict": verdict,
                             "reason": reason, "hash": digest})
    # Duplicate groups (same size + same hash, hash present)
    groups = defaultdict(list)
    for r in rows:
        if r["hash"]:
            groups[(r["size"], r["hash"])].append(r["path"])
    dups = {f"{k[0]}:{k[1][:12]}": v for k, v in groups.items() if len(v) > 1}
    return rows, dups, errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--mode", choices=["quick", "deep", "full"], default="quick")
    ap.add_argument("--deep-min-mb", type=int, default=100)
    ap.add_argument("--out-dir", required=True, help="Put this on D drive on node PC")
    a = ap.parse_args()
    rows, dups, errors = scan(a.roots, a.mode, a.deep_min_mb)
    out = Path(a.out_dir); out.mkdir(parents=True, exist_ok=True)
    rows.sort(key=lambda r: -r["size"])
    with (out / "files.csv").open("w", newline="", encoding="utf-8-sig", errors="replace") as f:
        w = csv.DictWriter(f, fieldnames=["path", "size", "age_days", "verdict", "reason", "hash"])
        w.writeheader(); w.writerows(rows)
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        by[r["verdict"]][0] += 1; by[r["verdict"]][1] += r["size"]
    summary = {"mode": a.mode, "roots": a.roots, "file_count": len(rows),
               "total_bytes": sum(r["size"] for r in rows),
               "by_verdict": {k: {"count": v[0], "bytes": v[1]} for k, v in sorted(by.items())},
               "duplicate_groups": dups, "error_count": len(errors),
               "top_50": rows[:50]}
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8", errors="replace")
    lines = [f"# 扫盘报告（{a.mode}，只读，未删任何文件）", "",
             f"文件数 {len(rows)}，总计 {summary['total_bytes']/1024**3:.2f} GB，读取失败 {len(errors)}", ""]
    for k, v in summary["by_verdict"].items():
        lines.append(f"- {k}: {v['count']} 个，{v['bytes']/1024**3:.2f} GB")
    lines += ["", "## 最大的 50 个文件", ""]
    for r in rows[:50]:
        lines.append(f"- {r['size']/1024**2:.1f} MB [{r['verdict']}] {r['path']} — {r['reason']}")
    if dups:
        lines += ["", f"## 重复文件组（{len(dups)} 组）", ""]
        for v in list(dups.values())[:50]:
            lines.append("- " + " | ".join(v))
    (out / "report.md").write_text("\n".join(lines), encoding="utf-8", errors="replace")
    print(f"done mode={a.mode} files={len(rows)} out={out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
