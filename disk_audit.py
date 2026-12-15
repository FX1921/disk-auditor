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
import argparse, csv, hashlib, json, os, platform, subprocess, sys, time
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


HEALTH_PS = r"""
$disks = @(Get-PhysicalDisk | ForEach-Object {
  $rc = $null
  try { $rc = $_ | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
  [ordered]@{
    friendly_name = $_.FriendlyName
    media_type = [string]$_.MediaType
    bus_type = [string]$_.BusType
    health_status = [string]$_.HealthStatus
    operational_status = [string]$_.OperationalStatus
    size_bytes = [int64]$_.Size
    firmware_version = $_.FirmwareVersion
    temperature_c = if ($rc) { $rc.Temperature } else { $null }
    temperature_max_c = if ($rc) { $rc.TemperatureMax } else { $null }
    wear_percent = if ($rc) { $rc.Wear } else { $null }
    power_on_hours = if ($rc) { $rc.PowerOnHours } else { $null }
    start_stop_cycles = if ($rc) { $rc.StartStopCycleCount } else { $null }
    load_unload_cycles = if ($rc) { $rc.LoadUnloadCycleCount } else { $null }
    read_errors_total = if ($rc) { $rc.ReadErrorsTotal } else { $null }
    read_errors_uncorrected = if ($rc) { $rc.ReadErrorsUncorrected } else { $null }
    write_errors_total = if ($rc) { $rc.WriteErrorsTotal } else { $null }
    write_errors_uncorrected = if ($rc) { $rc.WriteErrorsUncorrected } else { $null }
    read_latency_max_ms = if ($rc) { $rc.ReadLatencyMax } else { $null }
    write_latency_max_ms = if ($rc) { $rc.WriteLatencyMax } else { $null }
    flush_latency_max_ms = if ($rc) { $rc.FlushLatencyMax } else { $null }
    manufacture_date = if ($rc) { [string]$rc.ManufactureDate } else { $null }
  }
})
ConvertTo-Json -InputObject $disks -Depth 3
"""


def assess_health(d):
    """Plain-language verdict. Missing counters are 'not exposed', never 0."""
    notes, level = [], "OK"
    hs = (d.get("health_status") or "").lower()
    if hs and hs != "healthy":
        level = "WARNING" if hs == "warning" else "CRITICAL"
        notes.append(f"Windows HealthStatus = {d.get('health_status')}")
    temp, tmax = d.get("temperature_c"), d.get("temperature_max_c")
    if temp is not None:
        if tmax and temp >= tmax - 5:
            level = "CRITICAL"; notes.append(f"温度 {temp}°C 接近上限 {tmax}°C")
        elif temp >= 70:
            level = max(level, "WARNING", key=["OK", "WARNING", "CRITICAL"].index)
            notes.append(f"温度偏高 {temp}°C")
        else:
            notes.append(f"温度 {temp}°C 正常")
    wear = d.get("wear_percent")
    if wear is not None:
        if wear >= 90:
            level = "CRITICAL"; notes.append(f"磨损 {wear}%，寿命将尽，尽快备份换盘")
        elif wear >= 70:
            level = max(level, "WARNING", key=["OK", "WARNING", "CRITICAL"].index)
            notes.append(f"磨损 {wear}%，注意备份")
        else:
            notes.append(f"磨损 {wear}%，寿命充足")
    for k, label in (("read_errors_uncorrected", "读不可纠正错误"),
                     ("write_errors_uncorrected", "写不可纠正错误")):
        if d.get(k):
            level = "CRITICAL"; notes.append(f"{label} {d[k]} 次")
    missing = [k for k in ("power_on_hours", "start_stop_cycles",
                           "read_errors_total", "write_errors_total")
               if d.get(k) is None]
    if missing:
        notes.append("Windows 接口未暴露: " + ", ".join(missing) +
                     "（NVMe 常见，需厂商工具/smartctl 读 SMART 日志）")
    return level, notes


def health_check():
    """Read-only drive health. Windows: Get-PhysicalDisk +
    Get-StorageReliabilityCounter (temperature, wear, power-on hours,
    start/stop cycles, error counters, max latencies). Serial numbers are
    deliberately not collected. Other OSes: report unsupported."""
    if platform.system() != "Windows":
        return {"supported": False,
                "reason": "health check currently Windows-only "
                          "(Get-PhysicalDisk); use smartctl on Linux/macOS",
                "disks": []}
    p = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", HEALTH_PS],
        capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        return {"supported": True, "error": p.stderr.strip()[-500:], "disks": []}
    disks = json.loads(p.stdout or "[]")
    if isinstance(disks, dict):
        disks = [disks]
    for d in disks:
        d["verdict"], d["notes"] = assess_health(d)
    return {"supported": True, "source": "Get-PhysicalDisk + "
            "Get-StorageReliabilityCounter", "disks": disks}


def write_health(out: Path):
    result = health_check()
    out.mkdir(parents=True, exist_ok=True)
    (out / "health.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# 硬盘健康报告（只读 SMART/可靠性计数器）", ""]
    if not result.get("supported"):
        lines.append(result.get("reason", "unsupported"))
    if result.get("error"):
        lines.append("读取失败: " + result["error"])
    for d in result.get("disks", []):
        size_gb = (d.get("size_bytes") or 0) / 1024**3
        d = {k: ("未暴露" if v is None else v) for k, v in d.items()}
        lines += [f"## {d.get('friendly_name')} [{d.get('verdict')}]", "",
                  f"- 类型: {d.get('media_type')} / {d.get('bus_type')}，"
                  f"{size_gb:.1f} GB，固件 {d.get('firmware_version')}",
                  f"- Windows 健康状态: {d.get('health_status')} / "
                  f"{d.get('operational_status')}",
                  f"- 温度: {d.get('temperature_c')}°C"
                  f"（上限 {d.get('temperature_max_c')}°C）",
                  f"- 磨损: {d.get('wear_percent')}%",
                  f"- 通电时间: {d.get('power_on_hours')} 小时，"
                  f"启停次数: {d.get('start_stop_cycles')}",
                  f"- 读错误: {d.get('read_errors_total')}（不可纠正 "
                  f"{d.get('read_errors_uncorrected')}），写错误: "
                  f"{d.get('write_errors_total')}（不可纠正 "
                  f"{d.get('write_errors_uncorrected')}）",
                  f"- 最大延迟 ms: 读 {d.get('read_latency_max_ms')} / "
                  f"写 {d.get('write_latency_max_ms')} / "
                  f"刷盘 {d.get('flush_latency_max_ms')}"]
        lines += [f"- {n}" for n in d.get("notes", [])] + [""]
    (out / "health.md").write_text("\n".join(lines), encoding="utf-8",
                                   errors="replace")
    for d in result.get("disks", []):
        print(f"health {d.get('friendly_name')}: {d.get('verdict')} "
              f"temp={d.get('temperature_c')}C wear={d.get('wear_percent')}% "
              f"status={d.get('health_status')}")
    if not result.get("disks"):
        print("health: no disks reported", result.get("reason") or
              result.get("error") or "")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="*")
    ap.add_argument("--mode", choices=["quick", "deep", "full"], default="quick")
    ap.add_argument("--deep-min-mb", type=int, default=100)
    ap.add_argument("--health", action="store_true",
                    help="also (or only, if no roots) read drive health/SMART")
    ap.add_argument("--out-dir", required=True, help="Put this on D drive on node PC")
    a = ap.parse_args()
    if a.health:
        write_health(Path(a.out_dir))
        if not a.roots:
            return 0
    if not a.roots:
        ap.error("roots required unless --health is given")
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
