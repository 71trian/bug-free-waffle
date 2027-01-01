#!/usr/bin/env python3
"""
SoraTV / CleanYourTV Cloud App Auto-Sync & Phone Emergency Publisher
Runs inside GitHub Actions with Python 3 standard library + gh / git / Android build-tools.

Modes:
  1. auto    : Scheduled/manual check of all configured upstream sources (yecao.app 11AA + hongguo JSON).
               Option A policy:
                 - Safe upgrade (same package, same cert, minSdk <= max_min_sdk, vc > cur_vc): auto-publish to main.
                 - Risky upgrade (cert changed, vc <= cur_vc, package changed, auto_publish=false):
                   upload non-colliding candidate APK to Release v1 and open/update a Pull Request for 1-click phone approval.
                 - Invalid / minSdk > max_min_sdk: reject and alert.
  2. replace : Phone 1-click emergency update or cross-package replacement from yecao code (e.g. 11AA) or direct APK URL.
"""

from __future__ import annotations

import argparse
import datetime
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

BEIJING_TZ = datetime.timezone(datetime.timedelta(hours=8))
REVIEW_BRANCH = "auto-review/pending-updates"

# ------------------------------------------------------------------------------
# 4-Layer PCDN / Background Miner Hard-Block Security Gate (Zero-Tolerance)
# ------------------------------------------------------------------------------
DEFAULT_BLOCKED_CERTS: set = set()

# 公开 AOSP testkey (MT管理器/ApkTool 常见重签名测试证书，不做一刀切封禁，仅记录提示并依赖 L1包名+L2+L3+L4 严格验毒)
PUBLIC_TESTKEY_CERTS = {
    "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc",
}

DEFAULT_BLOCKED_PACKAGES = {
    "com.nkzb.tv",
    "com.jumi.tv",
    "kuying.coowey.tv.com",
    "com.kanke.tv",
}

PCDN_ASSET_NAME_REGEXES = [
    re.compile(r"(?:^|[/._-])(lotso|lotsod|liblotso)(?:$|[/._-])", re.IGNORECASE),
    re.compile(r"(?:^|[/._-])(libtitan|libjari)(?:$|[/._-])", re.IGNORECASE),
    re.compile(
        r"(?:^|[/._-])(st_plugin_tunnel|st_plugin_dispatch|st_plugin_supervisord|"
        r"st_plugin_syspress|ftracerd|bt_iotagent|btvdp)(?:$|[/._-])",
        re.IGNORECASE,
    ),
    re.compile(r"miner\.plugin", re.IGNORECASE),
    re.compile(
        r"(?:^|[/._-])(libpcdn|pcdn_agent|pcdn_daemon|pcdn_sdk|xycdn|libxycdn|"
        r"onething|libonething|niulink|libniulink|paicdn|libpaicdn|paiyun|"
        r"fogcdn|bxycdn|libbxy|qiniu_upd|qiniuupd|libqiniuupd|libedge_node|"
        r"edge_agent|shareplan)(?:$|[/._-])",
        re.IGNORECASE,
    ),
]

LEGIT_PACKER_SO_RE = re.compile(
    r"^(?:libbaiduprotect[a-z0-9_\-]*(?:\.so)?|"
    r"lib(jiagu|dexhelper|secexe|secpreload|stub|shell|tup|bangcle|ijiami|"
    r"txshield|nesec|nshield|protect|vmp|virbox|kiwisec)[a-z0-9_\-]*\.so)$",
    re.IGNORECASE,
)

MAX_LEGIT_ASSET_ELF_BYTES = 3 * 1024 * 1024  # 3 MB

# Known benign FongMi/TVBox local media stream helpers (exempt only from generic
# non-.so / >3MB heuristics; still unconditionally scanned against PCDN_BINARY_MARKERS)
LEGIT_MEDIA_PROXY_ASSETS = {
    "assets/go_proxy_video": 16 * 1024 * 1024,
    "assets/libmitv.so": 8 * 1024 * 1024,
}

PCDN_BINARY_MARKERS = (
    b"--enableshareplan",
    b"st.lotso.sdk",
    b"st_plugin_dispatch",
    b"st_plugin_tunnel",
    b"st_plugin_supervisord",
    b"bt_iotagent",
    b"lotso_app_id",
    b"com.qiniu.upd.agent",
    b"titannetwork.cn",
    b"titansdk",
    b"titan_sdk",
)

PCDN_MANIFEST_PATTERNS = (
    "st.lotso.sdk",
    "lotsostartupreceiver",
    "lotsostartupprovider",
    "lotso_app_id",
    "lotso_device_sn",
    "com.shenma.tvlauncher.application.titanservice",
    ".titanservice",
    "com.shenma.tvlauncher.view.jariservice",
    ".jariservice",
    "com.qiniu.upd.agent",
    "com.onething.pcdn",
    "com.onething.xycdn",
    "com.xycdn.",
    "com.niulink.",
    "com.qiniu.niulink",
    "com.paicdn.",
    "com.paiyun.pcdn",
    "com.bxy.pcdn",
    "com.fogcdn.",
    "pcdnservice",
    "pcdndaemon",
    "pcdnreceiver",
    "shareplanservice",
    "miningservice",
    "minerservice",
)

PCDN_DEX_MARKERS = (
    b"st/lotso/sdk/",
    b"st.lotso.sdk",
    b"lotso_app_id",
    b"lotso_device_sn",
    b"enableshareplan",
    b"st_plugin_dispatch",
    b"st_plugin_tunnel",
    b"st_plugin_supervisord",
    b"st_plugin_syspress",
    b"bt_iotagent",
    b"miner.plugin",
    b"ftracerd",
    b"com/qiniu/upd/agent/",
    b"com.qiniu.upd.agent",
    b"com/shenma/tvlauncher/application/titanservice",
    b"com.shenma.tvlauncher.application.titanservice",
    b"titannetwork.cn",
    b"titansdk",
    b"titan_sdk",
    b"com/shenma/tvlauncher/view/jariservice",
    b"com.shenma.tvlauncher.view.jariservice",
    b"com/onething/pcdn",
    b"com/onething/xycdn",
    b"com/xycdn/",
    b"com.xycdn.",
    b"com/niulink/",
    b"com/qiniu/niulink",
    b"com.niulink.",
    b"com/paicdn/",
    b"com/paiyun/pcdn",
    b"com/bxy/pcdn",
    b"com/fogcdn/",
    b"pcdnmanager",
    b"pcdnservice",
    b"pcdnsdk",
    b"pcdndaemon",
    b"pcdnagent",
    b"startpcdn",
    b"initpcdn",
    b"pcdn_start",
)


def now_beijing_iso() -> str:
    return datetime.datetime.now(BEIJING_TZ).isoformat(timespec="seconds")


def log(msg: str) -> None:
    print(f"[{now_beijing_iso()}] {msg}", flush=True)


def run_cmd(
    cmd: List[str],
    check: bool = True,
    capture: bool = True,
    cwd: Optional[str] = None,
) -> subprocess.CompletedProcess:
    log(f"RUN: {' '.join(cmd)}")
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def http_get_json(url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 30) -> Any:
    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, text/plain, */*",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            body = resp.read().decode("utf-8", errors="replace")
            if status != 200:
                raise RuntimeError(f"HTTP {status} for {url}: {body[:200]}")
            try:
                return json.loads(body)
            except json.JSONDecodeError as exc:
                snippet = body[:240].replace("\n", " ")
                raise RuntimeError(f"Non-JSON response from {url} (Cloudflare/proxy block?): {snippet}") from exc
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")[:240]
        except Exception:
            pass
        raise RuntimeError(f"HTTP {exc.code} for {url}: {body}") from exc


def download_file(url: str, dest: Path, headers: Optional[Dict[str, str]] = None, timeout: int = 180) -> Tuple[int, str, str]:
    """Download file and return (size_bytes, sha256_upper, md5_lower)."""
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    total = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        with dest.open("wb") as fh:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                fh.write(chunk)
                sha256.update(chunk)
                md5.update(chunk)
                total += len(chunk)
    return total, sha256.hexdigest().upper(), md5.hexdigest().lower()


def find_android_tool(tool_name: str) -> Optional[str]:
    direct = shutil.which(tool_name)
    if direct:
        return direct
    sdk_roots = [
        os.environ.get("ANDROID_HOME", ""),
        os.environ.get("ANDROID_SDK_ROOT", ""),
        "/usr/local/lib/android/sdk",
        os.path.expanduser("~/Android/Sdk"),
    ]
    candidates: List[str] = []
    for root in sdk_roots:
        if not root:
            continue
        pattern = os.path.join(root, "build-tools", "*", tool_name)
        candidates.extend(glob.glob(pattern))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0]


def extract_axml_strings(apk_path: Path) -> List[str]:
    """Extract all strings from binary AndroidManifest.xml string pool (pure Python)."""
    with zipfile.ZipFile(apk_path, "r") as zf:
        b = zf.read("AndroidManifest.xml")

    if len(b) < 36:
        return []

    sp_off = 8
    str_count = struct.unpack_from("<i", b, sp_off + 8)[0]
    flags = struct.unpack_from("<i", b, sp_off + 16)[0]
    strings_start = sp_off + struct.unpack_from("<i", b, sp_off + 20)[0]
    is_utf8 = (flags & 0x100) != 0

    strings: List[str] = []
    for i in range(max(0, str_count)):
        idx_pos = sp_off + 28 + i * 4
        if idx_pos + 4 > len(b):
            break
        off = strings_start + struct.unpack_from("<i", b, idx_pos)[0]
        if off < 0 or off >= len(b):
            strings.append("")
            continue
        if is_utf8:
            off += 2 if (b[off] & 0x80) else 1
            if off >= len(b):
                strings.append("")
                continue
            blen = b[off]
            if blen & 0x80:
                if off + 1 >= len(b):
                    strings.append("")
                    continue
                blen = ((blen & 0x7F) << 8) | b[off + 1]
                off += 2
            else:
                off += 1
            strings.append(b[off : off + blen].decode("utf-8", errors="replace"))
        else:
            if off + 2 > len(b):
                strings.append("")
                continue
            clen = struct.unpack_from("<H", b, off)[0]
            if clen & 0x8000:
                if off + 4 > len(b):
                    strings.append("")
                    continue
                clen = ((clen & 0x7FFF) << 16) | struct.unpack_from("<H", b, off + 2)[0]
                off += 4
            else:
                off += 2
            strings.append(b[off : off + clen * 2].decode("utf-16-le", errors="replace"))
    return strings


def audit_apk_pcdn_security(
    apk_path: Path,
    meta: Dict[str, Any],
    security_cfg: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """
    4-Layer PCDN / Background Miner Hard-Block Gate.
    Returns a list of violation descriptions (empty list means CLEAN / PASS).
      L1: Blocked signing certificate SHA-256 & blocked package names.
      L2: ZIP assets / res/raw / native libs PCDN filenames, .ipk plugins & disguised ELF binaries.
      L3: AndroidManifest.xml PCDN/keepalive components & meta-data strings.
      L4: DEX bytecode high-confidence PCDN SDK / miner class & CLI signatures.
    """
    hits: List[str] = []
    cfg = security_cfg or {}

    blocked_certs = set(DEFAULT_BLOCKED_CERTS)
    for c in cfg.get("blocked_certs") or []:
        cs = str(c).strip().replace(":", "").lower()
        if cs:
            blocked_certs.add(cs)

    blocked_pkgs = set(DEFAULT_BLOCKED_PACKAGES)
    for p in cfg.get("blocked_packages") or []:
        ps = str(p).strip()
        if ps:
            blocked_pkgs.add(ps)

    # --- Layer 1: Blacklisted Cert / Package ---
    pkg = str(meta.get("package") or "").strip()
    cert = str(meta.get("cert_sha256") or "").strip().lower()
    if cert and cert in blocked_certs:
        hits.append(f"[L1 证书黑名单] 签名证书命中已实锤 PCDN 黑产证书 (`{cert[:16]}...`)")
    elif cert and cert in PUBLIC_TESTKEY_CERTS:
        log(f"INFO [L1]: {apk_path.name} uses public AOSP testkey ({cert[:12]}...); relying on L1 pkg + L2/L3/L4 deep scan.")
    if pkg and pkg in blocked_pkgs:
        hits.append(f"[L1 包名黑名单] 包名 `{pkg}` 在 PCDN 永久封禁名单内")

    # --- Layer 2 & Layer 4: ZIP Assets / Disguised ELF / DEX Signatures ---
    dex_hits_seen: set = set()
    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            fname = info.filename
            name_l = fname.lower()
            base_l = os.path.basename(name_l)

            in_assets_or_raw = name_l.startswith("assets/") or name_l.startswith("res/raw/")
            in_lib = name_l.startswith("lib/")

            # L2a: High-risk filename scan across assets/, res/raw/, lib/
            if in_assets_or_raw or in_lib:
                for rx in PCDN_ASSET_NAME_REGEXES:
                    if rx.search(name_l):
                        hits.append(f"[L2 高危资产/原生库] 命中 PCDN/挖矿文件 `{fname}` ({info.file_size} B)")
                        break

            # L2b: Disguised / embedded ELF & .ipk plugin scan inside assets/ or res/raw/
            if in_assets_or_raw:
                if name_l.endswith(".ipk"):
                    hits.append(f"[L2 可疑插件包] assets/res/raw 携带 .ipk 插件 `{fname}` ({info.file_size} B)")
                try:
                    with zf.open(info, "r") as ef:
                        head = ef.read(20)
                        if head[:4] == b"\x7fELF":
                            is_legit_packer = bool(LEGIT_PACKER_SO_RE.match(base_l)) and (
                                info.file_size < MAX_LEGIT_ASSET_ELF_BYTES
                            )
                            is_elf_exec = False
                            if len(head) >= 18:
                                endian = "<" if head[5] != 2 else ">"
                                e_type = struct.unpack_from(f"{endian}H", head, 16)[0]
                                is_elf_exec = e_type == 2  # ET_EXEC standalone executable
                            media_proxy_limit = LEGIT_MEDIA_PROXY_ASSETS.get(name_l)
                            is_legit_media_proxy = (
                                media_proxy_limit is not None
                                and not is_elf_exec
                                and info.file_size <= media_proxy_limit
                            )
                            if not is_legit_media_proxy:
                                if not base_l.endswith(".so"):
                                    hits.append(
                                        f"[L2 伪装ELF] assets/res/raw 携带非 .so 隐藏 ELF 可执行文件 `{fname}` ({info.file_size} B)"
                                    )
                                elif is_elf_exec:
                                    hits.append(
                                        f"[L2 伪装ELF] assets/res/raw 携带伪装为 .so 的独立可执行 ELF (ET_EXEC) `{fname}` ({info.file_size} B)"
                                    )
                                elif not is_legit_packer and info.file_size >= MAX_LEGIT_ASSET_ELF_BYTES:
                                    hits.append(
                                        f"[L2 超大隐藏ELF] assets/res/raw 携带超大 ELF 二进制 `{fname}` ({info.file_size} B)"
                                    )
                            sample = (head + ef.read(16 * 1024 * 1024)).lower()
                            for bm in PCDN_BINARY_MARKERS:
                                if bm in sample:
                                    hits.append(
                                        f"[L2 ELF载荷特征] `{fname}` 内含高危 PCDN 特征 `{bm.decode('ascii', 'ignore')}`"
                                    )
                                    break
                except Exception as exc:
                    log(f"WARNING: Failed to inspect asset {fname}: {exc}")

            # L4: DEX bytecode PCDN SDK signature scan
            if re.match(r"^classes\d*\.dex$", name_l):
                try:
                    dex_lower = zf.read(fname).lower()
                    for dm in PCDN_DEX_MARKERS:
                        if dm in dex_lower and dm not in dex_hits_seen:
                            dex_hits_seen.add(dm)
                            hits.append(
                                f"[L4 DEX字节码] `{fname}` 命中高危 PCDN SDK 特征 `{dm.decode('ascii', 'ignore')}`"
                            )
                except Exception as exc:
                    log(f"WARNING: Failed to inspect dex {fname}: {exc}")

    # --- Layer 3: AndroidManifest.xml Component & Meta-Data Scan ---
    try:
        manifest_strings = extract_axml_strings(apk_path)
        manifest_hits_seen: set = set()
        for raw_s in manifest_strings:
            if not raw_s:
                continue
            s_low = raw_s.lower()
            for pat in PCDN_MANIFEST_PATTERNS:
                if pat in s_low and pat not in manifest_hits_seen:
                    manifest_hits_seen.add(pat)
                    hits.append(f"[L3 Manifest组件/元数据] 命中高危 PCDN/保活声明 `{raw_s}`")
                    break
    except Exception as exc:
        log(f"WARNING: Manifest string audit warning for {apk_path}: {exc}")

    return hits


def parse_axml_fallback(apk_path: Path) -> Dict[str, Any]:
    """Pure-Python binary AndroidManifest.xml parser (fallback if aapt2 is unavailable)."""
    with zipfile.ZipFile(apk_path, "r") as zf:
        b = zf.read("AndroidManifest.xml")

    sp_off = 8
    sp_size = struct.unpack_from("<i", b, sp_off + 4)[0]
    str_count = struct.unpack_from("<i", b, sp_off + 8)[0]
    flags = struct.unpack_from("<i", b, sp_off + 16)[0]
    strings_start = sp_off + struct.unpack_from("<i", b, sp_off + 20)[0]
    is_utf8 = (flags & 0x100) != 0

    strings: List[str] = []
    for i in range(str_count):
        off = strings_start + struct.unpack_from("<i", b, sp_off + 28 + i * 4)[0]
        if is_utf8:
            off += 2 if (b[off] & 0x80) else 1
            blen = b[off]
            if blen & 0x80:
                blen = ((blen & 0x7F) << 8) | b[off + 1]
                off += 2
            else:
                off += 1
            strings.append(b[off : off + blen].decode("utf-8", errors="replace"))
        else:
            clen = struct.unpack_from("<H", b, off)[0]
            if clen & 0x8000:
                clen = ((clen & 0x7FFF) << 16) | struct.unpack_from("<H", b, off + 2)[0]
                off += 4
            else:
                off += 2
            strings.append(b[off : off + clen * 2].decode("utf-16-le", errors="replace"))

    pos = sp_off + sp_size
    res_ids: List[int] = []
    pkg = ""
    v_code = 0
    v_name = ""
    min_sdk = 16

    while pos < len(b) - 8:
        ctype = struct.unpack_from("<H", b, pos)[0]
        csize = struct.unpack_from("<i", b, pos + 4)[0]
        if csize <= 0:
            break
        if ctype == 0x0180:
            cnt = (csize - 8) // 4
            res_ids = list(struct.unpack_from(f"<{cnt}I", b, pos + 8))
        elif ctype == 0x0102:
            elem_idx = struct.unpack_from("<i", b, pos + 20)[0]
            elem_name = strings[elem_idx] if 0 <= elem_idx < len(strings) else ""
            attr_start = struct.unpack_from("<H", b, pos + 24)[0]
            attr_size = struct.unpack_from("<H", b, pos + 26)[0]
            attr_count = struct.unpack_from("<H", b, pos + 28)[0]
            attr_base = pos + 16 + attr_start
            for a in range(attr_count):
                ao = attr_base + a * attr_size
                an_idx = struct.unpack_from("<i", b, ao + 4)[0]
                raw_str_idx = struct.unpack_from("<i", b, ao + 8)[0]
                v_type = b[ao + 15]
                v_data = struct.unpack_from("<i", b, ao + 16)[0]
                a_name = strings[an_idx] if 0 <= an_idx < len(strings) else ""
                a_res = res_ids[an_idx] if 0 <= an_idx < len(res_ids) else 0
                if elem_name == "manifest":
                    if a_name == "package" and 0 <= raw_str_idx < len(strings):
                        pkg = strings[raw_str_idx]
                    elif a_res == 0x0101021B or a_name == "versionCode":
                        v_code = v_data
                    elif a_res == 0x0101021C or a_name == "versionName":
                        if v_type == 3 and 0 <= v_data < len(strings):
                            v_name = strings[v_data]
                        elif 0 <= raw_str_idx < len(strings):
                            v_name = strings[raw_str_idx]
                        else:
                            v_name = str(v_data)
                elif elem_name == "uses-sdk":
                    if a_res == 0x0101020C or a_name == "minSdkVersion":
                        min_sdk = v_data
        pos += csize

    return {
        "package": pkg,
        "versionCode": int(v_code),
        "versionName": str(v_name),
        "minSdk": int(min_sdk),
        "label": "",
    }


def inspect_apk(apk_path: Path) -> Dict[str, Any]:
    """Validate APK zip structure, extract manifest metadata and signing cert SHA-256."""
    if not zipfile.is_zipfile(apk_path):
        raise RuntimeError(f"Not a valid ZIP/APK file: {apk_path}")
    with zipfile.ZipFile(apk_path, "r") as zf:
        if "AndroidManifest.xml" not in zf.namelist():
            raise RuntimeError(f"Missing AndroidManifest.xml in {apk_path}")

    meta: Dict[str, Any] = {}
    aapt2 = find_android_tool("aapt2")
    if aapt2:
        proc = run_cmd([aapt2, "dump", "badging", str(apk_path)], check=False)
        if proc.returncode == 0 and proc.stdout:
            m_pkg = re.search(
                r"package:\s+name='([^']+)'\s+versionCode='(\d+)'\s+versionName='([^']*)'",
                proc.stdout,
            )
            m_sdk = re.search(r"sdkVersion:'(\d+)'", proc.stdout)
            m_lbl = re.search(r"application-label(?:-zh(?:-CN)?)?:'([^']+)'", proc.stdout)
            if m_pkg:
                meta = {
                    "package": m_pkg.group(1),
                    "versionCode": int(m_pkg.group(2)),
                    "versionName": m_pkg.group(3),
                    "minSdk": int(m_sdk.group(1)) if m_sdk else 16,
                    "label": m_lbl.group(1) if m_lbl else "",
                }

    if not meta.get("package"):
        meta = parse_axml_fallback(apk_path)

    if not meta.get("package"):
        raise RuntimeError(f"Failed to parse package name from {apk_path}")

    meta["cert_sha256"] = extract_cert_sha256(apk_path)
    return meta


def extract_cert_sha256(apk_path: Path) -> str:
    apksigner = find_android_tool("apksigner")
    if apksigner:
        proc = run_cmd([apksigner, "verify", "--print-certs", str(apk_path)], check=False)
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        m = re.search(r"certificate SHA-256 digest:\s*([0-9a-fA-F:]+)", text, re.IGNORECASE)
        if m:
            return m.group(1).replace(":", "").lower()

    keytool = shutil.which("keytool")
    if keytool:
        proc = run_cmd([keytool, "-printcert", "-jarfile", str(apk_path)], check=False)
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        m = re.search(r"SHA256:\s*([0-9a-fA-F:]+)", text, re.IGNORECASE)
        if m:
            return m.group(1).replace(":", "").lower()

    return ""


def fetch_yecao_code(api_base: str, secret: str, code: str) -> List[Dict[str, Any]]:
    ts = int(time.time())
    base = api_base.rstrip("/")
    url = f"{base}/api/v1/client/resolve/{urllib.parse.quote(code)}?protocol_version=1&client_time={ts}"
    headers = {
        "X-WGDC-Client-Secret": secret,
        "Referer": "https://yecao.app/",
    }
    data = http_get_json(url, headers=headers, timeout=30)
    if not isinstance(data, dict):
        raise RuntimeError(f"Unexpected yecao response type for {code}")
    code_num = data.get("code")
    if code_num is not None and code_num not in (0, 200):
        raise RuntimeError(f"yecao API error code={code_num} msg={data.get('message') or data.get('msg')}")
    apps = (data.get("data") or {}).get("apps")
    if not isinstance(apps, list) or not apps:
        raise RuntimeError(f"yecao API returned empty apps list for code {code}")
    return apps


def resolve_yecao_download_url(api_base: str, raw_url: str) -> str:
    raw = str(raw_url or "").strip()
    if not raw:
        return ""
    if re.match(r"^https?://", raw, re.IGNORECASE):
        return raw
    return f"{api_base.rstrip('/')}/{raw.lstrip('/')}"


def find_yecao_app(
    apps: List[Dict[str, Any]],
    match_package: str = "",
    match_name: str = "",
    allow_substring: bool = False,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return (best_match, ambiguous_candidates)."""
    active_first = sorted(apps, key=lambda a: (0 if int(a.get("status") or 0) == 1 else 1))

    if match_package:
        exact_pkg = [a for a in active_first if str(a.get("package_name") or "").strip() == match_package]
        if exact_pkg:
            return exact_pkg[0], []

    if match_name:
        target = match_name.strip().lower()
        exact_name = [a for a in active_first if str(a.get("name") or "").strip().lower() == target]
        if exact_name:
            return exact_name[0], []

        if allow_substring:
            sub = [
                a
                for a in active_first
                if target in str(a.get("name") or "").strip().lower()
                or target in str(a.get("package_name") or "").strip().lower()
            ]
            if len(sub) == 1:
                return sub[0], []
            if len(sub) > 1:
                return None, sub[:10]

    return None, []


def send_pushplus(title: str, markdown_body: str) -> None:
    token = os.environ.get("PUSHPLUS_TOKEN", "").strip()
    if not token:
        log("PUSHPLUS_TOKEN not set; skipping WeChat notification.")
        return
    payload = json.dumps(
        {
            "token": token,
            "title": title[:80],
            "content": markdown_body,
            "template": "markdown",
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://www.pushplus.plus/send",
        data=payload,
        headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": USER_AGENT},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            res_text = resp.read().decode("utf-8", errors="replace")
            log(f"PushPlus response: {res_text[:200]}")
    except Exception as exc:
        log(f"WARNING: PushPlus notification failed: {exc}")


def append_step_summary(markdown_text: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write(markdown_text.rstrip() + "\n\n")


def load_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def save_json(path: Path, data: Dict[str, Any]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def choose_asset_name(key: str, vc: int, sha256: str, live_urls: set) -> str:
    base_name = f"{key}_{vc}.apk"
    if any(u.endswith("/" + base_name) for u in live_urls):
        return f"{key}_{vc}_{sha256[:6].lower()}.apk"
    return base_name


def upload_release_asset(release_tag: str, local_apk: Path, asset_name: str, dry_run: bool) -> str:
    repo = os.environ.get("GITHUB_REPOSITORY", "71trian/bug-free-waffle")
    download_url = f"https://github.com/{repo}/releases/download/{release_tag}/{asset_name}"
    if dry_run:
        log(f"[DRY-RUN] Would upload {asset_name} -> Release {release_tag}")
        return download_url

    with tempfile.TemporaryDirectory() as td:
        staged = Path(td) / asset_name
        shutil.copy2(local_apk, staged)
        # Ensure release exists
        chk = run_cmd(["gh", "release", "view", release_tag], check=False)
        if chk.returncode != 0:
            run_cmd(["gh", "release", "create", release_tag, "--title", release_tag, "--notes", "Cloud app packages"])
        run_cmd(["gh", "release", "upload", release_tag, str(staged), "--clobber"])
    return download_url


def extract_asset_names_from_apps_doc(apps_doc: Dict[str, Any]) -> set:
    names: set = set()
    for app in apps_doc.get("apps") or []:
        urls = [app.get("url")] + list(app.get("fallback_urls") or [])
        for raw_u in urls:
            u = str(raw_u or "").strip()
            if not u:
                continue
            path = urllib.parse.urlparse(u).path
            base = os.path.basename(path)
            if base:
                names.add(base)
    return names


def collect_open_review_pr_assets() -> set:
    """Protect candidate APKs referenced by any currently open review PR."""
    names: set = set()
    pr_chk = run_cmd(
        ["gh", "pr", "list", "--head", REVIEW_BRANCH, "--state", "open", "--json", "number"],
        check=False,
    )
    has_open_pr = False
    if pr_chk.returncode == 0:
        try:
            prs = json.loads(pr_chk.stdout or "[]")
            has_open_pr = bool(prs)
        except Exception:
            has_open_pr = True  # Fail-safe: protect review branch assets if parse fails
    else:
        has_open_pr = True  # Fail-safe: protect review branch assets if gh query fails

    if not has_open_pr:
        return names

    show = run_cmd(["git", "show", f"origin/{REVIEW_BRANCH}:apps.json"], check=False)
    if show.returncode == 0 and show.stdout.strip():
        try:
            doc = json.loads(show.stdout)
            names.update(extract_asset_names_from_apps_doc(doc))
        except Exception as exc:
            log(f"WARNING: Failed to parse origin/{REVIEW_BRANCH}:apps.json: {exc}")
    return names


def _parse_iso_utc(raw: str) -> Optional[datetime.datetime]:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except Exception:
        return None


def prune_stale_release_assets(
    release_tag: str,
    live_apps_doc: Dict[str, Any],
    extra_keep_names: Optional[set] = None,
    min_age_hours: float = 2.0,
    dry_run: bool = False,
) -> Tuple[List[str], List[str]]:
    """
    Safely delete stale .apk assets from GitHub Release that are no longer referenced
    by live apps.json, open review PRs, or just-superseded apps in the current run.
    Returns (deleted_items, grace_kept_items). Best-effort; never raises.
    """
    deleted: List[str] = []
    grace_kept: List[str] = []
    try:
        live_names = extract_asset_names_from_apps_doc(live_apps_doc)
        if not live_names:
            log("WARNING: live apps.json references 0 assets; refusing to prune Release assets.")
            return deleted, grace_kept

        keep_names = set(live_names)
        if extra_keep_names:
            keep_names.update(extra_keep_names)
        keep_names.update(collect_open_review_pr_assets())

        view = run_cmd(["gh", "release", "view", release_tag, "--json", "assets"], check=False)
        if view.returncode != 0 or not view.stdout.strip():
            log(f"WARNING: Unable to list Release {release_tag} assets; skipping prune.")
            return deleted, grace_kept

        assets = (json.loads(view.stdout) or {}).get("assets") or []
        now_utc = datetime.datetime.now(datetime.timezone.utc)

        for asset in assets:
            name = str(asset.get("name") or "").strip()
            if not name or not name.lower().endswith(".apk"):
                continue
            if name in keep_names:
                continue

            size_bytes = int(asset.get("size") or 0)
            size_mb = size_bytes / (1024 * 1024)
            ts = _parse_iso_utc(asset.get("updatedAt") or asset.get("createdAt") or "")
            if ts is None:
                grace_kept.append(f"`{name}`（时间未知，保守跳过）")
                continue

            age_hours = (now_utc - ts).total_seconds() / 3600.0
            if age_hours < min_age_hours:
                grace_kept.append(f"`{name}`（上传仅 {age_hours:.1f} 小时 < {min_age_hours:.0f}h 保护期）")
                continue

            if dry_run:
                log(f"[DRY-RUN] Would delete stale Release asset: {name} ({size_mb:.1f} MB, age={age_hours:.1f}h)")
                deleted.append(f"`{name}` ({size_mb:.1f} MB, 预演未删)")
                continue

            rm = run_cmd(["gh", "release", "delete-asset", release_tag, name, "--yes"], check=False)
            if rm.returncode == 0:
                log(f"Deleted stale Release asset: {name} ({size_mb:.1f} MB, age={age_hours:.1f}h)")
                deleted.append(f"`{name}` ({size_mb:.1f} MB)")
            else:
                log(f"WARNING: Failed to delete stale Release asset {name}: {(rm.stderr or '').strip()}")
    except Exception as exc:
        log(f"WARNING: Release asset prune encountered error (non-fatal): {exc}")
    return deleted, grace_kept


def git_config_bot() -> None:
    run_cmd(["git", "config", "user.name", "github-actions[bot]"])
    run_cmd(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"])


def git_commit_and_push_main(files: List[str], message: str) -> None:
    git_config_bot()
    run_cmd(["git", "add"] + files)
    diff = run_cmd(["git", "diff", "--cached", "--quiet"], check=False)
    if diff.returncode == 0:
        log("No staged git changes for main; skipping commit.")
        return
    run_cmd(["git", "commit", "-m", message])
    run_cmd(["git", "push", "origin", "HEAD:main"])


def open_or_update_review_pr(
    repo_root: Path,
    proposed_apps_json: Dict[str, Any],
    proposed_sources_json: Dict[str, Any],
    review_items: List[Dict[str, Any]],
) -> str:
    """Create/update review branch + PR (fallback to Issue if PR permission is disabled)."""
    git_config_bot()
    orig_head = run_cmd(["git", "rev-parse", "HEAD"]).stdout.strip()

    run_cmd(["git", "checkout", "-B", REVIEW_BRANCH, orig_head])
    save_json(repo_root / "apps.json", proposed_apps_json)
    save_json(repo_root / "upstream_sources.json", proposed_sources_json)
    run_cmd(["git", "add", "apps.json", "upstream_sources.json"])
    diff = run_cmd(["git", "diff", "--cached", "--quiet"], check=False)
    if diff.returncode != 0:
        names = ", ".join(f"{it['name']} {it['new_vn']}" for it in review_items)
        run_cmd(["git", "commit", "-m", f"review: pending app updates ({names})"])
    run_cmd(["git", "push", "--force", "origin", f"{REVIEW_BRANCH}:{REVIEW_BRANCH}"])
    run_cmd(["git", "checkout", "-f", orig_head])

    lines = [
        "## ⚠️ 检测到需要你手机确认的软件更新（选项 A 防翻车保护已触发）",
        "",
        "以下更新触发了安全刹车（如**更换签名证书 / 版本号回退 / 包名变更**），系统已自动下载并完成体检、上传备用安装包，**尚未影响现网客户电视**。",
        "",
        "| 软件 | 旧版本 | 新版本 | minSdk | 触发刹车原因 | 先卸后装 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for it in review_items:
        lines.append(
            f"| {it['name']} (`{it['key']}`) | `{it['old_vn']}` (vc={it['old_vc']}) | "
            f"`{it['new_vn']}` (vc={it['new_vc']}) | `{it['min_sdk']}` | {it['reason']} | "
            f"`{'是' if it['uninstall_before_install'] else '否'}` |"
        )
    lines.extend(
        [
            "",
            "### 📱 手机操作方法",
            "1. 如果你确认这次变更没问题，直接点击下方绿色 **【Merge pull request】** → **【Confirm merge】**。",
            "2. 合并后 **60 秒内**，`http://yunan6688.de5.net/apps.json` 自动生效，客户电视将按预设方式（自动先卸后装/原位顶替）完成升级。",
            "3. 如果觉得可疑，直接点击 **【Close pull request】** 即可放弃本次更新。",
        ]
    )
    pr_body = "\n".join(lines)
    pr_title = "⚠️ 待确认更新: " + " / ".join(f"{it['name']} {it['new_vn']}" for it in review_items)

    existing = run_cmd(
        ["gh", "pr", "list", "--head", REVIEW_BRANCH, "--state", "open", "--json", "number,url"],
        check=False,
    )
    existing_prs = []
    if existing.returncode == 0 and existing.stdout.strip():
        try:
            existing_prs = json.loads(existing.stdout)
        except Exception:
            existing_prs = []

    if existing_prs:
        pr_num = str(existing_prs[0]["number"])
        pr_url = existing_prs[0]["url"]
        run_cmd(["gh", "pr", "edit", pr_num, "--title", pr_title, "--body", pr_body], check=False)
        return pr_url

    create = run_cmd(
        ["gh", "pr", "create", "--base", "main", "--head", REVIEW_BRANCH, "--title", pr_title, "--body", pr_body],
        check=False,
    )
    if create.returncode == 0:
        return create.stdout.strip()

    # Fallback: create an Issue if "Allow GitHub Actions to create and approve pull requests" is disabled
    log(f"PR creation failed ({create.stderr.strip()}); falling back to GitHub Issue.")
    issue_body = (
        pr_body
        + "\n\n---\n> 💡 提示：仓库尚未勾选 `Settings -> Actions -> General -> Allow GitHub Actions to create and approve pull requests`，"
        + f"因此自动退回为 Issue 通知。你也可以直接打开 `https://github.com/{os.environ.get('GITHUB_REPOSITORY', '')}/compare/main...{REVIEW_BRANCH}` 一键合并。"
    )
    iss = run_cmd(["gh", "issue", "create", "--title", pr_title, "--body", issue_body], check=False)
    return iss.stdout.strip() if iss.returncode == 0 else f"(branch: {REVIEW_BRANCH})"


def mode_auto(repo_root: Path, dry_run: bool) -> int:
    apps_path = repo_root / "apps.json"
    sources_path = repo_root / "upstream_sources.json"
    apps_doc = load_json(apps_path)
    sources_doc = load_json(sources_path)

    release_tag = str(sources_doc.get("release_tag") or "v1")
    base_url = str(sources_doc.get("base_url") or "http://yunan6688.de5.net").rstrip("/")
    max_min_sdk = int(sources_doc.get("max_min_sdk") or 21)
    yecao_api_base = os.environ.get("YECAO_API_BASE", "").strip() or str(
        sources_doc.get("yecao_api_base") or "https://yecao.app"
    )
    yecao_secret = str(sources_doc.get("yecao_secret") or "udp-demo-secret")

    live_apps_by_key: Dict[str, Dict[str, Any]] = {a["key"]: a for a in apps_doc.get("apps", [])}
    live_urls = {str(a.get("url") or "") for a in apps_doc.get("apps", [])}
    pre_run_asset_names = extract_asset_names_from_apps_doc(apps_doc)

    yecao_cache: Dict[str, List[Dict[str, Any]]] = {}
    auto_published: List[Dict[str, Any]] = []
    review_items: List[Dict[str, Any]] = []
    rejected_items: List[Dict[str, Any]] = []
    pcdn_blocked_items: List[Dict[str, Any]] = []
    errors: List[str] = []
    uptodate: List[str] = []
    security_cfg = sources_doc.get("security") or {}

    # Prepare cloned structures for optional review PR
    proposed_apps_for_pr: Dict[str, Dict[str, Any]] = {}
    proposed_sources_for_pr: Dict[str, Dict[str, Any]] = {}

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)

        for src in sources_doc.get("apps", []):
            key = src["key"]
            cur = live_apps_by_key.get(key)
            if not cur:
                errors.append(f"`{key}` 在 apps.json 中不存在，已跳过")
                continue

            source_type = src.get("source_type", "manual")
            if source_type == "manual":
                uptodate.append(f"{cur['name']}（手动维护模式）")
                continue

            cur_pkg = str(cur.get("package") or "")
            cur_vc = int(cur.get("versionCode") or 0)
            cur_vn = str(cur.get("versionName") or "")
            cur_size = int(cur.get("size") or 0)
            cur_sha256 = str(cur.get("sha256") or "").upper()
            expected_cert = str(src.get("expected_cert_sha256") or "").lower()

            try:
                dl_url = ""
                upstream_md5 = ""
                upstream_sha256 = ""
                upstream_vc: Optional[int] = None
                upstream_vn = ""
                upstream_size: Optional[int] = None
                dl_headers: Dict[str, str] = {}

                if source_type == "yecao_code":
                    code = str(src.get("yecao_code") or "11AA")
                    if code not in yecao_cache:
                        yecao_cache[code] = fetch_yecao_code(yecao_api_base, yecao_secret, code)
                    matched, _ = find_yecao_app(
                        yecao_cache[code],
                        match_package=str(src.get("match_package") or cur_pkg),
                        match_name=str(src.get("match_name") or cur.get("name") or ""),
                        allow_substring=False,
                    )
                    if not matched:
                        errors.append(f"{cur['name']} (`{key}`): 在口令 `{code}` 中未找到匹配项")
                        continue
                    if int(matched.get("status") or 0) != 1:
                        rejected_items.append(
                            f"{cur['name']} (`{key}`): 口令 `{code}` 中当前状态非正常 (status={matched.get('status')})，已跳过"
                        )
                        continue
                    upstream_vc = int(matched.get("version_code") or 0)
                    upstream_vn = str(matched.get("version_name") or "")
                    upstream_size = int(matched.get("size") or 0)
                    upstream_md5 = str(matched.get("md5") or "").lower()
                    dl_url = resolve_yecao_download_url(yecao_api_base, matched.get("download_url") or "")
                    dl_headers = {"Referer": "https://yecao.app/"}

                    if upstream_vc == cur_vc and upstream_vn == cur_vn and upstream_size == cur_size:
                        uptodate.append(f"{cur['name']} (`{cur_vn}` / vc={cur_vc})")
                        continue

                elif source_type == "hongguo_json":
                    j = http_get_json(str(src["json_url"]), timeout=30)
                    upstream_vc = int(j.get("version_code") or 0)
                    upstream_vn = str(j.get("version_name") or "")
                    upstream_size = int(j.get("size") or 0)
                    upstream_sha256 = str(j.get("sha256") or "").upper()
                    dl_url = str(j.get("download_url") or "")

                    if upstream_sha256 and upstream_sha256 == cur_sha256 and upstream_vc == cur_vc:
                        uptodate.append(f"{cur['name']} (`{cur_vn}` / vc={cur_vc})")
                        continue

                else:
                    errors.append(f"{cur['name']} (`{key}`): 不支持的 source_type={source_type}")
                    continue

                if not dl_url:
                    errors.append(f"{cur['name']} (`{key}`): 上游下载地址为空")
                    continue

                log(
                    f"Candidate detected for {key}: cur=({cur_vn}, vc={cur_vc}, size={cur_size}) "
                    f"-> upstream=({upstream_vn}, vc={upstream_vc}, size={upstream_size})"
                )
                apk_file = tmp / f"{key}_candidate.apk"
                dl_size, dl_sha256, dl_md5 = download_file(dl_url, apk_file, headers=dl_headers)

                if upstream_md5 and dl_md5 != upstream_md5:
                    rejected_items.append(
                        f"{cur['name']} (`{key}`): 下载文件 MD5 不一致 (期望 {upstream_md5[:8]}, 实际 {dl_md5[:8]})，已拦截"
                    )
                    continue
                if upstream_sha256 and dl_sha256 != upstream_sha256:
                    rejected_items.append(
                        f"{cur['name']} (`{key}`): 下载文件 SHA-256 不一致，已拦截"
                    )
                    continue
                if dl_sha256 == cur_sha256:
                    uptodate.append(f"{cur['name']} (`{cur_vn}` / vc={cur_vc}, SHA-256 一致)")
                    continue

                meta = inspect_apk(apk_file)
                new_pkg = meta["package"]
                new_vc = int(meta["versionCode"])
                new_vn = str(meta["versionName"] or upstream_vn)
                new_min_sdk = int(meta["minSdk"])
                new_cert = str(meta.get("cert_sha256") or "").lower()

                log(
                    f"Inspected {key}: pkg={new_pkg} vc={new_vc} vn={new_vn} "
                    f"minSdk={new_min_sdk} size={dl_size} cert={new_cert[:12]}"
                )

                # Hard gate 0: 4-Layer PCDN / Background Miner Security Audit (Zero-Tolerance)
                pcdn_hits = audit_apk_pcdn_security(apk_file, meta, security_cfg=security_cfg)
                if pcdn_hits:
                    detail = "；".join(pcdn_hits[:6])
                    log(f"SECURITY HARD-BLOCK [{key}]: {detail}")
                    pcdn_blocked_items.append(
                        {
                            "key": key,
                            "name": cur["name"],
                            "pkg": new_pkg,
                            "vn": new_vn,
                            "vc": new_vc,
                            "hits": pcdn_hits,
                        }
                    )
                    rejected_items.append(
                        f"🚨 **[PCDN/挖矿硬拦截]** {cur['name']} (`{key}`, `{new_pkg}` `{new_vn}`/vc={new_vc}): {detail}"
                    )
                    continue

                # Hard gate 1: Android 5 compatibility
                if new_min_sdk > max_min_sdk:
                    rejected_items.append(
                        f"{cur['name']} (`{key}`): 新版 `{new_vn}` minSdk={new_min_sdk} > {max_min_sdk}（老电视 Android 5 装不上），已硬拦截"
                    )
                    continue

                # Evaluate Option A risk gates
                risk_reasons: List[str] = []
                pkg_changed = new_pkg != cur_pkg
                cert_changed = bool(expected_cert and new_cert and new_cert != expected_cert)
                cert_unknown = bool(expected_cert and not new_cert)
                vc_regressed = new_vc < cur_vc
                vc_same = new_vc == cur_vc

                if pkg_changed:
                    risk_reasons.append(f"包名变更 `{cur_pkg}` → `{new_pkg}`")
                if cert_changed:
                    risk_reasons.append("签名证书变更（需先卸后装）")
                elif cert_unknown:
                    risk_reasons.append("无法提取签名证书")
                if vc_regressed:
                    risk_reasons.append(f"版本号回退 `{cur_vc}` → `{new_vc}`（需先卸后装）")
                elif vc_same:
                    risk_reasons.append(f"同版本号重新打包 (`vc={new_vc}`)")
                if not src.get("auto_publish", True):
                    risk_reasons.append("该软件设为人工审核模式")

                need_uninstall = cert_changed or vc_regressed
                asset_name = choose_asset_name(key, new_vc, dl_sha256, live_urls)
                asset_url = upload_release_asset(release_tag, apk_file, asset_name, dry_run=dry_run)

                new_replace_pkgs = list(cur.get("replace_packages") or [])
                if pkg_changed and cur_pkg and cur_pkg not in new_replace_pkgs:
                    new_replace_pkgs.append(cur_pkg)
                new_replace_pkgs = [p for p in new_replace_pkgs if p != new_pkg]

                new_entry = {
                    "key": key,
                    "name": cur["name"],
                    "package": new_pkg,
                    "versionCode": new_vc,
                    "versionName": new_vn,
                    "minSdk": new_min_sdk,
                    "size": dl_size,
                    "sha256": dl_sha256,
                    "certSha256": new_cert,
                    "url": asset_url,
                    "fallback_urls": [f"{base_url}/dl/{asset_name}"],
                    "replace_packages": new_replace_pkgs,
                    "uninstall_before_install": need_uninstall,
                }

                if not risk_reasons:
                    # Option A: SAFE AUTO-PUBLISH
                    live_apps_by_key[key] = new_entry
                    live_urls.add(asset_url)
                    if new_cert and not expected_cert:
                        src["expected_cert_sha256"] = new_cert
                    auto_published.append(
                        {
                            "key": key,
                            "name": cur["name"],
                            "old_vn": cur_vn,
                            "old_vc": cur_vc,
                            "new_vn": new_vn,
                            "new_vc": new_vc,
                            "min_sdk": new_min_sdk,
                            "asset_name": asset_name,
                        }
                    )
                else:
                    # Option A: BRAKE -> OPEN REVIEW PR
                    proposed_apps_for_pr[key] = new_entry
                    new_src = dict(src)
                    new_src["package"] = new_pkg
                    if pkg_changed and source_type == "yecao_code":
                        new_src["match_package"] = new_pkg
                    if new_cert:
                        new_src["expected_cert_sha256"] = new_cert
                    proposed_sources_for_pr[key] = new_src
                    review_items.append(
                        {
                            "key": key,
                            "name": cur["name"],
                            "old_vn": cur_vn,
                            "old_vc": cur_vc,
                            "new_vn": new_vn,
                            "new_vc": new_vc,
                            "min_sdk": new_min_sdk,
                            "reason": "；".join(risk_reasons),
                            "uninstall_before_install": need_uninstall,
                        }
                    )

            except Exception as exc:
                msg = f"{cur['name']} (`{key}`): 巡检异常 - {exc}"
                log(f"ERROR: {msg}")
                errors.append(msg)

    # 1) Commit safe auto-published updates directly to main
    if auto_published and not dry_run:
        apps_doc["generated_at"] = now_beijing_iso()
        apps_doc["apps"] = [live_apps_by_key[a["key"]] for a in apps_doc["apps"]]
        save_json(apps_path, apps_doc)
        save_json(sources_path, sources_doc)
        summary_short = ", ".join(f"{it['name']} {it['new_vn']}" for it in auto_published)
        git_commit_and_push_main(["apps.json", "upstream_sources.json"], f"auto: update {summary_short}")

    # 2) Open/update review PR for risky updates (branched off latest main)
    pr_url = ""
    if review_items and not dry_run:
        pr_apps_doc = load_json(apps_path)
        pr_sources_doc = load_json(sources_path)
        pr_apps_doc["generated_at"] = now_beijing_iso()
        pr_apps_doc["apps"] = [
            proposed_apps_for_pr.get(a["key"], a) for a in pr_apps_doc.get("apps", [])
        ]
        pr_sources_doc["apps"] = [
            proposed_sources_for_pr.get(s["key"], s) for s in pr_sources_doc.get("apps", [])
        ]
        pr_url = open_or_update_review_pr(repo_root, pr_apps_doc, pr_sources_doc, review_items)

    # 2b) Auto-prune stale Release assets (keep live apps, open review PRs & just-superseded grace apps)
    pruned_assets: List[str] = []
    prune_grace_kept: List[str] = []
    if sources_doc.get("auto_prune_old_assets", True):
        current_live_doc = load_json(apps_path)
        extra_keep = set(pre_run_asset_names)
        for cand_entry in proposed_apps_for_pr.values():
            extra_keep.update(extract_asset_names_from_apps_doc({"apps": [cand_entry]}))
        prune_min_age = float(sources_doc.get("prune_min_age_hours", 2.0))
        pruned_assets, prune_grace_kept = prune_stale_release_assets(
            release_tag=release_tag,
            live_apps_doc=current_live_doc,
            extra_keep_names=extra_keep,
            min_age_hours=prune_min_age,
            dry_run=dry_run,
        )

    # 3) Build human-readable report
    md_lines = [f"## 📺 云端软件自动巡检报告（{now_beijing_iso()}）{' [预演模式]' if dry_run else ''}", ""]
    if auto_published:
        md_lines.append("### ✅ 已全自动发布上线（60 秒内全网电视生效）")
        for it in auto_published:
            md_lines.append(
                f"- **{it['name']}**：`{it['old_vn']}` (vc={it['old_vc']}) → **`{it['new_vn']}` (vc={it['new_vc']})**，`minSdk={it['min_sdk']}`"
            )
        md_lines.append("")

    if review_items:
        md_lines.append("### ⚠️ 已触发安全刹车，等待你手机确认")
        for it in review_items:
            md_lines.append(
                f"- **{it['name']}**：`{it['old_vn']}` → **`{it['new_vn']}`**｜原因：{it['reason']}"
            )
        if pr_url:
            md_lines.append(f"- 👉 **手机点此一键确认发布**：{pr_url}")
        md_lines.append("")

    if rejected_items:
        md_lines.append("### 🛑 已硬拦截（未发布，保护客户电视与家宽安全）")
        for r in rejected_items:
            md_lines.append(f"- {r}")
        md_lines.append("")

    if errors:
        md_lines.append("### ❌ 巡检报错")
        for e in errors:
            md_lines.append(f"- {e}")
        md_lines.append("")

    if uptodate:
        md_lines.append("### ℹ️ 已是最新（无需操作）")
        for u in uptodate:
            md_lines.append(f"- {u}")
        md_lines.append("")

    if pruned_assets:
        md_lines.append("### 🧹 已自动清理过期旧附件")
        for p in pruned_assets:
            md_lines.append(f"- {p}")
        md_lines.append("")

    if prune_grace_kept:
        md_lines.append("### ⏳ 暂留保护期内的旧附件（下轮自动清理）")
        for g in prune_grace_kept:
            md_lines.append(f"- {g}")
        md_lines.append("")

    report_md = "\n".join(md_lines)
    append_step_summary(report_md)
    print(report_md, flush=True)

    # Only push WeChat notification when something actually happened (no daily spam!)
    if (auto_published or review_items or rejected_items or errors) and not dry_run:
        if pcdn_blocked_items:
            names = "、".join(it["name"] for it in pcdn_blocked_items)
            title = f"🚨 硬拦截到 PCDN/挖矿毒包：{names}"
        elif errors or rejected_items:
            title = "⚠️ 电视云端更新巡检有异常/拦截"
        elif review_items:
            title = "⚠️ 发现需确认的电视软件更新"
        else:
            names = "、".join(it["name"] for it in auto_published)
            title = f"✅ 电视软件已自动更新：{names}"
        send_pushplus(title, report_md)

    if errors:
        return 1
    return 0


def mode_replace(
    repo_root: Path,
    slot_key: str,
    source_mode: str,
    query_or_url: str,
    yecao_code: str,
    display_name: str,
    uninstall_mode: str,
    allow_higher_min_sdk: bool,
    dry_run: bool,
) -> int:
    apps_path = repo_root / "apps.json"
    sources_path = repo_root / "upstream_sources.json"
    apps_doc = load_json(apps_path)
    sources_doc = load_json(sources_path)

    release_tag = str(sources_doc.get("release_tag") or "v1")
    base_url = str(sources_doc.get("base_url") or "http://yunan6688.de5.net").rstrip("/")
    max_min_sdk = int(sources_doc.get("max_min_sdk") or 21)
    yecao_api_base = os.environ.get("YECAO_API_BASE", "").strip() or str(
        sources_doc.get("yecao_api_base") or "https://yecao.app"
    )
    yecao_secret = str(sources_doc.get("yecao_secret") or "udp-demo-secret")

    apps_list = apps_doc.get("apps", [])
    sources_list = sources_doc.get("apps", [])
    pre_run_asset_names = extract_asset_names_from_apps_doc(apps_doc)
    cur = next((a for a in apps_list if a["key"] == slot_key), None)
    cur_src = next((s for s in sources_list if s["key"] == slot_key), None)
    if not cur or not cur_src:
        raise RuntimeError(f"Unknown slot_key={slot_key}")

    query = query_or_url.strip()
    if not query:
        raise RuntimeError("query_or_url 不能为空，请填写软件名/包名或 APK 下载链接")

    dl_url = ""
    dl_headers: Dict[str, str] = {}
    upstream_md5 = ""
    yecao_picked_name = ""

    if source_mode == "yecao_search":
        code = (yecao_code or "11AA").strip().upper()
        yecao_apps = fetch_yecao_code(yecao_api_base, yecao_secret, code)
        matched, ambiguous = find_yecao_app(
            yecao_apps,
            match_package=query if "." in query else "",
            match_name=query,
            allow_substring=True,
        )
        if ambiguous:
            cand_lines = [
                f"- {a.get('name')} | 包名: `{a.get('package_name')}` | 版本: `{a.get('version_name')}` | Android {a.get('min_android')}+"
                for a in ambiguous
            ]
            msg = "找到多个相似软件，请重新运行并填入更精确的名称或包名：\n" + "\n".join(cand_lines)
            append_step_summary("## ⚠️ 找到多个候选软件\n\n" + msg)
            raise RuntimeError(msg)
        if not matched:
            raise RuntimeError(f"在口令 `{code}` 中未找到匹配 `{query}` 的软件")
        dl_url = resolve_yecao_download_url(yecao_api_base, matched.get("download_url") or "")
        dl_headers = {"Referer": "https://yecao.app/"}
        upstream_md5 = str(matched.get("md5") or "").lower()
        yecao_picked_name = str(matched.get("name") or "").strip()
    elif source_mode == "direct_url":
        if not re.match(r"^https?://", query, re.IGNORECASE):
            raise RuntimeError(f"direct_url 模式下必须填写 http:// 或 https:// 开头的直链：{query}")
        dl_url = query
    else:
        raise RuntimeError(f"Unsupported source_mode={source_mode}")

    with tempfile.TemporaryDirectory() as tmpdir:
        apk_file = Path(tmpdir) / f"{slot_key}_manual.apk"
        dl_size, dl_sha256, dl_md5 = download_file(dl_url, apk_file, headers=dl_headers)
        if upstream_md5 and dl_md5 != upstream_md5:
            raise RuntimeError(f"下载文件 MD5 校验失败 (期望 {upstream_md5}, 实际 {dl_md5})")

        meta = inspect_apk(apk_file)
        new_pkg = meta["package"]
        new_vc = int(meta["versionCode"])
        new_vn = str(meta["versionName"] or "1.0")
        new_min_sdk = int(meta["minSdk"])
        new_cert = str(meta.get("cert_sha256") or "").lower()

        # Hard gate 0: 4-Layer PCDN / Background Miner Security Audit (Zero-Tolerance, non-bypassable)
        security_cfg = sources_doc.get("security") or {}
        pcdn_hits = audit_apk_pcdn_security(apk_file, meta, security_cfg=security_cfg)
        if pcdn_hits:
            hit_lines = "\n".join(f"- {h}" for h in pcdn_hits)
            block_md = "\n".join(
                [
                    "## 🚨 4 层 PCDN/挖矿硬拦截触发（严禁发布）",
                    "",
                    f"- **槽位**：`{slot_key}`",
                    f"- **待发布包**：`{new_pkg}` (`{new_vn}` / vc={new_vc}, minSdk={new_min_sdk})",
                    f"- **签名证书**：`{new_cert or '未知'}`",
                    "",
                    "### 命中证据",
                    hit_lines,
                    "",
                    "> 已彻底中止上传与修改 `apps.json`，请更换 0-PCDN 干净替代包后重试。",
                ]
            )
            append_step_summary(block_md)
            print(block_md, flush=True)
            if not dry_run:
                send_pushplus(f"🚨 手机换包触发 PCDN 硬拦截：{new_pkg}", block_md)
            raise RuntimeError(
                f"4 层 PCDN/挖矿硬拦截生效，已拒绝发布 `{new_pkg}` ({new_vn}/vc={new_vc})：\n{hit_lines}"
            )

        if new_min_sdk > max_min_sdk and not allow_higher_min_sdk:
            raise RuntimeError(
                f"拦截：该 APK minSdk={new_min_sdk} > {max_min_sdk}（老小米/微鲸 Android 5 装不上）。"
                "若确实要强行发布，请勾选 allow_higher_min_sdk 后重试。"
            )

        old_pkg = str(cur.get("package") or "")
        old_vc = int(cur.get("versionCode") or 0)
        old_vn = str(cur.get("versionName") or "")
        old_name = str(cur.get("name") or "")
        old_cert = str(cur_src.get("expected_cert_sha256") or "").lower()
        pkg_changed = new_pkg != old_pkg

        final_name = (
            display_name.strip()
            or (yecao_picked_name if pkg_changed and yecao_picked_name else "")
            or (meta.get("label") if pkg_changed and meta.get("label") else "")
            or old_name
        )

        # Compute replace_packages for cross-package in-place slot swap
        replace_pkgs = list(cur.get("replace_packages") or [])
        if pkg_changed and old_pkg and old_pkg not in replace_pkgs:
            replace_pkgs.append(old_pkg)
        replace_pkgs = [p for p in replace_pkgs if p != new_pkg]

        if uninstall_mode == "true":
            need_uninstall = True
        elif uninstall_mode == "false":
            need_uninstall = False
        else:
            if pkg_changed:
                need_uninstall = False
            else:
                cert_changed = bool(old_cert and new_cert and new_cert != old_cert)
                need_uninstall = cert_changed or (new_vc < old_vc)

        live_urls = {str(a.get("url") or "") for a in apps_list}
        asset_prefix = slot_key if not pkg_changed else re.sub(r"[^a-z0-9]+", "", new_pkg.split(".")[-1].lower()) or slot_key
        asset_name = choose_asset_name(f"{slot_key}_{asset_prefix}" if pkg_changed else slot_key, new_vc, dl_sha256, live_urls)
        asset_url = upload_release_asset(release_tag, apk_file, asset_name, dry_run=dry_run)

        new_entry = {
            "key": slot_key,
            "name": final_name,
            "package": new_pkg,
            "versionCode": new_vc,
            "versionName": new_vn,
            "minSdk": new_min_sdk,
            "size": dl_size,
            "sha256": dl_sha256,
            "certSha256": new_cert,
            "url": asset_url,
            "fallback_urls": [f"{base_url}/dl/{asset_name}"],
            "replace_packages": replace_pkgs,
            "uninstall_before_install": need_uninstall,
        }

        # Update upstream tracking config so daily auto-sync follows the new app seamlessly
        new_src = dict(cur_src)
        new_src["name"] = final_name
        new_src["package"] = new_pkg
        if new_cert:
            new_src["expected_cert_sha256"] = new_cert
        if source_mode == "yecao_search":
            new_src["source_type"] = "yecao_code"
            new_src["yecao_code"] = (yecao_code or "11AA").strip().upper()
            new_src["match_package"] = new_pkg
            new_src["match_name"] = yecao_picked_name or final_name
            new_src.pop("json_url", None)
        elif pkg_changed:
            new_src["source_type"] = "manual"
            new_src.pop("match_package", None)
            new_src.pop("match_name", None)
            new_src.pop("yecao_code", None)
            new_src.pop("json_url", None)

        if not dry_run:
            apps_doc["generated_at"] = now_beijing_iso()
            apps_doc["apps"] = [new_entry if a["key"] == slot_key else a for a in apps_list]
            sources_doc["apps"] = [new_src if s["key"] == slot_key else s for s in sources_list]
            save_json(apps_path, apps_doc)
            save_json(sources_path, sources_doc)
            action_word = "replace" if pkg_changed else "update"
            git_commit_and_push_main(
                ["apps.json", "upstream_sources.json"],
                f"manual: {action_word} {slot_key} -> {final_name} {new_vn} (vc={new_vc})",
            )

        pruned_assets: List[str] = []
        if sources_doc.get("auto_prune_old_assets", True):
            current_live_doc = load_json(apps_path)
            prune_min_age = float(sources_doc.get("prune_min_age_hours", 2.0))
            pruned_assets, _ = prune_stale_release_assets(
                release_tag=release_tag,
                live_apps_doc=current_live_doc,
                extra_keep_names=set(pre_run_asset_names),
                min_age_hours=prune_min_age,
                dry_run=dry_run,
            )

        md_parts = [
            f"## 📱 手机一键发版完成{' [预演模式]' if dry_run else ''}",
            "",
            f"- **槽位**：`{slot_key}`",
            f"- **变更**：`{old_name}` (`{old_pkg}` {old_vn}/vc={old_vc}) → **`{final_name}` (`{new_pkg}` {new_vn}/vc={new_vc})**",
            f"- **兼容底线**：`minSdk={new_min_sdk}`",
            f"- **跨包顶替名单 (`replace_packages`)**：`{', '.join(replace_pkgs) or '无'}`",
            f"- **先卸后装 (`uninstall_before_install`)**：`{'是' if need_uninstall else '否'}`",
            f"- **下载地址**：`{asset_url}`",
            "- **生效时间**：约 60 秒后 `http://yunan6688.de5.net/apps.json` 全网同步生效。",
        ]
        if pruned_assets:
            md_parts.append(f"- **已顺带清理过期旧附件**：{', '.join(pruned_assets)}")
        md = "\n".join(md_parts)
        append_step_summary(md)
        print(md, flush=True)
        if not dry_run:
            send_pushplus(f"📱 手机发版完成：{final_name} {new_vn}", md)

    return 0


def mode_audit(repo_root: Path, apk_paths: List[str]) -> int:
    sources_path = repo_root / "upstream_sources.json"
    security_cfg: Dict[str, Any] = {}
    if sources_path.exists():
        try:
            security_cfg = load_json(sources_path).get("security") or {}
        except Exception:
            security_cfg = {}

    any_blocked = False
    for raw_p in apk_paths:
        p = Path(raw_p)
        meta = inspect_apk(p)
        hits = audit_apk_pcdn_security(p, meta, security_cfg=security_cfg)
        if hits:
            any_blocked = True
            print(
                f"[BLOCKED] {p.name} | pkg={meta['package']} | vn={meta['versionName']} (vc={meta['versionCode']}) "
                f"| minSdk={meta['minSdk']} | cert={meta.get('cert_sha256', '')[:16]}"
            )
            for h in hits:
                print(f"    - {h}")
        else:
            print(
                f"[CLEAN]   {p.name} | pkg={meta['package']} | vn={meta['versionName']} (vc={meta['versionCode']}) "
                f"| minSdk={meta['minSdk']} | cert={meta.get('cert_sha256', '')[:16]}"
            )
    return 2 if any_blocked else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SoraTV Cloud App Auto-Sync")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_auto = sub.add_parser("auto")
    p_auto.add_argument("--dry-run", action="store_true")

    p_rep = sub.add_parser("replace")
    p_rep.add_argument("--slot-key", required=True)
    p_rep.add_argument("--source-mode", required=True, choices=["yecao_search", "direct_url"])
    p_rep.add_argument("--query-or-url", required=True)
    p_rep.add_argument("--yecao-code", default="11AA")
    p_rep.add_argument("--display-name", default="")
    p_rep.add_argument("--uninstall-mode", default="auto", choices=["auto", "true", "false"])
    p_rep.add_argument("--allow-higher-min-sdk", action="store_true")
    p_rep.add_argument("--dry-run", action="store_true")

    p_audit = sub.add_parser("audit", help="Run 4-layer PCDN/miner security audit on local APK files")
    p_audit.add_argument("apks", nargs="+")

    args = parser.parse_args()
    repo_root = Path.cwd()

    if args.cmd == "auto":
        return mode_auto(repo_root, dry_run=args.dry_run)
    if args.cmd == "audit":
        return mode_audit(repo_root, args.apks)
    if args.cmd == "replace":
        return mode_replace(
            repo_root=repo_root,
            slot_key=args.slot_key,
            source_mode=args.source_mode,
            query_or_url=args.query_or_url,
            yecao_code=args.yecao_code,
            display_name=args.display_name,
            uninstall_mode=args.uninstall_mode,
            allow_higher_min_sdk=args.allow_higher_min_sdk,
            dry_run=args.dry_run,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
