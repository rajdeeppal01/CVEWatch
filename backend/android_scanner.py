"""
android_scanner.py — Android USB device scanner for CVEWatch.

Uses ADB (Android Debug Bridge) over USB to:
  1. Detect connected Android devices
  2. Fingerprint the device (Android version, security patch date, build info)
  3. List all installed packages + versions
  4. Match fingerprint + packages against the local CVE database with:
     - ASB SPL mapping to exclude already-patched CVEs
     - Exact Android version filtering (not just date cutoff)
     - Package version comparison against CVE affected ranges
  5. Return a structured vulnerability report with remediations

Prerequisites on the host machine:
  - ADB installed and in PATH  (Android Platform Tools)
  - USB debugging enabled on the Android device
  - Device trusted (RSA key accepted on first connect)
"""

import asyncio
import json as _json
import logging
import re
import subprocess
from datetime import datetime, timezone

import aiosqlite
from database import DB_PATH
from asb_mapping import get_patched_cve_ids, is_android_version_affected

logger = logging.getLogger("cvewatch.android")


# ── ADB helpers ───────────────────────────────────────────────────────────────

def _run_adb(*args, serial: str = None, timeout: int = 15) -> tuple[int, str, str]:
    """Run an adb command synchronously. Returns (returncode, stdout, stderr)."""
    cmd = ["adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except FileNotFoundError:
        return -1, "", "adb not found — install Android Platform Tools and add to PATH"
    except subprocess.TimeoutExpired:
        return -2, "", f"adb command timed out after {timeout}s"
    except Exception as e:
        return -3, "", str(e)


async def _adb(serial: str = None, *args, timeout: int = 15) -> tuple[int, str, str]:
    """Async wrapper around _run_adb."""
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, lambda: _run_adb(*args, serial=serial, timeout=timeout))


async def check_adb_available() -> dict:
    """Check whether ADB is installed and returns its version."""
    loop = asyncio.get_event_loop()
    code, out, err = await loop.run_in_executor(None, lambda: _run_adb("version"))
    if code != 0:
        return {"available": False, "error": err or "ADB not found"}
    version_line = out.splitlines()[0] if out else "unknown"
    return {"available": True, "version": version_line}


async def list_devices() -> list[dict]:
    """Returns all currently connected ADB devices."""
    loop = asyncio.get_event_loop()
    code, out, _ = await loop.run_in_executor(None, lambda: _run_adb("devices", "-l"))
    if code != 0:
        return []

    devices = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial = parts[0]
        state  = parts[1]
        model  = ""
        for part in parts[2:]:
            if part.startswith("model:"):
                model = part.split(":", 1)[1].replace("_", " ")
        devices.append({"serial": serial, "state": state, "model": model})

    return devices


async def get_device_info(serial: str) -> dict:
    """Reads all relevant device properties via adb shell getprop."""
    loop = asyncio.get_event_loop()

    props = {
        "android_version":  "ro.build.version.release",
        "sdk_version":      "ro.build.version.sdk",
        "security_patch":   "ro.build.version.security_patch",
        "build_id":         "ro.build.id",
        "build_type":       "ro.build.type",
        "manufacturer":     "ro.product.manufacturer",
        "model":            "ro.product.model",
        "device":           "ro.product.device",
        "brand":            "ro.product.brand",
        "cpu_abi":          "ro.product.cpu.abi",
        "fingerprint":      "ro.build.fingerprint",
        "kernel_version":   "ro.kernel.version",
    }

    info = {"serial": serial}
    for key, prop in props.items():
        code, out, _ = await loop.run_in_executor(
            None, lambda p=prop: _run_adb("shell", "getprop", p, serial=serial)
        )
        info[key] = out if code == 0 else ""

    # Security posture
    code, out, _ = await loop.run_in_executor(None, lambda: _run_adb("shell", "getenforce", serial=serial))
    info["selinux"] = out.strip() if code == 0 else "Unknown"

    code, out, _ = await loop.run_in_executor(None, lambda: _run_adb("shell", "which su", serial=serial))
    info["is_rooted"] = code == 0 and bool(out.strip())

    # Bootloader detection — try multiple OEM properties
    bootloader_locked = None
    for prop in ["ro.boot.flash.locked", "ro.boot.verifiedbootstate", "ro.secureboot.lockstate"]:
        code, out, _ = await loop.run_in_executor(
            None, lambda p=prop: _run_adb("shell", "getprop", p, serial=serial)
        )
        val = out.strip().lower()
        if code == 0 and val:
            if val in ("1", "locked", "green"):
                bootloader_locked = True
                break
            elif val in ("0", "unlocked", "orange", "yellow", "red"):
                bootloader_locked = False
                break
    info["bootloader_locked"] = bootloader_locked

    code, out, _ = await loop.run_in_executor(
        None, lambda: _run_adb("shell", "getprop", "ro.debuggable", serial=serial)
    )
    info["debuggable"] = out.strip() == "1" if code == 0 else False

    return info


async def get_installed_packages(serial: str) -> list[dict]:
    """
    Lists all installed packages with version names.
    Uses pm list packages + per-package pm dump for reliable version extraction.
    Falls back to dumpsys if per-package approach is too slow.
    """
    loop = asyncio.get_event_loop()

    # Step 1: get package list
    code, out, _ = await loop.run_in_executor(
        None, lambda: _run_adb("shell", "pm", "list", "packages", serial=serial, timeout=30)
    )
    if code != 0 or not out:
        return []

    pkg_names = []
    for line in out.splitlines():
        if line.startswith("package:"):
            pkg_names.append(line[8:].strip())

    # Step 2: get versions via dumpsys (120s timeout for large package lists)
    code2, out2, _ = await loop.run_in_executor(
        None, lambda: _run_adb(
            "shell",
            "dumpsys package packages | grep -E '^  Package |versionName'",
            serial=serial,
            timeout=120
        )
    )

    version_map: dict[str, str] = {}
    current_pkg = None

    if code2 == 0 and out2:
        for line in out2.splitlines():
            line = line.strip()
            # "Package [com.example.app]" or "Package [com.example.app] (abc123):"
            pkg_m = re.match(r"Package \[([^\]]+)\]", line)
            ver_m = re.match(r"versionName=(.+)", line)
            if pkg_m:
                current_pkg = pkg_m.group(1).strip()
            elif ver_m and current_pkg:
                version_map[current_pkg] = ver_m.group(1).strip()
                current_pkg = None

    # If dumpsys produced nothing, try aapt2 / pm dump per package for top 50
    if not version_map:
        logger.warning("dumpsys produced no version data — falling back to pm dump per package")
        for pkg in pkg_names[:50]:
            code3, out3, _ = await loop.run_in_executor(
                None, lambda p=pkg: _run_adb(
                    "shell", f"pm dump {p} | grep versionName",
                    serial=serial, timeout=10
                )
            )
            if code3 == 0 and out3:
                m = re.search(r"versionName=([^\s]+)", out3)
                if m:
                    version_map[pkg] = m.group(1)

    return [
        {"package_name": p, "version": version_map.get(p, "unknown")}
        for p in pkg_names
    ]


async def connect_wireless(host: str, port: int = 5555) -> dict:
    """Connect to an Android device over Wi-Fi / TCP via ADB."""
    loop = asyncio.get_event_loop()
    code, out, err = await loop.run_in_executor(None, lambda: _run_adb("connect", f"{host}:{port}"))
    text = (out + " " + err).strip()
    success = "connected to" in text.lower()
    return {"success": success, "message": text}


# ── CVE Matching ──────────────────────────────────────────────────────────────

GENERIC_TOKENS = {
    "com", "org", "net", "io", "app", "apps", "android", "google",
    "samsung", "huawei", "xiaomi", "oppo", "vivo", "oneplus", "sony",
    "system", "core", "service", "services", "client", "ui", "framework",
    "provider", "internal", "base", "main", "tools", "support", "media",
    "view", "player", "data", "file", "files", "browser", "engine",
    "common", "default", "manager", "plugin", "module", "device", "mobile",
    "lib", "util", "utils", "helper", "api", "sdk", "test", "debug",
    "build", "setup", "install", "update", "sync", "backup", "restore",
    "1", "2", "3", "4", "5", "pro", "lite", "free", "plus", "beta", "dev",
}


def _version_to_tuple(ver_str: str) -> tuple[int, ...]:
    """Convert '13.1.2' to (13, 1, 2). Returns () on failure."""
    try:
        return tuple(int(x) for x in re.findall(r'\d+', str(ver_str))[:4])
    except (ValueError, TypeError):
        return ()


def _is_package_vulnerable(installed_ver: str, affected_str: str) -> bool:
    """
    Compare installed package version against CVE affected version ranges.
    Returns False only when we can CONFIRM the installed version is newer
    than the highest affected version — otherwise True (assume vulnerable).
    """
    if not installed_ver or installed_ver in ("unknown", "", "null") or not affected_str:
        return True

    inst = _version_to_tuple(installed_ver)
    if not inst:
        return True

    # "up to X.Y.Z" or "<= X.Y" or "< X.Y" (strict less-than)
    upper_matches = re.findall(
        r'(?:up\s+to|<=)\s*([\d][.\d]*)', affected_str, re.IGNORECASE
    )
    strict_upper = re.findall(
        r'<\s*([\d][.\d]*)', affected_str, re.IGNORECASE
    )

    for bound_str in upper_matches:
        bound = _version_to_tuple(bound_str)
        if bound and inst > bound:
            return False  # installed is newer than max affected

    for bound_str in strict_upper:
        bound = _version_to_tuple(bound_str)
        if bound and inst >= bound:
            return False  # installed meets or exceeds the strict upper bound

    return True  # assume vulnerable when uncertain


async def match_android_cves(device_info: dict, packages: list[dict]) -> list[dict]:
    """
    Match CVEs to the device with accuracy improvements:

    1. ASB SPL filtering   — exclude CVEs already fixed by the device's patch level
    2. Android version check — only include CVEs affecting this exact Android version
    3. Package version comparison — skip CVEs where installed version is confirmed newer
    4. Manufacturer matching    — OEM-specific CVEs
    """
    android_version  = device_info.get("android_version", "")
    security_patch   = device_info.get("security_patch", "")
    manufacturer     = device_info.get("manufacturer", "").lower().strip()

    # ── SPL patched set ───────────────────────────────────────────
    already_patched = get_patched_cve_ids(security_patch)

    # Date cutoff: CVEs published before patch date are definitely fixed
    from datetime import timedelta
    from asb_mapping import _spl_to_date
    spl_date = _spl_to_date(security_patch)
    # Give a small buffer — SPL date covers bulletins up to and including that month
    if spl_date:
        patch_cutoff = spl_date.strftime("%Y-%m-%d")
    else:
        patch_cutoff = "1970-01-01"

    # ── Build package fragment index ──────────────────────────────
    # fragment → (package_name, installed_version)
    frag_to_pkg: dict[str, tuple[str, str]] = {}
    for p in packages:
        p_name = p.get("package_name", "").lower()
        p_ver  = p.get("version", "unknown")
        for token in p_name.split("."):
            if len(token) >= 5 and token not in GENERIC_TOKENS:
                frag_to_pkg[token] = (p["package_name"], p_ver)
        # Also index the last two segments joined (e.g. "chrome" from "com.android.chrome")
        parts = p_name.split(".")
        if len(parts) >= 2:
            tail = parts[-1]
            if len(tail) >= 4 and tail not in GENERIC_TOKENS:
                frag_to_pkg[tail] = (p["package_name"], p_ver)

    matched: list[dict] = []
    seen: set[str] = set()

    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row

        # ── 1. Android OS CVEs ────────────────────────────────────
        async with db.execute("""
            SELECT * FROM cves
            WHERE (
                (vendor LIKE '%google%' AND (product LIKE '%android%' OR product = 'android'))
                OR (description LIKE '%android%' AND vendor LIKE '%google%')
            )
            AND published > ?
            ORDER BY cvss_score DESC NULLS LAST, published DESC
            LIMIT 500
        """, (patch_cutoff,)) as cur:
            rows = await cur.fetchall()
            for row in rows:
                cve = dict(row)
                cid = cve["cve_id"]

                # Skip if confirmed patched by ASB
                if cid in already_patched:
                    continue

                # Skip if Android version doesn't match
                if not is_android_version_affected(cve, android_version):
                    continue

                if cid not in seen:
                    cve["match_reason"] = (
                        f"Android {android_version} OS vulnerability — "
                        f"published after your {security_patch or 'unknown'} patch level"
                    )
                    cve["match_category"] = "os"
                    matched.append(cve)
                    seen.add(cid)

        # ── 2. Linux Kernel CVEs ──────────────────────────────────
        async with db.execute("""
            SELECT * FROM cves
            WHERE vendor LIKE '%linux%'
            AND (product = 'linux_kernel' OR product LIKE 'linux_kernel%')
            AND published > ?
            ORDER BY cvss_score DESC NULLS LAST, published DESC
            LIMIT 100
        """, (patch_cutoff,)) as cur:
            rows = await cur.fetchall()
            for row in rows:
                cve = dict(row)
                cid = cve["cve_id"]
                if cid in already_patched or cid in seen:
                    continue
                cve["match_reason"] = "Linux kernel vulnerability — affects the kernel underlying Android"
                cve["match_category"] = "kernel"
                matched.append(cve)
                seen.add(cid)

        # ── 3. Manufacturer-specific CVEs ─────────────────────────
        if manufacturer and manufacturer not in ("unknown", "generic", ""):
            async with db.execute("""
                SELECT * FROM cves
                WHERE vendor LIKE ?
                AND published > ?
                ORDER BY cvss_score DESC NULLS LAST, published DESC
                LIMIT 100
            """, (f"%{manufacturer}%", patch_cutoff)) as cur:
                rows = await cur.fetchall()
                for row in rows:
                    cve = dict(row)
                    cid = cve["cve_id"]
                    if cid in already_patched or cid in seen:
                        continue
                    cve["match_reason"] = (
                        f"Manufacturer-specific vulnerability ({manufacturer})"
                    )
                    cve["match_category"] = "manufacturer"
                    matched.append(cve)
                    seen.add(cid)

        # ── 4. Installed Package CVEs with version comparison ──────
        # Limit to top 50 fragments to keep query count reasonable
        for fragment, (pkg_name, pkg_ver) in list(frag_to_pkg.items())[:50]:
            async with db.execute("""
                SELECT * FROM cves
                WHERE (product LIKE ? OR vendor LIKE ?)
                ORDER BY cvss_score DESC NULLS LAST
                LIMIT 8
            """, (f"%{fragment}%", f"%{fragment}%")) as cur:
                rows = await cur.fetchall()
                for row in rows:
                    cve = dict(row)
                    cid = cve["cve_id"]
                    if cid in already_patched or cid in seen:
                        continue
                    # Version gating — only skip if we can CONFIRM newer
                    if not _is_package_vulnerable(pkg_ver, cve.get("affected_versions", "")):
                        logger.debug(f"Skipping {cid} — installed {pkg_ver} newer than affected range")
                        continue
                    ver_label = f" (installed: v{pkg_ver})" if pkg_ver and pkg_ver != "unknown" else ""
                    cve["match_reason"] = (
                        f"Installed package '{pkg_name}'{ver_label} matches "
                        f"vulnerable product '{cve.get('product', '?')}'"
                    )
                    cve["match_category"] = "package"
                    matched.append(cve)
                    seen.add(cid)

    # ── Sort: CRITICAL first, then CVSS descending ────────────────
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    matched.sort(key=lambda c: (
        sev_order.get(c.get("severity", "UNKNOWN"), 4),
        -(c.get("cvss_score") or 0)
    ))

    logger.info(
        f"CVE match complete: {len(matched)} results "
        f"({sum(1 for c in matched if c.get('severity')=='CRITICAL')} CRITICAL), "
        f"{len(already_patched)} skipped via ASB SPL"
    )

    return matched


# ── Scan orchestrator ─────────────────────────────────────────────────────────

async def run_scan(serial: str = None) -> dict:
    """Full scan pipeline. Returns a structured report dict."""
    devices = await list_devices()
    online  = [d for d in devices if d["state"] == "device"]

    if not online:
        return {
            "status": "error",
            "error": "No Android device detected. Ensure USB debugging is enabled and the device is trusted.",
            "devices_found": devices,
        }

    if serial:
        target = next((d for d in online if d["serial"] == serial), None)
        if not target:
            return {"status": "error", "error": f"Device {serial} not found or not online"}
    else:
        if len(online) > 1:
            return {
                "status": "multiple_devices",
                "error": "Multiple devices connected. Specify a serial.",
                "devices": online,
            }
        target = online[0]

    logger.info(f"Scanning device: {target['serial']}")

    device_info = await get_device_info(target["serial"])
    logger.info(
        f"Device: {device_info.get('manufacturer')} {device_info.get('model')} "
        f"Android {device_info.get('android_version')} SPL {device_info.get('security_patch')}"
    )

    packages = await get_installed_packages(target["serial"])
    logger.info(f"Found {len(packages)} installed packages")

    cves = await match_android_cves(device_info, packages)
    logger.info(f"Found {len(cves)} relevant CVEs")

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for cve in cves:
        s = cve.get("severity", "UNKNOWN")
        severity_counts[s] = severity_counts.get(s, 0) + 1

    scan_time = datetime.now(timezone.utc).isoformat()

    report = {
        "status": "ok",
        "scan_time": scan_time,
        "device": device_info,
        "packages_scanned": len(packages),
        "total_vulnerabilities": len(cves),
        "severity_summary": severity_counts,
        "vulnerabilities": cves,
    }

    await _save_scan(report)
    return report


async def _save_scan(report: dict):
    """Persist full scan report to android_scans table."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS android_scans (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time        TEXT,
                serial           TEXT,
                manufacturer     TEXT,
                model            TEXT,
                android_version  TEXT,
                security_patch   TEXT,
                packages_scanned INTEGER,
                total_vulns      INTEGER,
                critical_count   INTEGER,
                high_count       INTEGER,
                medium_count     INTEGER,
                low_count        INTEGER,
                report_json      TEXT
            )
        """)
        await db.execute("""
            INSERT INTO android_scans
                (scan_time, serial, manufacturer, model, android_version,
                 security_patch, packages_scanned, total_vulns,
                 critical_count, high_count, medium_count, low_count, report_json)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            report["scan_time"],
            report["device"].get("serial", ""),
            report["device"].get("manufacturer", ""),
            report["device"].get("model", ""),
            report["device"].get("android_version", ""),
            report["device"].get("security_patch", ""),
            report["packages_scanned"],
            report["total_vulnerabilities"],
            report["severity_summary"].get("CRITICAL", 0),
            report["severity_summary"].get("HIGH", 0),
            report["severity_summary"].get("MEDIUM", 0),
            report["severity_summary"].get("LOW", 0),
            _json.dumps({
                "device": report["device"],
                "severity_summary": report["severity_summary"],
                "packages_scanned": report["packages_scanned"],
                "vulnerabilities": report.get("vulnerabilities", []),
                "scan_time": report["scan_time"],
            })
        ))
        await db.commit()


async def get_scan_history() -> list[dict]:
    """Return past scan summaries (without full vuln list)."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS android_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT, serial TEXT, manufacturer TEXT,
                model TEXT, android_version TEXT, security_patch TEXT,
                packages_scanned INTEGER, total_vulns INTEGER,
                critical_count INTEGER, high_count INTEGER,
                medium_count INTEGER, low_count INTEGER, report_json TEXT
            )
        """)
        async with db.execute("""
            SELECT id, scan_time, serial, manufacturer, model,
                   android_version, security_patch, packages_scanned,
                   total_vulns, critical_count, high_count, medium_count, low_count
            FROM android_scans ORDER BY id DESC LIMIT 20
        """) as cur:
            rows = await cur.fetchall()
            columns = [d[0] for d in cur.description]
            return [dict(zip(columns, row)) for row in rows]


async def get_scan_report(scan_id: int) -> dict | None:
    """Retrieve full details of a past scan report by ID."""
    async with aiosqlite.connect(DB_PATH) as db:
        async with db.execute(
            "SELECT id, scan_time, manufacturer, model, android_version, security_patch, report_json FROM android_scans WHERE id = ?",
            (scan_id,)
        ) as cur:
            row = await cur.fetchone()
            if row:
                try:
                    data = _json.loads(row[6])
                    data["id"] = row[0]
                    data["scan_time"] = row[1]
                    return data
                except Exception:
                    pass
    return None
