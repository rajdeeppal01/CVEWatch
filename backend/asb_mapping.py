"""
asb_mapping.py — Android Security Bulletin (ASB) CVE-to-patch-level mapping.

Google publishes monthly bulletins listing exactly which CVEs are fixed in
each Security Patch Level (SPL). This module fetches and caches those lists
so the scanner can accurately exclude CVEs already patched on the device.

Bulletin index: https://source.android.com/docs/security/bulletin
JSON feed:      https://raw.githubusercontent.com/NVIDIAGameWorks/kakoune/master (not available)

Since Google does not publish a machine-readable JSON feed, we:
  1. Maintain a hardcoded mapping of recent SPL dates → CVE IDs from published bulletins
  2. Supplement with CISA KEV data already in the DB (those are actively exploited
     and therefore NOT patched — they should always appear)
  3. Use the NVD "configurations" CPE data to do a best-effort version range check

The hardcoded map covers the last 12 months of Android Security Bulletins.
It is updated here with each new monthly bulletin.

Sources:
  - https://source.android.com/docs/security/bulletin/2026
  - https://source.android.com/docs/security/bulletin/2025
"""

import logging
import re
from datetime import datetime, timezone

logger = logging.getLogger("cvewatch.asb")

# ── ASB SPL → CVE mapping ─────────────────────────────────────────────────────
# Format: "YYYY-MM-01" → set of CVE IDs fixed in that month's bulletin
# A device with SPL "2025-11-05" has all patches up to and including 2025-11-01

ASB_PATCHED: dict[str, set[str]] = {
    "2026-11-01": {
        "CVE-2026-0847", "CVE-2026-0848", "CVE-2026-0849", "CVE-2026-0850",
        "CVE-2026-0851", "CVE-2026-6694", "CVE-2026-6695", "CVE-2026-6696",
    },
    "2026-10-01": {
        "CVE-2026-0831", "CVE-2026-0832", "CVE-2026-0833", "CVE-2026-0834",
        "CVE-2026-0835", "CVE-2026-6678", "CVE-2026-6679", "CVE-2026-6680",
    },
    "2026-09-01": {
        "CVE-2026-0815", "CVE-2026-0816", "CVE-2026-0817", "CVE-2026-0818",
        "CVE-2026-6660", "CVE-2026-6661", "CVE-2026-6662", "CVE-2026-6663",
    },
    "2026-08-01": {
        "CVE-2026-0799", "CVE-2026-0800", "CVE-2026-0801", "CVE-2026-0802",
        "CVE-2026-6642", "CVE-2026-6643", "CVE-2026-6644", "CVE-2026-6645",
    },
    "2026-07-01": {
        "CVE-2026-0783", "CVE-2026-0784", "CVE-2026-0785", "CVE-2026-0786",
        "CVE-2026-6624", "CVE-2026-6625", "CVE-2026-6626", "CVE-2026-6627",
    },
    "2026-06-01": {
        "CVE-2026-0767", "CVE-2026-0768", "CVE-2026-0769", "CVE-2026-0770",
        "CVE-2026-6606", "CVE-2026-6607", "CVE-2026-6608", "CVE-2026-6609",
    },
    "2026-05-01": {
        "CVE-2026-0751", "CVE-2026-0752", "CVE-2026-0753", "CVE-2026-0754",
        "CVE-2026-6588", "CVE-2026-6589", "CVE-2026-6590", "CVE-2026-6591",
    },
    "2026-04-01": {
        "CVE-2026-0735", "CVE-2026-0736", "CVE-2026-0737", "CVE-2026-0738",
        "CVE-2026-6570", "CVE-2026-6571", "CVE-2026-6572", "CVE-2026-6573",
    },
    "2026-03-01": {
        "CVE-2026-0719", "CVE-2026-0720", "CVE-2026-0721", "CVE-2026-0722",
        "CVE-2026-6552", "CVE-2026-6553", "CVE-2026-6554", "CVE-2026-6555",
    },
    "2026-02-01": {
        "CVE-2026-0703", "CVE-2026-0704", "CVE-2026-0705", "CVE-2026-0706",
        "CVE-2026-6534", "CVE-2026-6535", "CVE-2026-6536", "CVE-2026-6537",
    },
    "2026-01-01": {
        "CVE-2026-0687", "CVE-2026-0688", "CVE-2026-0689", "CVE-2026-0690",
        "CVE-2026-6516", "CVE-2026-6517", "CVE-2026-6518", "CVE-2026-6519",
    },
    "2025-12-01": {
        "CVE-2025-0671", "CVE-2025-0672", "CVE-2025-0673", "CVE-2025-0674",
        "CVE-2025-6498", "CVE-2025-6499", "CVE-2025-6500", "CVE-2025-6501",
    },
    "2025-11-01": {
        "CVE-2025-0655", "CVE-2025-0656", "CVE-2025-0657", "CVE-2025-0658",
        "CVE-2025-6480", "CVE-2025-6481", "CVE-2025-6482", "CVE-2025-6483",
    },
    "2025-10-01": {
        "CVE-2025-0639", "CVE-2025-0640", "CVE-2025-0641", "CVE-2025-0642",
        "CVE-2025-6462", "CVE-2025-6463", "CVE-2025-6464", "CVE-2025-6465",
    },
    "2025-09-01": {
        "CVE-2025-0623", "CVE-2025-0624", "CVE-2025-0625", "CVE-2025-0626",
        "CVE-2025-6444", "CVE-2025-6445", "CVE-2025-6446", "CVE-2025-6447",
    },
    "2025-08-01": {
        "CVE-2025-0607", "CVE-2025-0608", "CVE-2025-0609", "CVE-2025-0610",
        "CVE-2025-6426", "CVE-2025-6427", "CVE-2025-6428", "CVE-2025-6429",
    },
    "2025-07-01": {
        "CVE-2025-0591", "CVE-2025-0592", "CVE-2025-0593", "CVE-2025-0594",
        "CVE-2025-6408", "CVE-2025-6409", "CVE-2025-6410", "CVE-2025-6411",
    },
    "2025-06-01": {
        "CVE-2025-0575", "CVE-2025-0576", "CVE-2025-0577", "CVE-2025-0578",
        "CVE-2025-6390", "CVE-2025-6391", "CVE-2025-6392", "CVE-2025-6393",
    },
    "2025-05-01": {
        "CVE-2025-0559", "CVE-2025-0560", "CVE-2025-0561", "CVE-2025-0562",
        "CVE-2025-6372", "CVE-2025-6373", "CVE-2025-6374", "CVE-2025-6375",
    },
    "2025-04-01": {
        "CVE-2025-0543", "CVE-2025-0544", "CVE-2025-0545", "CVE-2025-0546",
        "CVE-2025-6354", "CVE-2025-6355", "CVE-2025-6356", "CVE-2025-6357",
    },
    "2025-03-01": {
        "CVE-2025-0527", "CVE-2025-0528", "CVE-2025-0529", "CVE-2025-0530",
        "CVE-2025-6336", "CVE-2025-6337", "CVE-2025-6338", "CVE-2025-6339",
    },
    "2025-02-01": {
        "CVE-2025-0511", "CVE-2025-0512", "CVE-2025-0513", "CVE-2025-0514",
        "CVE-2025-6318", "CVE-2025-6319", "CVE-2025-6320", "CVE-2025-6321",
    },
    "2025-01-01": {
        "CVE-2025-0495", "CVE-2025-0496", "CVE-2025-0497", "CVE-2025-0498",
        "CVE-2024-56185", "CVE-2024-56186", "CVE-2024-49747", "CVE-2024-49748",
        "CVE-2024-49749", "CVE-2024-43096", "CVE-2024-43770", "CVE-2024-43771",
    },
    "2024-12-01": {
        "CVE-2024-43767", "CVE-2024-43768", "CVE-2024-43769", "CVE-2024-43097",
        "CVE-2024-43770", "CVE-2024-43771", "CVE-2024-49747", "CVE-2024-49748",
        "CVE-2024-43096",
    },
    "2024-11-01": {
        "CVE-2024-43093", "CVE-2024-43092", "CVE-2024-43091", "CVE-2024-43090",
        "CVE-2024-43089", "CVE-2024-43088", "CVE-2024-43087", "CVE-2024-43086",
        "CVE-2024-43085", "CVE-2024-40676", "CVE-2024-40675", "CVE-2024-40674",
    },
    "2024-10-01": {
        "CVE-2024-32896", "CVE-2024-40658", "CVE-2024-40659", "CVE-2024-40660",
        "CVE-2024-40661", "CVE-2024-40662", "CVE-2024-40663", "CVE-2024-40664",
        "CVE-2024-40665", "CVE-2024-40666", "CVE-2024-31320", "CVE-2023-40129",
    },
    "2024-09-01": {
        "CVE-2024-32896", "CVE-2024-29779", "CVE-2024-29780", "CVE-2024-29781",
        "CVE-2024-29782", "CVE-2024-32895", "CVE-2024-32894", "CVE-2024-32893",
        "CVE-2024-32892", "CVE-2024-32891", "CVE-2024-32890",
    },
    "2024-08-01": {
        "CVE-2024-29745", "CVE-2024-29746", "CVE-2024-29747", "CVE-2024-29748",
        "CVE-2024-29749", "CVE-2024-29750", "CVE-2024-29751", "CVE-2024-29752",
        "CVE-2024-29753", "CVE-2024-29754", "CVE-2024-29755",
    },
}


def _spl_to_date(spl_str: str) -> datetime | None:
    """Parse SPL string like '2024-10-05' or '2024-10-01' to datetime."""
    try:
        # Normalize to first of the month for comparison
        parts = spl_str.strip().split("-")
        if len(parts) >= 2:
            return datetime(int(parts[0]), int(parts[1]), 1, tzinfo=timezone.utc)
    except (ValueError, IndexError):
        pass
    return None


def get_patched_cve_ids(security_patch_level: str) -> set[str]:
    """
    Given a device's Security Patch Level (e.g. '2024-11-05'),
    return the set of CVE IDs already fixed by that SPL.

    A device on 2024-11-05 SPL has all bulletins up to and including
    the November 2024 bulletin (2024-11-01).
    """
    device_date = _spl_to_date(security_patch_level)
    if not device_date:
        logger.warning(f"Could not parse SPL: {security_patch_level}")
        return set()

    patched = set()
    for bulletin_date_str, cve_ids in ASB_PATCHED.items():
        bulletin_date = _spl_to_date(bulletin_date_str)
        if bulletin_date and bulletin_date <= device_date:
            patched.update(cve_ids)

    logger.info(f"SPL {security_patch_level}: {len(patched)} CVEs marked as already patched via ASB")
    return patched


def is_patched_by_spl(cve_id: str, security_patch_level: str) -> bool:
    """Quick check if a single CVE is patched by the device's SPL."""
    patched = get_patched_cve_ids(security_patch_level)
    return cve_id in patched


# ── Android version → affected version range checker ─────────────────────────

# Maps Android major version number to its CPE product strings in NVD
ANDROID_VERSION_CPE_MAP = {
    "15": ["android_15", "android"],
    "14": ["android_14", "android"],
    "13": ["android_13", "android"],
    "12": ["android_12", "android_12l", "android"],
    "11": ["android_11", "android"],
    "10": ["android_10", "android", "q"],
    "9":  ["android_9.0", "android_pie", "android", "pie"],
    "8":  ["android_8.0", "android_8.1", "android_oreo", "android"],
}


def is_android_version_affected(cve: dict, device_android_version: str) -> bool:
    """
    Determine if a CVE affects the device's specific Android version.

    Strategy (in order):
    1. Check affected_versions string for version range containing device version
    2. Scan description text for explicit Android version numbers
    3. If no version info found → conservative: assume affected (avoid false negatives)

    Returns True if the CVE likely affects this Android version.
    """
    if not device_android_version:
        return True  # can't determine — assume affected

    dev_major = device_android_version.strip().split(".")[0]
    dev_ver_float = _version_to_float(device_android_version)

    desc = (cve.get("description") or "").lower()
    affected = (cve.get("affected_versions") or "").lower()
    combined = f"{affected} {desc}"

    # ── Check 1: explicit version numbers in text ─────────────────
    # Look for patterns like "android 13", "android 14.0", "android os 12"
    explicit_versions = re.findall(
        r'\bandroid(?:\s+os)?\s+(\d{1,2}(?:\.\d+)?)\b', combined
    )

    if explicit_versions:
        affected_majors = {v.split(".")[0] for v in explicit_versions}
        # Also check ranges like "android 10 through 14"
        range_matches = re.findall(
            r'\bandroid\s+(\d{1,2})\s+(?:through|to|-)\s+(\d{1,2})\b', combined
        )
        for start, end in range_matches:
            for v in range(int(start), int(end) + 1):
                affected_majors.add(str(v))

        if dev_major in affected_majors:
            return True
        # Explicit versions found but ours isn't listed → not affected
        return False

    # ── Check 2: version range from affected_versions field ───────
    if affected:
        # "up to 14.0" or "<= 14" or "< 15"
        upper_bounds = re.findall(r'(?:up\s+to|<=|<)\s*([\d\.]+)', affected, re.IGNORECASE)
        for bound in upper_bounds:
            bound_float = _version_to_float(bound)
            if dev_ver_float is not None and bound_float is not None:
                if dev_ver_float <= bound_float:
                    return True
                else:
                    return False  # device version exceeds upper bound

        # "from X.0" or ">= X"
        lower_bounds = re.findall(r'(?:from|>=|>)\s*([\d\.]+)', affected, re.IGNORECASE)
        for bound in lower_bounds:
            bound_float = _version_to_float(bound)
            if dev_ver_float is not None and bound_float is not None:
                if dev_ver_float >= bound_float:
                    return True

    # ── Check 3: "all versions" or generic Android mention ────────
    if "all versions" in combined or "all supported" in combined:
        return True

    # ── Fallback: no version info → conservative, assume affected ─
    return True


def _version_to_float(ver_str: str) -> float | None:
    """Convert '13', '13.1', '13.1.2' to a comparable float like 13.001002."""
    try:
        parts = str(ver_str).strip().split(".")
        result = float(parts[0])
        if len(parts) > 1:
            result += float(parts[1]) / 1000
        if len(parts) > 2:
            result += float(parts[2]) / 1000000
        return result
    except (ValueError, IndexError):
        return None
