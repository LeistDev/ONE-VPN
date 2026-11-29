"""Central configuration for the ONE-VPN config collector."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUBS_DIR = ROOT / "subscriptions"
DATA_DIR = ROOT / "data"

# --- external binaries -------------------------------------------------------
XRAY_BIN = os.environ.get("XRAY_BIN", "xray")
SINGBOX_BIN = os.environ.get("SINGBOX_BIN", "sing-box")
CURL_BIN = os.environ.get("CURL_BIN", "curl")

# --- testing knobs -----------------------------------------------------------
CONCURRENCY = int(os.environ.get("TEST_CONCURRENCY", "64"))
TCP_CONCURRENCY = int(os.environ.get("TCP_CONCURRENCY", "400"))
TCP_TIMEOUT = float(os.environ.get("TCP_TIMEOUT", "3"))
PRECHECK_TOTAL_TIMEOUT = float(os.environ.get("PRECHECK_TOTAL_TIMEOUT", "240"))
STARTUP_TIMEOUT = float(os.environ.get("STARTUP_TIMEOUT", "7"))
TRACE_TIMEOUT = float(os.environ.get("TRACE_TIMEOUT", "7"))
SPEED_TIMEOUT = float(os.environ.get("SPEED_TIMEOUT", "12"))
SPEED_BYTES = int(os.environ.get("SPEED_BYTES", "1500000"))
PORT_BASE = int(os.environ.get("PORT_BASE", "23000"))

# Safety caps so a single workflow run always fits inside the hourly window.
MAX_TESTS_PER_TYPE = int(os.environ.get("MAX_TESTS_PER_TYPE", "4000"))
FETCH_TIMEOUT = float(os.environ.get("FETCH_TIMEOUT", "45"))

# --- white-list static gate --------------------------------------------------
# Keep only white configs whose entry IP is inside a community-maintained
# whitelisted CIDR/IP set (hxehex + ancored + d010b).
WHITELIST_GATE = os.environ.get("WHITELIST_GATE", "1") == "1"

# How many validated servers to keep per country in the "best" subscriptions.
# More than one gives the client fallbacks when a single node is blocked on a
# particular carrier/region.
BEST_PER_COUNTRY = int(os.environ.get("BEST_PER_COUNTRY", "12"))  # extended list
BEST_COMPACT_PER_COUNTRY = int(os.environ.get("BEST_COMPACT_PER_COUNTRY", "1"))

# --- final validation gate (applied to the "best" subscriptions) -------------
# Each selected server is re-tested several times in a row; a config is kept
# only if every probe succeeds and it delivers a minimum real throughput.
VALIDATE_PROBES = int(os.environ.get("VALIDATE_PROBES", "2"))
VALIDATE_GAP = float(os.environ.get("VALIDATE_GAP", "2"))
VALIDATE_CONCURRENCY = int(os.environ.get("VALIDATE_CONCURRENCY", "24"))
VALIDATE_TOTAL_TIMEOUT = float(os.environ.get("VALIDATE_TOTAL_TIMEOUT", "480"))
MAX_TRIES_PER_COUNTRY = int(os.environ.get("MAX_TRIES_PER_COUNTRY", "18"))
MIN_SPEED_MBPS = float(os.environ.get("MIN_SPEED_MBPS", "0"))

# --- sources -----------------------------------------------------------------
# Each source is tagged as black-list or white-list. `fallbacks` are tried when
# the primary URL fails or returns something that does not look like a
# subscription. Direct GitHub raw mirrors are used as fallbacks for the
# Yandex/Translate proxy links so the bot keeps working even if a proxy dies.
IGARECK = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main"

SOURCES: list[dict] = [
    # ---------------- black lists ----------------
    {
        "id": "igareck-black-vless-mobile",
        "type": "black",
        "url": "https://raw.githack.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
        "fallbacks": [f"{IGARECK}/BLACK_VLESS_RUS_mobile.txt"],
    },
    {
        "id": "igareck-black-ss-all",
        "type": "black",
        "url": "https://raw.githack.com/igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt",
        "fallbacks": [f"{IGARECK}/BLACK_SS%2BAll_RUS.txt"],
    },
    *[
        {
            "id": f"barry-far-sub{i}",
            "type": "black",
            "url": f"https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub{i}.txt",
            "fallbacks": [],
        }
        for i in range(1, 9)
    ],
    {
        "id": "flat447-black-full",
        "type": "black",
        "url": "https://github.com/FLAT447/v2ray-lists/raw/refs/heads/main/BLACK_FULL.txt",
        "fallbacks": [],
    },
    *[
        {
            "id": f"goida-black-{n}",
            "type": "black",
            "url": f"https://github.com/aneek0/goida-vpn-configs/raw/refs/heads/main/githubmirror/{n}.txt",
            "fallbacks": [],
        }
        for n in (1, 6, 22, 23, 24, 25)
    ],
    # ---------------- white lists ----------------
    {
        "id": "igareck-white-reality-mobile",
        "type": "white",
        "url": "https://translated.turbopages.org/proxy_u/de-de.ru.f57ea606-6b0be799-993d0be1-74722d776562/https/bitbucket.org/igareck/vpn-configs-for-russia/raw/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
        "fallbacks": [f"{IGARECK}/Vless-Reality-White-Lists-Rus-Mobile.txt"],
    },
    {
        "id": "igareck-white-cidr-all",
        "type": "white",
        "url": "https://translated.turbopages.org/proxy_u/de-de.ru.b9a46857-6b0be7af-7f5a3117-74722d776562/https/bitbucket.org/igareck/vpn-configs-for-russia/raw/main/WHITE-CIDR-RU-all.txt",
        "fallbacks": [f"{IGARECK}/WHITE-CIDR-RU-all.txt"],
    },
    {
        "id": "igareck-white-sni-all",
        "type": "white",
        "url": "https://translated.turbopages.org/proxy_u/de-de.ru.757dd1be-6b0be7be-e285a3a3-74722d776562/https/bitbucket.org/igareck/vpn-configs-for-russia/raw/main/WHITE-SNI-RU-all.txt",
        "fallbacks": [f"{IGARECK}/WHITE-SNI-RU-all.txt"],
    },
    {
        "id": "whoahaow-bypass-all",
        "type": "white",
        "url": "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
        "fallbacks": [],
    },
    {
        "id": "flat447-white-full",
        "type": "white",
        "url": "https://github.com/FLAT447/v2ray-lists/raw/refs/heads/main/WHITE_FULL.txt",
        "fallbacks": [],
    },
    {
        "id": "goida-white-26",
        "type": "white",
        "url": "https://github.com/aneek0/goida-vpn-configs/raw/refs/heads/main/githubmirror/26.txt",
        "fallbacks": [],
    },
]

# --- output subscriptions ----------------------------------------------------
SUBSCRIPTIONS = {
    "1-best-all": {
        "type": "mixed",
        "title": "⚡️📶 ONE-VPN • BEST (BLACK + WHITE)",
    },
    "2-best-blacklist": {
        "type": "black",
        "title": "⚡️ ONE-VPN • BEST BLACKLIST",
    },
    "3-best-whitelist": {
        "type": "white",
        "title": "📶 ONE-VPN • BEST WHITELIST",
    },
    "4-full-whitelist": {
        "type": "white",
        "title": "📶 ONE-VPN • FULL WHITELIST",
    },
    "5-full-blacklist": {
        "type": "black",
        "title": "⚡️ ONE-VPN • FULL BLACKLIST",
    },
    "6-best-all-extended": {
        "type": "mixed",
        "title": "⚡️📶 ONE-VPN • BEST EXTENDED",
    },
}