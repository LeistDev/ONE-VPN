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
# Guarantee each source at least this many candidates in the test budget so a
# single huge list cannot starve the others; the rest of the budget is spent on
# the globally best (lowest-latency) candidates.
MIN_TESTS_PER_SOURCE = int(os.environ.get("MIN_TESTS_PER_SOURCE", "40"))
FETCH_TIMEOUT = float(os.environ.get("FETCH_TIMEOUT", "45"))

# --- white-list static gate --------------------------------------------------
# Keep only white configs whose entry IP is inside a community-maintained
# whitelisted CIDR/IP set (hxehex + ancored + d010b).
WHITELIST_GATE = os.environ.get("WHITELIST_GATE", "1") == "1"
# The whitelist lists are fetched from six URLs in sequence; a short timeout
# keeps a slow mirror from eating the hourly budget.
WHITELIST_FETCH_TIMEOUT = float(os.environ.get("WHITELIST_FETCH_TIMEOUT", "20"))

# How many validated servers to keep per country in the "best" subscriptions.
# More than one gives the client fallbacks when a single node is blocked on a
# particular carrier/region.
BEST_PER_COUNTRY = int(os.environ.get("BEST_PER_COUNTRY", "12"))  # extended list
BEST_COMPACT_PER_COUNTRY = int(os.environ.get("BEST_COMPACT_PER_COUNTRY", "1"))
# 1-best-all: lead with confirmed white, cap repeats per endpoint, fewer black.
BEST_ALL_WHITE_LIMIT = int(os.environ.get("BEST_ALL_WHITE_LIMIT", "12"))
BEST_ALL_WHITE_PER_ENDPOINT = int(os.environ.get("BEST_ALL_WHITE_PER_ENDPOINT", "8"))
BEST_ALL_BLACK_LIMIT = int(os.environ.get("BEST_ALL_BLACK_LIMIT", "40"))

# --- Russian-vantage gate for black lists ------------------------------------
# Free public probes inside Russia (Globalping) open TCP to each black node.
# Nodes that no Russian probe can reach are dropped from the "best" black lists.
RU_GATE_ENABLED = os.environ.get("RU_GATE_ENABLED", "1") == "1"
RU_GATE_PROBES = int(os.environ.get("RU_GATE_PROBES", "3"))
RU_GATE_MAX_TARGETS = int(os.environ.get("RU_GATE_MAX_TARGETS", "60"))
RU_GATE_CONCURRENCY = int(os.environ.get("RU_GATE_CONCURRENCY", "6"))
RU_GATE_TTL_HOURS = float(os.environ.get("RU_GATE_TTL_HOURS", "6"))
RU_GATE_FILE = DATA_DIR / "ru_gate.json"

# --- final validation gate (applied to the "best" subscriptions) -------------
# Each selected server is re-tested several times in a row; a config is kept
# only if every probe succeeds and it delivers a minimum real throughput.
VALIDATE_PROBES = int(os.environ.get("VALIDATE_PROBES", "2"))
# White servers are flakier under allowlist, so require one extra probe.
WHITE_VALIDATE_PROBES = int(os.environ.get("WHITE_VALIDATE_PROBES", "3"))
VALIDATE_GAP = float(os.environ.get("VALIDATE_GAP", "2"))
VALIDATE_CONCURRENCY = int(os.environ.get("VALIDATE_CONCURRENCY", "24"))

# --- payload gate -----------------------------------------------------------
# A tunnel must carry real data, not just answer a 200-byte trace. Free nodes are
# often frozen or throttled after the first few KB, which a tiny probe cannot see.
BURST_ENABLED = os.environ.get("BURST_ENABLED", "1") == "1"
BURST_BYTES = int(os.environ.get("BURST_BYTES", "32768"))
BURST_TIMEOUT = float(os.environ.get("BURST_TIMEOUT", "8"))
BURST_WEB_CHECK = os.environ.get("BURST_WEB_CHECK", "1") == "1"
MAX_PER_GROUP = int(os.environ.get("MAX_PER_GROUP", "2"))
VALIDATE_TOTAL_TIMEOUT = float(os.environ.get("VALIDATE_TOTAL_TIMEOUT", "480"))
MAX_TRIES_PER_COUNTRY = int(os.environ.get("MAX_TRIES_PER_COUNTRY", "18"))
# A single physical endpoint (host:port) often appears in many sources with
# different UUIDs/SNIs. Cap how many times the same endpoint can occupy slots in
# a per-country list so one server cannot fill the whole country.
MAX_PER_ENDPOINT = int(os.environ.get("MAX_PER_ENDPOINT", "2"))
MIN_SPEED_MBPS = float(os.environ.get("MIN_SPEED_MBPS", "0"))

# --- persistent run-to-run state (data/) ------------------------------------
# Per-config pass/fail history: configs proven stable across runs are promoted
# in the "best" subscriptions. Capped so a lucky streak cannot dominate forever.
HEALTH_ENABLED = os.environ.get("HEALTH_ENABLED", "1") == "1"
HEALTH_MAX_STREAK_BONUS = int(os.environ.get("HEALTH_MAX_STREAK_BONUS", "5"))
HEALTH_TTL_DAYS = float(os.environ.get("HEALTH_TTL_DAYS", "10"))
HEALTH_MAX_ENTRIES = int(os.environ.get("HEALTH_MAX_ENTRIES", "20000"))
# A source returning nothing for AUTO_DISABLE_AFTER runs in a row is paused for
# AUTO_DISABLE_COOLDOWN runs, then retried automatically (self-healing).
AUTO_DISABLE_AFTER = int(os.environ.get("AUTO_DISABLE_AFTER", "4"))
AUTO_DISABLE_COOLDOWN = int(os.environ.get("AUTO_DISABLE_COOLDOWN", "6"))

HEALTH_FILE = DATA_DIR / "health.json"
SOURCES_STATE_FILE = DATA_DIR / "sources_state.json"
# A config confirmed from a real RU allowlist connection is only trusted for a
# short time: free servers rotate every few hours.
RU_VERIFIED_TTL_HOURS = float(os.environ.get("RU_VERIFIED_TTL_HOURS", "0"))
# A confirmed config older than this is kept but shown as stale (hourglass)
# instead of a check mark, because the runner cannot re-verify allowlist access.
RU_VERIFIED_FRESH_HOURS = float(os.environ.get("RU_VERIFIED_FRESH_HOURS", "12"))
# How many fresh, not-yet-confirmed white candidates to rotate into the full
# white list each run for real-device testing. Keeps the list small and changing
# instead of dumping thousands of unverified configs.
WHITE_EXPLORE_PER_RUN = int(os.environ.get("WHITE_EXPLORE_PER_RUN", "12"))
# Cap how many rotating candidates share one host so there is room for new hosts.
WHITE_EXPLORE_PER_HOST = int(os.environ.get("WHITE_EXPLORE_PER_HOST", "3"))
# Only expose high-confidence candidates (same host or same reality key as a
# config that already works). Lottery candidates are 0/30 on real RU tests, so
# they only waste the user's testing time.
WHITE_EXPLORE_HIGH_ONLY = os.environ.get("WHITE_EXPLORE_HIGH_ONLY", "1") == "1"
# If there are not enough high-confidence candidates, fill the rest of the
# rotation from the whole white pool and let the Russian gate decide. This is the
# only channel that can surface new allowlist hosts without a phone test.
WHITE_SCAN_ENABLED = os.environ.get("WHITE_SCAN_ENABLED", "0") == "1"
# A host that failed a real RU allowlist test is skipped by the rotation for
# this long, so fresh candidates get exposed instead of known-dead repeats.
FAILED_HOST_TTL_HOURS = float(os.environ.get("FAILED_HOST_TTL_HOURS", "12"))
FAILED_FILE = DATA_DIR / "ru_failed.json"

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
    # --- new white-list sources (verified 2026-11-29) -----------------------
    {
        "id": "pulseproxy-white",
        "type": "white",
        "url": "https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/30.txt",
        "fallbacks": [],
    },
    {
        "id": "coloramamoe-white",
        "type": "white",
        "url": "https://raw.githubusercontent.com/coloramamoe/vless-parser/main/githubmirror/whitelist-vless.txt",
        "fallbacks": [
            "https://raw.githubusercontent.com/coloramamoe/vless-parser/main/githubmirror/ru-sni-best-vless.txt",
        ],
    },
    {
        "id": "wlunlocker-white",
        "type": "white",
        "url": "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_all.txt",
        "fallbacks": [
            "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr1_ru.txt",
        ],
    },
    {
        "id": "zieng2-white",
        "type": "white",
        "url": "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
        "fallbacks": [
            "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt",
        ],
    },
    {
        "id": "apex-white",
        "type": "white",
        "url": "https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/main/alive_plain_bs.txt",
        "fallbacks": [],
    },
    {
        "id": "myappvpn-mobile",
        "type": "white",
        "url": "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/mobile.txt",
        "fallbacks": [
            "https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/mobile.txt",
        ],
    },
    # --- sources found by searching the working server's REALITY public key ---
    # All of these publish configs of the same allowlist panel, including new
    # UUIDs of the 78.159.240.11 family.
    {
        "id": "solispirit-white-ru",
        "type": "white",
        "url": "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Russia.txt",
        "fallbacks": [],
    },
    {
        "id": "hidashimora-white-32",
        "type": "white",
        "url": "https://raw.githubusercontent.com/Hidashimora/free-vpn-anti-rkn/main/configs/32.1.txt",
        "fallbacks": [],
    },
    {
        "id": "aetris-white-lite",
        "type": "white",
        "url": "https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/main/AetrisVPN.txt",
        "fallbacks": [],
    },
    {
        "id": "limilco-best",
        "type": "white",
        "url": "https://raw.githubusercontent.com/liMilCo/v2r/main/best.txt",
        "fallbacks": [],
    },
    {
        "id": "hiztin-white-7",
        "type": "white",
        "url": "https://raw.githubusercontent.com/hiztin/VLESS-PO-GRIBI/main/deploy/subscriptions/7.txt",
        "fallbacks": [],
    },
    {
        "id": "openray-white-ru",
        "type": "white",
        "url": "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/country/RU.txt",
        "fallbacks": [],
    },
]

# Comma-separated source ids to skip without editing the source list, e.g.
# DISABLED_SOURCES=goida-black-25,barry-far-sub5
DISABLED_SOURCES = {
    item.strip()
    for item in os.environ.get("DISABLED_SOURCES", "").split(",")
    if item.strip()
}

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