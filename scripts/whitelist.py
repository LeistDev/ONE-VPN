"""Static gate for Russian mobile whitelist (allowlist) mode.

The only reliable *offline* signal is L3: the config's entry IP must belong to a
whitelisted CIDR/IP set. SNI is recorded for information but is not a hard gate,
because some operators check IP only and requiring SNI would drop working nodes
(e.g. the only working white node in testing used a non-whitelisted SNI).
"""
from __future__ import annotations

import bisect
import ipaddress
import socket
import urllib.request

from .config import WHITELIST_FETCH_TIMEOUT
from .sharelinks import Proxy

UA = "Mozilla/5.0 (compatible; one-vpn-whitelist-gate/1.0)"

CIDR_SOURCES = [
    "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/cidrwhitelist.txt",
    "https://github.com/ancored/ru-mobile-whitelist/releases/latest/download/ru-mobile-whitelist-ip.txt",
    "https://raw.githubusercontent.com/d010b/custom_geoip/main/whitelist_url.txt",
]
IP_SOURCES = [
    "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/ipwhitelist.txt",
]
DOMAIN_SOURCES = [
    "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt",
    "https://github.com/ancored/ru-mobile-whitelist/releases/latest/download/ru-mobile-whitelist-sni.txt",
]
# Subnets removed from whitelists (stale entries); must be subtracted.
EXCLUDE_SOURCES = [
    "https://raw.githubusercontent.com/d010b/custom_geoip/main/whitelist_no_more",
]


def _download(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(request, timeout=WHITELIST_FETCH_TIMEOUT) as response:
        return response.read().decode("utf-8", "replace")


def _fetch_all(urls: list[str]) -> str:
    parts: list[str] = []
    for url in urls:
        try:
            text = _download(url)
        except Exception:  # noqa: BLE001
            continue
        if text.strip():
            parts.append(text)
    return "\n".join(parts)


def _parse_intervals(text: str) -> list[tuple[int, int]]:
    intervals: list[tuple[int, int]] = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        try:
            network = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if network.version == 4:
            intervals.append((int(network.network_address), int(network.broadcast_address)))
    intervals.sort()
    merged: list[tuple[int, int]] = []
    for start, end in intervals:
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


class Matcher:
    def __init__(self, intervals, ips, domains, excluded):
        self.intervals = intervals
        self.starts = [item[0] for item in intervals]
        self.ips = ips
        self.domains = domains
        self.excluded = excluded
        self.excluded_starts = [item[0] for item in excluded]
        self.ok = bool(intervals or ips)

    @classmethod
    def load(cls) -> "Matcher":
        intervals = _parse_intervals(_fetch_all(CIDR_SOURCES))
        excluded = _parse_intervals(_fetch_all(EXCLUDE_SOURCES))

        ips: set[int] = set()
        for line in _fetch_all(IP_SOURCES).splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ips.add(int(ipaddress.ip_address(line)))
            except ValueError:
                pass

        domains: set[str] = set()
        for line in _fetch_all(DOMAIN_SOURCES).splitlines():
            line = line.split("#")[0].strip().lower().lstrip("*.").split(":")[0]
            if line:
                domains.add(line)

        return cls(intervals, ips, domains, excluded)

    def _is_excluded(self, ip_int: int) -> bool:
        if not self.excluded_starts:
            return False
        index = bisect.bisect_right(self.excluded_starts, ip_int) - 1
        return index >= 0 and ip_int <= self.excluded[index][1]

    def ip_ok(self, ip_int: int) -> bool:
        if self._is_excluded(ip_int):
            return False
        if ip_int in self.ips:
            return True
        index = bisect.bisect_right(self.starts, ip_int) - 1
        return index >= 0 and ip_int <= self.intervals[index][1]

    def sni_ok(self, sni: str) -> bool:
        value = (sni or "").lower()
        if not value:
            return False
        parts = value.split(".")
        return any(".".join(parts[i:]) in self.domains for i in range(len(parts)))


def sni_of(proxy: Proxy) -> str:
    stream = proxy.outbound.get("streamSettings") or {}
    for key in ("tlsSettings", "realitySettings"):
        value = stream.get(key) or {}
        if value.get("serverName"):
            return str(value["serverName"])
    tls = proxy.outbound.get("tls") or {}
    if tls.get("server_name"):
        return str(tls["server_name"])
    return ""


def resolve_ipv4(host: str, port: int) -> str | None:
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except Exception:  # noqa: BLE001
        return None
    if not infos:
        return None
    return str(infos[0][4][0])


def classify(proxy: Proxy, matcher: Matcher) -> Proxy:
    ip = resolve_ipv4(proxy.host, proxy.port)
    proxy.entry_ip = ip or ""
    if ip and matcher.ok:
        proxy.wl_cidr = matcher.ip_ok(int(ipaddress.ip_address(ip)))
        proxy.wl_sni = matcher.sni_ok(sni_of(proxy))
    return proxy
