"""Real connectivity / identity / throughput checks for a single proxy."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import time
from dataclasses import dataclass

from . import config
from .engines import running_engine
from .sharelinks import Proxy

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_DEVNULL = os.devnull

# Echo endpoints. The first one returns both the exit IP and the 2-letter
# country code in one tiny request, which also gives us an HTTP latency figure.
CLOUDFLARE_TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
IPINFO_JSON = "https://ipinfo.io/json"
IPAPI_JSON = "http://ip-api.com/json/?fields=status,countryCode,query"

SPEED_URLS = [
    "https://speed.cloudflare.com/__down?bytes={bytes}",
    "https://proof.ovh.net/files/1Mb.dat",
    "http://speedtest.tele2.net/1MB.zip",
]

INVALID_COUNTRIES = {"", "XX", "T1", "ZZ"}
# Counters surfaced in report.json so the gate's impact is visible per run.
BURST_FAILS = 0
WEB_FAILS = 0


@dataclass
class Result:
    proxy: Proxy
    ip: str
    country: str
    latency_ms: float
    tcp_ms: float | None
    speed_mbps: float
    probes_ok: int = 1
    probes_total: int = 1
    burst_ok: bool = True
    burst_mbps: float = 0.0
    web_ok: bool = True
    # A config confirmed working from a real RU allowlist connection. Such
    # entries bypass the runner's liveness gate and are shown first.
    custom_name: str = ""
    verified: bool = False
    explore: bool = False
    source: str = ""

    @property
    def tech(self) -> int:
        """Rough resistance to 2026 Russian DPI: higher is generally more robust.

        TSPU increasingly detects VLESS Reality by traffic behaviour, so XHTTP
        and TLS-over-WebSocket/CDN are preferred over plain Reality.
        """
        if self.proxy.protocol == "vless":
            stream = self.proxy.outbound.get("streamSettings", {})
            network = str(stream.get("network") or "tcp").lower()
            security = str(stream.get("security") or "").lower()
            if network in ("xhttp", "splithttp"):
                return 5
            if network in ("ws", "httpupgrade") and security == "tls":
                return 4
            if security == "reality":
                return 3
            if security == "tls":
                return 2
            return 1
        if self.proxy.protocol in ("hysteria2", "tuic"):
            return 3
        if self.proxy.protocol == "trojan":
            return 2
        return 0  # plain shadowsocks / vmess without TLS

    @property
    def score(self) -> float:
        """Selection score: measured throughput only.

        Real-world feedback shows protocol choice does not predict liveness on
        Russian carriers (vmess/ss/hysteria2 often work while some vless nodes
        are blocked), so no protocol bias is applied.
        """
        return self.speed_mbps

    @property
    def rank(self) -> tuple[float, float]:
        """Higher is better: lower latency first, then higher throughput.

        Throughput is measured through free nodes and is often 0 even when the
        tunnel works, so latency is the primary signal.
        """
        return (-self.latency_ms, self.speed_mbps)


# --------------------------------------------------------------------------- #
def tcp_latency(host: str, port: int, timeout: float) -> float | None:
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return (time.perf_counter() - started) * 1000.0
    except OSError:
        return None


def _curl(
    port: int,
    url: str,
    timeout: float,
    extra: list[str] | None = None,
    accept_partial: bool = False,
) -> str | None:
    cmd = [
        config.CURL_BIN,
        "-sS",
        "--max-time",
        str(timeout),
        "--socks5-hostname",
        f"127.0.0.1:{port}",
    ]
    if extra:
        cmd += extra
    cmd.append(url)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 6,
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
        )
    except Exception:  # noqa: BLE001
        return None
    if proc.returncode != 0 and not (accept_partial and proc.stdout):
        return None
    return proc.stdout


def _split_time(out: str | None) -> tuple[str, float]:
    if not out:
        return "", 0.0
    body, marker, tail = out.rpartition("__TIME__")
    if not marker:
        return out, 0.0
    try:
        return body, float(tail.strip() or 0.0)
    except ValueError:
        return body, 0.0


def _identity(port: int) -> tuple[str, str, float] | None:
    # One quick probe decides whether the tunnel is usable at all. If even this
    # fails we stop immediately instead of burning three timeouts on a dead node.
    out = _curl(port, CLOUDFLARE_TRACE, config.TRACE_TIMEOUT, ["-w", "\n__TIME__%{time_total}"])
    if out is None:
        return None

    body, seconds = _split_time(out)
    ip = ""
    country = ""
    latency_ms = seconds * 1000.0

    fields: dict[str, str] = {}
    for line in body.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    if fields.get("ip"):
        ip = fields["ip"]
        country = fields.get("loc", "").upper()

    if not ip:
        out = _curl(port, IPINFO_JSON, config.TRACE_TIMEOUT, ["-w", "\n__TIME__%{time_total}"])
        body, seconds = _split_time(out)
        if body:
            try:
                data = json.loads(body)
                ip = str(data.get("ip") or "")
                country = str(data.get("country") or "").upper()
                latency_ms = seconds * 1000.0
            except Exception:  # noqa: BLE001
                pass

    if not ip:
        out = _curl(port, IPAPI_JSON, config.TRACE_TIMEOUT, ["-w", "\n__TIME__%{time_total}"])
        body, seconds = _split_time(out)
        if body:
            try:
                data = json.loads(body)
                ip = str(data.get("query") or "")
                country = str(data.get("countryCode") or "").upper()
                latency_ms = seconds * 1000.0
            except Exception:  # noqa: BLE001
                pass

    if not ip:
        return None

    if country in INVALID_COUNTRIES:
        country = _lookup_country(ip) or "XX"

    return ip, country, latency_ms


def _lookup_country(ip: str) -> str:
    """Direct (non-tunnelled) country lookup used only as a fallback."""
    try:
        proc = subprocess.run(
            [
                config.CURL_BIN,
                "-sS",
                "--max-time",
                "6",
                f"http://ip-api.com/json/{ip}?fields=countryCode",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            errors="replace",
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            return str(json.loads(proc.stdout).get("countryCode") or "").upper()
    except Exception:  # noqa: BLE001
        pass
    return ""


def _burst(port: int) -> tuple[bool, float]:
    """Download a fixed 32 KiB chunk through the tunnel.

    A tiny trace response proves nothing about real payload: free nodes are often
    frozen or shaped after the first few KB. Returning the whole chunk is the
    cheapest honest proof that the tunnel actually carries data.
    """
    url = f"https://speed.cloudflare.com/__down?bytes={config.BURST_BYTES}"
    out = _curl(
        port,
        url,
        config.BURST_TIMEOUT,
        ["-o", _DEVNULL, "-w", "__BURST__%{size_download} %{time_total}"],
        accept_partial=True,
    )
    if not out:
        return False, 0.0
    _, marker, tail = out.rpartition("__BURST__")
    if not marker:
        return False, 0.0
    try:
        size_text, time_text = tail.split()
        size = int(float(size_text))
        seconds = max(float(time_text), 0.001)
    except (ValueError, TypeError):
        return False, 0.0
    return size >= config.BURST_BYTES, round(size * 8.0 / seconds / 1_000_000.0, 3)


def _web(port: int) -> bool:
    """Reach an ordinary non-Cloudflare site, so 'CF-only' nodes are visible."""
    out = _curl(port, "https://example.com/", config.BURST_TIMEOUT)
    return bool(out and "Example Domain" in out)


def _speed(port: int) -> float:
    best = 0.0
    for template in SPEED_URLS[:2]:
        url = template.format(bytes=config.SPEED_BYTES)
        out = _curl(
            port,
            url,
            config.SPEED_TIMEOUT,
            ["-o", _DEVNULL, "-w", "__SPEED__%{speed_download}"],
            accept_partial=True,
        )
        if not out:
            continue
        _, marker, tail = out.rpartition("__SPEED__")
        if not marker:
            continue
        try:
            bytes_per_second = float(tail.strip() or 0.0)
        except ValueError:
            continue
        mbps = bytes_per_second * 8.0 / 1_000_000.0
        if mbps > best:
            best = mbps
        if best > 0:
            break
    return round(best, 3)


def test_proxy(
    proxy: Proxy,
    socks_port: int,
    tcp_ms: float | None = None,
    measure_speed: bool = True,
    probes: int = 1,
    require_speed: bool = False,
    burst: bool = False,
) -> Result | None:
    """Bring the tunnel up and return measured data, or None if it is dead.

    With ``probes > 1`` the same tunnel is exercised several times with a pause
    in between; the config is accepted only if *every* probe succeeds. This is
    the final quality gate for the "best" subscriptions.
    """
    with running_engine(proxy, socks_port) as listening:
        if not listening:
            return None

        ok = 0
        latencies: list[float] = []
        ip = ""
        country = ""
        for attempt in range(max(1, probes)):
            if attempt:
                time.sleep(config.VALIDATE_GAP)
            identity = _identity(socks_port)
            if identity is None:
                continue
            ok += 1
            found_ip, found_country, found_latency = identity
            if not ip:
                ip, country = found_ip, found_country
            latencies.append(found_latency)

        if ok < max(1, probes):
            return None

        burst_ok = True
        burst_mbps = 0.0
        web_ok = True
        if burst:
            burst_ok, burst_mbps = _burst(socks_port)
            web_ok = _web(socks_port) if config.BURST_WEB_CHECK else True
            if not burst_ok:
                global BURST_FAILS
                BURST_FAILS += 1
                return None

        speed = _speed(socks_port) if measure_speed else 0.0
        if require_speed and speed < config.MIN_SPEED_MBPS:
            return None

        latency = sorted(latencies)[len(latencies) // 2] if latencies else 0.0
        return Result(
            proxy=proxy,
            ip=ip,
            country=country,
            latency_ms=round(latency, 1),
            tcp_ms=round(tcp_ms, 1) if tcp_ms is not None else None,
            speed_mbps=speed,
            probes_ok=ok,
            probes_total=max(1, probes),
            burst_ok=burst_ok,
            burst_mbps=burst_mbps,
            web_ok=web_ok,
        )