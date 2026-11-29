"""Parse VPN share links into engine-specific outbound configurations.

Supported schemes: vless, vmess, trojan, shadowsocks, hysteria2, tuic.
Xray is used for the TCP family (vless/vmess/trojan/shadowsocks) because it
supports Reality, XHTTP and the modern transports used by most public configs.
sing-box is used for the UDP family (hysteria2/tuic).
"""
from __future__ import annotations

import base64
import hashlib
import json
import urllib.parse as up
from dataclasses import dataclass, field
from typing import Any


class Unsupported(Exception):
    """Raised when a share link uses a protocol/transport we cannot test."""


@dataclass
class Proxy:
    raw: str
    protocol: str
    name: str
    host: str
    port: int
    engine: str  # "xray" | "sing-box"
    outbound: dict[str, Any]
    source_type: str  # "black" | "white"
    source_id: str
    types: set[str] = field(default_factory=set)
    key: str = ""
    entry_ip: str = ""
    wl_cidr: bool = False
    wl_sni: bool = False

    def __post_init__(self) -> None:
        if not self.key:
            blob = json.dumps(self.outbound, sort_keys=True, ensure_ascii=False)
            self.key = hashlib.sha1(blob.encode("utf-8")).hexdigest()
        if not self.types:
            self.types = {self.source_type}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _b64decode(text: str) -> bytes:
    text = text.strip().replace("-", "+").replace("_", "/")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text)


def _hostport(hostport: str) -> tuple[str, int | None]:
    if hostport.startswith("["):  # IPv6 literal
        host, _, rest = hostport.partition("]")
        host = host[1:]
        raw_port = rest.lstrip(":")
        return host, int(raw_port) if raw_port.isdigit() else None
    if ":" in hostport:
        host, raw_port = hostport.rsplit(":", 1)
        return host, int(raw_port) if raw_port.isdigit() else None
    return hostport, None


def _split_uri(uri: str) -> tuple[str, str, str, int | None, str, str]:
    """Manual split that tolerates `/`, `+` and `=` inside credentials.

    Returns (scheme, userinfo, host, port, query, fragment).
    """
    scheme, _, rest = uri.partition("://")
    rest, _, fragment = rest.partition("#")
    rest, _, query = rest.partition("?")
    if "@" in rest:
        userinfo, hostport = rest.rsplit("@", 1)
    else:
        userinfo, hostport = "", rest
    hostport = hostport.split("/", 1)[0]  # drop an optional path component
    host, port = _hostport(hostport)
    return scheme.lower(), userinfo, host, port, query, fragment


def _query(query: str) -> dict[str, str]:
    parsed = up.parse_qs(query, keep_blank_values=True)
    # lower-case keys because share links mix `allowInsecure` / `serviceName`
    return {k.lower(): v[0] for k, v in parsed.items()}


def _truthy(value: str | None) -> bool:
    return str(value).lower() in ("1", "true", "yes", "on")


def _alpn(value: str | None) -> list[str]:
    return [item for item in (value or "").split(",") if item]


def _xray_stream(q: dict[str, str], host: str, default_security: str = "none") -> dict:
    network = (q.get("type") or "tcp").lower()
    security = (q.get("security") or default_security).lower()
    sni = q.get("sni") or q.get("host") or host
    fingerprint = q.get("fp") or "chrome"
    alpn = _alpn(q.get("alpn"))

    stream: dict[str, Any] = {"network": network, "security": security}

    if security == "tls":
        tls: dict[str, Any] = {
            "serverName": sni,
            "allowInsecure": _truthy(q.get("allowinsecure") or q.get("insecure")),
            "fingerprint": fingerprint,
        }
        if alpn:
            tls["alpn"] = alpn
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": sni,
            "fingerprint": fingerprint,
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", ""),
        }

    if network == "ws":
        stream["wsSettings"] = {
            "path": q.get("path") or "/",
            "headers": {"Host": q.get("host") or host},
        }
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("servicename") or q.get("path") or ""}
    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": q.get("path") or "/",
            "host": q.get("host") or host,
        }
    elif network in ("xhttp", "splithttp"):
        stream["network"] = network
        stream["xhttpSettings"] = {
            "path": q.get("path") or "/",
            "host": q.get("host") or host,
            "mode": q.get("mode") or "auto",
        }
    elif network in ("h2", "http"):
        stream["httpSettings"] = {
            "path": q.get("path") or "/",
            "host": [q.get("host") or host],
        }
    elif network == "tcp" and (q.get("headertype") or "") == "http":
        stream["tcpSettings"] = {
            "header": {
                "type": "http",
                "request": {
                    "path": [q.get("path") or "/"],
                    "headers": {"Host": [q.get("host") or host]},
                },
            }
        }
    return stream


# --------------------------------------------------------------------------- #
# per-protocol parsers
# --------------------------------------------------------------------------- #
def _parse_vless(uri: str) -> tuple[str, dict, str, int, str]:
    _, userinfo, host, port, query, fragment = _split_uri(uri)
    if not host or not port:
        raise Unsupported("vless: missing host/port")
    q = _query(query)
    outbound = {
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [
                        {
                            "id": up.unquote(userinfo),
                            "encryption": "none",
                            "flow": q.get("flow") or "",
                        }
                    ],
                }
            ]
        },
        "streamSettings": _xray_stream(q, host),
    }
    return "vless", outbound, host, port, up.unquote(fragment)


def _parse_vmess(uri: str) -> tuple[str, dict, str, int, str]:
    body = uri[len("vmess://") :].split("#", 1)[0].split("?", 1)[0]
    data = json.loads(_b64decode(body).decode("utf-8", "replace"))
    host = str(data.get("add") or "")
    port = int(data.get("port") or 443)
    if not host:
        raise Unsupported("vmess: missing host")

    q = {
        "type": str(data.get("net") or "tcp"),
        "security": "tls" if str(data.get("tls") or "").lower() in ("tls", "reality") else "none",
        "sni": str(data.get("sni") or data.get("host") or host),
        "fp": str(data.get("fp") or "chrome"),
        "alpn": str(data.get("alpn") or ""),
        "host": str(data.get("host") or host),
        "path": str(data.get("path") or "/"),
        "servicename": str(data.get("path") or ""),
    }
    outbound = {
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [
                        {
                            "id": str(data.get("id") or ""),
                            "alterId": int(data.get("aid") or 0),
                            "security": str(data.get("scy") or "auto"),
                        }
                    ],
                }
            ]
        },
        "streamSettings": _xray_stream(q, host),
    }
    return "vmess", outbound, host, port, str(data.get("ps") or "")


def _parse_trojan(uri: str) -> tuple[str, dict, str, int, str]:
    _, userinfo, host, port, query, fragment = _split_uri(uri)
    if not host or not port:
        raise Unsupported("trojan: missing host/port")
    q = _query(query)
    outbound = {
        "protocol": "trojan",
        "settings": {
            "servers": [
                {"address": host, "port": port, "password": up.unquote(userinfo)}
            ]
        },
        "streamSettings": _xray_stream(q, host, default_security="tls"),
    }
    return "trojan", outbound, host, port, up.unquote(fragment)


def _parse_ss(uri: str) -> tuple[str, dict, str, int, str]:
    _, userinfo, host, port, query, fragment = _split_uri(uri)
    q = _query(query)
    if q.get("plugin"):
        raise Unsupported("shadowsocks: sip003 plugin")

    if not host or not port:
        # legacy form: ss://base64(method:password@host:port)
        raw = uri[len("ss://") :].split("#", 1)[0].split("?", 1)[0]
        decoded = _b64decode(raw).decode("utf-8", "replace")
        if "@" not in decoded:
            raise Unsupported("shadowsocks: cannot parse")
        userinfo, hostport = decoded.split("@", 1)
        host, port = _hostport(hostport.split("/", 1)[0])
        if not host or not port:
            raise Unsupported("shadowsocks: missing host/port")

    if ":" in userinfo:
        method, password = userinfo.split(":", 1)
    else:
        decoded = _b64decode(userinfo).decode("utf-8", "replace")
        if ":" not in decoded:
            raise Unsupported("shadowsocks: cannot parse credentials")
        method, password = decoded.split(":", 1)

    outbound = {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [
                {
                    "address": host,
                    "port": port,
                    "method": up.unquote(method),
                    "password": up.unquote(password),
                }
            ]
        },
    }
    return "ss", outbound, host, port, up.unquote(fragment)


def _parse_hysteria2(uri: str) -> tuple[str, dict, str, int, str]:
    _, userinfo, host, port, query, fragment = _split_uri(uri)
    if not host or not port:
        raise Unsupported("hysteria2: missing host/port")
    q = _query(query)
    alpn = _alpn(q.get("alpn")) or ["h3"]
    tls: dict[str, Any] = {
        "enabled": True,
        "server_name": q.get("sni") or q.get("peer") or host,
        "insecure": _truthy(q.get("insecure") or q.get("allowinsecure")),
        "alpn": alpn,
    }
    outbound: dict[str, Any] = {
        "type": "hysteria2",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "password": up.unquote(userinfo),
        "tls": tls,
    }
    if q.get("obfs"):
        outbound["obfs"] = {
            "type": q["obfs"],
            "password": q.get("obfs-password") or q.get("obfs_password") or "",
        }
    return "hysteria2", outbound, host, port, up.unquote(fragment)


def _parse_tuic(uri: str) -> tuple[str, dict, str, int, str]:
    _, userinfo, host, port, query, fragment = _split_uri(uri)
    if not host or not port:
        raise Unsupported("tuic: missing host/port")
    uuid, _, password = userinfo.partition(":")
    q = _query(query)
    outbound = {
        "type": "tuic",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": up.unquote(uuid),
        "password": up.unquote(password),
        "tls": {
            "enabled": True,
            "server_name": q.get("sni") or host,
            "insecure": _truthy(q.get("insecure") or q.get("allowinsecure")),
            "alpn": _alpn(q.get("alpn")) or ["h3"],
        },
        "congestion_control": q.get("congestion_control") or "bbr",
        "udp_relay_mode": q.get("udp_relay_mode") or "native",
    }
    return "tuic", outbound, host, port, up.unquote(fragment)


_PARSERS = {
    "vless://": (_parse_vless, "xray"),
    "vmess://": (_parse_vmess, "xray"),
    "trojan://": (_parse_trojan, "xray"),
    "ss://": (_parse_ss, "xray"),
    "hysteria2://": (_parse_hysteria2, "sing-box"),
    "hy2://": (_parse_hysteria2, "sing-box"),
    "tuic://": (_parse_tuic, "sing-box"),
}


def parse_line(line: str, source_type: str, source_id: str) -> Proxy | None:
    """Parse one share link, returning a Proxy or None if unsupported/invalid."""
    line = line.strip()
    if not line:
        return None
    for prefix, (parser, engine) in _PARSERS.items():
        if line.lower().startswith(prefix):
            try:
                protocol, outbound, host, port, name = parser(line)
            except (Unsupported, ValueError, KeyError, IndexError, TypeError):
                return None
            except Exception:  # noqa: BLE001 - never let one bad link kill a run
                return None
            return Proxy(
                raw=line,
                protocol=protocol,
                name=name,
                host=host,
                port=int(port),
                engine=engine,
                outbound=outbound,
                source_type=source_type,
                source_id=source_id,
            )
    return None


# --------------------------------------------------------------------------- #
# subscription text decoding
# --------------------------------------------------------------------------- #
def split_subscription(text: str) -> list[str]:
    """Return the list of share links from a raw subscription body."""
    lines = [ln.strip() for ln in text.splitlines()]
    links = [ln for ln in lines if "://" in ln and not ln.startswith("#")]
    if links:
        return links

    # Whole-body base64 subscription.
    compact = "".join(ln for ln in lines if not ln.startswith("#")).strip()
    if not compact:
        return []
    try:
        decoded = _b64decode(compact).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return []
    return [ln.strip() for ln in decoded.splitlines() if "://" in ln and not ln.startswith("#")]


# --------------------------------------------------------------------------- #
# renaming (fragment / vmess `ps`)
# --------------------------------------------------------------------------- #
def rename(line: str, name: str) -> str:
    """Rewrite the display name of a share link, keeping everything else intact."""
    if line.lower().startswith("vmess://"):
        # Some sources append a non-standard query (e.g. "?fp=chrome") after the
        # base64 payload; strip it so the re-encoded link stays valid.
        body = line[len("vmess://") :].split("#", 1)[0].split("?", 1)[0]
        try:
            data = json.loads(_b64decode(body).decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            return line
        data["ps"] = name
        encoded = base64.b64encode(
            json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        return "vmess://" + encoded

    base = line.split("#", 1)[0]
    return base + "#" + up.quote(name, safe="")