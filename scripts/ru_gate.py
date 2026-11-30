"""Russian-vantage reachability gate via the free Globalping API.

A black-list config that is unreachable at TCP level from Russian networks cannot
work for a Russian user, no matter how well it answers from the GitHub runner.
This module asks volunteer probes inside Russia to open TCP to a node's
host:port and drops nodes that no Russian probe could reach.

Only TCP reachability is judged. TLS is deliberately ignored: for Shadowsocks,
VMess-without-TLS, Hysteria2 and TUIC a TLS handshake never completes even on a
perfectly healthy node, so `status != finished` is not a failure signal here.
"""
from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import config

API = "https://api.globalping.io/v1/measurements"
_socket_timeout = 30
# Filled by filter_entries so the run report can show what the gate did.
LAST_RUN: dict = {"checked": 0, "dropped": 0, "kept": 0, "unknown": 0}


def _request(url: str, method: str = "GET", body: dict | None = None, timeout: int = 30) -> tuple[int | None, object]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "one-vpn-ru-gate/1.0",
        },
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(400).decode("utf-8", "replace")
    except (urllib.error.URLError, socket.timeout, TimeoutError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _probe(host: str, port: int, probes: int) -> tuple[int | None, int]:
    """Return (tcp_ok, total) for one target, or (None, 0) if the API failed."""
    status, created = _request(
        API,
        "POST",
        {
            "type": "http",
            "target": host,
            "locations": [{"country": "RU"}],
            "limit": probes,
            "measurementOptions": {"protocol": "HTTPS", "port": port, "request": {"method": "HEAD"}},
        },
    )
    if status not in (200, 202) or not isinstance(created, dict) or not created.get("id"):
        return None, 0
    measurement = created["id"]
    for _ in range(12):
        time.sleep(2)
        status, result = _request(f"{API}/{measurement}")
        if not isinstance(result, dict) or result.get("status") not in ("finished", "failed"):
            continue
        tcp_ok = 0
        total = 0
        for item in result.get("results", []):
            total += 1
            timings = (item.get("result") or {}).get("timings") or {}
            if timings.get("tcp") is not None:
                tcp_ok += 1
        return tcp_ok, total
    return None, 0


def _load_cache() -> dict:
    try:
        return json.loads(config.RU_GATE_FILE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _fresh(entry: dict, now: datetime) -> bool:
    try:
        checked = datetime.fromisoformat(str(entry.get("checked")))
        if checked.tzinfo is None:
            checked = checked.replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return (now - checked).total_seconds() <= config.RU_GATE_TTL_HOURS * 3600


def filter_entries(entries: list, log=print) -> list:
    """Drop black-list configs that no Russian probe could reach over TCP."""
    if not entries or not config.RU_GATE_ENABLED:
        return entries

    now = datetime.now(timezone.utc)
    cache = _load_cache()
    targets = cache.setdefault("targets", {})

    wanted: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for result in entries:
        key = (result.proxy.host, result.proxy.port)
        if key in seen:
            continue
        seen.add(key)
        cache_key = f"{key[0]}:{key[1]}"
        if cache_key not in targets or not _fresh(targets[cache_key], now):
            wanted.append(key)

    wanted = wanted[: config.RU_GATE_MAX_TARGETS]
    if wanted:
        log(f"RU gate: checking {len(wanted)} targets from Russian probes")
        with ThreadPoolExecutor(max_workers=max(1, config.RU_GATE_CONCURRENCY)) as pool:
            outcomes = list(pool.map(lambda item: _probe(item[0], item[1], config.RU_GATE_PROBES), wanted))
        for (host, port), (tcp_ok, total) in zip(wanted, outcomes):
            if tcp_ok is None:
                continue  # fail open: keep the config, do not cache the failure
            targets[f"{host}:{port}"] = {
                "checked": now.isoformat(timespec="seconds"),
                "tcp": tcp_ok,
                "total": total,
            }
        cache["updated"] = now.isoformat(timespec="seconds")
        try:
            config.RU_GATE_FILE.write_text(
                json.dumps(cache, ensure_ascii=False, indent=1), encoding="utf-8"
            )
        except Exception as exc:  # noqa: BLE001
            log(f"RU gate: could not save cache: {exc}")

    kept = []
    dropped = 0
    unknown = 0
    for result in entries:
        entry = targets.get(f"{result.proxy.host}:{result.proxy.port}")
        if entry is None:
            unknown += 1
            kept.append(result)
            continue
        if int(entry.get("tcp") or 0) == 0:
            dropped += 1
            continue
        kept.append(result)

    if dropped or unknown:
        log(f"RU gate: dropped {dropped} unreachable, kept {len(kept)} ({unknown} unchecked)")
    LAST_RUN.update(
        {
            "checked": LAST_RUN["checked"] + (len(kept) - unknown),
            "dropped": LAST_RUN["dropped"] + dropped,
            "kept": LAST_RUN["kept"] + len(kept),
            "unknown": LAST_RUN["unknown"] + unknown,
        }
    )
    return kept