"""Engine (xray / sing-box) config generation and process management."""
from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import tempfile
import time
from typing import Iterator

from . import config
from .sharelinks import Proxy

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def build_config(proxy: Proxy, socks_port: int) -> dict:
    """Return a full engine config exposing one SOCKS5 inbound -> one outbound."""
    if proxy.engine == "xray":
        return {
            "log": {"loglevel": "error"},
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": True},
                }
            ],
            "outbounds": [proxy.outbound],
        }
    # sing-box
    return {
        "log": {"level": "error", "timestamp": True},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            }
        ],
        "outbounds": [proxy.outbound],
    }


def _engine_binary(proxy: Proxy) -> str:
    return config.XRAY_BIN if proxy.engine == "xray" else config.SINGBOX_BIN


def wait_port(port: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.05)
    return False


@contextlib.contextmanager
def running_engine(proxy: Proxy, socks_port: int) -> Iterator[bool]:
    """Start the engine, yield whether the SOCKS port came up, always clean up."""
    cfg = build_config(proxy, socks_port)
    fd, path = tempfile.mkstemp(prefix="onevpn_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False)

        proc = subprocess.Popen(
            [_engine_binary(proxy), "run", "-c", path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )
        try:
            deadline = time.monotonic() + config.STARTUP_TIMEOUT
            listening = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:  # engine rejected the config
                    break
                try:
                    with socket.create_connection(("127.0.0.1", socks_port), timeout=0.4):
                        listening = True
                        break
                except OSError:
                    time.sleep(0.05)
            yield listening
        finally:
            with contextlib.suppress(Exception):
                proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=3)
    finally:
        with contextlib.suppress(Exception):
            os.remove(path)