"""Fetch and parse every configured source subscription."""
from __future__ import annotations

import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from . import config
from .sharelinks import Proxy, parse_line, split_subscription

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)


@dataclass
class SourceStat:
    id: str
    type: str
    url_used: str | None
    links: int
    parsed: int
    unsupported: int


def _download(url: str, timeout: float) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def _fetch_source(source: dict) -> tuple[dict, list[str], str | None]:
    urls = [source["url"], *source.get("fallbacks", [])]
    for url in urls:
        for _ in range(2):
            try:
                text = _download(url, config.FETCH_TIMEOUT)
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
                continue
            except Exception:  # noqa: BLE001
                continue
            links = split_subscription(text)
            if links:
                return source, links, url
    return source, [], None


def collect(
    types: set[str] | None = None,
    skip_ids: set[str] | None = None,
) -> tuple[list[Proxy], list[SourceStat], list[str]]:
    """Download all sources in parallel and return unique proxies + stats.

    ``skip_ids`` additionally suppresses sources that are in a cooldown (see
    :class:`scripts.state.SourcesState`); user-managed ``DISABLED_SOURCES`` is
    always honoured on top of it.
    """
    disabled = config.DISABLED_SOURCES | (skip_ids or set())
    selected = [
        s
        for s in config.SOURCES
        if s["id"] not in disabled and (types is None or s["type"] in types)
    ]

    raw: list[tuple[dict, list[str], str | None]] = []
    errors: list[str] = []
    with ThreadPoolExecutor(max_workers=min(16, len(selected) or 1)) as pool:
        futures = {pool.submit(_fetch_source, source): source for source in selected}
        for future in as_completed(futures):
            source = futures[future]
            try:
                raw.append(future.result())
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{source['id']}: {exc}")
                raw.append((source, [], None))

    by_key: dict[str, Proxy] = {}
    stats: list[SourceStat] = []

    # Sort by source id so a config shared by several sources is always
    # attributed to the same source (stable per-source budget and stats).
    for source, links, url_used in sorted(raw, key=lambda item: item[0]["id"]):
        parsed = 0
        unsupported = 0
        for line in links:
            proxy = parse_line(line, source["type"], source["id"])
            if proxy is None:
                unsupported += 1
                continue
            parsed += 1
            existing = by_key.get(proxy.key)
            if existing is None:
                proxy.types = {source["type"]}
                by_key[proxy.key] = proxy
            else:
                existing.types.add(source["type"])
        stats.append(
            SourceStat(
                id=source["id"],
                type=source["type"],
                url_used=url_used,
                links=len(links),
                parsed=parsed,
                unsupported=unsupported,
            )
        )
        if url_used is None:
            errors.append(f"{source['id']}: source unreachable")

    return list(by_key.values()), stats, errors