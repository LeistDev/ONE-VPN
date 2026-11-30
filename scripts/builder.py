"""Subscription rendering: country naming, best-of selection, file output."""
from __future__ import annotations

import json
import os
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import config
from .checker import Result
from .sharelinks import rename

_COUNTRIES: dict[str, str] | None = None


def countries() -> dict[str, str]:
    global _COUNTRIES
    if _COUNTRIES is None:
        path = config.DATA_DIR / "countries_ru.json"
        try:
            _COUNTRIES = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            _COUNTRIES = {}
    return _COUNTRIES


def flag(code: str) -> str:
    code = (code or "").upper()
    if len(code) != 2 or not code.isalpha():
        return "🌐"
    return chr(0x1F1E6 + ord(code[0]) - 65) + chr(0x1F1E6 + ord(code[1]) - 65)


def has_flag(name: str) -> bool:
    """True when the name already contains a regional-indicator flag emoji."""
    return any(0x1F1E6 <= ord(ch) <= 0x1F1FF for ch in name or "")


def with_globe(name: str) -> str:
    """Prefix a globe when a display name carries no country flag."""
    return name if has_flag(name) else f"🌐 {name}"


def country_label(code: str) -> str:
    code = (code or "").upper()
    return countries().get(code) or code or "Unknown"


def display_name(code: str, kind: str) -> str:
    """kind is 'black' or 'white'."""
    label = country_label(code)
    if kind == "black":
        return f"{flag(code)} {label} ⚡️"
    return f"{flag(code)} {label} LTE  📶"


def _country_order(code: str) -> str:
    return country_label(code).lower()


def best_per_country(results: list[Result]) -> list[Result]:
    best: dict[str, Result] = {}
    for result in results:
        current = best.get(result.country)
        if current is None or result.rank > current.rank:
            best[result.country] = result
    return list(best.values())


def top_per_country(results: list[Result], limit: int = 1) -> list[Result]:
    """Keep the first `limit` results of each country (results are pre-sorted)."""
    kept: list[Result] = []
    seen: Counter[str] = Counter()
    for result in results:
        if seen[result.country] >= limit:
            continue
        seen[result.country] += 1
        kept.append(result)
    return kept


def render(entries: list[tuple[Result, str]], title: str, unique_names: bool) -> str:
    """Render a subscription. Each entry is (result, kind) with kind black/white."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# profile-title: {title}",
        "# profile-update-interval: 1",
        f"# Updated: {now}",
        f"# Configs: {len(entries)}",
        "",
    ]

    ordered = sorted(
        entries,
        key=lambda item: (
            0
            if getattr(item[0], "verified", False)
            else 1
            if getattr(item[0], "explore", False)
            else 2,
            _country_order(item[0].country),
            item[1],
            -item[0].speed_mbps,
            item[0].latency_ms,
        ),
    )
    counts = Counter(item[0].country for item in entries)
    seen: Counter[str] = Counter()

    for result, kind in ordered:
        base = getattr(result, "custom_name", "") or display_name(result.country, kind)
        if unique_names and counts[result.country] > 1:
            seen[result.country] += 1
            name = f"{base} #{seen[result.country]}"
        else:
            name = base
        lines.append(rename(result.proxy.raw, name))

    return "\n".join(lines).rstrip() + "\n"


def write_text(path: Path, text: str) -> None:
    """Atomic write (temp file + replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)