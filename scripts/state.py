"""Run-to-run state persisted in ``data/``.

Two independent pieces of state make the bot more stable across hourly runs:

* :class:`Health` — per-config pass/fail history. Configs that have passed the
  final multi-probe gate several times in a row are promoted in the "best"
  subscriptions, and flapping configs fall back.
* :class:`SourcesState` — consecutive-empty counter per source with a
  self-healing cooldown. A source that returns nothing for several runs is
  paused for a few runs and then retried automatically, so it can recover once
  it is fixed without any manual edit.

Both files live in ``data/`` and are committed by the workflow so the state
survives between short-lived GitHub runners.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import config


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - a missing/corrupt file just means "no history"
        return {}
    return data if isinstance(data, dict) else {}


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    tmp.replace(path)


class Health:
    """Per-config success history keyed by :attr:`Proxy.key`."""

    def __init__(self, data: dict | None = None):
        self.configs: dict[str, dict] = {}
        self._seen: set[str] = set()
        for key, value in (data or {}).get("configs", {}).items():
            if isinstance(value, dict):
                self.configs[key] = {
                    "pass": int(value.get("pass", 0)),
                    "fail": int(value.get("fail", 0)),
                    "streak": int(value.get("streak", 0)),
                    "last": float(value.get("last", 0)),
                }

    @classmethod
    def load(cls) -> "Health":
        return cls(_read(config.HEALTH_FILE))

    def streak(self, key: str) -> int:
        item = self.configs.get(key)
        return item["streak"] if item else 0

    def record(self, key: str, ok: bool) -> None:
        # A config can appear in both the black and the white pass of one run;
        # count it only once so its streak grows at the same rate as the rest.
        if key in self._seen:
            return
        self._seen.add(key)
        item = self.configs.setdefault(
            key, {"pass": 0, "fail": 0, "streak": 0, "last": 0.0}
        )
        item["last"] = time.time()
        if ok:
            item["pass"] += 1
            item["streak"] += 1
        else:
            item["fail"] += 1
            item["streak"] = 0

    def prune(self) -> None:
        cutoff = time.time() - config.HEALTH_TTL_DAYS * 86400
        self.configs = {
            key: value for key, value in self.configs.items() if value["last"] >= cutoff
        }
        if len(self.configs) > config.HEALTH_MAX_ENTRIES:
            newest = sorted(
                self.configs.items(), key=lambda item: item[1]["last"], reverse=True
            )
            self.configs = dict(newest[: config.HEALTH_MAX_ENTRIES])

    def save(self) -> None:
        self.prune()
        _write(config.HEALTH_FILE, {"version": 1, "configs": self.configs})


class SourcesState:
    """Consecutive-empty tracking with a self-healing per-source cooldown."""

    def __init__(self, data: dict | None = None):
        self.sources: dict[str, dict] = {}
        for key, value in (data or {}).get("sources", {}).items():
            if isinstance(value, dict):
                self.sources[key] = {
                    "zero_streak": int(value.get("zero_streak", 0)),
                    "cooldown": int(value.get("cooldown", 0)),
                }

    @classmethod
    def load(cls) -> "SourcesState":
        return cls(_read(config.SOURCES_STATE_FILE))

    def cooling(self) -> set[str]:
        """Source ids paused for this run."""
        return {key for key, value in self.sources.items() if value["cooldown"] > 0}

    def tick(self, eligible: set[str], attempted: set[str]) -> None:
        """Decay the cooldown of every eligible source that was not fetched."""
        for key, item in self.sources.items():
            if item["cooldown"] > 0 and key in eligible and key not in attempted:
                item["cooldown"] -= 1

    def update(self, stats) -> None:
        """Fold this run's per-source stats back into the counters."""
        for stat in stats:
            item = self.sources.setdefault(
                stat.id, {"zero_streak": 0, "cooldown": 0}
            )
            healthy = stat.url_used is not None and stat.parsed > 0
            if healthy:
                item["zero_streak"] = 0
                item["cooldown"] = 0
                continue
            item["zero_streak"] += 1
            if item["zero_streak"] >= config.AUTO_DISABLE_AFTER:
                item["cooldown"] = config.AUTO_DISABLE_COOLDOWN
                item["zero_streak"] = 0

    def paused_ids(self) -> list[str]:
        return sorted(key for key, value in self.sources.items() if value["cooldown"] > 0)

    def save(self) -> None:
        _write(config.SOURCES_STATE_FILE, {"version": 1, "sources": self.sources})
