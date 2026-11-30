"""ONE-VPN collector: fetch -> test -> rank -> build 6 subscriptions."""
from __future__ import annotations

import argparse
import asyncio
import errno
import hashlib
import json
import queue
import socket
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from . import builder, checker, config, ru_gate, sources, state, whitelist
from .sharelinks import parse_line

try:  # keep Windows consoles from crashing on emoji in log output
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except Exception:  # noqa: BLE001
    pass


def log(message: str) -> None:
    print(message, flush=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ONE-VPN config collector")
    parser.add_argument(
        "--type",
        choices=["all", "black", "white"],
        default="all",
        help="restrict which sources to fetch",
    )
    parser.add_argument("--limit", type=int, default=0, help="cap candidates after pre-check")
    parser.add_argument("--concurrency", type=int, default=0)
    parser.add_argument("--no-speed", action="store_true", help="skip throughput test")
    parser.add_argument("--skip-tcp", action="store_true", help="skip the TCP pre-check")
    parser.add_argument("--dry-run", action="store_true", help="do not write subscription files")
    return parser.parse_args()


def tcp_check_all(proxies: list) -> tuple[dict, set]:
    """Fast async pre-check.

    Returns (latency_map, dead_set). A target that times out is NOT marked dead
    (it may just be slow or filtered) so it is still tested for real. Targets
    that fail DNS resolution or actively refuse the connection are dead.
    The whole phase is bounded by PRECHECK_TOTAL_TIMEOUT.
    """
    pairs = sorted({(p.host, p.port) for p in proxies})
    log(f"TCP pre-check: {len(pairs)} unique endpoints")
    latency: dict[tuple[str, int], float] = {}
    dead: set[tuple[str, int]] = set()

    async def runner() -> None:
        sem = asyncio.Semaphore(config.TCP_CONCURRENCY)

        async def one(host: str, port: int) -> None:
            async with sem:
                started = time.perf_counter()
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port), config.TCP_TIMEOUT
                    )
                    latency[(host, port)] = (time.perf_counter() - started) * 1000.0
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:  # noqa: BLE001
                        pass
                except asyncio.TimeoutError:
                    return
                except socket.gaierror:
                    dead.add((host, port))
                except ConnectionRefusedError:
                    dead.add((host, port))
                except OSError as exc:
                    if exc.errno in (
                        errno.ECONNREFUSED,
                        errno.EHOSTUNREACH,
                        errno.ENETUNREACH,
                        errno.EACCES,
                    ):
                        dead.add((host, port))
                except Exception:  # noqa: BLE001 - never abort the whole pre-check
                    return

        try:
            await asyncio.wait_for(
                asyncio.gather(*(one(host, port) for host, port in pairs)),
                config.PRECHECK_TOTAL_TIMEOUT,
            )
        except asyncio.TimeoutError:
            log("TCP pre-check reached its time budget; rest kept as candidates")

    asyncio.run(runner())
    return latency, dead


def load_verified() -> dict:
    """Load configs confirmed working from a real RU allowlist connection."""
    path = config.DATA_DIR / "ru_verified.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}
    return {item["key"]: item for item in data.get("configs", []) if item.get("key")}


def _failed_data() -> dict:
    try:
        return json.loads(config.FAILED_FILE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _fresh_stamps(mapping: dict) -> set[str]:
    now = datetime.now(timezone.utc)
    ttl = config.FAILED_HOST_TTL_HOURS * 3600
    fresh: set[str] = set()
    for item, when in (mapping or {}).items():
        try:
            stamp = datetime.fromisoformat(str(when))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
        except ValueError:
            fresh.add(item)
            continue
        if (now - stamp).total_seconds() <= ttl:
            fresh.add(item)
    return fresh


def load_failed() -> set[str]:
    """Hosts that recently failed a real RU allowlist test."""
    return _fresh_stamps(_failed_data().get("hosts") or {})


def load_failed_keys() -> set[str]:
    """Individual configs that failed a real RU allowlist test."""
    return _fresh_stamps(_failed_data().get("keys") or {})


def build_verified(proxies: list, entries: dict) -> list:
    """Turn verified entries into Result objects.

    ``RU_VERIFIED_TTL_HOURS`` of 0 keeps them until they are reported dead, which
    is what allows the white lists to stay usable without constant phone tests.
    Older entries are still kept but labelled as stale.
    """
    if not entries:
        return []
    by_key = {proxy.key: proxy for proxy in proxies}
    now = datetime.now(timezone.utc)
    ttl = config.RU_VERIFIED_TTL_HOURS * 3600
    fresh = config.RU_VERIFIED_FRESH_HOURS * 3600
    failed_keys = load_failed_keys()
    results = []
    expired = 0
    stale = 0
    for key, meta in entries.items():
        if key in failed_keys:
            continue
        age = None
        confirmed = meta.get("confirmed")
        if confirmed:
            try:
                when = datetime.fromisoformat(str(confirmed))
                if when.tzinfo is None:
                    when = when.replace(tzinfo=timezone.utc)
                age = (now - when).total_seconds()
                if ttl > 0 and age > ttl:
                    expired += 1
                    continue
            except ValueError:
                age = None
        proxy = by_key.get(key) or parse_line(str(meta.get("url") or ""), "white", "verified")
        if proxy is None:
            continue
        result = checker.Result(
            proxy=proxy,
            ip=str(meta.get("ip") or ""),
            country=str(meta.get("country") or "ZZ"),
            latency_ms=0.0,
            tcp_ms=None,
            speed_mbps=0.0,
        )
        name = str(meta.get("name") or "✅ LTE  📶")
        if age is not None and age > fresh:
            name = name.replace("✅", "⏳", 1)
            stale += 1
        result.custom_name = name
        result.source = str(meta.get("source") or "")
        result.verified = True
        results.append(result)
    if expired:
        log(f"Verified RU configs expired (>{config.RU_VERIFIED_TTL_HOURS:g}h): {expired}")
    if stale:
        log(f"Verified RU configs not re-tested for >{config.RU_VERIFIED_FRESH_HOURS:g}h: {stale} (shown as stale)")
    return results


def lint_reject(proxy) -> str:
    """Reject configs that cannot work for any client, before spending a probe."""
    if not (0 < proxy.port < 65536):
        return "bad port"
    outbound = proxy.outbound
    try:
        if proxy.protocol in ("vless", "vmess"):
            user = outbound["settings"]["vnext"][0]["users"][0]
            if not user.get("id"):
                return "no uuid"
        elif proxy.protocol in ("trojan", "ss"):
            server = outbound["settings"]["servers"][0]
            if not server.get("password"):
                return "no password"
    except (KeyError, IndexError, TypeError):
        return "malformed"
    stream = outbound.get("streamSettings") or {}
    if str(stream.get("security") or "").lower() == "reality":
        if not (stream.get("realitySettings") or {}).get("publicKey"):
            return "reality without pbk"
    return ""


def pbk_of(proxy) -> str:
    """Reality public key, which identifies a working server family."""
    stream = proxy.outbound.get("streamSettings") or {}
    return str((stream.get("realitySettings") or {}).get("publicKey") or "")


def build_explore(proxies: list, verified: list, alive_keys: set[str], limit: int) -> list:
    """Pick a rotating set of likely white candidates the runner cannot reach.

    Russian allowlist hosting is often unreachable from the GitHub runner, so a
    failed runner probe does not mean the config is dead. Each run exposes a
    small, scored, rotating subset for real-device testing instead of thousands
    of unverified configs.
    """
    if limit <= 0:
        return []
    vkeys = {result.proxy.key for result in verified}
    hosts = {result.proxy.host for result in verified}
    failed = load_failed()
    snis = {whitelist.sni_of(result.proxy) for result in verified}
    # Real RU tests showed the SNI alone predicts nothing: the same SNI on a
    # random host is dead. What did correlate was the publisher (source) and the
    # reality public key, i.e. "belongs to the same working server family".
    good_sources = {getattr(r, "source", "") for r in verified} - {""}
    good_pbks = {pbk_of(result.proxy) for result in verified} - {""}
    failed_keys = load_failed_keys()
    pending = [
        proxy
        for proxy in proxies
        if proxy.wl_cidr
        and proxy.key not in alive_keys
        and proxy.key not in vkeys
        and proxy.key not in failed_keys
        and proxy.host not in failed
    ]

    def is_high(proxy) -> bool:
        """Same host or same reality key as a config that is known to work."""
        return proxy.host in hosts or pbk_of(proxy) in good_pbks

    hour = time.strftime("%Y%m%d%H")

    def scan_score(proxy) -> int:
        """Rough prior for a white candidate that is not part of a known family."""
        value = 0
        if proxy.wl_sni:
            value += 2
        if whitelist.sni_of(proxy) in snis:
            value += 1
        stream = proxy.outbound.get("streamSettings") or {}
        if str(stream.get("security")).lower() in ("reality", "tls"):
            value += 1
        if pbk_of(proxy):
            value += 1
        return value

    if config.WHITE_EXPLORE_HIGH_ONLY:
        high = [proxy for proxy in pending if is_high(proxy)]
        if config.WHITE_SCAN_ENABLED and len(high) < limit:
            rest = [proxy for proxy in pending if not is_high(proxy)]
            rest.sort(
                key=lambda proxy: (
                    -scan_score(proxy),
                    hashlib.sha1(f"{proxy.key}{hour}".encode()).hexdigest(),
                )
            )
            pending = high + rest[: max(0, limit - len(high))]
        else:
            pending = high

    def score(proxy) -> int:
        value = 0
        if proxy.host in hosts:
            value += 10
        if proxy.source_id in good_sources:
            value += 5
        if pbk_of(proxy) in good_pbks:
            value += 4
        if whitelist.sni_of(proxy) in snis:
            value += 1
        if proxy.wl_sni:
            value += 1
        stream = proxy.outbound.get("streamSettings") or {}
        if str(stream.get("security")).lower() in ("tls", "reality"):
            value += 1
        if str(stream.get("network") or "tcp").lower() in ("tcp", "raw", "ws", "grpc"):
            value += 1
        return value

    pending.sort(
        key=lambda proxy: (
            -score(proxy),
            hashlib.sha1(f"{proxy.key}{hour}".encode()).hexdigest(),
        )
    )
    results = []
    per_host: dict[str, int] = {}
    for proxy in pending:
        if per_host.get(proxy.host, 0) >= config.WHITE_EXPLORE_PER_HOST:
            continue
        per_host[proxy.host] = per_host.get(proxy.host, 0) + 1
        result = checker.Result(
            proxy=proxy, ip="", country="ZZ", latency_ms=0.0, tcp_ms=None, speed_mbps=0.0
        )
        # High tier = the same host or the same reality key as a config that is
        # known to work. Low tier = only the publisher matches, so it is a lottery.
        high = is_high(proxy)
        result.custom_name = f"{'🎯' if high else '🆕'} LTE {proxy.key[:6]} 📶"
        result.explore = True
        results.append(result)
        if len(results) >= limit:
            break
    return results


def fill_best_all(black: list, black_ext: list, limit: int, per_endpoint: int) -> list:
    """One best per country, topped up with the next best servers up to ``limit``."""
    base = black[:limit]
    if len(base) >= limit:
        return base
    taken = {result.proxy.key for result in base}
    extras = [result for result in black_ext if result.proxy.key not in taken]
    return cap_endpoints([*base, *extras], per_endpoint, limit)


def cap_endpoints(items: list, per_endpoint: int, limit: int) -> list:
    """Take at most ``per_endpoint`` entries per host:port, up to ``limit``."""
    counts: dict[tuple[str, int], int] = {}
    out = []
    for result in items:
        endpoint = (result.proxy.host, result.proxy.port)
        if counts.get(endpoint, 0) >= per_endpoint:
            continue
        counts[endpoint] = counts.get(endpoint, 0) + 1
        out.append(result)
        if len(out) >= limit:
            break
    return out


def budget(pool: list, cap: int, key) -> list:
    """Trim a candidate pool to ``cap`` without starving any single source.

    Every source is guaranteed up to ``MIN_TESTS_PER_SOURCE`` of its best
    candidates; the remaining budget is filled with the globally best (lowest
    latency) configs. This stops one huge list from swallowing the whole limit
    while still preferring configs that are most likely to be alive.
    """
    ordered = sorted(pool, key=key)
    if len(ordered) <= cap:
        return ordered
    groups: dict[str, list] = {}
    for proxy in ordered:
        groups.setdefault(proxy.source_id, []).append(proxy)
    floor = min(config.MIN_TESTS_PER_SOURCE, max(1, cap // len(groups)))
    chosen: dict[str, object] = {}
    for items in groups.values():
        for proxy in items[:floor]:
            chosen.setdefault(proxy.key, proxy)
    if len(chosen) < cap:
        for proxy in ordered:
            if proxy.key in chosen:
                continue
            chosen[proxy.key] = proxy
            if len(chosen) >= cap:
                break
    return sorted(chosen.values(), key=key)[:cap]


def select_validated(
    results: list,
    ports: queue.Queue,
    concurrency: int,
    per_country: int,
    per_endpoint: int = 2,
    health: object | None = None,
    probes: int | None = None,
) -> list:
    """Re-test the best candidate of every country several times.

    For each country the candidates are tried in quality order (DPI-resistant
    protocol first, then measured speed). A server is kept only if the final
    multi-probe gate passes; if the top one is unstable, the next one is tried.
    """
    if not results:
        return []

    grouped: dict[str, list] = {}
    for result in results:
        grouped.setdefault(result.country, []).append(result)

    def sort_key(result: object):
        if health is None:
            return result.rank
        bonus = min(health.streak(result.proxy.key), config.HEALTH_MAX_STREAK_BONUS)
        return (bonus, *result.rank)

    for country in grouped:
        grouped[country].sort(key=sort_key, reverse=True)

    deadline = time.time() + config.VALIDATE_TOTAL_TIMEOUT
    countries = list(grouped.keys())
    per_country = max(1, per_country)

    def work(country: str) -> list:
        selected = []
        tried = 0
        endpoints: dict[tuple[str, int], int] = {}
        groups: dict[str, int] = {}
        for candidate in grouped[country]:
            if len(selected) >= per_country:
                break
            if tried >= config.MAX_TRIES_PER_COUNTRY:
                break
            if time.time() > deadline:
                break
            endpoint = (candidate.proxy.host, candidate.proxy.port)
            if endpoints.get(endpoint, 0) >= per_endpoint:
                continue
            group = pbk_of(candidate.proxy)
            if group and groups.get(group, 0) >= config.MAX_PER_GROUP:
                continue
            tried += 1
            socks_port = ports.get()
            try:
                validated = checker.test_proxy(
                    candidate.proxy,
                    socks_port,
                    candidate.tcp_ms,
                    measure_speed=True,
                    probes=probes or config.VALIDATE_PROBES,
                    require_speed=False,
                    burst=config.BURST_ENABLED,
                )
            except Exception:  # noqa: BLE001
                validated = None
            finally:
                ports.put(socks_port)
            if validated is not None:
                selected.append(validated)
                endpoints[endpoint] = endpoints.get(endpoint, 0) + 1
                if group:
                    groups[group] = groups.get(group, 0) + 1
            if health is not None:
                health.record(candidate.proxy.key, validated is not None)
        return selected

    kept: list = []
    done = 0
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        for country_results in pool.map(work, countries):
            done += 1
            kept.extend(country_results)
            if done % 10 == 0 or done == len(countries):
                log(f"  validated {done}/{len(countries)} countries, kept {len(kept)} servers")
    return kept


def main() -> int:
    args = parse_args()
    started = time.time()
    concurrency = args.concurrency or config.CONCURRENCY
    types = None if args.type == "all" else {args.type}

    # 1. fetch + parse -------------------------------------------------------
    health = state.Health.load() if config.HEALTH_ENABLED else None
    sources_state = state.SourcesState.load()
    cooling = sources_state.cooling()
    if cooling:
        log(f"Sources in cooldown, skipped this run: {', '.join(sorted(cooling))}")
    proxies, stats, errors = sources.collect(types=types, skip_ids=cooling)
    log(f"Fetched {sum(s.links for s in stats)} links, {len(proxies)} unique testable configs")
    for stat in stats:
        flag = "ok " if stat.url_used else "ERR"
        log(
            f"  [{flag}] {stat.id:<30} type={stat.type:<5} "
            f"links={stat.links:<5} parsed={stat.parsed:<5} unsupported={stat.unsupported}"
        )

    # 1a. source cooldowns (self-healing auto-disable) -----------------------
    attempted = {s.id for s in stats}
    eligible = {
        s["id"]
        for s in config.SOURCES
        if s["id"] not in config.DISABLED_SOURCES
        and (types is None or s["type"] in types)
    }
    sources_state.tick(eligible, attempted)
    sources_state.update(stats)
    paused = sources_state.paused_ids()
    if paused:
        log(f"Sources paused after repeated empty runs: {', '.join(paused)}")
    if not args.dry_run:
        sources_state.save()

    verified = build_verified(proxies, load_verified())
    if verified:
        log(f"Verified RU configs: {len(verified)} (bypass runner liveness gate)")

    def merge_verified(base: list) -> list:
        if not verified:
            return base
        keys = {result.proxy.key for result in verified}
        return [*verified, *(r for r in base if r.proxy.key not in keys)]

    # 1b. white-list static gate --------------------------------------------
    matcher = None
    white_proxies = [p for p in proxies if "white" in p.types]
    wl_cidr_ok = 0
    wl_sni_ok = 0
    if config.WHITELIST_GATE and white_proxies:
        matcher = whitelist.Matcher.load()
        if not matcher.ok:
            log("Whitelist lists unavailable - gate disabled for this run")
            matcher = None
        else:
            with ThreadPoolExecutor(max_workers=32) as pool_wl:
                list(pool_wl.map(lambda p: whitelist.classify(p, matcher), white_proxies))
            wl_cidr_ok = sum(1 for p in white_proxies if p.wl_cidr)
            wl_sni_ok = sum(1 for p in white_proxies if p.wl_sni)
            log(
                f"Whitelist gate: {wl_cidr_ok}/{len(white_proxies)} white configs "
                f"in whitelisted CIDR, {wl_sni_ok} also with whitelisted SNI"
            )

    if not proxies:
        log("No configs fetched. Keeping existing subscriptions untouched.")
        return 1

    base = proxies
    if matcher is not None:
        # White-only configs outside a whitelisted CIDR cannot pass the operator's
        # L3 filter, so do not even spend a TCP probe on them.
        base = [p for p in proxies if ("black" in p.types) or p.wl_cidr]

    before_lint = len(base)
    base = [p for p in base if not lint_reject(p)]
    if before_lint != len(base):
        log(f"Lint: dropped {before_lint - len(base)} structurally broken configs")

    # 2. cheap reachability pre-check ---------------------------------------
    if args.skip_tcp:
        latency_map: dict = {}
        dead: set = set()
    else:
        latency_map, dead = tcp_check_all(base)

    pool = [p for p in base if (p.host, p.port) not in dead]
    reachable_cfgs = sum(1 for p in pool if (p.host, p.port) in latency_map)
    dead_cfgs = sum(1 for p in proxies if (p.host, p.port) in dead)
    unknown = len(pool) - reachable_cfgs
    log(f"Pre-check: {reachable_cfgs} reachable, {dead_cfgs} dead, {unknown} unknown (kept)")

    def tcp_key(proxy):
        value = latency_map.get((proxy.host, proxy.port))
        return (0, value) if value is not None else (1, 1e9)

    cap = config.MAX_TESTS_PER_TYPE
    black_candidates = budget([p for p in pool if "black" in p.types], cap, tcp_key)
    white_candidates = budget([p for p in pool if "white" in p.types], cap, tcp_key)

    candidates = list({p.key: p for p in [*black_candidates, *white_candidates]}.values())
    candidates.sort(key=tcp_key)
    if args.limit:
        candidates = candidates[: args.limit]
    log(f"Candidates for full test: {len(candidates)}")

    # 3. real tunnel test ----------------------------------------------------
    ports: queue.Queue[int] = queue.Queue()
    for index in range(concurrency):
        ports.put(config.PORT_BASE + index)

    def worker(proxy):
        socks_port = ports.get()
        try:
            return checker.test_proxy(
                proxy,
                socks_port,
                latency_map.get((proxy.host, proxy.port)),
                measure_speed=not args.no_speed,
            )
        except Exception:  # noqa: BLE001 - a single failure must not stop the run
            return None
        finally:
            ports.put(socks_port)

    results = []
    done = 0
    total = len(candidates)
    with ThreadPoolExecutor(max_workers=concurrency) as pool_exec:
        futures = {pool_exec.submit(worker, proxy): proxy for proxy in candidates}
        for future in as_completed(futures):
            done += 1
            result = future.result()
            if result is not None:
                results.append(result)
            if done % 25 == 0 or done == total:
                log(f"  tested {done}/{total}, alive {len(results)}")

    log(f"Alive (tunnel + exit IP detected): {len(results)}")

    # 4. split by list type + final multi-probe validation -------------------
    all_black = [r for r in results if "black" in r.proxy.types]
    all_white = [
        r
        for r in results
        if "white" in r.proxy.types
        and (matcher is None or r.proxy.wl_cidr)
        and r.proxy.protocol not in ("hysteria2", "tuic")
    ]
    log(f"Black: {len(all_black)} alive | White: {len(all_white)} alive")

    alive_keys = {r.proxy.key for r in all_white}
    failed_hosts = load_failed()
    explore = build_explore(proxies, verified, alive_keys, config.WHITE_EXPLORE_PER_RUN)
    if explore:
        # The runner cannot reach most Russian allowlist hosting, so measure the
        # candidates from Russia instead of guessing.
        explore = ru_gate.filter_entries(explore, log)
    if failed_hosts:
        log(f"Hosts muted after a failed RU test (>{config.FAILED_HOST_TTL_HOURS:g}h): {len(failed_hosts)}")
    if explore:
        log(f"White explore candidates (rotating, unverified): {len(explore)}")

    def merge_special(base: list) -> list:
        special = [*verified, *explore]
        if not special:
            return base
        keys = {r.proxy.key for r in special}
        return [*special, *(r for r in base if r.proxy.key not in keys)]

    log(
        f"Final validation: {config.VALIDATE_PROBES} probes, "
        f"up to {config.BEST_PER_COUNTRY} servers/country (extended), "
        f"{config.BEST_COMPACT_PER_COUNTRY} (compact)"
    )
    best_black_ext = select_validated(
        all_black, ports, config.VALIDATE_CONCURRENCY, config.BEST_PER_COUNTRY, config.MAX_PER_ENDPOINT, health
    )
    best_white_ext = select_validated(
        all_white, ports, config.VALIDATE_CONCURRENCY, config.BEST_PER_COUNTRY,
        config.MAX_PER_ENDPOINT, health, config.WHITE_VALIDATE_PROBES
    )

    if not best_black_ext and all_black:
        log("  no black configs passed the gate, falling back to single-probe best")
        best_black_ext = builder.best_per_country(all_black)
    if not best_white_ext and all_white:
        log("  no white configs passed the gate, falling back to single-probe best")
        best_white_ext = builder.best_per_country(all_white)

    if health is not None and not args.dry_run:
        health.save()

    best_white_ext = merge_verified(best_white_ext)
    best_black = builder.top_per_country(best_black_ext, config.BEST_COMPACT_PER_COUNTRY)
    best_white = builder.top_per_country(best_white_ext, config.BEST_COMPACT_PER_COUNTRY)

    # A black node that Russian probes cannot even open a socket to is useless
    # for this audience, however alive it looks from the runner.
    best_black = ru_gate.filter_entries(best_black, log)

    log(
        f"Validated black: {len(best_black_ext)} extended / {len(best_black)} compact "
        f"| white: {len(best_white_ext)} extended / {len(best_white)} compact"
    )

    def sort_countries(items):
        return sorted(
            items,
            key=lambda r: (
                0
                if getattr(r, "verified", False) and not r.custom_name.startswith("⏳")
                else 1
                if getattr(r, "verified", False)
                else 2
                if getattr(r, "explore", False)
                else 3,
                builder.country_label(r.country).lower(),
            ),
        )

    def combine(black_list, white_list):
        combined: list[tuple[checker.Result, str]] = []
        seen: set[str] = set()
        verified_keys = {result.proxy.key for result in verified}
        for result in sort_countries(black_list):
            if result.proxy.key in seen or result.proxy.key in verified_keys:
                continue
            combined.append((result, "black"))
            seen.add(result.proxy.key)
        for result in sort_countries(white_list):
            if result.proxy.key in seen:
                continue
            combined.append((result, "white"))
            seen.add(result.proxy.key)
        return combined

    white_for_all = cap_endpoints(
        best_white_ext, config.BEST_ALL_WHITE_PER_ENDPOINT, config.BEST_ALL_WHITE_LIMIT
    )
    black_for_all = fill_best_all(
        sort_countries(best_black),
        sort_countries(best_black_ext),
        config.BEST_ALL_BLACK_LIMIT,
        config.MAX_PER_ENDPOINT,
    )
    mixed = [(result, "white") for result in white_for_all] + [
        (result, "black") for result in black_for_all
    ]
    extended = combine(best_black_ext, best_white_ext)

    entries = {
        "1-best-all": (mixed, True),
        "2-best-blacklist": ([(r, "black") for r in sort_countries(best_black)], True),
        "3-best-whitelist": ([(r, "white") for r in sort_countries(best_white)], True),
        "4-full-whitelist": ([(r, "white") for r in sort_countries(merge_special(best_white_ext))], True),
        "5-full-blacklist": ([(r, "black") for r in sort_countries(all_black)], True),
        "6-best-all-extended": (extended, True),
    }

    # 5. render + write ------------------------------------------------------
    written: dict[str, int] = {}
    skipped: list[str] = []
    for name, (items, unique_names) in entries.items():
        meta = config.SUBSCRIPTIONS[name]
        if not items:
            if name in ("3-best-whitelist", "4-full-whitelist") and matcher is not None:
                # Fail closed: publish an explicit empty list instead of keeping
                # stale white configs that are not on a whitelisted CIDR.
                text = builder.render([], meta["title"], True)
                written[name] = 0
                if not args.dry_run:
                    builder.write_text(config.SUBS_DIR / f"{name}.txt", text)
                log(f"  write {name}.txt: 0 verified white servers (gate on)")
                continue
            skipped.append(name)
            log(f"  skip {name}: no alive configs (existing file kept)")
            continue
        text = builder.render(items, meta["title"], unique_names)
        written[name] = len(items)
        if not args.dry_run:
            builder.write_text(config.SUBS_DIR / f"{name}.txt", text)
        log(f"  write {name}.txt: {len(items)} configs")

    # 6. report --------------------------------------------------------------
    best_ext = [*best_black_ext, *best_white_ext]
    alive_by_source = Counter(r.proxy.source_id for r in results)
    black_by_source = Counter(r.proxy.source_id for r in all_black)
    white_by_source = Counter(r.proxy.source_id for r in all_white)
    best_by_source = Counter(r.proxy.source_id for r in best_ext)
    source_report = [
        {
            "id": s.id,
            "type": s.type,
            "url": s.url_used,
            "links": s.links,
            "parsed": s.parsed,
            "unsupported": s.unsupported,
            "alive": alive_by_source.get(s.id, 0),
            "black": black_by_source.get(s.id, 0),
            "white": white_by_source.get(s.id, 0),
            "best": best_by_source.get(s.id, 0),
        }
        for s in stats
    ]

    duration = round(time.time() - started, 1)
    report = {
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "duration_sec": duration,
        "sources": source_report,
        "counts": {
            "unique": len(proxies),
            "reachable": reachable_cfgs,
            "dead": dead_cfgs,
            "unknown": unknown,
            "tested": total,
            "alive": len(results),
            "black": len(all_black),
            "white": len(all_white),
        },
        "countries": {
            "black": dict(Counter(r.country for r in all_black).most_common()),
            "white": dict(Counter(r.country for r in all_white).most_common()),
        },
        "validated": {"black": len(best_black_ext), "white": len(best_white_ext)},
        "validated_countries": {
            "black": len({r.country for r in best_black_ext}),
            "white": len({r.country for r in best_white_ext}),
        },
        "compact": {"black": len(best_black), "white": len(best_white)},
        "health": {
            "enabled": health is not None,
            "tracked": len(health.configs) if health is not None else 0,
        },
        "verified": {
            "active": len(verified),
            "ttl_hours": config.RU_VERIFIED_TTL_HOURS,
            "fresh_hours": config.RU_VERIFIED_FRESH_HOURS,
            "stale": sum(1 for r in verified if r.custom_name.startswith("⏳")),
        },
        "explore": len(explore),
        "failed_hosts_muted": len(failed_hosts),
        "ru_gate": dict(ru_gate.LAST_RUN),
        "payload_gate": {
            "enabled": config.BURST_ENABLED,
            "burst_bytes": config.BURST_BYTES,
            "burst_fails": checker.BURST_FAILS,
        },
        "explore_configs": [
            {
                "id": result.proxy.key[:6],
                "key": result.proxy.key,
                "host": result.proxy.host,
                "port": result.proxy.port,
                "sni": whitelist.sni_of(result.proxy),
                "source": result.proxy.source_id,
                "tier": "high" if result.custom_name.startswith("🎯") else "low",
            }
            for result in explore
        ],
        "sources_paused": paused,
        "whitelist": {
            "total": len(white_proxies),
            "cidr_ok": wl_cidr_ok,
            "sni_ok": wl_sni_ok,
            "alive": len(all_white),
            "gate": matcher is not None,
        },
        "subscriptions": written,
        "skipped": skipped,
        "errors": errors,
    }
    if not args.dry_run:
        builder.write_text(
            config.SUBS_DIR / "report.json",
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        )

    log(f"Done in {duration}s. Subscriptions: {written or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())