# ONE-VPN

**🌐 Language: [Русский](README.md) | English**

A technical measurement project: it collects publicly available proxy configurations, tests their
reachability through a real tunnel and publishes the results as lists. Every hour GitHub Actions
rebuilds six ready-to-use subscriptions; the exit country is derived from the real IP address.

> **Notice.** This project is not a VPN service. It does not sell, advertise or provide access, does
> not own any servers and does not encourage the use of VPN. All material is provided “as is” for
> informational and research purposes only. Use may be restricted by the law of your country; you are
> responsible for how you use it. If you do not agree, close this page. The full text is in the
> “Disclaimer” section below.

---

## 📥 Subscriptions

| # | Subscription | What's inside | Link |
|:-:|:--|:--|:--|
| 1 | **BEST (black + white)** | One server per country for black-list mode **and** white-list (allowlist) mode | [`1-best-all.txt`](https://raw.githubusercontent.com/LeistDev/ONE-VPN/main/subscriptions/1-best-all.txt) |
| 2 | **BEST black list** | One server per country for black-list mode | [`2-best-blacklist.txt`](https://raw.githubusercontent.com/LeistDev/ONE-VPN/main/subscriptions/2-best-blacklist.txt) |
| 3 | **BEST white list** | One server per country for white-list (allowlist) mode | [`3-best-whitelist.txt`](https://raw.githubusercontent.com/LeistDev/ONE-VPN/main/subscriptions/3-best-whitelist.txt) |
| 4 | **FULL white list** | Every verified server for white-list (allowlist) mode | [`4-full-whitelist.txt`](https://raw.githubusercontent.com/LeistDev/ONE-VPN/main/subscriptions/4-full-whitelist.txt) |
| 5 | **FULL black list** | Every verified server for black-list mode | [`5-full-blacklist.txt`](https://raw.githubusercontent.com/LeistDev/ONE-VPN/main/subscriptions/5-full-blacklist.txt) |
| 6 | **BEST extended** | Up to 12 servers per country (black + white) — extended version of the compact list | [`6-best-all-extended.txt`](https://raw.githubusercontent.com/LeistDev/ONE-VPN/main/subscriptions/6-best-all-extended.txt) |

**BEST** — a compact list. For **black** lists it carries **exactly 1 best server per country**, with no
cap on the number of countries (80 countries give 80 entries). **White**-list servers are not subject to
that rule: they are all shown (up to the subscription limit) even when a country repeats.
**BEST extended** — up to **12 servers per country**: more fallbacks for strict carriers. **FULL** — all
configs that passed the checks (sorted by country and speed).

> 💡 The full lists contain more entries: the client tests each one locally and shows the result.

### How to use the subscription files

1. Copy the link of the subscription you need.
2. In your client choose “Add subscription” / “Import from URL” and paste the link.
3. Enable automatic subscription updates (hourly) — the file is refreshed on the project side.

Supported clients: **Karing, v2rayNG, v2rayN, Happ, Streisand, v2RayTun, V2Box, Clash Verge Rev,
Clash Mi, Throne, Shadowrocket** and any client that understands
`vless:// / vmess:// / trojan:// / ss:// / hysteria2:// / tuic://` share links.

---

## 🏷️ Server naming

Each server name is the country flag, the Russian country name, and the list type:

- black-list mode: `🇩🇪 Германия ⚡️`
- white-list (allowlist) mode: `🇩🇪 Германия LTE  📶`

In full subscriptions, where a country has several servers, an index is appended:
`🇩🇪 Германия ⚡️ #1`, `🇩🇪 Германия ⚡️ #2`, and so on. The country is derived from the **real exit
IP address**, not from the original config name.

---

## ⚙️ How it works

```
Open sources (black + white)
        │  download + parse share links
        ▼
Unique configs (dedupe by protocol / server / parameters)
        │  fast TCP pre-check to drop obviously dead endpoints
        ▼
Real tunnel test (xray-core / sing-box)
        │  • start a SOCKS proxy for every config
        │  • query an IP echo endpoint → real exit IP + country
        │  • download a test file → throughput in Mbit/s
        ▼
Alive configs + country + speed + latency
        │  group by country, pick the best one per country
        ▼
6 ready subscriptions in the subscriptions/ folder
```

Key points:

- **Real traffic is tested, not just “is the port open”.** Many DPI systems let the handshake
  through but throttle the data — such a config is treated as dead.
- **The country comes from the actual exit IP** (via an IP echo inside the tunnel), so the flag and
  name always match the real server.
- **Dead and slow configs never reach the subscriptions.** A config is alive when an internet
  response comes back through it.
- **A failed run never overwrites the previous files** — the subscription stays on the last working
  version.
- **Where the test runs.** By default testing happens on a GitHub Actions runner (outside Russia).
  That is fine for black lists, but white lists behave differently per carrier. For the most
  accurate results you can attach a self-hosted runner located in Russia and set the repository
  variable `RUNNER_LABEL` to its label — the workflow picks it up automatically.

### Why a server from the subscription may not work

Testing runs on a GitHub runner (outside Russia), while Russian mobile carriers apply DPI/TSPU
that block some configs which work fine from abroad. Therefore:

- in **white-list mode** use the `📶` configs — subscriptions `3-best-whitelist` and
  `4-full-whitelist`;
- the best servers pass a final **2-probe** check; unstable ones are dropped and replaced by the
  next server of that country;
- `1-best-all` is compact (1 server per country); `6-best-all-extended` keeps up to 12 per country
  when you need more fallbacks;
- **throughput is no longer a hard requirement**: speed tests through free nodes often return 0 even
  when the tunnel works, so such servers are no longer discarded;
- for maximum accuracy you can run the test from Russia: a self-hosted runner + the `RUNNER_LABEL`
  repository variable.

### How white-list servers are selected

White subscriptions use a **static L3 gate**: a config's entry IP must belong to community-maintained
whitelisted CIDR lists (hxehex + ancored + d010b), **minus** subnets that have already been removed
from the whitelist (`d010b/whitelist_no_more`). This is a hard requirement: in allowlist mode the
operator drops everything outside the whitelisted CIDR before any protocol inspection. On the
current sources, ~2225 of 6291 "white" configs pass the gate — the rest were false positives.

SNI is recorded for information only (some operators filter by IP alone, and requiring a whitelisted
SNI would drop working nodes). White subscriptions may therefore be small or empty — that is more
honest than hundreds of dead servers.

### Manually confirmed nodes (✅ / 🌐)

Allowlist access can only be verified from a Russian network, so nodes confirmed by hand from a phone
are stored in `data/ru_verified.json` and placed at the top of the white subscriptions:

- **✅** — the node was confirmed by a real connection and stays listed until it is reported dead; the
  runner cannot re-check allowlist access, so these entries have no timer;
- **🌐** — the server has no specific country in its name (for example `🌐 ✅ LTE VK`); it is not an
  error but a marker that the country is not part of the display name;
- a node is removed only when it is reported dead — it goes to `data/ru_failed.json` and is not
  offered again for twelve hours.

The rest of the list is still rebuilt every hour from fresh sources: parsing, L3 gate, three probes,
real exit IP and country.

The rest of the list is still rebuilt every hour from fresh sources: parsing, L3 gate, three probes,
real exit IP and country.

### Russian gate for black lists

The GitHub runner cannot see the Russian network, so nodes that are dead for Russia used to pass the
checks. The final black lists (`1-best-all`, `2-best-blacklist`) are now additionally verified from
Russia through free public Globalping probes:

- three Russian probes open TCP to each node's `host:port`;
- a node is dropped only if **no** probe could establish TCP;
- TCP is judged, not TLS: Shadowsocks, VMess without TLS, Hysteria2 and TUIC never finish TLS even on
  a perfectly healthy node;
- verdicts are cached for six hours (`data/ru_gate.json`), and API errors never drop a node
  (fail open).

This removes nodes blocked in Russia at IP/port level. Data-level freezes (a stall after 16–20 KB)
are invisible from outside and are not caught by this gate.

### Payload gate: a node must actually carry data

A 200-byte answer proves nothing: many free nodes freeze or get shaped after the first few KB. The
final check therefore downloads **32 KiB** through the tunnel from `speed.cloudflare.com` and
requires the full size (8 seconds by default, i.e. a floor of about 32 kbit/s). `example.com` is
also fetched so nodes that only proxy Cloudflare are visible; for now that is recorded in the report
(`web_ok`) rather than used as a hard gate.

The gate runs only on final candidates, not on the mass sweep, otherwise the hourly run would not fit
in its budget.

### Stability history and source auto-pause

- **Stability beats luck.** The bot keeps `data/health.json`: a config that passed the final check
  several runs in a row moves up in BEST, while a flapping one moves down.
- **Sources that return nothing several runs in a row** are automatically paused for a few runs
  (`data/sources_state.json`) and then retried — no manual action, so a fixed source comes back on
  its own.
- **The test budget is split across sources**, so one huge list cannot swallow the whole limit and
  starve the others.

### Schedule

The workflow runs **twice an hour** (`cron: 13 * * * *` and `cron: 43 * * * *`), offset from the top of
the hour because that is GitHub's busiest slot. Note that GitHub's **built-in scheduler is best-effort**:
the `schedule` event can be delayed by hours and dropped entirely, and young or low-activity
repositories are queued with the lowest priority. That is why the in-repo cron is kept only as a free
backup and reliable refreshes are driven by an external scheduler (see below). The `concurrency` group
keeps runs from overlapping and the freshness check skips duplicate work, so with a full cycle of
10–25 minutes and a hard 55-minute timeout:

- subscriptions refresh at least once an hour even if one run is dropped;
- a slow run never piles up on top of the next one;
- if a fresh config fails validation, the previous subscription file is kept instead of being
  overwritten with an empty one.

You can trigger it manually via **Actions → Update VPN subscriptions → Run workflow**.

### Reliable hourly runs (external trigger)

If the Actions tab shows runs only every few hours instead of hourly, that is a limitation of GitHub's
scheduler, not a configuration error. The workflow can be started from outside in two ways:

1. **`workflow_dispatch`** — `POST /repos/LeistDev/ONE-VPN/actions/workflows/update.yml/dispatches`
   with body `{"ref":"main"}`;
2. **`repository_dispatch`** — `POST /repos/LeistDev/ONE-VPN/dispatches` with body
   `{"event_type":"refresh-subscriptions"}`.

One-time setup (free):

1. Create a **fine-grained personal access token**: Settings → Developer settings → Personal access
   tokens → Fine-grained tokens. Scope it to the `ONE-VPN` repository only, permission
   **Actions: Read and write**.
2. Register a free account at [cron-job.org](https://cron-job.org) (or UptimeRobot, Google Cloud
   Scheduler, etc.) and create a job:
   - URL: `https://api.github.com/repos/LeistDev/ONE-VPN/actions/workflows/update.yml/dispatches`
   - Method: `POST`
   - Headers:
     - `Accept: application/vnd.github+json`
     - `Authorization: Bearer YOUR_TOKEN`
     - `X-GitHub-Api-Version: 2022-11-28`
   - Body: `{"ref":"main"}`
   - Schedule: every hour (e.g. at `:17`).
3. Test it by hand with the same request:

   ```bash
   curl -i -X POST \
     -H "Accept: application/vnd.github+json" \
     -H "Authorization: Bearer YOUR_TOKEN" \
     -H "X-GitHub-Api-Version: 2022-11-28" \
     https://api.github.com/repos/LeistDev/ONE-VPN/actions/workflows/update.yml/dispatches \
     -d '{"ref":"main"}'
   ```

   A `204 No Content` response means the run has been queued.
4. You can keep the built-in cron: the freshness guard prevents it from duplicating the work.

---

## 🗂️ Sources

Configs are collected from open repositories and public subscriptions:

- `igareck/vpn-configs-for-russia` — black/white lists (VLESS, Shadowsocks, Hysteria2, etc.);
- `barry-far/V2ray-config` — Sub1…Sub8;
- `FLAT447/v2ray-lists` — BLACK_FULL / WHITE_FULL;
- `aneek0/goida-vpn-configs` — goida mirrors;
- `whoahaow/rjsxrd` — bypass-all.
- New white-list sources (verified 2026-11-29): `pie-with-jam/PulseProxy` (file 30),
  `coloramamoe/vless-parser`, `wlunlocker/vpn-configs`, `zieng2/wl`, `Diversan313/apex-parser`,
  `indelingDanil/MyAppVPN-subs` (mobile). They add ~500 CIDR-valid configs on top of the previous set.

The full list, including fallback URLs, lives in [`scripts/config.py`](scripts/config.py).
Direct GitHub raw fallbacks are configured for links that go through a translation proxy.

---

## 🧱 Repository layout

```
.github/workflows/update.yml   # hourly run, engine install, commit
scripts/
  config.py                    # sources, limits, settings, subscription list
  sources.py                   # download and parse subscriptions
  sharelinks.py                # vless/vmess/trojan/ss/hysteria2/tuic parser
  engines.py                   # xray-core / sing-box config generation
  checker.py                   # real test: IP, country, latency, speed
  builder.py                   # naming, best-of selection, file output
  whitelist.py                 # static L3 gate for whitelisted CIDRs
  state.py                     # stability history and source cooldowns
  main.py                      # orchestrator
data/countries_ru.json         # country codes → Russian names
data/health.json               # per-config pass history between runs
data/sources_state.json        # auto-pause of sources with zero yield
subscriptions/                 # ready subscriptions + report.json
```

---

## 🖥️ Running locally

Requirements: `python 3.11+`, `curl`, and the [xray-core](https://github.com/XTLS/Xray-core/releases)
and [sing-box](https://github.com/SagerNet/sing-box/releases) binaries.

```bash
# Linux / macOS
export XRAY_BIN=/path/to/xray
export SINGBOX_BIN=/path/to/sing-box

python -m scripts.main                 # full run, writes subscriptions
python -m scripts.main --dry-run       # do not write files
python -m scripts.main --type white --limit 10 --no-speed   # quick check
```

```powershell
# Windows (PowerShell)
$env:XRAY_BIN="C:\path\to\xray.exe"
$env:SINGBOX_BIN="C:\path\to\sing-box.exe"
python -m scripts.main --type white --limit 10 --no-speed --dry-run
```

Tuning (concurrency, timeouts, limits) is done through environment variables — see
[`scripts/config.py`](scripts/config.py). Each run writes `subscriptions/report.json` (how many
configs were fetched, how many are alive, per-country breakdown, source errors).

---

## ⚠️ Disclaimer

**Status.** This is an independent technical project that measures the reachability of publicly
published proxy configurations. It is not a VPN service, provider, vendor or advertiser, owns and
operates no servers, sells no access and accepts no payment.

**What this project does not do:**

- it does not advertise VPN services and does not encourage or incite their use;
- it does not list VPN advantages or compare services as a product;
- it does not explain methods of bypassing blocks and gives no instructions for them;
- it does not offer access for sale, affiliate links, promo codes or payments;
- it does not guarantee availability, speed, anonymity or confidentiality.

**Sources.** All configurations are taken from publicly available sources and belong to their authors.
The project does not verify the lawfulness of their origin and claims no rights to them. Mentioning a
third-party project does not imply affiliation or endorsement.

**Nature of the material.** Automated test results are provided “as is”, without any warranty. Data may
be incomplete, outdated or wrong, and false positives are possible. This is not legal advice and not a
guide to action.

**User responsibility.** Any use of the material is at your own risk and on your own responsibility. You
must comply with the law of your jurisdiction. If using these configurations is prohibited or restricted
where you live, do not use them. The author is not liable for the actions of third parties or for the
consequences of using the material.

**Privacy.** Public configurations provide no privacy guarantee: the node operator can technically see
the traffic passing through it. Do not use such configurations for sensitive data.

**Rights holders and regulators.** If any material infringes your rights or legal requirements, open an
issue and the relevant file or entry will be removed.

**Licence.** The project source code is released under the MIT licence (see `LICENSE`). The licence
covers the code only and grants no rights to the configurations themselves: they belong to their
authors and are published here as automatically collected links.

**Age and territory.** The material is intended for adults in jurisdictions where its distribution and
use are lawful. If that is not your case, close this page.

---

**Caveat.** A disclaimer reduces the risk of the material being classified as advertising or
incitement, but it does not remove legal requirements and does not guarantee that no claims will be
made. If this matters to you, consult a lawyer.