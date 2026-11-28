<h1 align="center">MyAppVPN-subs</h1>

<p align="center"><b>Auto-collected VLESS subscription: a bot finds, checks and cleans public servers every few hours.</b></p>

<p align="center">
  <b>English</b> · <a href="README.ru.md">Русский</a>
</p>

<p align="center">
  <a href="https://github.com/indelingDanil/MyAppVPN-subs/tree/output"><img src="https://img.shields.io/github/last-commit/indelingDanil/MyAppVPN-subs/output?label=list%20updated" alt="List last updated"></a>
  <a href="https://github.com/indelingDanil/MyAppVPN-subs/actions/workflows/collect.yml"><img src="https://img.shields.io/github/actions/workflow/status/indelingDanil/MyAppVPN-subs/collect.yml?branch=main&label=collect" alt="collect workflow status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License: MIT"></a>
  <a href="https://t.me/myappvpn_dprog"><img src="https://img.shields.io/badge/Telegram-channel-26A5E4?logo=telegram&logoColor=white" alt="Telegram channel"></a>
</p>

## Subscription links

Use **jsDelivr** first: `raw.githubusercontent.com` is often slow or blocked in Russia.

| File | jsDelivr (recommended) | githack | GitHub raw |
|---|---|---|---|
| `vless.txt` (main list) | [link](https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/vless.txt) | [link](https://raw.githack.com/indelingDanil/MyAppVPN-subs/output/vless.txt) | [link](https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/vless.txt) |
| `reality.txt` (REALITY only) | [link](https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/reality.txt) | [link](https://raw.githack.com/indelingDanil/MyAppVPN-subs/output/reality.txt) | [link](https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/reality.txt) |
| `by-country/<CC>.txt`, e.g. `DE` | [link](https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/by-country/DE.txt) | [link](https://raw.githack.com/indelingDanil/MyAppVPN-subs/output/by-country/DE.txt) | [link](https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/by-country/DE.txt) |
| `all.txt` (every alive server) | [link](https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/all.txt) | [link](https://raw.githack.com/indelingDanil/MyAppVPN-subs/output/all.txt) | [link](https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/all.txt) |

The main link for v2rayNG, Hiddify and similar clients:

```
https://cdn.jsdelivr.net/gh/indelingDanil/MyAppVPN-subs@output/vless.txt
```

**[MyAppVPN](https://github.com/indelingDanil/MyAppVPN)** already has it built in as "MyAppVPN (авто-сбор)" (auto-collected). You can turn it off in Settings → Subscriptions.

### What's in the `output` branch

| File | Contents |
|---|---|
| `vless.txt` / `vless.b64` | Main list: up to 500 servers, ranked by the RU-survivability score (see [Ranking](#ranking)): server IP in an RU-whitelist network, configs from sources that test inside Russia, a passed 128 KB download, port 443, tcp/xhttp and RU-whitelist SNI first; grpc, odd ports, fake SNIs, often-blocked hosters, failed downloads and servers Russian probes can't reach last. Then REALITY before TLS, at most 2 per server IP, at most 15 REALITY per SNI, at most 40 per network (ASN), at most 40 per country, no RU/UA exits. If these caps leave fewer than 500, the skipped servers fill the rest at the end of the file (the per-IP cap is lifted last, the country cap always holds) |
| `reality.txt` / `reality.b64` | REALITY only: up to 500 servers, at most 60 per country, no RU/UA exits |
| `by-country/<CC>.txt` | One file per country (ISO code), up to 500 servers. `RU.txt` exists for whitelist-only networks; `UA` is not published |
| `mobile.txt` / `mobile.b64` | For Russian mobile networks with SNI/IP whitelists. A server gets in if its IP is inside a network from the RU mobile whitelist (any port: whitelist mode filters by destination IP), or it is on port 443 with a TLS/REALITY SNI from the Russian whitelist (yandex, vk, mail.ru, sber, ozon… plus the community SNI list, see Design notes), or it comes from a whitelist list whose author tests it inside Russia (see [Sources](#sources-and-attribution)). Whitelist-IP and RU-tested whitelist servers come first, then the rest by score. Servers no Russian probe could reach are left out. At most 2 per server IP, RU exits included (an RU-hosted IP is often the only one a whitelist lets through), no UA |
| `all.txt` / `all.b64` | Every server that passed the check, in the same order, no line or per-country limit, RU included, no UA. Can be several MB: meant for clients that handle big lists, not for the app |
| `meta.json` | Update time, counts (collected / TCP-alive / xray-alive / published, total / reality / tls / per country), sources used, excluded sources with reasons |
| `stats.md` | The same stats in readable form |

Each file has one `vless://` link per line (the `.b64` files hold the same list in base64). All files except `all.txt` stay under 1 MB. If `all.txt` ever outgrows GitHub's 100 MB file limit, it is split into `all-1.txt`, `all-2.txt`… (listed in `meta.json`); jsDelivr does not serve files over 20 MB, so for a list that big use the githack or GitHub raw link. Server names are rewritten as `🇩🇪 DE reality-0012`, and MyAppVPN reads the country from the flag. Each run replaces the branch with a single commit, and the file paths stay the same.

## How it works

```
discover (weekly) → collect → validate → RU check → publish   (every few hours)
```

1. **Discover.** The bot searches GitHub for repos with public VLESS subscriptions pushed in the last 7 days and pulls raw file links out of them. It accepts a source with at least 20 valid `vless://` lines, or one where at least half the lines look like proxy links. The registry is `registry/sources.json`, up to 300 sources.
2. **Collect.** The bot downloads all sources in parallel, decodes plain or base64 text and parses `vless://` strictly, without executing anything. It keeps only what the app accepts: `tls` or `reality` security (`none` is dropped), supported transports and flows, and a `pbk` key for REALITY. TLS links with certificate checks turned off (`allowInsecure=1` / `insecure=1`) are dropped too: anyone on the path could MITM them. Duplicates are removed by server identity, ignoring the name and the parameter order. There is no limit on how many configs are kept.
3. **Validate.** This step checks liveness only, not speed, because the runners sit in US/EU data centers. Each config gets a TCP connect, then a real request through it with [xray-knife](https://github.com/lilendian0x00/xray-knife). Every collected config is checked: the work is split into parallel jobs (shards) of about 3000 configs, up to 20 of them, and the results are merged before publishing. Configs that pass then download a 128 KB file through the proxy (up to 150 per shard, best first): Russian DPI can freeze a connection after ~16–20 KB while a short ping still passes. From US runners this cannot reproduce Russian blocking, but it catches servers that stall or break on real downloads. A config that passes this check ranks much higher, one that fails ranks much lower (it is not dropped). Configs that stay alive across many runs rank higher. A config that fails 3 checks in a row is re-checked only once a day until it passes again (configs from RU-checked sources are always checked).
4. **RU check.** The US runners can't see Russian IP blocking, so before publishing the bot asks probes inside Russia ([Globalping](https://globalping.io), home-ISP probes) whether they can open a TCP connection to the best-ranked server IP:ports. Each run checks up to 100 endpoints that have no result from the last 24 hours. This is a TCP check only: it can't see TLS/REALITY DPI or mobile whitelists, so a pass proves little. It is used only to push servers down: when no Russian probe can connect, the server drops to the bottom of the lists (it stays in them). Only the server IP and port are sent, nothing else from the config. If the check fails or hits the rate limit, the run goes on without it.
5. **Publish.** Ranking puts the RU-survivability score first (see [Ranking](#ranking)), then REALITY before TLS, then stability, then delay. The country comes from the egress IP, with GeoLite2 as a fallback. The files are checked against the app's format before the push.

`collect.yml` is scheduled every 3 hours, but GitHub often runs scheduled jobs late or skips them, so in practice the list updates every few hours. The "list updated" badge at the top shows the last update.

### Source rules

These rules apply to pinned sources too.

- **Deleted (HTTP 404 / 410 / 451).** The source is excluded from the run at once. The bot re-checks it every run and takes it back on the first 200 response.
- **Stale (not updated for more than 7 days).** The source is excluded until it updates. Freshness comes from the file's last GitHub commit, or the `Last-Modified` header, or the bot's own hash of the content.
- **Failing (3 failed downloads in a row: timeouts, 5xx).** The source rests for 6 hours, then 12, 24, at most 48 between retries; the first successful download brings it back. If the source has mirrors, they are tried before a download counts as failed.
- Non-pinned sources are dropped from the registry when they stay deleted, stay stale for over 30 days, or keep failing or returning no configs.
- Every exclusion and its reason is listed in `stats.md` and `meta.json`.

## Ranking

Every alive config gets one score (`RankScore` in `internal/pipeline/survive.go`). The lists are sorted by it, then REALITY before TLS, then stability, then delay. A weight only moves a config up or down; nothing is dropped for its score. Missing data (no whitelist files, no ASN database, not download-tested, not RU-checked) adds 0.

| Signal | Weight | Data |
|---|---|---|
| Port 443 / any other port | +2 / −2 | link |
| tcp, raw, xhttp, splithttp (ws only with TLS on 443) | +1 | link |
| grpc | −2 | link |
| SNI in the RU whitelist (built-in + community list) | +3 | link, `whitelist.txt` |
| Fake SNI (a label `rkn`, a non-public TLD) | −3 | link |
| Server IP in an RU mobile whitelist network | +5 | `cidrwhitelist.txt`, `ipwhitelist.txt` |
| Listed by a source that tests inside Russia | +3 | `registry/pinned.txt` tag `ru-checked` |
| Hoster often blocked from Russia (high / lower confidence) | −2 / −1 | GeoLite2-ASN |
| Big-brand SNI on a server outside that brand's network | −1 | GeoLite2-ASN |
| 128 KB download through the proxy passed / failed | +4 / −8 | validate (US runners) |
| Some Russian probes could not connect | −1 | RU check |
| No Russian probe could connect | −38 | RU check: below every reachable server |

## Add a source

Open a PR that adds a raw link to [`registry/pinned.txt`](registry/pinned.txt), one link per line. Pinned sources are always collected and never removed automatically, though they are skipped while they return 404 / 410 / 451, are stale or keep failing.

A line can carry optional words after the link: `ru-checked` (the author tests the configs from inside Russia: rank bonus), `whitelist` (an RU mobile-whitelist list: with `ru-checked`, its configs go to `mobile.txt`) and `mirror=<link>` (the same file on another host, tried when the main link fails).

To block a source for good, add it to [`registry/blocklist.txt`](registry/blocklist.txt).

## Sources and attribution

The configs belong to the people who publish them; this bot only re-checks and re-ranks them. The hand-picked sources from [`registry/pinned.txt`](registry/pinned.txt):

| Source | Licence | What we use |
|---|---|---|
| [igareck/vpn-configs-for-russia](https://github.com/igareck/vpn-configs-for-russia) | GPL-3.0 | `BLACK_VLESS_RUS`, `BLACK_VLESS_RUS_mobile`, `Vless-Reality-White-Lists-Rus-Mobile`, `WHITE-CIDR-RU-all`, `WHITE-CIDR-RU-checked`, `WHITE-SNI-RU-all`. The author tests every list from a server in Russia, so these are tagged `ru-checked`; mirrors on [GitLab](https://gitlab.com/igareck/vpn-configs-for-russia) and [Codeberg](https://codeberg.org/igareck/vpn-configs-for-russia) |
| [whoahaow/rjsxrd](https://github.com/whoahaow/rjsxrd) | MIT | `bypass-all`; its hygiene rules (source rest after 3 failed downloads, config rest after 3 failed checks, no insecure TLS) are reimplemented here |
| [kort0881/vpn-vless-configs-russia](https://github.com/kort0881/vpn-vless-configs-russia) | GPL-3.0 (LICENSE file; the README states a different, restricted MIT) | `ru-sni`, `ru-sni-local` |
| [aneek0/goida-vpn-configs](https://github.com/aneek0/goida-vpn-configs) | GPL-3.0 | `githubmirror/26` |
| [FLAT447/v2ray-lists](https://github.com/FLAT447/v2ray-lists) | GPL-3.0 | `BLACK_FULL`, `WHITE_FULL` |
| [histeenn/VLESS-PO-GRIBI](https://github.com/histeenn/VLESS-PO-GRIBI) | MIT | `deploy/sub` |
| [zieng2/wl](https://github.com/zieng2/wl) | none stated | `vless_universal`: input for our own checks only; individual configs that pass are re-published, the file itself is not |

Sources found automatically by `discover` are listed with their repo in `registry/sources.json`.

## ⚠️ Security

Free public servers are run by **unknown people**. They can **log** your traffic, and a TLS server with a swapped certificate can do **MITM**. That's why only `reality` and `tls` are published, but even that guarantees nothing. Don't send passwords, banking data or anything else you care about through these servers.

## Links

- **MyAppVPN app:** [download from Releases](https://github.com/indelingDanil/MyAppVPN/releases/latest)
- **App source code:** [indelingDanil/MyAppVPN-CodeBase](https://github.com/indelingDanil/MyAppVPN-CodeBase)
- **News:** [Telegram channel](https://t.me/myappvpn_dprog)

## Support the project

I plan to keep updating, fixing and improving the app. If it's been useful, a donation helps — I'm saving up for a Mac to try building an iOS version as well.

👉 [Donate via CloudTips (RUB)](https://pay.cloudtips.ru/p/8c90d7a5)

👉 Donate USDT (TON): `UQBi78BaJNXuEXHrP-OhuFAIf29yvpIo1s2agHiTQPB-xWbE`

👉 Donate USDT (TRC20): `TYaGhM39zKXS3g177R6VvBhNLkbsFgYAHj`

👉 Donate BTC (BTC): `bc1qjrtd68le7dcd2h2psqcgmp4nvcp9p092m7ew8z`

👉 Donate USDT (BEP20): `0xB65bb82aB8f85db12b3DEfebE2a4a0b210f097d6`

## Run locally

Needs Go (the version in `go.mod`).

```sh
go run ./cmd/subs collect  --dir work --registry registry          # add --pinned-only for a quick run
go run ./cmd/subs validate --dir work --skip-xray                  # or --xray-knife ./xray-knife
# or sharded, as in CI: one validate per shard, then merge
#   go run ./cmd/subs validate --dir work --skip-xray --shard 0 --shards 2   (and --shard 1)
#   go run ./cmd/subs merge    --dir work --registry registry
go run ./cmd/subs rucheck  --dir work --max 10                     # optional; GLOBALPING_TOKEN=... for higher limits
go run ./cmd/subs publish  --dir work --out work/out --mmdb GeoLite2-Country.mmdb   # download from the P3TERX mirror, or drop --mmdb
go run ./cmd/subs check    --out work/out
GITHUB_TOKEN=... go run ./cmd/subs discover --registry registry --max-repos 20
go test ./...
```

## Design notes

- **Branches.** The lists and the run state (`state/history.json`, `state/sources.json`) live on the `output` branch, which is force-pushed as one commit per run. On `main`, the bots only commit the weekly registry update from `discover.yml` (plus a rare keepalive commit).
- **Sharding.** `collect.yml` runs as three jobs: `collect` (one job), `validate` (a matrix of `ceil(configs / 3000)` jobs, at most 20, each with its own 40-minute limit) and `publish`. A config always lands in the same shard (hash of its identity). Only the `publish` job updates `state/history.json` and the source stats, so the stability ranking works as with a single job. If a shard fails, its configs are left out of that run and their history stays as it was; `stats.md` says which shard is missing.
- **Keepalive.** GitHub disables cron workflows after 60 days without activity. Once a month `keepalive.yml` re-enables them through the API, and it pushes an empty commit only if `main` has had no commits for 45 days.
- **Pinned tools.** `collect.yml` pins xray-knife to one release and checks its sha256. After each publish, the changed files are purged from the jsDelivr cache.
- **RU check.** `subs rucheck` runs in the `publish` job, after `merge`. Globalping allows 250 tests an hour without a token; each endpoint costs 2 (two probes), so a run uses at most 200. With the optional `GLOBALPING_TOKEN` repository secret (a free token from [dash.globalping.io](https://dash.globalping.io/tokens)) the limit is 500 an hour and a run checks up to 200 endpoints. Results are kept for 24 hours in `state/ruvantage.json` on the `output` branch. The step adds 2–8 minutes and is capped at 10; set `RU_VANTAGE: '0'` in `collect.yml` to turn it off. `stats.md` shows how many alive servers are blocked, partly blocked (some probes failed), OK or not checked yet. A fallback to [check-host.net](https://check-host.net) (`--checkhost`, two Russian nodes, at most 20 endpoints) exists but is off in CI.
- **GeoIP.** GeoLite2-Country comes from the [P3TERX/GeoLite.mmdb](https://github.com/P3TERX/GeoLite.mmdb) mirror and is only a fallback. GeoLite2-ASN (same mirror, optional) gives the server's network: hosters often blocked or throttled from Russia (Hetzner, DigitalOcean, OVH, Vultr, Contabo, Scaleway, AWS; Linode, Oracle, Google Cloud as weaker suspects) and a big-brand SNI (apple, cloudflare, microsoft…) on a server outside that brand's network are ranked lower, and `vless.txt` / `reality.txt` keep at most 40 servers per ASN before the file is topped up. GeoLite2 data © MaxMind, CC BY-SA 4.0.
- **RU mobile whitelist data.** Each publish downloads `cidrwhitelist.txt` (~30k networks), `ipwhitelist.txt` and `whitelist.txt` (~900 SNI domains) from [hxehex/russia-mobile-internet-whitelist](https://github.com/hxehex/russia-mobile-internet-whitelist) (MIT, © hxehex), with [kort0881/russia-whitelist](https://github.com/kort0881/russia-whitelist) (MIT, daily mirror in `data/upstream/`) as a fallback. A config whose server IP (the address the validator connected to, or a literal IP host) is inside one of these networks gets +5 survivability, more than the +3 for a whitelist SNI; the domains are added to the built-in SNI list. If the download fails, the run goes on without IP tagging and with the built-in SNI list. These lists are community-maintained and approximate.

## Disclaimer

> ⚠️ This is an **educational / research** project. The author **is not responsible** for how the code or the published lists are used. In Russia, VPN services for bypassing blocks are restricted by law and may be considered illegal. Use at your own risk and follow the laws of your country.
>
> All configs belong to their original publishers. This repo only **aggregates publicly available links**. It does not own or run any of the servers and takes no responsibility for them.

Code: [MIT](LICENSE).
