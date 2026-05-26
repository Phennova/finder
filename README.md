# finder

A privacy-conscious OSINT TUI. Takes a single query — **username, email, real name, IP, MAC, or domain** — and recursively cross-references findings into new queries up to a configurable depth. From one query it pivots to:

- **Geolocation** (city / region / country / ASN / org)
- **Reverse DNS** + forward A/AAAA/MX/NS/TXT/CNAME/SOA records
- **IP block / RDAP** (CIDR, network owner, country)
- **Passive DNS** (related hosts that have pointed at an IP)
- **crt.sh** certificate-transparency subdomain enumeration
- **Subfinder-style** passive subdomain sources (hackertarget, AlienVault OTX)
- **WHOIS** for domains
- **HTTP headers** (server fingerprint)
- **Gravatar** profile + linked accounts for an email
- **MAC vendor** (OUI lookup)
- **Username** check across 47 social/code/media sites
- **Real-name** pivot links (search engines / people-search aggregators)

## Privacy

The tool is built so your own IP, DNS queries, and HTTP fingerprint don't leak while you investigate:

- **Tor / SOCKS proxy** via `--tor` or `--proxy socks5://host:port`. Sends every HTTP request through it.
- **DNS-over-HTTPS** by default (Cloudflare / Google / Quad9, randomized). Your ISP / local resolver never sees lookups. Disable with `--no-doh`.
- **Rotating User-Agent** per session, drawn from a pool of real browser UAs.
- **No cookies persisted, no HTTP/2** (smaller fingerprint), `DNT` + `Sec-GPC` set.
- **No telemetry, no logging to disk** unless you `Ctrl+E` export.
- Name searches return *pivot links* — they don't auto-fetch identifying search pages.

The status bar shows the active egress (`direct` / `Tor` / proxy URL) and DoH state at all times.

## Multi-term queries

Type each term in quotes, comma-separated:

```
"john smith", "1.2.3.4", "j.smith@gmail.com"
```

The **op** selector decides how the results combine:

| op   | meaning                                                                  |
|------|--------------------------------------------------------------------------|
| OR   | union — every finding from every term                                    |
| AND  | only findings whose (kind, value) appears under **every** input term     |
| ANY  | only findings whose (kind, value) appears under **≥2** input terms       |

AND surfaces actual identity intersections — e.g. enter a name *and* an email and the only results you see are URLs both of them reached. Combined with `depth` ≥ 1, the BFS pivot graph from each term gets included, so the intersection finds links the inputs didn't share at the surface level.

Single bare term (no quotes) still works for one-off lookups.

## How the protected platforms (X / Instagram / TikTok / Facebook / LinkedIn / Threads) are covered

These platforms serve a 200 login wall for every URL regardless of whether the handle exists, so direct probing is useless. Instead we do what Google does on a name search: ask the search engines for `site:twitter.com "term"`, `site:linkedin.com "term"`, etc. — one combined query — and parse profile URLs out of the indexed results. A URL matching the platform's profile path schema with the input handle exactly in it is reported as `[Twitter/X-via-DuckDuckGo] account: …` with confidence `high`; weaker matches (handle in title/snippet) get `medium`.

The query goes through the same DDG → SearXNG → Mojeek fallback chain the name module uses, so a single rate-limited backend doesn't break it.

Plus three more sites that *do* respond differently to real vs fake handles and have been added to the direct-probe list: **Snapchat**, **Tumblr**, and **Bluesky** (via its public AT-Protocol API).

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
# direct (your IP is visible to remote services — banner will warn)
python -m finder

# through local Tor (default SOCKS port 9050)
python -m finder --tor

# Tor for targets, direct for search engines (recommended with --tor)
python -m finder --tor --search-direct

# through a custom proxy
python -m finder --proxy socks5://127.0.0.1:1080
```

### Heads-up on `--tor`

Bing and DuckDuckGo pre-emptively block Tor exit IPs — they serve an anomaly interstitial or an empty SERP. Name searches and the search-engine-mediated social discovery (Twitter/X, Instagram, TikTok, LinkedIn, Facebook, Threads) silently return zero results through Tor.

Run with `--tor --search-direct` to fix this: search-engine queries are sent **directly** (no proxy), while every other request — DNS, username probes, IP/RDAP/geo, header grabs, certificate-transparency, WHOIS, etc. — still goes through Tor. The trade-off is that the search engines you query will see *what you searched for*; the actual investigation targets still only see your Tor exit.

The banner shows the search egress explicitly:

```
egress: socks5://127.0.0.1:9050 [Tor]   DoH: on   search: direct (search bypasses proxy)
```

If you forget the flag and a search comes back empty, the log surfaces a one-line hint pointing at this fix.

## TUI

```
┌ finder ─ egress: socks5://127.0.0.1:9050  [Tor] ─ DoH: on ───────────┐
│ > query: example.com                                                  │
│                                                                       │
│ ┌─ Modules ─────────────────────────────────────────────────────────┐ │
│ │ Input kinds         │ Data sources                                │ │
│ │ [x] Email           │ [x] DNS / Reverse DNS                       │ │
│ │ [x] IP              │ [x] Geolocation (IP)                        │ │
│ │ [x] MAC             │ [x] RDAP / IP block                         │ │
│ │ [x] Username        │ [x] Passive DNS                             │ │
│ │ [x] Domain          │ [x] HTTP headers                            │ │
│ │ [x] Name            │ [x] crt.sh certificate transparency         │ │
│ │                     │ [x] Subdomain enumeration                   │ │
│ │                     │ [x] WHOIS                                   │ │
│ │                     │ [x] Social media accounts                   │ │
│ │                     │ [x] Name → search pivots                    │ │
│ └───────────────────────────────────────────────────────────────────┘ │
│ [Search] [Clear] [Export JSON] [Select all] [Select none]             │
└───────────────────────────────────────────────────────────────────────┘
```

The **depth** field (0–3) controls how many pivot hops the cross-referencer follows. The **kinds**/**sources** checkboxes control which probes run — untick `username` to skip the 47-site sweep (slow), or untick everything but `crt.sh` for a pure certificate-transparency lookup.

## Keys

| Key      | Action          |
|----------|-----------------|
| `Ctrl+S` | run search      |
| `Enter`  | run search (when input focused) |
| `Ctrl+L` | clear           |
| `Ctrl+E` | export JSON to `finder-results.json` |
| `Ctrl+C` | quit            |

## What gets queried where

| Module       | External services contacted                                     |
|--------------|-----------------------------------------------------------------|
| `geo`        | `ip-api.com`                                                    |
| `rdap`       | `rdap.org`                                                      |
| `dns`        | DoH endpoints (cloudflare, google, quad9) or system resolver    |
| `passive_dns`| `hackertarget.com`, `otx.alienvault.com`                        |
| `headers`    | the target host directly                                        |
| `crtsh`      | `crt.sh`                                                        |
| `subfinder`  | `hackertarget.com`, `otx.alienvault.com`                        |
| `whois`      | WHOIS servers (37/43 — plaintext, **not** proxied by httpx)     |
| `gravatar`   | `gravatar.com`                                                  |
| `mac_vendor` | `macvendors.com`                                                |
| `username`   | 47 social/code/media sites (status-code probing only)           |
| `name`       | no fetches — emits search-engine pivot URLs                     |

> **Caveat:** `whois` uses the python-whois library which talks to port 43 directly and bypasses the HTTP proxy. If you need WHOIS over Tor, untick it or run finder inside `torsocks`.

## Legal

This is an OSINT tool. Use it on systems you own or are explicitly authorized to investigate. Don't be a creep.
