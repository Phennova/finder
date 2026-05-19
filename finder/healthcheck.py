"""Egress health probe.

Runs a tiny no-cost request against every backend that's known to either
hard-block Tor exits or rate-limit them across the shared exit pool.
Tells you exactly which ones your current egress reaches.

Run with:   python -m finder.healthcheck
            python -m finder.healthcheck --tor
            python -m finder.healthcheck --tor --search-direct
"""
from __future__ import annotations

import argparse
import asyncio

from .config import Config
from .privacy import build_client, build_search_client


async def _probe_search(cfg: Config) -> tuple[str, bool, str]:
    from .search_backends import bing, ddg, mojeek
    async with build_search_client(cfg) as c:
        for name, fn in (("Bing", bing), ("DuckDuckGo", ddg), ("Mojeek", mojeek)):
            try:
                r = await fn(c, "wikipedia")
                if r:
                    return name, True, f"{len(r)} results"
            except Exception:
                pass
        return "search", False, "all three backends returned 0"


async def _probe_ip_api(cfg: Config) -> tuple[str, bool, str]:
    async with build_client(cfg) as c:
        try:
            r = await c.get("http://ip-api.com/json/1.1.1.1?fields=status,country", timeout=8)
            data = r.json()
            if data.get("status") == "success":
                return "ip-api.com (geo)", True, data.get("country", "?")
            return "ip-api.com (geo)", False, f"status={data.get('status')}"
        except Exception as e:
            return "ip-api.com (geo)", False, repr(e)[:40]


async def _probe_github(cfg: Config) -> tuple[str, bool, str]:
    async with build_client(cfg) as c:
        try:
            r = await c.get("https://github.com/torvalds.keys", timeout=8)
            if r.status_code == 200:
                return "github.com (.keys)", True, f"{len(r.text)} bytes"
            return "github.com (.keys)", False, f"HTTP {r.status_code}"
        except Exception as e:
            return "github.com (.keys)", False, repr(e)[:40]


async def _probe_hackertarget(cfg: Config) -> tuple[str, bool, str]:
    async with build_client(cfg) as c:
        try:
            r = await c.get(
                "https://api.hackertarget.com/hostsearch/?q=example.com",
                timeout=8,
            )
            if "error" in r.text.lower() or "exceeded" in r.text.lower():
                return "hackertarget", False, r.text[:60].strip()
            return "hackertarget", True, f"{len(r.text.splitlines())} lines"
        except Exception as e:
            return "hackertarget", False, repr(e)[:40]


async def _probe_shodan(cfg: Config) -> tuple[str, bool, str]:
    async with build_client(cfg) as c:
        try:
            r = await c.get("https://internetdb.shodan.io/1.1.1.1", timeout=8)
            if r.status_code == 200:
                return "shodan internetdb", True, f"{len(r.json().get('ports', []))} ports"
            return "shodan internetdb", False, f"HTTP {r.status_code}"
        except Exception as e:
            return "shodan internetdb", False, repr(e)[:40]


async def _probe_crtsh(cfg: Config) -> tuple[str, bool, str]:
    async with build_client(cfg) as c:
        try:
            # Same query shape the domain module uses, so we test the
            # exact thing real searches do, not a different code path.
            r = await c.get("https://crt.sh/?q=%25.example.com&output=json", timeout=12)
            if r.status_code == 200 and r.text.strip().startswith(("[", "{")):
                return "crt.sh", True, f"{len(r.json())} entries"
            return "crt.sh", False, f"HTTP {r.status_code}"
        except Exception as e:
            return "crt.sh", False, repr(e)[:40]


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tor", action="store_true")
    parser.add_argument("--proxy", default=None)
    parser.add_argument("--search-direct", action="store_true")
    args = parser.parse_args()
    proxy = args.proxy or ("socks5://127.0.0.1:9050" if args.tor else None)
    cfg = Config(proxy=proxy,
                 search_proxy="direct" if args.search_direct else None)
    print(f"egress:        {proxy or 'direct'}")
    print(f"search egress: {cfg.effective_search_proxy() or 'direct'}")
    print()
    probes = [
        _probe_search, _probe_ip_api, _probe_github,
        _probe_hackertarget, _probe_shodan, _probe_crtsh,
    ]
    results = await asyncio.gather(*[p(cfg) for p in probes])
    pad = max(len(n) for n, _, _ in results)
    ok = 0
    for name, healthy, detail in results:
        mark = "[OK]" if healthy else "[FAIL]"
        print(f"  {mark:6s} {name:<{pad}}  {detail}")
        if healthy:
            ok += 1
    print()
    print(f"{ok}/{len(results)} backends healthy")
    return 0


if __name__ == "__main__":
    asyncio.run(main())
