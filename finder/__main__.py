from __future__ import annotations

import argparse
import sys

from .app import FinderApp
from .config import Config


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="finder",
        description="Privacy-conscious OSINT TUI.",
    )
    parser.add_argument(
        "--tor",
        action="store_true",
        help="Route all HTTP traffic through Tor SOCKS5 (127.0.0.1:9050).",
    )
    parser.add_argument(
        "--proxy",
        default=None,
        help="Custom proxy URL (e.g. socks5://127.0.0.1:9050 or http://proxy:3128).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "--no-doh",
        action="store_true",
        help="Disable DNS-over-HTTPS (use system resolver — leaks queries).",
    )
    parser.add_argument(
        "--search-direct",
        action="store_true",
        help=(
            "Bypass the proxy for search-engine queries (Bing/DDG/Mojeek). "
            "Bing and DuckDuckGo block Tor exits, so name and social searches "
            "return 0 results through Tor. With this flag, search engines are "
            "queried directly while everything else still goes via the proxy. "
            "Trade-off: search engines learn what you searched for, but the "
            "actual investigation targets still see only the proxy."
        ),
    )
    args = parser.parse_args()

    proxy = args.proxy
    if args.tor and not proxy:
        proxy = "socks5://127.0.0.1:9050"

    cfg = Config(
        proxy=proxy,
        search_proxy="direct" if args.search_direct else None,
        timeout=args.timeout,
        use_doh=not args.no_doh,
    )

    app = FinderApp(cfg)
    app.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
