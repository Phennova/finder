"""Regression guards for issues found during full-category verification.

1. quad9 DoH endpoint (dns.quad9.net:5053) is unreachable from typical networks
   (port blocked; the :443 JSON endpoint returns HTTP 505). Because doh_resolve
   picks an endpoint at random per call, leaving it in the pool made ~1/3 of DNS
   lookups silently fail. Cloudflare + Google both work; quad9 must be gone.

2. Replit returns HTTP 200 for ANY handle, so it produced false-positive
   username hits (a fake handle matched it). Removed from the probe list.

3. hackertarget reverse-IP returns thousands of hosts for shared IPs (public
   resolvers, CDN). The passive_dns collector must cap output like crt.sh does.
"""
import asyncio

from finder.config import Config
from finder.modules.username import SITES
from finder.modules import ip as ip_mod


def test_doh_pool_excludes_broken_quad9():
    eps = Config().doh_endpoints
    assert not any("quad9" in e for e in eps), eps
    assert not any(":5053" in e for e in eps), eps
    # The two verified-working JSON-DoH providers remain.
    assert any("cloudflare" in e for e in eps)
    assert any("dns.google" in e for e in eps)


def test_replit_removed_from_username_sites():
    names = [name for (name, _tpl, _strat, _mark) in SITES]
    assert "Replit" not in names


class _FakeResp:
    status_code = 200

    def __init__(self, text):
        self.text = text


class _FakeClient:
    def __init__(self, text):
        self._text = text

    async def get(self, *a, **k):
        return _FakeResp(self._text)


def test_passive_dns_is_capped():
    # 300 hosts in; collector must cap (shared IPs return thousands).
    body = "\n".join(f"host{i}.example.com" for i in range(300))
    res = asyncio.run(
        ip_mod._passive_dns_hackertarget(_FakeClient(body), "1.2.3.4")
    )
    assert len(res) <= 100, len(res)
    assert len(res) == 100  # exactly the cap when input exceeds it
