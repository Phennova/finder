"""MAC address OSINT: OUI vendor lookup. MAC addresses are layer-2 and
don't traverse the internet, so we can't geolocate them — only identify
the manufacturer from the OUI prefix."""
from __future__ import annotations

import re

import httpx

from ..config import Config
from . import Finding

_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:\-]?){5}[0-9a-fA-F]{2}$")


def _is_mac(query: str) -> bool:
    return bool(_MAC_RE.match(query.strip()))


def _normalize(mac: str) -> str:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac)
    return ":".join(cleaned[i:i+2] for i in range(0, 12, 2)).upper()


async def run(query: str, client: httpx.AsyncClient, cfg: Config) -> list[Finding]:
    if not _is_mac(query):
        return []
    mac = _normalize(query)
    findings: list[Finding] = [Finding(
        source="local", kind="mac_normalized", value=mac, confidence="high",
    )]
    if not cfg.is_enabled("mac_vendor"):
        return findings
    try:
        r = await client.get(f"https://api.macvendors.com/{mac}")
        if r.status_code == 200 and r.text.strip():
            findings.append(Finding(
                source="macvendors.com",
                kind="mac_vendor",
                value=r.text.strip(),
                detail={"mac": mac, "oui": mac[:8]},
                confidence="high",
            ))
    except Exception:
        pass
    return findings
