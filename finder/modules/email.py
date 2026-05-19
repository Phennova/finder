"""Email OSINT: gravatar avatar/profile presence, breach hints, MX records,
and domain pivot to crt.sh/subdomain enumeration."""
from __future__ import annotations

import hashlib
import re

import httpx

from ..config import Config
from ..privacy import doh_resolve
from . import Finding

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def _is_email(query: str) -> bool:
    return bool(_EMAIL_RE.match(query.strip()))


async def _gravatar(client: httpx.AsyncClient, email: str) -> list[Finding]:
    digest = hashlib.md5(email.strip().lower().encode()).hexdigest()
    avatar_url = f"https://www.gravatar.com/avatar/{digest}?d=404"
    profile_url = f"https://www.gravatar.com/{digest}.json"
    out: list[Finding] = []
    try:
        r = await client.head(avatar_url)
        if r.status_code == 200:
            out.append(Finding(
                source="gravatar",
                kind="avatar",
                value=f"https://www.gravatar.com/avatar/{digest}",
                detail={"md5": digest},
                confidence="high",
            ))
    except Exception:
        pass
    try:
        r = await client.get(profile_url)
        if r.status_code == 200 and "entry" in r.text:
            data = r.json()
            entries = data.get("entry", [])
            if entries:
                e = entries[0]
                out.append(Finding(
                    source="gravatar",
                    kind="profile",
                    value=e.get("displayName") or e.get("preferredUsername") or "(unnamed)",
                    detail={
                        "name": e.get("name"),
                        "urls": e.get("urls"),
                        "accounts": e.get("accounts"),
                        "location": e.get("currentLocation"),
                        "aboutMe": e.get("aboutMe"),
                    },
                    confidence="high",
                ))
    except Exception:
        pass
    return out


async def _mx(client: httpx.AsyncClient, cfg: Config, domain: str) -> list[Finding]:
    answers = await doh_resolve(client, cfg, domain, "MX")
    return [Finding(source="dns-mx", kind="mx", value=a, confidence="high") for a in answers]


async def run(query: str, client: httpx.AsyncClient, cfg: Config) -> list[Finding]:
    if not _is_email(query):
        return []
    email = query.strip().lower()
    local, _, domain = email.partition("@")
    results: list[Finding] = [Finding(
        source="local", kind="email_parts", value=email,
        detail={"local": local, "domain": domain}, confidence="high",
    )]
    if cfg.is_enabled("gravatar"):
        results += await _gravatar(client, email)
    if cfg.is_enabled("dns"):
        results += await _mx(client, cfg, domain)
    return results
