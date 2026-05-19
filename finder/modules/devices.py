"""Device / hostname OSINT.

Names → device hostnames → IPs via leaks in public-key infrastructure.

For a **username**:
  - `https://github.com/<user>.keys` — plaintext SSH key list. Comments
    sometimes contain `user@hostname` (GitHub strips them for many keys
    in 2025+, but still cheap to try).
  - `https://github.com/<user>.gpg` — plaintext GPG public-key block.
    The User-ID packets embedded in the key contain
    `Name <email@host>` strings; the host portion of those emails is
    often a real device hostname or a personal domain that resolves
    to the user's infrastructure.

For an **email**:
  - `https://keys.openpgp.org/vks/v1/by-email/<email>` — same
    armored-PGP layout as the GitHub `.gpg` endpoint.

Every email we find becomes a `Pivot("email", e)` so the email module
fans out (gravatar, MX records).  Every distinct hostname becomes a
`Pivot("domain", h)` so the BFS walks it through DNS, WHOIS, crt.sh,
headers, and passive DNS automatically.  IPs that fall out of those
lookups feed the Shodan internetdb enrichment in `ip.py`.
"""
from __future__ import annotations

import base64
import re

import httpx

from ..config import Config
from ..privacy import doh_resolve
from . import Finding, Pivot
from . import ip as ip_mod

# Mail providers / GitHub-internal addresses that are noise rather than
# signal — we don't want to pivot on every gmail.com we find.
_BORING_HOSTS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk",
    "outlook.com", "hotmail.com", "live.com", "msn.com",
    "icloud.com", "me.com", "mac.com",
    "protonmail.com", "proton.me", "pm.me",
    "fastmail.com", "fastmail.fm",
    "yandex.com", "yandex.ru", "ya.ru",
    "mail.ru", "tutanota.com", "tutamail.com",
    "aol.com", "gmx.com", "gmx.net", "gmx.de",
    "duck.com", "users.noreply.github.com", "noreply.github.com",
}

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,40}$")
_EMAIL_RE    = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_IP_LIKE     = re.compile(r"^[0-9.:a-fA-F]+$")


def _is_username(q: str) -> bool:
    return (bool(_USERNAME_RE.match(q)) and "." not in q
            and "@" not in q and not _IP_LIKE.match(q))


def _is_email(q: str) -> bool:
    return bool(_EMAIL_RE.match(q.strip()))


def _interesting_host(h: str) -> bool:
    h = (h or "").strip().rstrip(".").lower()
    if not h or h in _BORING_HOSTS:
        return False
    if h.endswith(".noreply.github.com"):
        return False
    return True


# ---- PGP armor parsing ----------------------------------------------------

_ARMOR_RE = re.compile(
    r"-----BEGIN PGP (?:PUBLIC KEY BLOCK|MESSAGE)-----\s*\n"
    r"(.+?)-----END PGP", re.DOTALL)


def _decode_pgp_armor(armored: str) -> bytes | None:
    """Strip headers and CRC, return raw OpenPGP packet bytes."""
    if "BEGIN PGP" not in armored:
        return None
    m = _ARMOR_RE.search(armored)
    if not m:
        return None
    body = m.group(1)
    # Optional header block (Comment:, Version:) is separated by a blank line.
    if "\n\n" in body:
        body = body.split("\n\n", 1)[1]
    # Drop the CRC line (starts with '=').
    lines = [ln for ln in body.strip().splitlines() if not ln.startswith("=")]
    b64 = "".join(lines)
    try:
        # Forgiving padding — extra '=' bytes are ignored.
        return base64.b64decode(b64 + "==")
    except Exception:
        return None


# Match a UID-shaped line: `Name (comment)? <email@host>`.
# We scan over the raw decoded bytes, treating each printable run as a
# candidate UID. Conservative: must contain `<…@…>`.
_UID_BYTES_RE = re.compile(rb"[\x20-\x7e]{6,}")
_UID_PARSE_RE = re.compile(rb"^(.*?)\s*<([^<>@\s]+@[^<>@\s]+)>\s*$")


def _extract_uids(binary: bytes) -> list[tuple[str, str]]:
    """Pull (display_name, email) pairs out of a decoded PGP key. Dedup."""
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for chunk in _UID_BYTES_RE.findall(binary):
        m = _UID_PARSE_RE.match(chunk.strip())
        if not m:
            continue
        try:
            name = m.group(1).decode("utf-8", "replace").strip()
            email = m.group(2).decode("utf-8", "replace").strip()
        except Exception:
            continue
        # Strip parenthesized comments from the name field.
        name = re.sub(r"\s*\([^)]*\)\s*", " ", name).strip()
        key = (name.lower(), email.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append((name, email))
    return out


# ---- GitHub probes --------------------------------------------------------

async def _github_ssh_keys(client: httpx.AsyncClient,
                            username: str) -> list[Finding]:
    """Hit `/<user>.keys` and extract any comments still present.
    GitHub strips most comments in 2025+, so this is a cheap-shot probe."""
    try:
        r = await client.get(f"https://github.com/{username}.keys", timeout=10.0)
    except Exception:
        return []
    if r.status_code != 200 or not r.text.strip():
        return []
    out: list[Finding] = []
    seen: set[str] = set()
    for line in r.text.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3 or not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
            continue
        comment = parts[2].strip()
        if not comment or comment in seen:
            continue
        seen.add(comment)
        f = Finding(
            source="github-ssh",
            kind="ssh_key_comment",
            value=comment,
            detail={"username": username, "algo": parts[0]},
            confidence="medium",
        )
        # Comment commonly looks like `user@hostname` — push the host
        # through the domain BFS so it gets DNS/crt.sh/headers etc.
        if "@" in comment:
            host = comment.rsplit("@", 1)[-1].strip()
            if _interesting_host(host):
                f.pivots.append(Pivot("domain", host))
            if _EMAIL_RE.match(comment):
                f.pivots.append(Pivot("email", comment))
        out.append(f)
    return out


async def _github_gpg(client: httpx.AsyncClient,
                      username: str) -> list[Finding]:
    """`<user>.gpg` returns the user's published GPG block. Parse UIDs."""
    try:
        r = await client.get(f"https://github.com/{username}.gpg", timeout=10.0)
    except Exception:
        return []
    if r.status_code != 200 or "BEGIN PGP" not in r.text:
        return []
    return _findings_from_armor(r.text, source="github-gpg",
                                source_context={"username": username})


# ---- keys.openpgp.org -----------------------------------------------------

async def _pgp_keyserver(client: httpx.AsyncClient,
                          email: str) -> list[Finding]:
    """Query keys.openpgp.org by email. Returns empty for most addresses
    (the keyserver requires the owner to opt-in to email-search), but it
    costs nothing to try."""
    try:
        r = await client.get(
            f"https://keys.openpgp.org/vks/v1/by-email/{email}",
            timeout=10.0,
        )
    except Exception:
        return []
    if r.status_code != 200 or "BEGIN PGP" not in r.text:
        return []
    return _findings_from_armor(r.text, source="keys.openpgp.org",
                                source_context={"queried_email": email})


# ---- shared: armored block → findings -------------------------------------

def _findings_from_armor(armored: str, *, source: str,
                          source_context: dict) -> list[Finding]:
    binary = _decode_pgp_armor(armored)
    if binary is None:
        return []
    out: list[Finding] = []
    seen_emails: set[str] = set()
    seen_hosts: set[str] = set()
    seen_names: set[str] = set()
    for name, email in _extract_uids(binary):
        host = email.split("@", 1)[1].lower() if "@" in email else ""

        # Email finding
        if email.lower() not in seen_emails:
            seen_emails.add(email.lower())
            ef = Finding(
                source=source, kind="email", value=email,
                detail={**source_context, "display_name": name or None},
                confidence="high",
            )
            ef.pivots.append(Pivot("email", email))
            if _interesting_host(host):
                ef.pivots.append(Pivot("domain", host))
            out.append(ef)

        # Distinct hostname finding (so the BFS treats it as a domain root)
        if _interesting_host(host) and host not in seen_hosts:
            seen_hosts.add(host)
            hf = Finding(
                source=source, kind="hostname", value=host,
                detail={**source_context, "via_email": email,
                        "display_name": name or None},
                confidence="high",
            )
            hf.pivots.append(Pivot("domain", host))
            out.append(hf)

        # Display name (useful pivot when we started from a username)
        if name and name.lower() not in seen_names:
            seen_names.add(name.lower())
            nf = Finding(
                source=source, kind="display_name", value=name,
                detail={**source_context, "via_email": email},
                confidence="high",
            )
            # Names with a space are name-shaped; pivot to name search.
            if " " in name:
                nf.pivots.append(Pivot("name", name))
            out.append(nf)
    return out


# ---- inline geo enrichment ------------------------------------------------
# Resolve each hostname we extract and geolocate its A records *in the same
# depth*. The BFS would eventually do this two levels later, but surfacing
# location on the same screen as the hostname makes the chain visible at
# depth 0.

# LAN-only suffixes — public DoH will never resolve these, skip the trip.
_LAN_SUFFIXES = (".local", ".internal", ".lan", ".home", ".arpa",
                 ".localdomain", ".intranet", ".corp")


async def _resolve_and_locate(client: httpx.AsyncClient, cfg: Config,
                                host: str) -> list[Finding]:
    h = host.lower().rstrip(".")
    if not h or any(h.endswith(s) for s in _LAN_SUFFIXES) or len(h) > 253:
        return []
    out: list[Finding] = []
    ips = await doh_resolve(client, cfg, h, "A")
    for ip in ips[:2]:   # cap — first 2 A records are plenty
        out.append(Finding(
            source="dns-a", kind="a", value=ip,
            detail={"host": h, "via": "devices"},
            confidence="high",
        ))
        # Reuse the IP module's geo helper. Honours the `geo` toggle.
        if cfg.is_enabled("geo"):
            out += await ip_mod._geo(client, ip)
        # And the Shodan summary, which is part of the same opt-in.
        out += await ip_mod._shodan_internetdb(client, ip)
    return out


# ---- entry point ----------------------------------------------------------

async def run(query: str, client: httpx.AsyncClient,
              cfg: Config) -> list[Finding]:
    if not cfg.is_enabled("devices"):
        return []
    q = query.strip()
    out: list[Finding] = []
    if _is_email(q):
        out += await _pgp_keyserver(client, q)
    elif _is_username(q):
        out += await _github_ssh_keys(client, q)
        out += await _github_gpg(client, q)

    # Inline geo enrichment for each unique hostname we surfaced. Bring
    # the BFS's depth-2 geo lookup forward so it shows up next to the
    # device that produced it.
    hostnames: list[str] = []
    seen: set[str] = set()
    for f in out:
        if f.kind == "hostname" and f.value.lower() not in seen:
            seen.add(f.value.lower())
            hostnames.append(f.value)
    for h in hostnames[:6]:    # global cap so a key with 30 UIDs isn't ruinous
        out += await _resolve_and_locate(client, cfg, h)
    return out
