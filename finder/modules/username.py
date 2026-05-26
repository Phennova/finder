"""Username OSINT.

Two-stage:

1. **Probe** a curated list of sites where existence can be reliably
   determined from the raw HTTP response (no JS, no anti-bot games).
   We drop sites that require browser automation to differentiate
   "user exists" from "show login wall" (Twitter/X, Instagram, TikTok,
   Facebook, LinkedIn, Snapchat).

2. **Extract** profile metadata from the hits — display name, bio, website,
   location, email mentions — so the dispatcher can pivot.
"""
from __future__ import annotations

import asyncio
import re

import httpx

from ..config import Config
from . import Finding, Pivot
from . import social_search

# Unicode-aware: \w covers non-Latin letters (Cyrillic, CJK, …) so foreign
# handles aren't silently dropped.
_USERNAME_RE = re.compile(r"^[\w.\-]{2,40}$", re.UNICODE)
# An IP must contain a separator. The old `^[0-9.:a-fA-F]+$` matched bare hex
# words like "ada"/"cafe"/"deadbeef" and wrongly rejected them as usernames.
_IP_LIKE = re.compile(r"^[0-9a-fA-F]*[.:][0-9a-fA-F.:]*$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def _is_username(query: str) -> bool:
    q = query.strip()
    if not _USERNAME_RE.match(q):
        return False
    if "." in q or "@" in q:
        return False
    if _IP_LIKE.match(q):
        return False
    return True


# Detection strategies:
#   "status"     → 200 = exists, anything else = absent
#   "body_not"   → 200 AND marker NOT in body → exists
#   "body_has"   → 200 AND marker in body → exists
#   "json_path"  → 200 AND JSON has the named key with a truthy value
#
# Marker matching is case-insensitive. body_* sites are GETs with a 32 KB cap;
# status-* sites are HEADs to save bytes.
#
# Each entry below has been empirically verified: probing with an
# obviously-fake username returns a *different* response than probing a
# known-real account. Sites that returned 2xx for both (SPAs, login walls,
# universal landing pages) have been removed to eliminate false positives.
#
# Method choices:
#   "status"     — HEAD; 2xx = exists, anything else = no
#   "head_or_get_status" — HEAD; if 4xx/5xx fall back to GET status (for
#                          sites that 405 on HEAD but 404 on GET)
#   "body_not"   — GET; 200 AND marker NOT in body → exists
#   "json_path"  — GET; 200 AND JSON has the key with a non-empty value
SITES: tuple[tuple[str, str, str, str], ...] = (
    # ─── code hosting ─────────────────────────────────────────────────
    ("GitHub",         "https://github.com/{u}",                       "status",    ""),
    ("GitLab",         "https://gitlab.com/{u}",                       "status",    ""),
    ("Bitbucket",      "https://bitbucket.org/{u}/",                   "status",    ""),
    ("Codeberg",       "https://codeberg.org/{u}",                     "status",    ""),
    ("SourceHut",      "https://sr.ht/~{u}",                           "status",    ""),
    ("NPM",            "https://www.npmjs.com/~{u}",                   "status",    ""),
    # NOTE: Replit removed — https://replit.com/@{u} returns HTTP 200 for any
    # handle (SPA), producing false-positive hits for nonexistent users.
    ("CodePen",        "https://codepen.io/{u}",                       "status",    ""),
    # ─── identity / fediverse ─────────────────────────────────────────
    ("Keybase",        "https://keybase.io/_/api/1.0/user/lookup.json?username={u}", "json_path", "them"),
    ("Mastodon-Social","https://mastodon.social/@{u}",                 "status",    ""),
    ("Fosstodon",      "https://fosstodon.org/@{u}",                   "status",    ""),
    ("Hachyderm",      "https://hachyderm.io/@{u}",                    "status",    ""),
    ("InfosecExch",    "https://infosec.exchange/@{u}",                "status",    ""),
    ("Gravatar",       "https://gravatar.com/{u}.json",                "json_path", "entry"),
    # ─── social / community ───────────────────────────────────────────
    ("Reddit",         "https://www.reddit.com/user/{u}/about.json",   "json_path", "data"),
    ("HackerNews",     "https://news.ycombinator.com/user?id={u}",     "body_not",  "No such user."),
    ("DEV.to",         "https://dev.to/{u}",                           "status",    ""),
    ("ProductHunt",    "https://www.producthunt.com/@{u}",             "status",    ""),
    ("About.me",       "https://about.me/{u}",                         "status",    ""),
    # ─── security bounty ──────────────────────────────────────────────
    ("HackerOne",      "https://hackerone.com/{u}",                    "status",    ""),
    ("Bugcrowd",       "https://bugcrowd.com/{u}",                     "status",    ""),
    # ─── creative ─────────────────────────────────────────────────────
    ("Behance",        "https://www.behance.net/{u}",                  "status",    ""),
    ("Dribbble",       "https://dribbble.com/{u}",                     "status",    ""),
    ("Flickr",         "https://www.flickr.com/people/{u}",            "status",    ""),
    ("DeviantArt",     "https://www.deviantart.com/{u}",               "status",    ""),
    ("Itch.io",        "https://{u}.itch.io",                          "status",    ""),
    # ─── audio / video ────────────────────────────────────────────────
    ("SoundCloud",     "https://soundcloud.com/{u}",                   "status",    ""),
    ("Vimeo",          "https://vimeo.com/{u}",                        "status",    ""),
    ("LastFM",         "https://www.last.fm/user/{u}",                 "status",    ""),
    ("MixCloud",       "https://www.mixcloud.com/{u}/",                "status",    ""),
    ("YouTube",        "https://www.youtube.com/@{u}",                 "body_not",  "Not Found"),
    # ─── messaging / camera ───────────────────────────────────────────
    ("Snapchat",       "https://www.snapchat.com/add/{u}",             "status",    ""),
    ("Tumblr",         "https://{u}.tumblr.com",                       "status",    ""),
    ("Bluesky",        "https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle={u}.bsky.social", "json_path", "did"),
    # ─── reading / media tracking ─────────────────────────────────────
    ("Letterboxd",     "https://letterboxd.com/{u}/",                  "status",    ""),
    ("MyAnimeList",    "https://myanimelist.net/profile/{u}",          "status",    ""),
    ("Goodreads",      "https://www.goodreads.com/{u}",                "status",    ""),
    # ─── games / competitive ──────────────────────────────────────────
    ("Chess.com",      "https://www.chess.com/member/{u}",             "status",    ""),
    ("Lichess",        "https://lichess.org/@/{u}",                    "status",    ""),
    ("CodeWars",       "https://www.codewars.com/users/{u}",           "status",    ""),
    ("LeetCode",       "https://leetcode.com/u/{u}/",                  "status",    ""),
    ("AtCoder",        "https://atcoder.jp/users/{u}",                 "status",    ""),
    ("Speedrun",       "https://www.speedrun.com/user/{u}",            "status",    ""),
    # ─── fitness / lifestyle / commerce ───────────────────────────────
    ("Strava",         "https://www.strava.com/athletes/{u}",          "status",    ""),
    ("BuyMeACoffee",   "https://www.buymeacoffee.com/{u}",             "status",    ""),
    ("Patreon",        "https://www.patreon.com/{u}",                  "status",    ""),
    # ─── reference / wiki ─────────────────────────────────────────────
    ("Wikipedia",      "https://en.wikipedia.org/wiki/User:{u}",       "body_not",  "does not exist"),
)


# --- post-fetch extraction --------------------------------------------------

_OG_TITLE = re.compile(r'<meta\s+property="og:title"\s+content="([^"]+)"', re.I)
_OG_DESC = re.compile(r'<meta\s+property="og:description"\s+content="([^"]+)"', re.I)
_OG_IMG = re.compile(r'<meta\s+property="og:image"\s+content="([^"]+)"', re.I)


def _extract_profile(html: str) -> dict:
    """Pull display name, bio, avatar, websites, emails out of a profile page."""
    out: dict = {}
    if m := _OG_TITLE.search(html):
        out["name"] = m.group(1).strip()
    if m := _OG_DESC.search(html):
        out["bio"] = m.group(1).strip()
    if m := _OG_IMG.search(html):
        out["avatar"] = m.group(1).strip()
    emails = list(set(_EMAIL_RE.findall(html)))
    # Filter obvious template emails the platforms include in footers.
    emails = [e for e in emails if not any(
        bad in e.lower()
        for bad in ("noreply", "no-reply", "support@", "abuse@", "privacy@",
                    "@sentry.io", "@github.com", "@gitlab.com")
    )]
    if emails:
        out["emails"] = emails[:5]
    return out


# --- probe ------------------------------------------------------------------

async def _probe(
    client: httpx.AsyncClient,
    site: str,
    url: str,
    strategy: str,
    marker: str,
) -> Finding | None:
    try:
        if strategy == "status":
            r = await client.head(url, timeout=10.0)
            exists = 200 <= r.status_code < 300
            body = ""
        elif strategy == "head_or_get_status":
            r = await client.head(url, timeout=10.0)
            # Some hosts return 405 to HEAD — fall back to GET to check the
            # real status code. Don't treat 405 as a hit.
            if r.status_code in (405, 501):
                r = await client.get(url, timeout=12.0)
            exists = 200 <= r.status_code < 300
            body = ""
        else:
            r = await client.get(url, timeout=12.0)
            body = r.text[:32_768] if r.text else ""
            if strategy == "body_not":
                exists = r.status_code == 200 and marker.lower() not in body.lower()
            elif strategy == "body_has":
                exists = r.status_code == 200 and marker.lower() in body.lower()
            elif strategy == "json_path":
                exists = False
                if r.status_code == 200:
                    try:
                        data = r.json()
                        v = data.get(marker) if isinstance(data, dict) else None
                        # Keybase wraps the hit in {"them": [...]}; reddit in
                        # {"data": {...}}. Truthy + non-empty = real hit.
                        exists = bool(v) and v not in ({}, [], None)
                        # Reddit returns {"data": {}} sometimes for shadowbans —
                        # require an "id" field if present
                        if exists and marker == "data" and isinstance(v, dict):
                            exists = bool(v.get("id") or v.get("name"))
                    except Exception:
                        exists = False
            else:
                exists = False
    except Exception:
        return None

    if not exists:
        return None

    # Successful probe — extract for cross-reference if we have HTML.
    extracted: dict = {}
    if strategy != "status" and body and "<" in body:
        extracted = _extract_profile(body)

    detail: dict = {"http_status": r.status_code, "url": url}
    detail.update(extracted)

    pivots: list[Pivot] = []
    for e in extracted.get("emails", []) or []:
        pivots.append(Pivot("email", e))

    return Finding(
        source=site,
        kind="account",
        value=url,
        detail=detail,
        confidence="high" if strategy == "status" else "medium",
        pivots=pivots,
    )


async def _enrich_profile(
    client: httpx.AsyncClient, finding: Finding,
) -> None:
    """For status-probed hits we didn't fetch HTML for, fetch once and extract."""
    if "bio" in finding.detail or "name" in finding.detail:
        return
    try:
        r = await client.get(finding.value, timeout=10.0)
        if r.status_code != 200 or not r.text:
            return
        info = _extract_profile(r.text[:65_536])
    except Exception:
        return
    finding.detail.update(info)
    for e in info.get("emails", []) or []:
        finding.pivots.append(Pivot("email", e))


async def run(
    query: str,
    client: httpx.AsyncClient,
    cfg: Config,
) -> list[Finding]:
    if not _is_username(query):
        return []
    if not cfg.is_enabled("username"):
        return []
    user = query.strip()
    probe_tasks = [
        _probe(client, name, tpl.format(u=user), strat, mark)
        for (name, tpl, strat, mark) in SITES
    ]
    raw = await asyncio.gather(*probe_tasks)
    hits = [r for r in raw if r is not None]

    # Enrich profile pages for cross-reference pivots — but only for the
    # high-yield, low-noise sites. Doing it for all 50+ would be slow.
    enrich_sites = {"GitHub", "GitLab", "Keybase", "Mastodon-Social",
                    "Fosstodon", "Hachyderm", "InfosecExch", "DEV.to",
                    "About.me", "Bitbucket", "Codeberg"}
    enrich_tasks = [_enrich_profile(client, h) for h in hits if h.source in enrich_sites]
    if enrich_tasks:
        await asyncio.gather(*enrich_tasks)

    # Search-engine-mediated discovery for the platforms that block direct
    # probing — Twitter/X, Instagram, TikTok, LinkedIn, Facebook, Threads.
    # We ask the search backend "site:twitter.com \"user\"" etc. and look
    # for profile URLs in the indexed results. This is how Google surfaces
    # someone's socials on a name search; we do the same thing.
    if cfg.is_enabled("social_search"):
        hits.extend(await social_search.probe(client, user, "username", cfg))

    return hits
