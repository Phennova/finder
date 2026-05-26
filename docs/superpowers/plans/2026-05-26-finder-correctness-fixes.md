# finder Correctness Fixes — Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the highest-impact correctness bugs in finder's cross-reference engine and input classifiers — stop the BFS from wandering into cloud/CDN/mail infrastructure, stop pivoting to public-suffix junk, stop chasing unrelated SERP results, gate over-confident common-name social matches, and fix two input-classifier false-negatives — without expanding the tool's data sources.

**Architecture:** Introduce one new module, `finder/providers.py`, that owns the Public Suffix List (via `publicsuffix2`) plus curated provider/infrastructure and freemail denylists. Rewrite `finder/pivot.py`'s `extract_pivots` to route every domain pivot through that module and to corroborate SERP-derived pivots against the originating query (threaded in from the dispatcher). Refactor the social-discovery confidence logic into a pure, testable function and tighten its name-mode rule. Fix the username/name regexes. Establish a `tests/` suite (none exists today) and lock the work in with TDD.

**Tech Stack:** Python 3.10+, `httpx`, `textual`, `publicsuffix2` (new), `pytest` (new, dev-only). Pure-logic functions are unit-tested with no network.

**Out of scope (deferred to a separate plan):** the identity-correlation/clustering layer (avatar hashing, multi-source confidence fusion), new data sources (GitHub API commit emails, Wayback, email permutation), and the UI "pivot-from-a-finding" action. This plan is correctness only.

---

## File Structure

- **Create** `finder/providers.py` — PSL-backed registrable-domain resolution + provider/infra suffix denylist + freemail denylist. Single responsibility: "is this host infrastructure, and what is its registrable domain?"
- **Modify** `finder/pivot.py` — route domain pivots through `providers`, add subject-corroboration for `search_result`, add freemail tiering for `email_parts`. (Items #1, #2, #3, #7.)
- **Modify** `finder/dispatcher.py` — pass the originating query into `extract_pivots` as `subject`.
- **Modify** `finder/modules/social_search.py` — extract `_score_match` pure helper; add common-name handle-corroboration gate. (Item #6.)
- **Modify** `finder/modules/username.py` and `finder/modules/devices.py` — Unicode-aware username regex; fix the IP-like guard that rejects all-hex handles. (Bug A.) `devices.py` also re-uses the centralized freemail set.
- **Modify** `finder/modules/name.py` — Unicode-aware name regex. (Bug B.)
- **Modify** `README.md` and `finder/modules/email.py` — fix doc drift (site count, depth wording, dead "breach hints" promise).
- **Create** `tests/` — `test_providers.py`, `test_pivot.py`, `test_social_score.py`, `test_classify.py`, `test_readme.py`, plus `requirements-dev.txt`.

---

### Task 1: Test harness + dependencies

**Files:**
- Create: `requirements-dev.txt`
- Modify: `requirements.txt`
- Modify: `pyproject.toml:8-13`
- Create: `tests/test_imports.py`

- [ ] **Step 1: Add the runtime dependency**

Modify `requirements.txt` — append one line so it reads:

```
textual>=0.78
httpx[socks]>=0.27
rich>=13.7
dnspython>=2.6
python-whois>=0.9
publicsuffix2>=2.2
```

- [ ] **Step 2: Declare the runtime dependency in pyproject**

In `pyproject.toml`, the `dependencies` array (lines 8-13) must include the new package:

```toml
dependencies = [
    "textual>=0.78",
    "httpx[socks]>=0.27",
    "rich>=13.7",
    "dnspython>=2.6",
    "python-whois>=0.9",
    "publicsuffix2>=2.2",
]
```

- [ ] **Step 3: Create the dev requirements file**

Create `requirements-dev.txt`:

```
pytest>=8.0
```

- [ ] **Step 4: Install dependencies**

Run:
```bash
source .venv/bin/activate && pip install -r requirements.txt -r requirements-dev.txt
```
Expected: `publicsuffix2` and `pytest` install successfully (or report "already satisfied").

- [ ] **Step 5: Write the smoke test**

Create `tests/test_imports.py`:

```python
"""Smoke test: the package and its new dependency import cleanly."""


def test_finder_imports():
    import finder.pivot
    import finder.dispatcher
    import finder.modules.username
    assert hasattr(finder.pivot, "extract_pivots")


def test_publicsuffix2_available():
    from publicsuffix2 import get_sld
    assert get_sld("www.example.co.uk") == "example.co.uk"
```

- [ ] **Step 6: Run the smoke test**

Run: `source .venv/bin/activate && pytest tests/test_imports.py -v`
Expected: 2 passed.

- [ ] **Step 7: Commit**

```bash
git add requirements.txt requirements-dev.txt pyproject.toml tests/test_imports.py
git commit -m "test: add pytest harness and publicsuffix2 dependency"
```

---

### Task 2: `providers.py` — PSL + provider/freemail denylists

This is the foundation for items #1, #2, and #7. It owns all "is this infrastructure?" knowledge so the pivot engine stays declarative.

**Files:**
- Create: `finder/providers.py`
- Create: `tests/test_providers.py`

- [ ] **Step 1: Write the failing test**

Create `tests/test_providers.py`:

```python
from finder.providers import (
    registrable_domain, is_provider_host, is_freemail,
)


def test_registrable_domain_handles_cctld():
    # naive last-two-labels would return "co.uk" — the PSL must not.
    assert registrable_domain("foo.bbc.co.uk") == "bbc.co.uk"


def test_registrable_domain_basic():
    assert registrable_domain("mail.example.com") == "example.com"
    assert registrable_domain("blog.jdoe.com") == "jdoe.com"


def test_registrable_domain_none_for_bare_label():
    assert registrable_domain("localhost") is None
    assert registrable_domain("") is None


def test_provider_host_matches_cloud_and_mail_infra():
    assert is_provider_host("ec2-1-2-3-4.compute.amazonaws.com")
    assert is_provider_host("aspmx.l.google.com")
    assert is_provider_host("x.cloudfront.net")
    assert is_provider_host("s3.amazonaws.com")


def test_provider_host_passes_real_subjects():
    assert not is_provider_host("mail.example.com")
    assert not is_provider_host("jdoe.com")
    assert not is_provider_host("john.github.io")  # per-user site, not infra


def test_freemail():
    assert is_freemail("gmail.com")
    assert is_freemail("GMAIL.COM")
    assert is_freemail("proton.me")
    assert not is_freemail("acmecorp.com")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `source .venv/bin/activate && pytest tests/test_providers.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'finder.providers'`.

- [ ] **Step 3: Create the implementation**

Create `finder/providers.py`:

```python
"""Provider / infrastructure knowledge for the pivot engine.

Two jobs:

1. `registrable_domain` — resolve a host to its registrable domain using the
   Public Suffix List, so `foo.bbc.co.uk` → `bbc.co.uk` (not `co.uk`) and
   `john.github.io` → `john.github.io` (github.io is a public suffix).

2. Denylists — `is_provider_host` flags cloud/CDN/mail/DNS infrastructure so
   the BFS doesn't wander into a provider's network or mis-attribute its
   subdomains to the subject; `is_freemail` flags consumer mail providers so a
   throwaway address's local-part isn't treated as a high-value username.
"""
from __future__ import annotations

from publicsuffix2 import get_sld


def registrable_domain(host: str) -> str | None:
    """Registrable ("eTLD+1") domain via the Public Suffix List, or None for
    bare labels / inputs with no registrable part."""
    host = (host or "").strip().rstrip(".").lower()
    if not host or "." not in host:
        return None
    return get_sld(host)


# Apex domains of cloud / CDN / mail / DNS-parking infrastructure. A pivot to
# any host at or under one of these is suppressed: it's never the subject, and
# enumerating it (crt.sh on amazonaws.com, etc.) is pure noise. Deliberately
# EXCLUDES per-user site builders (github.io, netlify.app, vercel.app,
# wordpress.com…) — those subdomains often *are* the subject.
PROVIDER_SUFFIXES: frozenset[str] = frozenset({
    # cloud compute / object storage
    "amazonaws.com", "amazonses.com", "herokuapp.com", "herokudns.com",
    "azurewebsites.net", "azureedge.net", "windows.net", "cloudapp.net",
    "trafficmanager.net",
    # CDN / edge
    "cloudfront.net", "cloudflare.com", "cloudflare.net", "cloudflaressl.com",
    "akamai.net", "akamaiedge.net", "akamaitechnologies.com",
    "edgekey.net", "edgesuite.net", "fastly.net", "fastlylb.net",
    "llnwd.net", "cdn77.org",
    # google infra / mail
    "googleusercontent.com", "googleapis.com", "gstatic.com", "1e100.net",
    "google.com", "googlemail.com",
    # microsoft mail
    "outlook.com", "office365.com", "protection.outlook.com",
    # third-party mail gateways
    "pphosted.com", "mimecast.com", "messagelabs.com",
    "mailgun.org", "sendgrid.net",
    # registrar / DNS / domain-parking infra
    "secureserver.net", "domaincontrol.com", "registrar-servers.com",
    "sedoparking.com", "bodis.com",
})


def is_provider_host(host: str) -> bool:
    """True if `host` is at or under a known infrastructure apex."""
    h = (host or "").strip().rstrip(".").lower()
    if not h:
        return False
    return any(h == s or h.endswith("." + s) for s in PROVIDER_SUFFIXES)


# Consumer mail providers. The local-part of one of these is a weak username
# signal, so we don't fan a full social-site sweep out from it.
FREEMAIL_DOMAINS: frozenset[str] = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk",
    "outlook.com", "hotmail.com", "live.com", "msn.com",
    "icloud.com", "me.com", "mac.com",
    "protonmail.com", "proton.me", "pm.me",
    "fastmail.com", "fastmail.fm",
    "yandex.com", "yandex.ru", "ya.ru",
    "mail.ru", "tutanota.com", "tutamail.com",
    "aol.com", "gmx.com", "gmx.net", "gmx.de",
    "duck.com", "users.noreply.github.com", "noreply.github.com",
})


def is_freemail(domain: str) -> bool:
    """True for consumer mail providers (and GitHub noreply addresses)."""
    d = (domain or "").strip().rstrip(".").lower()
    if not d:
        return False
    return d in FREEMAIL_DOMAINS or d.endswith(".noreply.github.com")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `source .venv/bin/activate && pytest tests/test_providers.py -v`
Expected: 7 passed.

- [ ] **Step 5: Commit**

```bash
git add finder/providers.py tests/test_providers.py
git commit -m "feat: add providers module (PSL + provider/freemail denylists)"
```

---

### Task 3: Rewrite `pivot.py` cross-reference engine

Covers items **#1** (provider suppression), **#2** (PSL parent-domain), **#3** (SERP corroboration), **#7** (freemail tiering), and threads the subject in from the dispatcher. This rewrites `extract_pivots` and its host-handling helpers in one cohesive change.

**Files:**
- Modify: `finder/pivot.py` (full replacement of the helpers + `extract_pivots`)
- Modify: `finder/dispatcher.py:161`
- Create: `tests/test_pivot.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_pivot.py`:

```python
from finder.modules import Finding
from finder.pivot import extract_pivots


def _kinds_values(pivots):
    return sorted((p.kind, p.value) for p in pivots)


# ---- #1 + #2: provider suppression + PSL ----------------------------------

def test_rdns_cloud_host_does_not_pivot():
    f = Finding(source="reverse-dns", kind="rdns",
                value="ec2-1-2-3-4.compute.amazonaws.com")
    assert extract_pivots(f) == []


def test_mx_to_google_does_not_pivot():
    f = Finding(source="dns-mx", kind="mx", value="10 aspmx.l.google.com")
    assert extract_pivots(f) == []


def test_rdns_real_host_pivots_to_registrable_domain():
    f = Finding(source="reverse-dns", kind="rdns", value="mail.example.com")
    assert _kinds_values(extract_pivots(f)) == [("domain", "example.com")]


def test_subdomain_under_cctld_uses_psl_not_naive_split():
    # naive last-two-labels would have produced co.uk somewhere; the exact
    # host pivot is fine, but a registrable pivot must never be a public suffix.
    f = Finding(source="crt.sh", kind="subdomain", value="foo.bbc.co.uk")
    assert _kinds_values(extract_pivots(f)) == [("domain", "foo.bbc.co.uk")]


# ---- #3: SERP corroboration ------------------------------------------------

def test_search_result_keeps_corroborated_email_drops_unrelated():
    f = Finding(
        source="Bing", kind="search_result", value="John Smith",
        detail={"title": "John Smith",
                "snippet": "reach john@example.com or noise@randombiz.com",
                "url": "https://example.org/x"},
    )
    pivots = _kinds_values(extract_pivots(f, subject="john smith"))
    assert ("email", "john@example.com") in pivots
    assert ("email", "noise@randombiz.com") not in pivots


def test_search_result_keeps_related_domain_drops_random():
    related = Finding(
        source="Bing", kind="search_result", value="t",
        detail={"title": "", "snippet": "", "url": "https://johnsmith.dev/"},
    )
    random_ = Finding(
        source="Bing", kind="search_result", value="t",
        detail={"title": "", "snippet": "", "url": "https://nytimes.com/x"},
    )
    assert _kinds_values(extract_pivots(related, subject="john smith")) == [
        ("domain", "johnsmith.dev")]
    assert extract_pivots(random_, subject="john smith") == []


# ---- #7: freemail tiering --------------------------------------------------

def test_email_parts_freemail_does_not_pivot():
    f = Finding(source="local", kind="email_parts", value="jsmith@gmail.com",
                detail={"local": "jsmith", "domain": "gmail.com"})
    assert extract_pivots(f) == []


def test_email_parts_corporate_pivots_username_and_domain():
    f = Finding(source="local", kind="email_parts", value="jsmith@acmecorp.com",
                detail={"local": "jsmith", "domain": "acmecorp.com"})
    assert _kinds_values(extract_pivots(f)) == [
        ("domain", "acmecorp.com"), ("username", "jsmith")]


# ---- regression: existing pivots still work --------------------------------

def test_a_record_pivots_to_ip():
    f = Finding(source="dns-a", kind="a", value="1.2.3.4")
    assert _kinds_values(extract_pivots(f)) == [("ip", "1.2.3.4")]


def test_whois_drops_registrar_keeps_owner():
    f = Finding(source="whois", kind="whois", value="GoDaddy",
                detail={"emails": ["abuse@godaddy.com", "john@personal.dev"]})
    assert _kinds_values(extract_pivots(f)) == [("email", "john@personal.dev")]
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `source .venv/bin/activate && pytest tests/test_pivot.py -v`
Expected: multiple FAIL (provider pivots not suppressed, `subject` kwarg unknown, etc.).

- [ ] **Step 3: Replace `finder/pivot.py`**

Overwrite the entire file with:

```python
"""Cross-reference engine: convert findings into follow-up queries.

The dispatcher BFS-walks findings → pivots → new findings, bounded by a max
depth. Domain pivots are routed through `providers` so the walk never wanders
into cloud/CDN/mail infrastructure or pivots to a public suffix; SERP-derived
pivots must corroborate against the originating query so a name search doesn't
chase every unrelated result that happened to rank."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from .modules import Finding, Pivot
from .providers import registrable_domain, is_provider_host, is_freemail


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# Alphabetic tokens (Unicode), ≥2 chars — used to corroborate SERP pivots.
_TOKEN_RE = re.compile(r"[^\W\d_]{2,}", re.UNICODE)


# ── WHOIS registrar boilerplate filter ─────────────────────────────────────
# Every WHOIS record carries the *registrar's* abuse contact, not the domain
# owner's. Drop these before they become pivot queries.
_REGISTRAR_HOSTS: frozenset[str] = frozenset({
    "godaddy.com", "namecheap.com", "publicdomainregistry.com",
    "cscglobal.com", "markmonitor.com", "networksolutions.com",
    "register.com", "name.com", "dnsimple.com", "gandi.net",
    "hover.com", "dynadot.com", "porkbun.com", "ovh.com", "ovh.net",
    "ionos.com", "1and1.com", "enom.com", "tucows.com",
    "web.com", "hostinger.com", "bluehost.com", "siteground.com",
    "namesilo.com", "domain.com", "nominalia.com", "ascio.com",
    "key-systems.net", "openprovider.com", "internetbs.net",
    "registrar-servers.com", "europeanregistry.com",
    "wildwestdomains.com", "fastdomain.com", "registrar.com",
    "abuse.godaddy.com",
})
_BORING_LOCAL_RE = re.compile(
    r"^(?:"
    r"abuse|domainabuse|abuse[-_.]?contact|abuse[-_.]?tracker|"
    r"domains?|domain[._-]?operations|domainadmin|domain[._-]?admin|"
    r"hostmaster|postmaster|noc|webmaster|administrator|"
    r"whoisprivacy|registrar|registry|dns|"
    r"copyright|dmca|takedown"
    r")$", re.IGNORECASE,
)


def _is_registrar_noise(email: str) -> bool:
    """Boilerplate WHOIS abuse contact? True → don't pivot on it."""
    e = email.strip().lower()
    if "@" not in e:
        return False
    local, host = e.split("@", 1)
    host = host.rstrip(".")
    if host in _REGISTRAR_HOSTS:
        return True
    if _BORING_LOCAL_RE.match(local):
        return True
    return False


def _url_host(maybe_url: str) -> str | None:
    if not maybe_url:
        return None
    if "://" not in maybe_url:
        maybe_url = "http://" + maybe_url
    try:
        h = urlparse(maybe_url).hostname
        return h.lower() if h else None
    except Exception:
        return None


def _domain_pivot(host: str) -> Pivot | None:
    """Registrable-domain pivot with infra suppression. Returns None for
    cloud/CDN/mail infrastructure so the BFS stays on the subject."""
    host = (host or "").strip().rstrip(".").lower()
    if not host or "." not in host or is_provider_host(host):
        return None
    reg = registrable_domain(host)
    if not reg or is_provider_host(reg):
        return None
    return Pivot("domain", reg)


def _exact_host_pivot(host: str) -> Pivot | None:
    """Pivot to the exact host (subdomains / CNAME / NS), infra-suppressed."""
    host = (host or "").strip().rstrip(".").lower()
    if not host or "." not in host or is_provider_host(host):
        return None
    return Pivot("domain", host)


def _subject_tokens(subject: str | None) -> set[str]:
    """Alphabetic tokens of the originating query, for SERP corroboration."""
    if not subject:
        return set()
    return {m.group(0).lower() for m in _TOKEN_RE.finditer(subject)}


def extract_pivots(f: Finding, subject: str | None = None) -> list[Pivot]:
    """Return new (kind, value) queries the finding suggests.

    `subject` is the query that produced this finding; when set, SERP-derived
    pivots (search_result) must share a token with it, so the BFS doesn't
    chase unrelated emails/domains that merely appeared in a snippet."""
    out: list[Pivot] = list(f.pivots)  # modules may pre-populate

    kind = f.kind
    val = (f.value or "").strip()

    # DNS records → pivot to the resolved target
    if kind in ("a", "aaaa"):
        if val:
            out.append(Pivot("ip", val))
    elif kind in ("ns", "cname"):
        # Resolve the exact host. Do NOT recurse into the parent — NS/CNAME
        # usually point at upstream infrastructure whose subdomain map isn't
        # relevant to the subject (and provider hosts are dropped outright).
        p = _exact_host_pivot(val.rstrip("."))
        if p:
            out.append(p)
    elif kind == "mx":
        parts = val.split()
        host = (parts[-1] if parts else val).rstrip(".")
        p = _exact_host_pivot(host)
        if p:
            out.append(p)
        # MX hosts often live on the subject's registrable domain, so the
        # parent IS useful — unless it's a mail provider (gmail/o365/…).
        d = _domain_pivot(host)
        if d and (p is None or d.value != p.value):
            out.append(d)
    elif kind == "rdns":
        d = _domain_pivot(val.rstrip("."))
        if d:
            out.append(d)
    elif kind in ("subdomain", "passive_dns"):
        p = _exact_host_pivot(val.rstrip("."))
        if p:
            out.append(p)
    elif kind == "profile":
        for entry in f.detail.get("urls") or []:
            u = entry.get("value") if isinstance(entry, dict) else entry
            d = _domain_pivot(_url_host(u or "") or "")
            if d:
                out.append(d)
        for acc in f.detail.get("accounts") or []:
            if isinstance(acc, dict):
                uname = acc.get("username") or acc.get("display")
                if uname:
                    out.append(Pivot("username", str(uname)))
    elif kind == "whois":
        emails = f.detail.get("emails") or []
        if isinstance(emails, str):
            emails = [emails]
        for e in emails or []:
            if not isinstance(e, str):
                continue
            cleaned = e.strip()
            if not _EMAIL_RE.fullmatch(cleaned):
                continue
            if _is_registrar_noise(cleaned):
                continue
            out.append(Pivot("email", cleaned))
    elif kind == "search_result":
        tokens = _subject_tokens(subject)
        blob = " ".join([
            str(f.detail.get("title") or ""),
            str(f.detail.get("snippet") or ""),
        ])
        for m in _EMAIL_RE.findall(blob):
            if _is_registrar_noise(m):
                continue
            local = m.split("@", 1)[0].lower()
            # Corroboration: the local-part must share a subject token, else
            # it's an unrelated address that happened to be in the snippet.
            if tokens and not any(t in local for t in tokens):
                continue
            out.append(Pivot("email", m))
        d = _domain_pivot(_url_host(f.detail.get("url") or "") or "")
        if d:
            label = d.value.split(".", 1)[0].lower()
            # The result domain must relate to the subject; otherwise a name
            # search pivots into every news site that ranked for the name.
            if not tokens or any(t in label or label in t for t in tokens):
                out.append(d)
    elif kind == "account":
        bio = " ".join(str(v) for v in [
            f.detail.get("bio"), f.detail.get("name"),
            f.detail.get("website"), f.detail.get("location"),
        ] if v)
        for m in _EMAIL_RE.findall(bio):
            if _is_registrar_noise(m):
                continue
            out.append(Pivot("email", m))
        d = _domain_pivot(_url_host(f.detail.get("website") or "") or "")
        if d:
            out.append(d)
    elif kind == "email_parts":
        local = f.detail.get("local")
        domain = f.detail.get("domain")
        # Weak-pivot tiering: only treat the local-part as a username, and the
        # domain as worth enumerating, when it ISN'T a freemail provider.
        # `jsmith@gmail.com` is a weak handle; `jsmith@acmecorp.com` likely IS
        # their corporate username.
        if domain and not is_freemail(str(domain)):
            if local:
                out.append(Pivot("username", str(local)))
            d = _domain_pivot(str(domain))
            if d:
                out.append(d)

    return out
```

- [ ] **Step 4: Thread the subject in from the dispatcher**

In `finder/dispatcher.py`, line 161 currently reads:

```python
                for p in extract_pivots(f):
```

Change it to:

```python
                for p in extract_pivots(f, subject=q):
```

(`q` is the originating query in scope inside the `for q, d, parent, findings in batch_results:` loop.)

- [ ] **Step 5: Run the pivot tests**

Run: `source .venv/bin/activate && pytest tests/test_pivot.py -v`
Expected: all passed (10 tests).

- [ ] **Step 6: Run the full suite to catch regressions**

Run: `source .venv/bin/activate && pytest tests/ -v`
Expected: all passed.

- [ ] **Step 7: Commit**

```bash
git add finder/pivot.py finder/dispatcher.py tests/test_pivot.py
git commit -m "fix: suppress provider/infra pivots, use PSL, corroborate SERP and freemail pivots"
```

---

### Task 4: Common-name social-discovery gate (#6)

Extract the confidence decision in `social_search.probe` into a pure function and tighten name-mode: a name appearing in the (SEO-controllable) title/snippet is no longer enough — the profile handle/slug must also contain a name token.

**Files:**
- Modify: `finder/modules/social_search.py:106-194`
- Create: `tests/test_social_score.py`

- [ ] **Step 1: Write the failing test**

Create `tests/test_social_score.py`:

```python
from finder.modules.social_search import _score_match


def test_username_exact_handle_is_high():
    assert _score_match("username", "torvalds", "torvalds",
                        "Linus on X", "") == "high"


def test_username_in_snippet_is_medium():
    assert _score_match("username", "torvalds", "someoneelse",
                        "mentions torvalds here", "") == "medium"


def test_username_absent_is_low():
    assert _score_match("username", "torvalds", "randomguy",
                        "unrelated", "") == "low"


def test_name_with_handle_corroboration_is_medium():
    # LinkedIn slug "john-smith-7b3" contains the name tokens.
    assert _score_match("name", "John Smith", "john-smith-7b3",
                        "John Smith - Engineer", "Works at ACME") == "medium"


def test_name_in_snippet_but_unrelated_handle_is_low():
    # The right name is in the SEO-controllable snippet, but the handle is a
    # different person — exactly the wrong-person common-name case.
    assert _score_match("name", "John Smith", "marketing-guru",
                        "John Smith recommends marketing-guru", "") == "low"


def test_name_tokens_missing_is_low():
    assert _score_match("name", "John Smith", "john-smith",
                        "completely unrelated title", "") == "low"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `source .venv/bin/activate && pytest tests/test_social_score.py -v`
Expected: FAIL — `cannot import name '_score_match'`.

- [ ] **Step 3: Add the pure scorer**

In `finder/modules/social_search.py`, add this function immediately after the `_build_queries` function (i.e. just before `async def probe`):

```python
def _score_match(kind: str, subject: str, extracted: str,
                 title: str, snippet: str) -> str:
    """Confidence for a discovered social profile: 'high' | 'medium' | 'low'.
    Callers drop 'low'.

    username mode:
      - extracted handle == subject  → high
      - subject appears in title/snippet → medium
    name mode:
      - all name tokens in title/snippet AND a name token in the profile
        handle/slug → medium. The title/snippet alone is SEO-controllable, so
        requiring the handle to corroborate kills wrong-person matches for
        common names.
    """
    subject_l = subject.lower().lstrip("@")
    ext_l = extracted.lower()
    blob = (title + " " + snippet).lower()
    if kind == "username":
        if ext_l == subject_l:
            return "high"
        if subject_l in blob:
            return "medium"
        return "low"
    # name mode
    tokens = [t for t in subject_l.split() if len(t) > 1]
    if not tokens or not all(t in blob for t in tokens):
        return "low"
    if any(t in ext_l for t in tokens):
        return "medium"
    return "low"
```

- [ ] **Step 4: Use it inside `probe` and remove the inline duplicate**

In `finder/modules/social_search.py`, inside `probe`, the current block (around lines 135 and 150-171) reads:

```python
    subject_l = subject.lower().lstrip("@")
    findings: list[Finding] = []
    per_platform: dict[str, int] = {}
    seen_urls: set[str] = set()

    for (backend, title, url, snippet) in all_results:
        parsed = _parse_profile(url)
        if not parsed:
            continue
        platform, extracted = parsed
        if url in seen_urls:
            continue
        if per_platform.get(platform, 0) >= max_per_platform:
            continue

        # Confidence model:
        # - username mode + exact handle match → high
        # - username mode + handle appears in title/snippet → medium
        # - name mode + full name appears in title/snippet → medium
        # - otherwise → low (skip, too unreliable)
        ext_l = extracted.lower()
        blob = (title + " " + snippet).lower()
        confidence = "low"
        if kind == "username":
            if ext_l == subject_l:
                confidence = "high"
            elif subject_l in blob:
                confidence = "medium"
        else:  # name mode
            # The whole name should appear (we already quoted it in the query,
            # so the backend already filtered — but DDG sometimes ignores quotes).
            tokens = [t for t in subject_l.split() if len(t) > 1]
            if tokens and all(t in blob for t in tokens):
                confidence = "medium"

        if confidence == "low":
            continue
```

Replace that whole span with:

```python
    findings: list[Finding] = []
    per_platform: dict[str, int] = {}
    seen_urls: set[str] = set()

    for (backend, title, url, snippet) in all_results:
        parsed = _parse_profile(url)
        if not parsed:
            continue
        platform, extracted = parsed
        if url in seen_urls:
            continue
        if per_platform.get(platform, 0) >= max_per_platform:
            continue

        confidence = _score_match(kind, subject, extracted, title, snippet)
        if confidence == "low":
            continue
```

(The `subject_l = subject.lower().lstrip("@")` line is now gone — `_score_match` owns that normalization.)

- [ ] **Step 5: Run the scorer test**

Run: `source .venv/bin/activate && pytest tests/test_social_score.py -v`
Expected: 6 passed.

- [ ] **Step 6: Verify `social_search` still imports and `probe` is intact**

Run: `source .venv/bin/activate && python -c "from finder.modules.social_search import probe, _score_match; print('ok')"`
Expected: `ok`.

- [ ] **Step 7: Commit**

```bash
git add finder/modules/social_search.py tests/test_social_score.py
git commit -m "fix: gate common-name social matches on handle corroboration"
```

---

### Task 5: Input-classifier fixes — Bug A (hex handles) + Bug B (Unicode), and dedupe freemail set

Make the username regex Unicode-aware and stop the IP-like guard from rejecting all-hex handles (`ada`, `cafe`, `deadbeef`); make the name regex accept non-Latin names; and point `devices.py` at the centralized freemail set.

**Files:**
- Modify: `finder/modules/username.py:25-26`
- Modify: `finder/modules/devices.py:39-53`
- Modify: `finder/modules/name.py:21`
- Create: `tests/test_classify.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_classify.py`:

```python
from finder.modules import username, name, devices


def test_hex_handles_are_usernames():
    # _IP_LIKE used to reject any all-hex string.
    for u in ["ada", "cafe", "deadbeef", "beef", "decaf"]:
        assert username._is_username(u), u
        assert devices._is_username(u), u


def test_real_usernames_still_classify():
    for u in ["bob", "torvalds", "user_123", "j-doe"]:
        assert username._is_username(u), u


def test_ips_are_not_usernames():
    for q in ["1.2.3.4", "fe80::1", "192.168.0.1"]:
        assert not username._is_username(q), q
        assert not devices._is_username(q), q


def test_unicode_single_token_is_username():
    assert username._is_username("сергей")
    assert username._is_username("李雷")


def test_unicode_names_classify():
    for n in ["José Álvarez", "李 雷", "Müller Schmidt", "O'Brien Smith"]:
        assert name._is_name(n), n


def test_non_names_rejected():
    for q in ["1.2.3.4", "example.com", "j.smith@gmail.com"]:
        assert not name._is_name(q), q
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `source .venv/bin/activate && pytest tests/test_classify.py -v`
Expected: FAIL (hex handles rejected, Unicode rejected).

- [ ] **Step 3: Fix `username.py` regexes**

In `finder/modules/username.py`, lines 25-26 currently read:

```python
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,40}$")
_IP_LIKE = re.compile(r"^[0-9.:a-fA-F]+$")
```

Replace with:

```python
# Unicode-aware: \w covers non-Latin letters (Cyrillic, CJK, …) so foreign
# handles aren't silently dropped.
_USERNAME_RE = re.compile(r"^[\w.\-]{2,40}$", re.UNICODE)
# An IP must contain a separator. The old `^[0-9.:a-fA-F]+$` matched bare hex
# words like "ada"/"cafe"/"deadbeef" and wrongly rejected them as usernames.
_IP_LIKE = re.compile(r"^[0-9a-fA-F]*[.:][0-9a-fA-F.:]*$")
```

- [ ] **Step 4: Fix `devices.py` regexes and reuse the freemail set**

In `finder/modules/devices.py`, the `_BORING_HOSTS = { … }` literal (lines 39-49) is now duplicated in `providers.FREEMAIL_DOMAINS`. Replace the entire literal block:

```python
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
```

with:

```python
# Mail providers / GitHub-internal addresses that are noise rather than
# signal — we don't want to pivot on every gmail.com we find. Centralized in
# providers so the pivot engine and this module stay in sync.
from ..providers import FREEMAIL_DOMAINS as _BORING_HOSTS

_USERNAME_RE = re.compile(r"^[\w.\-]{2,40}$", re.UNICODE)
_EMAIL_RE    = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_IP_LIKE     = re.compile(r"^[0-9a-fA-F]*[.:][0-9a-fA-F.:]*$")
```

(`FREEMAIL_DOMAINS` is a `frozenset`; `_interesting_host` only does membership tests on `_BORING_HOSTS`, so a frozenset is a drop-in.)

- [ ] **Step 5: Fix `name.py` regex**

In `finder/modules/name.py`, line 21 currently reads:

```python
_NAME_RE = re.compile(r"^[A-Za-zÀ-ÿ' \-]{2,80}$")
```

Replace with:

```python
# Unicode-aware: starts with a letter, then letters/spaces/apostrophes/
# hyphens/dots — so non-Latin names (Cyrillic, CJK, Arabic, …) are accepted.
# Leading-letter anchor keeps IPs/domains/emails out (they start with a digit
# or contain '@'/'.' without a space).
_NAME_RE = re.compile(r"^[^\W\d_][\w' .\-]{1,79}$", re.UNICODE)
```

- [ ] **Step 6: Run the classifier tests**

Run: `source .venv/bin/activate && pytest tests/test_classify.py -v`
Expected: 6 passed.

- [ ] **Step 7: Run the full suite**

Run: `source .venv/bin/activate && pytest tests/ -v`
Expected: all passed.

- [ ] **Step 8: Commit**

```bash
git add finder/modules/username.py finder/modules/devices.py finder/modules/name.py tests/test_classify.py
git commit -m "fix: accept hex and non-Latin handles/names; dedupe freemail set"
```

---

### Task 6: Documentation drift + drift-guard test

Fix the README's wrong site count and the incorrect "Depth = which boxes you tick" sentence, drop the dead "breach hints" promise in `email.py`, and add a test that fails if the README site count drifts from `len(SITES)` again.

**Files:**
- Modify: `README.md:15,120,146`
- Modify: `finder/modules/email.py:1`
- Create: `tests/test_readme.py`

- [ ] **Step 1: Write the failing test**

Create `tests/test_readme.py`:

```python
from pathlib import Path

from finder.modules.username import SITES

_README = Path(__file__).resolve().parent.parent / "README.md"


def test_readme_site_count_matches_sites():
    text = _README.read_text()
    assert f"{len(SITES)} social/code/media sites" in text, (
        f"README must state the real site count "
        f"({len(SITES)} social/code/media sites)"
    )


def test_readme_does_not_misdescribe_depth():
    text = _README.read_text()
    assert "Depth = which boxes you tick" not in text
```

- [ ] **Step 2: Run test to verify it fails**

Run: `source .venv/bin/activate && pytest tests/test_readme.py -v`
Expected: FAIL — README says "25 social/code/media sites" and contains the depth sentence.

- [ ] **Step 3: Fix README site count (two spots)**

In `README.md`, line 15 currently reads:

```
- **Username** check across 25 social/code/media sites
```

Change to:

```
- **Username** check across 47 social/code/media sites
```

And line 146 currently reads:

```
| `username`   | 25 social/code/media sites (status-code probing only)           |
```

Change to:

```
| `username`   | 47 social/code/media sites (status-code probing only)           |
```

> Note: `len(SITES)` is currently **47**. If a site has been added/removed since, use the value `tests/test_readme.py` reports and keep both README spots identical.

- [ ] **Step 4: Fix the depth description**

In `README.md`, line 120 currently reads:

```
Depth = which boxes you tick. Untick `username` to skip the 25-site sweep (slow). Untick everything but `crtsh` for a pure cert-transparency lookup.
```

Change to:

```
The **depth** field (0–3) controls how many pivot hops the cross-referencer follows. The **kinds**/**sources** checkboxes control which probes run — untick `username` to skip the 47-site sweep (slow), or untick everything but `crt.sh` for a pure certificate-transparency lookup.
```

- [ ] **Step 5: Drop the dead "breach hints" promise**

In `finder/modules/email.py`, line 1 currently reads:

```python
"""Email OSINT: gravatar avatar/profile presence, breach hints, MX records,
```

Change to:

```python
"""Email OSINT: gravatar avatar/profile presence, MX records,
```

- [ ] **Step 6: Run the readme test and full suite**

Run: `source .venv/bin/activate && pytest tests/ -v`
Expected: all passed (including both `test_readme.py` tests).

- [ ] **Step 7: Commit**

```bash
git add README.md finder/modules/email.py tests/test_readme.py
git commit -m "docs: fix site count and depth description; drop dead breach-hints claim"
```

---

## Self-Review

**Spec coverage** (Phase 1 items from the evaluation):
- #1 provider/infra pivot denylist → Task 2 (`PROVIDER_SUFFIXES`, `is_provider_host`) + Task 3 (`_domain_pivot`/`_exact_host_pivot`). ✓
- #2 Public Suffix List for parent domain → Task 2 (`registrable_domain`) + Task 3. ✓
- #3 SERP-pivot corroboration → Task 3 (`_subject_tokens`, `search_result` branch) + dispatcher `subject=q`. ✓
- #6 common-name social gating → Task 4 (`_score_match` handle corroboration). ✓
- #7 weak-pivot tiering → Task 3 (`email_parts` + `is_freemail`). ✓
- Bug A hex handles → Task 5 (`_USERNAME_RE`/`_IP_LIKE` in username.py + devices.py). ✓
- Bug B non-Latin names/handles → Task 5 (`_NAME_RE`, Unicode `_USERNAME_RE`). ✓
- Doc drift → Task 6 (README count, depth wording, email.py docstring) + drift guard. ✓

**Placeholder scan:** No TBD/TODO/"add error handling"/"similar to Task N". Every code step shows full code; every run step shows the command and expected result.

**Type/name consistency:** `registrable_domain`, `is_provider_host`, `is_freemail`, `PROVIDER_SUFFIXES`, `FREEMAIL_DOMAINS` (Task 2) are used verbatim in Tasks 3 and 5. `extract_pivots(f, subject=...)` signature (Task 3) matches the dispatcher call (Task 3 Step 4) and all `tests/test_pivot.py` calls. `_score_match(kind, subject, extracted, title, snippet)` (Task 4) matches its test and its call site. `_domain_pivot`/`_exact_host_pivot` return `Pivot | None` and every call site guards on `None`.

**Verified against live behavior before writing:** `publicsuffix2.get_sld` outputs, provider-suffix suppression, both regex fixes, and `len(SITES) == 47` were all confirmed by running them prior to drafting.

---

## Notes for the next plan (deferred, not in scope here)

The architecturally heavy **identity-correlation layer** (cluster findings that share a handle/email/avatar into a single "probably one person" entity with a *computed* confidence, including perceptual avatar hashing) and the **new data sources** (#4 GitHub API commit-emails, Wayback Machine, email permutation) and the **UI "pivot-from-a-finding" action** are intentionally excluded. They should be designed as their own plan, since the identity model touches `Finding`, the dispatcher output, `combine`, and the results tree together.
