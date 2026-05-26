"""DuckDuckGo throttling mitigation: per-query result cache + DDG retry.

One investigation fires several overlapping search queries (the name module and
social_search both query the bare `"<subject>"`); DDG rate-limits under that
volume and falls back to Bing's degraded results. Caching collapses duplicate
queries to one network hit, and a single DDG retry recovers transient throttles.
"""
import asyncio

from finder import search_backends as sb


def test_identical_query_is_served_from_cache(monkeypatch):
    calls = {"ddg": 0}

    async def ddg(client, q):
        calls["ddg"] += 1
        return [("D", "http://ddg", "")]

    async def empty(client, q):
        return []

    monkeypatch.setattr(sb, "ddg", ddg)
    monkeypatch.setattr(sb, "bing", empty)
    monkeypatch.setattr(sb, "mojeek", empty)

    b1, r1 = asyncio.run(sb.search(None, '"Soren Clinton"'))
    b2, r2 = asyncio.run(sb.search(None, '"Soren Clinton"'))  # name + social overlap
    assert (b1, r1) == ("DuckDuckGo", [("D", "http://ddg", "")])
    assert (b2, r2) == (b1, r1)
    assert calls["ddg"] == 1, "second identical query must hit the cache, not DDG"


def test_cache_is_case_insensitive_on_query(monkeypatch):
    calls = {"ddg": 0}

    async def ddg(client, q):
        calls["ddg"] += 1
        return [("D", "http://ddg", "")]

    async def empty(client, q):
        return []

    monkeypatch.setattr(sb, "ddg", ddg)
    monkeypatch.setattr(sb, "bing", empty)
    monkeypatch.setattr(sb, "mojeek", empty)

    asyncio.run(sb.search(None, "Soren Clinton"))
    asyncio.run(sb.search(None, "soren clinton"))
    assert calls["ddg"] == 1


def test_empty_results_are_not_cached(monkeypatch):
    # A query that returns nothing must be retried next time, not memoized.
    state = {"ddg_returns": []}

    async def ddg(client, q):
        return state["ddg_returns"]

    async def empty(client, q):
        return []

    monkeypatch.setattr(sb, "ddg", ddg)
    monkeypatch.setattr(sb, "bing", empty)
    monkeypatch.setattr(sb, "mojeek", empty)

    b1, r1 = asyncio.run(sb.search(None, "q"))
    assert (b1, r1) == ("", [])
    state["ddg_returns"] = [("D", "http://ddg", "")]
    b2, r2 = asyncio.run(sb.search(None, "q"))
    assert b2 == "DuckDuckGo"  # not stuck on the cached empty


def test_ddg_empty_then_retry_succeeds_before_bing(monkeypatch):
    attempts = {"ddg": 0}

    async def ddg(client, q):
        attempts["ddg"] += 1
        return [] if attempts["ddg"] == 1 else [("D", "http://ddg", "")]

    async def bing(client, q):
        return [("B", "http://bing", "")]

    async def empty(client, q):
        return []

    monkeypatch.setattr(sb, "ddg", ddg)
    monkeypatch.setattr(sb, "bing", bing)
    monkeypatch.setattr(sb, "mojeek", empty)
    monkeypatch.setattr(sb, "_DDG_RETRY_SLEEP", 0)  # don't actually wait in tests

    backend, results = asyncio.run(sb.search(None, "q"))
    assert backend == "DuckDuckGo"
    assert results == [("D", "http://ddg", "")]
    assert attempts["ddg"] == 2  # retried once, then succeeded


def test_ddg_retry_exhausted_falls_back_to_bing(monkeypatch):
    attempts = {"ddg": 0}

    async def ddg(client, q):
        attempts["ddg"] += 1
        return []

    async def bing(client, q):
        return [("B", "http://bing", "")]

    async def empty(client, q):
        return []

    monkeypatch.setattr(sb, "ddg", ddg)
    monkeypatch.setattr(sb, "bing", bing)
    monkeypatch.setattr(sb, "mojeek", empty)
    monkeypatch.setattr(sb, "_DDG_RETRY_SLEEP", 0)

    backend, results = asyncio.run(sb.search(None, "q"))
    assert backend == "Bing"
    assert attempts["ddg"] == 2  # initial + one retry, both empty
