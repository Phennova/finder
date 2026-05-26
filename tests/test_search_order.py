"""Backend fallback order: DuckDuckGo must be tried before Bing.

Bing serves non-empty-but-degraded anti-scraper SERPs for many people/social
queries (verified: a name search returned generic "Soren" pages while DDG
returned the subject's actual Instagram/Facebook). Because the meta-runner
takes the first non-empty backend, a Bing-first order let that junk crowd out
DuckDuckGo's good results. DDG must come first.
"""
import asyncio

from finder import search_backends as sb


def _patch(monkeypatch, bing_res, ddg_res, mojeek_res, calls):
    async def bing(client, q):
        calls.append("Bing")
        return bing_res

    async def ddg(client, q):
        calls.append("DuckDuckGo")
        return ddg_res

    async def mojeek(client, q):
        calls.append("Mojeek")
        return mojeek_res

    monkeypatch.setattr(sb, "bing", bing)
    monkeypatch.setattr(sb, "ddg", ddg)
    monkeypatch.setattr(sb, "mojeek", mojeek)
    monkeypatch.setattr(sb, "_DDG_RETRY_SLEEP", 0)  # no real waiting in tests


def test_ddg_is_tried_first_and_wins(monkeypatch):
    calls: list[str] = []
    _patch(monkeypatch,
           bing_res=[("B", "http://bing", "")],
           ddg_res=[("D", "http://ddg", "")],
           mojeek_res=[("M", "http://mojeek", "")],
           calls=calls)
    backend, results = asyncio.run(sb.search(None, "q"))
    assert backend == "DuckDuckGo"
    assert results == [("D", "http://ddg", "")]
    assert calls[0] == "DuckDuckGo"  # DDG attempted before Bing


def test_falls_back_to_bing_when_ddg_empty(monkeypatch):
    calls: list[str] = []
    _patch(monkeypatch,
           bing_res=[("B", "http://bing", "")],
           ddg_res=[],
           mojeek_res=[("M", "http://mojeek", "")],
           calls=calls)
    backend, results = asyncio.run(sb.search(None, "q"))
    assert backend == "Bing"
    assert results == [("B", "http://bing", "")]
    # DDG is tried twice (initial + one retry on empty) before falling to Bing.
    assert calls == ["DuckDuckGo", "DuckDuckGo", "Bing"]


def test_returns_empty_when_all_fail(monkeypatch):
    _patch(monkeypatch, [], [], [], calls=[])
    backend, results = asyncio.run(sb.search(None, "q"))
    assert backend == ""
    assert results == []
