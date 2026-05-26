"""Smoke test: the package and its new dependency import cleanly."""


def test_finder_imports():
    import finder.pivot
    import finder.dispatcher
    import finder.modules.username
    assert hasattr(finder.pivot, "extract_pivots")


def test_publicsuffix2_available():
    from publicsuffix2 import get_sld
    assert get_sld("www.example.co.uk") == "example.co.uk"
