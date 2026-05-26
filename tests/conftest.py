"""Shared test fixtures."""
import pytest

from finder import search_backends as sb


@pytest.fixture(autouse=True)
def _clear_search_cache():
    """The search backend memoizes results in a module-level cache. Clear it
    before every test so cache state from one test can't leak into another."""
    sb.clear_cache()
    yield
    sb.clear_cache()
