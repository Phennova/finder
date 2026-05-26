from finder.modules.name import _profile_pivots


def _kv(pivots):
    return [(p.kind, p.value) for p in pivots]


def test_handle_matching_name_is_kept():
    pv = _profile_pivots("https://github.com/johnsmith", ["john", "smith"])
    assert _kv(pv) == [("username", "johnsmith")]


def test_partial_token_handle_is_kept():
    # "jsmith" contains the token "smith"
    pv = _profile_pivots("https://github.com/jsmith", ["john", "smith"])
    assert _kv(pv) == [("username", "jsmith")]


def test_linkedin_in_path_handle_is_kept():
    pv = _profile_pivots("https://www.linkedin.com/in/john-smith-7b3",
                         ["john", "smith"])
    assert _kv(pv) == [("username", "john-smith-7b3")]


def test_unrelated_handle_is_dropped():
    assert _profile_pivots("https://github.com/marketingguru",
                           ["john", "smith"]) == []


def test_no_tokens_is_permissive_backcompat():
    # Called without name tokens (or empty) → no corroboration (back-compat).
    pv = _profile_pivots("https://github.com/marketingguru")
    assert _kv(pv) == [("username", "marketingguru")]
    pv2 = _profile_pivots("https://github.com/marketingguru", [])
    assert _kv(pv2) == [("username", "marketingguru")]
