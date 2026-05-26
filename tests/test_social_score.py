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
