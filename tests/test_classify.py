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


def test_dotted_initial_names_classify():
    # The Unicode _NAME_RE intentionally allows dots so initials work.
    for n in ["J.K. Rowling", "St. John Smith"]:
        assert name._is_name(n), n
