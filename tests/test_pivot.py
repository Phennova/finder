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


def test_mx_subdomain_emits_exact_and_registrable():
    f = Finding(source="dns-mx", kind="mx", value="10 mail.example.com")
    assert _kinds_values(extract_pivots(f)) == [
        ("domain", "example.com"), ("domain", "mail.example.com")]


def test_rdns_real_host_pivots_to_registrable_domain():
    f = Finding(source="reverse-dns", kind="rdns", value="mail.example.com")
    assert _kinds_values(extract_pivots(f)) == [("domain", "example.com")]


def test_subdomain_under_cctld_uses_psl_not_naive_split():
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
