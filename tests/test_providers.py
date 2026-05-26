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
