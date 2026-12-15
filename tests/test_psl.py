"""Public Suffix List: the longest matching rule prevails."""

import pytest

from osint.psl import default_psl


@pytest.mark.parametrize(
    "host, suffix, registrable",
    [
        ("www.bbc.co.uk", "co.uk", "bbc.co.uk"),
        ("bbc.co.uk", "co.uk", "bbc.co.uk"),
        ("co.uk", "co.uk", None),
        ("a.b.example.com", "com", "example.com"),
        ("me.github.io", "github.io", "me.github.io"),
        ("github.io", "github.io", None),
        ("x.y.com.au", "com.au", "y.com.au"),
    ],
)
def test_longest_rule_wins(host, suffix, registrable):
    psl = default_psl()
    assert psl.public_suffix(host) == suffix
    assert psl.registrable_domain(host) == registrable
