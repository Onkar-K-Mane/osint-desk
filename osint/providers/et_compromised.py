"""Proofpoint Emerging Threats: known compromised hosts (open blocklist)."""

from __future__ import annotations

from osint.providers.base import register
from osint.providers.feeds import FeedProvider


class EtCompromised(FeedProvider):
    id = "et_compromised"
    feed_url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
    listed_summary = "On the ET compromised-hosts list"
    unlisted_summary = "Not on the ET compromised-hosts list (unknown, not clean)."
    listed_tags = ("compromised",)


register(EtCompromised())
