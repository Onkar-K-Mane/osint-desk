"""CINS Army (Sentinel IPS): IPs with poor reputation seen attacking their sensors."""

from __future__ import annotations

from osint.providers.base import register
from osint.providers.feeds import FeedProvider


class CinsArmy(FeedProvider):
    id = "cins_army"
    feed_url = "https://cinsscore.com/list/ci-badguys.txt"
    listed_summary = "On the CINS Army bad-guys list"
    unlisted_summary = "Not on the CINS Army list (unknown, not clean)."
    listed_tags = ("attacker",)


register(CinsArmy())
