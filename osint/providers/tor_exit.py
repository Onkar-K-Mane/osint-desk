"""Tor Project bulk exit list: is this IP a Tor exit relay right now? Context, not a verdict."""

from __future__ import annotations

from osint.providers.base import register
from osint.providers.feeds import FeedProvider


class TorExit(FeedProvider):
    id = "tor_exit"
    feed_url = "https://check.torproject.org/torbulkexitlist"
    listed_summary = "Current Tor exit relay"
    unlisted_summary = "Not a current Tor exit relay."
    listed_tags = ("tor", "tor-exit")


register(TorExit())
