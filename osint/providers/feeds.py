"""Shared helper for blocklist-feed sources (Feodo Tracker, Tor exits, ET, CINS).

The feed is downloaded at most once per ``max_age`` and kept in memory; each lookup is a
local set/dict check, so the indicator itself is never sent anywhere. The stored raw body
is only the matching entry plus feed metadata, never the whole list.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from osint.models import Fact, Indicator, ParsedResult, RawResponse, ResultStatus
from osint.providers.base import USER_AGENT, Provider, json_body

Entries = dict[str, dict[str, Any]]
FEED_MAX_AGE = 3600.0  # abuse.ch asks for no more than one download every 5 minutes


@dataclass
class _Feed:
    entries: Entries = field(default_factory=dict)
    fetched: float = 0.0  # time.monotonic()
    fetched_wall: float = 0.0
    error: str | None = None


class FeedCache:
    def __init__(self) -> None:
        self._feeds: dict[str, _Feed] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def clear(self) -> None:
        self._feeds.clear()

    def put(self, url: str, entries: Entries) -> None:
        """Seed a feed (tests, or a feed loaded some other way)."""
        self._feeds[url] = _Feed(entries=entries, fetched=time.monotonic(), fetched_wall=time.time())

    async def get(self, http, url: str, parse: Callable[[str], Entries], timeout: float, max_age: float = FEED_MAX_AGE) -> _Feed:
        feed = self._feeds.get(url)
        if feed and feed.entries and time.monotonic() - feed.fetched < max_age:
            return feed
        lock = self._locks.setdefault(url, asyncio.Lock())
        async with lock:
            feed = self._feeds.get(url)
            if feed and feed.entries and time.monotonic() - feed.fetched < max_age:
                return feed
            try:
                resp = await http.get(url, headers={"User-Agent": USER_AGENT}, timeout=timeout)
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code}")
                entries = parse(resp.text)
                if not entries:
                    raise RuntimeError("feed was empty")
                feed = _Feed(entries=entries, fetched=time.monotonic(), fetched_wall=time.time())
            except Exception as exc:  # keep serving a stale copy if there is one
                stale = self._feeds.get(url)
                feed = _Feed(
                    entries=stale.entries if stale else {},
                    fetched=stale.fetched if stale else 0.0,
                    fetched_wall=stale.fetched_wall if stale else 0.0,
                    error=str(exc)[:200],
                )
            self._feeds[url] = feed
            return feed


FEEDS = FeedCache()


def parse_ip_lines(text: str) -> Entries:
    """One IPv4/IPv6 address per line; '#' and ';' start comments."""
    out: Entries = {}
    for line in text.splitlines():
        token = line.split("#", 1)[0].split(";", 1)[0].strip()
        if not token:
            continue
        token = token.split()[0]
        try:
            out[str(ipaddress.ip_address(token))] = {}
        except ValueError:
            continue
    return out


class FeedProvider(Provider):
    """Base for IP blocklist feeds. Subclasses set the URL, the parser and the wording."""

    feed_url = ""
    listed_summary = "Listed"
    unlisted_summary = "Not listed (unknown, not clean)."
    listed_tags: tuple[str, ...] = ()
    listed_score = 1.0

    def parse_feed(self, text: str) -> Entries:
        return parse_ip_lines(text)

    def entry_facts(self, entry: dict[str, Any]) -> list[Fact]:
        return []

    def entry_tags(self, entry: dict[str, Any]) -> list[str]:
        return []

    def entry_summary(self, entry: dict[str, Any]) -> str:
        return self.listed_summary

    def entry_score(self, entry: dict[str, Any]) -> float:
        return self.listed_score

    async def fetch(self, ind: Indicator, ctx) -> RawResponse:
        feed = await FEEDS.get(ctx.http, self.feed_url, self.parse_feed, timeout=ctx.spec.timeout_s)
        if not feed.entries:
            return RawResponse(status_code=0, body=b"", url=self.feed_url, error=feed.error or "feed unavailable")
        key = _norm_ip(ind.value)
        entry = feed.entries.get(key)
        body = {
            "listed": entry is not None,
            "entry": entry or {},
            "feed_entries": len(feed.entries),
            "feed_fetched": int(feed.fetched_wall),
            "feed_stale": bool(feed.error),
        }
        return RawResponse(status_code=200, body=json.dumps(body).encode(), url=self.feed_url)

    def parse(self, raw: RawResponse, ind: Indicator) -> ParsedResult:
        if raw.status_code != 200:
            return ParsedResult(summary="Could not download the feed.", status=ResultStatus.ERROR)
        data = json_body(raw) or {}
        size = Fact("Feed size", f"{data.get('feed_entries', 0)} entries")
        stale = [Fact("Feed", "stale copy (last download failed)")] if data.get("feed_stale") else []
        if not data.get("listed"):
            return ParsedResult(summary=self.unlisted_summary, facts=[size, *stale], status=ResultStatus.NOT_FOUND)
        entry = data.get("entry") or {}
        return ParsedResult(
            summary=self.entry_summary(entry),
            facts=[*self.entry_facts(entry), size, *stale][:6],
            tags=[*self.listed_tags, *self.entry_tags(entry)],
            score=self.entry_score(entry),
            status=ResultStatus.OK,
        )


def _norm_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return value.strip()
