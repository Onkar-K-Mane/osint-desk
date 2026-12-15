"""abuse.ch Feodo Tracker: botnet C2 servers (Dridex, Emotet, QakBot, Pikabot, ...)."""

from __future__ import annotations

import json
from typing import Any

from osint.models import Fact
from osint.providers.base import register
from osint.providers.feeds import Entries, FeedProvider, _norm_ip


class Feodo(FeedProvider):
    id = "feodo"
    feed_url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
    listed_tags = ("botnet-c2",)

    def entry_score(self, entry: dict[str, Any]) -> float:
        # The list keeps C2s for a while after they go dark: online = 2, offline = 1.
        return 2.0 if str(entry.get("status") or "").lower() == "online" else 1.0
    unlisted_summary = "Not on the Feodo Tracker C2 list (unknown, not clean)."

    def parse_feed(self, text: str) -> Entries:
        out: Entries = {}
        for row in json.loads(text) or []:
            ip = _norm_ip(str(row.get("ip_address") or ""))
            if ip:
                keep = ("port", "status", "malware", "first_seen", "last_online", "as_name", "country", "hostname")
                out[ip] = {k: row.get(k) for k in keep if row.get(k) not in (None, "")}
        return out

    def entry_summary(self, entry: dict[str, Any]) -> str:
        malware = entry.get("malware") or "botnet"
        status = entry.get("status") or "listed"
        port = f" on port {entry['port']}" if entry.get("port") else ""
        return f"{malware} C2{port} ({status})"

    def entry_facts(self, entry: dict[str, Any]) -> list[Fact]:
        labels = [("Malware", "malware"), ("Status", "status"), ("Port", "port"), ("First seen", "first_seen"), ("Last online", "last_online"), ("AS", "as_name")]
        return [Fact(label, str(entry[k])) for label, k in labels if entry.get(k) not in (None, "")]

    def entry_tags(self, entry: dict[str, Any]) -> list[str]:
        return [str(entry["malware"]).lower()] if entry.get("malware") else []


register(Feodo())
