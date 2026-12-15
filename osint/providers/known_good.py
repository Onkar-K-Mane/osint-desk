from __future__ import annotations

import json

from osint import known_good
from osint.models import Fact, Indicator, ParsedResult, RawResponse, ResultStatus
from osint.providers.base import Provider, register


class KnownGood(Provider):
    """The analyst's own known-good list (Maintain page). Local, no network."""

    id = "known_good"

    async def fetch(self, ind: Indicator, ctx) -> RawResponse:
        entry = known_good.match(ind)
        body = json.dumps({"hit": entry is not None, "entry": entry}).encode()
        return RawResponse(status_code=200, body=body, url="local://known-good")

    def parse(self, raw: RawResponse, ind: Indicator) -> ParsedResult:
        data = json.loads(raw.body or b"{}")
        entry = data.get("entry")
        if data.get("hit") and entry:
            category = entry.get("category") or "trusted"
            facts = [Fact("List", known_good.category_label(entry)), Fact("Entry", entry["value"]), Fact("Kind", entry["kind"])]
            if entry.get("note"):
                facts.append(Fact("Note", entry["note"]))
            lead = {"ours": "Ours, on your list", "approved": "Approved app or vendor, on your list"}.get(category, "On your known-good list")
            return ParsedResult(
                summary=f"{lead}: {known_good.describe(entry)}.",
                facts=facts,
                tags=["known-good"] + ([category] if category != "trusted" else []),
                allowlist_hit=True,
                status=ResultStatus.OK,
            )
        return ParsedResult(
            summary="Not on your known-good list.",
            facts=[],
            allowlist_hit=False,
            status=ResultStatus.NOT_FOUND,
        )


register(KnownGood())
