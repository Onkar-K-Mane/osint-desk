"""SANS Internet Storm Center (DShield): reports from its sensor network for one IP."""

from __future__ import annotations

from osint.models import Fact, Indicator, ParsedResult, RawResponse, ResultStatus
from osint.providers.base import Provider, http_get, json_body, register, status_from_http


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


class SansIsc(Provider):
    id = "sans_isc"

    async def fetch(self, ind: Indicator, ctx) -> RawResponse:
        return await http_get(ctx, f"https://isc.sans.edu/api/ip/{ind.value}", params={"json": ""})

    def parse(self, raw: RawResponse, ind: Indicator) -> ParsedResult:
        st = status_from_http(raw)
        if st != ResultStatus.OK:
            return ParsedResult(summary="SANS ISC request failed.", status=st)
        data = (json_body(raw) or {}).get("ip") or {}
        if not data or data.get("error"):
            return ParsedResult(summary="No SANS ISC record.", status=ResultStatus.NOT_FOUND)
        reports, targets = _int(data.get("count")), _int(data.get("attacks"))
        feeds = sorted((data.get("threatfeeds") or {}).keys())
        facts = []
        if reports or targets:
            facts.append(Fact("Reports / targets", f"{reports} / {targets}"))
        if data.get("mindate") or data.get("maxdate"):
            facts.append(Fact("Seen", f"{data.get('mindate') or '?'} to {data.get('maxdate') or '?'}"))
        if feeds:
            facts.append(Fact("Threat feeds", ", ".join(feeds[:6])))
        if data.get("asname"):
            facts.append(Fact("AS", f"AS{data.get('as')} {data.get('asname')} ({data.get('ascountry') or '?'})"))
        if data.get("comment"):
            facts.append(Fact("Comment", str(data["comment"])[:200]))
        if reports or targets:
            summary = f"{reports} sensor reports, {targets} targets"
        elif feeds:
            summary = "No recent sensor reports; in threat feeds: " + ", ".join(feeds[:3])
        else:
            summary = "No DShield sensor reports (unknown, not clean)."
        return ParsedResult(
            summary=summary,
            facts=facts[:6],
            tags=[f"isc-feed:{f}" for f in feeds[:6]],
            score=float(max(reports, targets)),
            status=ResultStatus.OK,
        )


register(SansIsc())
