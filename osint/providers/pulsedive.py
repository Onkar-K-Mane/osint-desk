"""Pulsedive: community threat intel with a risk level, threats and feeds per indicator.

Works without a key at a low rate; PULSEDIVE_API_KEY (free) raises the limit.
"""

from __future__ import annotations

import asyncio
import os
import time

from osint.models import Fact, Indicator, IndicatorType, ParsedResult, RawResponse, ResultStatus
from osint.providers.base import Provider, http_get, json_body, register, status_from_http

# Pulsedive's own risk scale, as a number for the sources.yaml thresholds.
RISK_SCORE = {"none": 0.0, "unknown": 0.0, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
# Without a key Pulsedive allows one request per second; space calls instead of failing.
KEYLESS_SPACING_S = 1.1


class Pulsedive(Provider):
    id = "pulsedive"

    def __init__(self) -> None:
        self._lock: asyncio.Lock | None = None
        self._last = 0.0

    async def fetch(self, ind: Indicator, ctx) -> RawResponse:
        params = {"indicator": ind.value, "pretty": "0"}
        key = os.environ.get(ctx.spec.key_env or "", "").strip()
        if key:
            params["key"] = key
            return await http_get(ctx, "https://pulsedive.com/api/info.php", params=params)
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            wait = KEYLESS_SPACING_S - (time.monotonic() - self._last)
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                return await http_get(ctx, "https://pulsedive.com/api/info.php", params=params)
            finally:
                self._last = time.monotonic()

    def parse(self, raw: RawResponse, ind: Indicator) -> ParsedResult:
        data = json_body(raw) or {}
        if raw.status_code == 404 or "not found" in str(data.get("error", "")).lower():
            return ParsedResult(summary="Not in Pulsedive.", status=ResultStatus.NOT_FOUND)
        st = status_from_http(raw)
        if st != ResultStatus.OK or data.get("error"):
            return ParsedResult(summary=f"Pulsedive: {data.get('error') or 'request failed'}.", status=st if st != ResultStatus.OK else ResultStatus.ERROR)
        risk = str(data.get("risk") or "unknown").lower()
        threats = [str(t.get("name")) for t in data.get("threats") or [] if t.get("name")]
        feeds = [str(f.get("name")) for f in data.get("feeds") or [] if f.get("name")]
        factors = [str(r.get("description")) for r in data.get("riskfactors") or [] if r.get("description")]
        facts = [Fact("Risk", risk)]
        if factors:
            facts.append(Fact("Risk factors", "; ".join(factors[:4])))
        if threats:
            facts.append(Fact("Threats", ", ".join(threats[:6])))
        if feeds:
            facts.append(Fact("Feeds", ", ".join(feeds[:6])))
        if data.get("stamp_seen"):
            facts.append(Fact("Last seen", str(data["stamp_seen"])))
        summary = f"Risk {risk}"
        if threats:
            summary += " · " + ", ".join(threats[:3])
        elif feeds:
            summary += f" · in {len(feeds)} feed{'s' if len(feeds) != 1 else ''}"
        return ParsedResult(
            summary=summary,
            facts=facts[:6],
            tags=[t.lower() for t in threats[:6]],
            score=RISK_SCORE.get(risk),
            status=ResultStatus.OK,
        )


register(Pulsedive())
