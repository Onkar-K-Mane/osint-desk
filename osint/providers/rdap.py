from __future__ import annotations

from osint.models import Fact, Indicator, IndicatorType, ParsedResult, RawResponse, Related, ResultStatus
from osint.age import age_days, age_tags, age_text
from osint.providers.base import Provider, http_get, json_body, register, status_from_http
from osint.psl import default_psl


def registrable(host: str) -> str:
    """RDAP registries know registered domains, not hosts: login.evil.com -> evil.com."""
    return default_psl().registrable_domain(host) or host


class RDAP(Provider):
    id = "rdap"

    async def fetch(self, ind: Indicator, ctx) -> RawResponse:
        if ind.type == IndicatorType.IP:
            return await http_get(ctx, f"https://rdap.org/ip/{ind.value}")
        return await http_get(ctx, f"https://rdap.org/domain/{registrable(ind.value)}")

    def parse(self, raw: RawResponse, ind: Indicator) -> ParsedResult:
        st = status_from_http(raw)
        if st != ResultStatus.OK:
            return ParsedResult(summary="No RDAP record.", status=st)
        data = json_body(raw) or {}
        facts: list[Fact] = []
        related: list[Related] = []
        name = data.get("name") or data.get("ldhName") or data.get("handle")
        if name:
            facts.append(Fact("Handle / name", str(name)))
        if start := data.get("startAddress"):
            end = data.get("endAddress") or ""
            facts.append(Fact("Netblock", f"{start} – {end}".strip(" –")))
        if cidr := data.get("cidr0_cidrs") or data.get("ipAddress"):
            facts.append(Fact("CIDR", str(cidr)[:80]))
        if country := data.get("country"):
            facts.append(Fact("Country", str(country)))
        if port43 := data.get("port43"):
            facts.append(Fact("WHOIS", str(port43)))
        entities = data.get("entities") or []
        for ent in entities[:4]:
            vcard = ent.get("vcardArray") or []
            fn = _vcard_fn(vcard)
            roles = ",".join(ent.get("roles") or [])
            if fn:
                facts.append(Fact(roles or "Entity", fn))
                if "registrar" in (ent.get("roles") or []):
                    related.append(Related(IndicatorType.DOMAIN, fn, "owned_by"))
        events = data.get("events") or []
        created = None
        changed = None
        for ev in events:
            if ev.get("eventAction") == "registration" and not created:
                created = str(ev.get("eventDate", ""))[:19]
            elif ev.get("eventAction") == "last changed" and not changed:
                changed = str(ev.get("eventDate", ""))[:19]
        days = age_days(created)
        age_facts: list[Fact] = []
        if created:
            age_facts.append(Fact("Registered", created[:10]))
            if ind.type == IndicatorType.DOMAIN:
                age_facts.append(Fact("Domain age", age_text(days)))
        if changed:
            age_facts.append(Fact("Last changed", changed[:10]))
        if ind.type == IndicatorType.DOMAIN and registrable(ind.value) != ind.value:
            age_facts.append(Fact("Registered domain", registrable(ind.value)))
        facts = age_facts + facts  # age first: it is what triage needs
        nameservers = [n.get("ldhName") for n in (data.get("nameservers") or []) if n.get("ldhName")]
        if nameservers:
            facts.append(Fact("Nameservers", ", ".join(nameservers[:4])))
        status = data.get("status") or []
        tags = [str(s) for s in status[:6]]
        if ind.type == IndicatorType.DOMAIN:
            tags = age_tags(days, "domain") + tags
        summary = str(name or "RDAP record")
        if created:
            summary += f", registered {created[:10]}"
            if ind.type == IndicatorType.DOMAIN:
                summary += f" ({age_text(days)} ago)"
        return ParsedResult(summary=summary, facts=facts[:8], tags=tags, related=related[:6], status=ResultStatus.OK)


def _vcard_fn(vcard) -> str:
    if not isinstance(vcard, list) or len(vcard) < 2:
        return ""
    for item in vcard[1]:
        if isinstance(item, list) and item and item[0] == "fn":
            return str(item[-1])
    return ""


register(RDAP())
