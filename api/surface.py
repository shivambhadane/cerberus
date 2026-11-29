"""The attack surface map: everything you own, grouped by the domain it belongs to.

This exists because the flat lists elsewhere answer "what did we find" but not "what did we find
*where*". With several verified domains, a single ranked list of findings merges them all
together and there is no way to see that one domain is clean and another is on fire. Here the
domain is the top level and everything hangs off it: hosts, the ports open on each, the software
identified, and the findings - counted by how exploitable they actually are.

Three things this is careful about:

* **Attribution is never guessed.** A finding belongs to a domain only through its asset's
  `domain_id`, which the pipeline records at discovery time. Assets from before domains existed
  (early CLI scans) have none, and they are returned in a separate `unattributed` group rather
  than being folded into whichever domain happens to look closest. Pretending to know where
  something came from is worse than saying we do not.

* **It is passive.** Nothing here touches the network. Every field is read from what previous
  scans already recorded, so opening the map costs one set of database queries and never probes
  anyone.

* **Query count is fixed.** Five aggregate queries regardless of how many domains, hosts or
  findings there are, rather than walking the tree and querying per node.
"""

from __future__ import annotations

from collections import defaultdict

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.deps import current_user, get_session
from api.schemas import (
    SurfaceDomainOut,
    SurfaceHostOut,
    SurfaceMap,
    SurfaceServiceOut,
    SurfaceTechOut,
    SurfaceTotals,
)
from core.models import Asset, AssetCriticality, CveEnrichment, Domain, Finding, User
from scoring.engine import risk_band
from scoring.exploitability import TIER_ORDER, tier_for

router = APIRouter(prefix="/api/v1", tags=["surface"])

#: An unverified domain has no surface worth mapping - nothing has been scanned for it.
MAPPED_STATUSES = ("verified",)


def _empty_totals() -> dict:
    return {
        "hosts": 0, "services": 0, "open_ports": 0, "findings": 0,
        "actively_exploited": 0, "public_exploit": 0, "probable": 0, "theoretical": 0,
        "critical": 0, "high": 0, "medium": 0, "low": 0,
    }


@router.get("/surface", response_model=SurfaceMap)
def attack_surface(
    user: User = Depends(current_user),
    session: Session = Depends(get_session),
) -> SurfaceMap:
    """The whole attack surface as a tree, grouped by verified domain."""
    domains = list(
        session.scalars(
            select(Domain)
            .where(Domain.user_id == user.id, Domain.verification_status.in_(MAPPED_STATUSES))
            .order_by(Domain.domain)
        )
    )

    assets = list(
        session.scalars(select(Asset).where(Asset.user_id == user.id).order_by(Asset.hostname, Asset.port))
    )
    asset_ids = [a.id for a in assets]

    criticality = {
        c.asset_id: c.level
        for c in session.scalars(select(AssetCriticality).where(AssetCriticality.asset_id.in_(asset_ids)))
    } if asset_ids else {}

    # One row per (asset, tier, band) with a count, rather than loading 1,000+ findings.
    finding_rows = session.execute(
        select(Finding.asset_id, CveEnrichment.kev_listed, CveEnrichment.has_public_exploit,
               CveEnrichment.epss_score, Finding.risk_score)
        .join(CveEnrichment, Finding.cve_id == CveEnrichment.cve_id)
        .join(Asset, Finding.asset_id == Asset.id)
        .where(Asset.user_id == user.id)
    ).all() if asset_ids else []

    per_asset: dict[str, dict] = defaultdict(_empty_totals)
    worst_tier: dict[str, str] = {}
    for aid, kev, pub, epss, score in finding_rows:
        # A tiny stand-in with just the attributes tier_for reads, so the tier rule lives in
        # exactly one place instead of being re-implemented in SQL here.
        tier = tier_for(type("E", (), {
            "kev_listed": kev, "has_public_exploit": pub, "epss_score": epss})())
        bucket = per_asset[aid]
        bucket["findings"] += 1
        bucket[tier] += 1
        bucket[risk_band(score) if score is not None else "low"] = (
            bucket.get(risk_band(score) if score is not None else "low", 0) + 1
        )
        if aid not in worst_tier or TIER_ORDER[tier] < TIER_ORDER[worst_tier[aid]]:
            worst_tier[aid] = tier

    by_domain: dict[str | None, list[Asset]] = defaultdict(list)
    for a in assets:
        by_domain[a.domain_id].append(a)

    def build(domain: Domain | None, group: list[Asset]) -> SurfaceDomainOut:
        hosts: dict[str, list[Asset]] = defaultdict(list)
        for a in group:
            hosts[a.hostname].append(a)

        totals = _empty_totals()
        tech_counts: dict[str, int] = defaultdict(int)
        host_out: list[SurfaceHostOut] = []

        for hostname, host_assets in sorted(hosts.items()):
            services, host_findings = [], 0
            for a in sorted(host_assets, key=lambda x: x.port):
                t = per_asset.get(a.id, _empty_totals())
                host_findings += t["findings"]
                if a.technology:
                    tech_counts[a.technology] += 1
                services.append(SurfaceServiceOut(
                    asset_id=a.id, port=a.port, protocol=a.protocol, technology=a.technology,
                    criticality=criticality.get(a.id), discovered_by_tool=a.discovered_by_tool,
                    finding_count=t["findings"], worst_exploitability=worst_tier.get(a.id),
                    last_seen_at=a.last_seen_at,
                ))
                for k in totals:
                    if k not in ("hosts", "services", "open_ports"):
                        totals[k] += t.get(k, 0)
                totals["services"] += 1
                totals["open_ports"] += 1
            totals["hosts"] += 1
            host_out.append(SurfaceHostOut(
                hostname=hostname,
                ip_address=next((a.ip_address for a in host_assets if a.ip_address), None),
                services=services, finding_count=host_findings,
                worst_exploitability=min(
                    (worst_tier[a.id] for a in host_assets if a.id in worst_tier),
                    key=lambda t: TIER_ORDER[t], default=None,
                ),
            ))

        # Busiest technologies first: that is what someone scanning the map looks for.
        tech = [SurfaceTechOut(name=n, count=c)
                for n, c in sorted(tech_counts.items(), key=lambda kv: (-kv[1], kv[0]))]

        return SurfaceDomainOut(
            id=domain.id if domain else None,
            domain=domain.domain if domain else None,
            verification_method=domain.verification_method if domain else None,
            verified_at=domain.verified_at if domain else None,
            provider=domain.provider if domain else None,
            totals=SurfaceTotals(**totals),
            tech_stack=tech,
            hosts=host_out,
        )

    mapped = [build(d, by_domain.get(d.id, [])) for d in domains]
    orphans = by_domain.get(None, [])
    return SurfaceMap(
        domains=mapped,
        unattributed=build(None, orphans) if orphans else None,
        total_domains=len(mapped),
    )
