#!/usr/bin/env python3
"""Give data that has no owner to an account.

Scans and assets written before accounts existed (and CLI scans run without `--owner`) belong to
nobody, and the API shows a signed-in user only their own data, so they are invisible until claimed.
This assigns every unowned scan and asset to one existing account.

    python scripts/claim_legacy.py you@example.com

Register the account in the dashboard first. Only unowned rows are touched: anything already owned by
someone (including you) is left exactly as it is. Safe to run more than once.

Claimed assets are also attached to one of the account's verified domains where the hostname
clearly belongs to it - `api.example.com` to `example.com` - using the same suffix rule
`core/scope.py` applies when deciding what a scan may touch. Without this an asset keeps a null
`domain_id` forever and the dashboard can only file it under "unattributed", which is the state
that makes several domains' findings look like one undifferentiated pile.

An asset is attached only when exactly one verified domain matches. If two could claim it, or
none does, it is left unattributed: a wrong attribution is worse than an honest blank.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select, update  # noqa: E402

from core.config import load_config  # noqa: E402
from core.db import init_db, redact_url, session_scope  # noqa: E402
from core.models import Asset, Domain, Scan, User  # noqa: E402
from core.ownership import OwnershipError, normalize_email  # noqa: E402


def matching_domain(hostname: str, domains: list[Domain]) -> Domain | None:
    """The one verified domain `hostname` belongs to, or None.

    Same rule as core/scope.py: an exact match, or a subdomain of it. Returns None when more
    than one domain matches (nested domains such as example.com and api.example.com), because
    picking one would be a guess.
    """
    host = hostname.strip().lower().rstrip(".")
    hits = [d for d in domains if host == d.domain or host.endswith(f".{d.domain}")]
    return hits[0] if len(hits) == 1 else None


def claim(session, email: str) -> tuple[int, int, int]:
    """Assign unowned scans and assets to `email`'s account, attaching assets to a verified
    domain where exactly one matches. Returns (scans, assets, attached)."""
    user = session.scalar(select(User).where(User.email == normalize_email(email)))
    if user is None:
        raise LookupError(f"no account for {email!r}. Register it in the dashboard first.")
    scans = session.execute(update(Scan).where(Scan.user_id.is_(None)).values(user_id=user.id)).rowcount
    assets = session.execute(update(Asset).where(Asset.user_id.is_(None)).values(user_id=user.id)).rowcount

    verified = list(session.scalars(
        select(Domain).where(Domain.user_id == user.id, Domain.verification_status == "verified")
    ))
    attached = 0
    if verified:
        # Every asset of this account that still has no domain, including ones claimed earlier.
        orphans = session.scalars(
            select(Asset).where(Asset.user_id == user.id, Asset.domain_id.is_(None))
        )
        for asset in orphans:
            match = matching_domain(asset.hostname, verified)
            if match is not None:
                asset.domain_id = match.id
                attached += 1
    return scans, assets, attached


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("email", help="the account that should own the unowned data")
    args = parser.parse_args()

    init_db()
    try:
        with session_scope() as session:
            scans, assets, attached = claim(session, args.email)
    except (LookupError, OwnershipError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    where = redact_url(load_config().database_url)
    print(f"{args.email}: claimed {scans} scan(s) and {assets} asset(s) on {where}")
    if attached:
        print(f"{args.email}: attached {attached} asset(s) to a verified domain")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
