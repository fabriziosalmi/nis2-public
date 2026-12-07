# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.utils import asset_verification
from app.dependencies import dual_auth_with_scope, get_current_org, require_role
from app.limiter import limiter
from app.models.asset import Asset
from app.models.finding import Finding
from app.models.membership import Membership
from app.models.scan import Scan
from app.models.scan_result import ScanResult
from pydantic import ValidationError

from app.models.user import User
from app.routers.bia import pq_high_risk_targets
from app.schemas.finding import FindingListResponse, FindingResponse
from app.schemas.scan import (
    ScanConfigSnapshot,
    ScanCreate,
    ScanListResponse,
    ScanResponse,
    ScanResultListResponse,
    ScanResultResponse,
)

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("", response_model=ScanListResponse)
async def list_scans(
    status_filter: Optional[str] = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    org_id: uuid.UUID = Depends(dual_auth_with_scope("scan:read")),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> ScanListResponse:
    # Read endpoint — accept either a JWT cookie session or a `nis2_*`
    # API key Bearer token. Audit B11 wired the API-key dependency; this
    # is the actual consumer (CI/CD pipelines polling scan status).

    query = select(Scan).where(Scan.organization_id == org_id)
    count_query = select(func.count(Scan.id)).where(Scan.organization_id == org_id)

    if status_filter:
        query = query.where(Scan.status == status_filter)
        count_query = count_query.where(Scan.status == status_filter)

    query = query.order_by(Scan.created_at.desc())
    query = query.offset((page - 1) * page_size).limit(page_size)

    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    result = await db.execute(query)
    scans = result.scalars().all()

    return ScanListResponse(
        items=[ScanResponse.model_validate(s) for s in scans],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post(
    "",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_role("admin", "auditor"))],
)
@limiter.limit("10/minute")
async def create_scan(
    request: Request,
    payload: ScanCreate,
    current_org: tuple[User, Membership] = Depends(get_current_org),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> ScanResponse:
    user, membership = current_org
    org_id = membership.organization_id

    # Resolve assets
    assets_result = await db.execute(
        select(Asset).where(
            Asset.id.in_(payload.asset_ids),
            Asset.organization_id == org_id,
            Asset.is_active.is_(True),
        )
    )
    assets = assets_result.scalars().all()

    if not assets:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No valid active assets found for the provided IDs",
        )

    # Refuse to scan a target whose ownership was never established.
    #
    # This is the whole point of asset verification: without enforcement here it
    # is a status field nobody has to satisfy. A scan port-scans the target,
    # attempts zone transfers against its nameservers and requests /.env and
    # /.git/HEAD — indistinguishable from reconnaissance in the target's logs,
    # and at the /16 ceiling roughly 900,000 TCP connections. Doing that to a
    # third party is the operator's liability, and the platform should not make
    # it a one-click action.
    #
    # `legacy` assets — created before verification existed — are allowed
    # through, so an upgrade does not silently stop every existing customer's
    # scans. They are reported as unverified everywhere else.
    unverified = [a for a in assets if not asset_verification.may_scan(a.verification_status)]
    if unverified:
        listed = ", ".join(f"{a.name} ({a.target_value})" for a in unverified[:5])
        more = f" and {len(unverified) - 5} more" if len(unverified) > 5 else ""
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Ownership is not established for: {listed}{more}. "
                f"Verify a domain with POST /assets/{{id}}/verification/start, or "
                f"attest authority over an IP range with POST /assets/{{id}}/attest."
            ),
        )

    # Build config snapshot from assets. We forward the validation-time
    # pinned IP for each domain so the scanner connects to that exact
    # address (closing the DNS-rebinding TOCTOU window). CIDR ranges and
    # domains that didn't resolve at validation time stay un-pinned and
    # the scanner falls back to live resolution.
    domains: list[str] = []
    ip_ranges: list[str] = []
    pinned_ips: dict[str, str] = {}
    for asset in assets:
        if asset.target_type == "domain":
            domains.append(asset.target_value)
            if asset.pinned_ip:
                pinned_ips[asset.target_value] = asset.pinned_ip
        elif asset.target_type in ("ip", "cidr"):
            ip_ranges.append(asset.target_value)

    # Built through the same schema the worker validates on read, so what is
    # stored is valid by construction rather than by hope. A scan whose assets
    # resolved to nothing is refused here — at the request, where the user can
    # act on it — instead of becoming a scan of nothing that scores 100.
    config_snapshot = {
        "name": payload.name,
        "domains": domains,
        "ip_ranges": ip_ranges,
        "pinned_ips": pinned_ips,
        "scan_type": payload.scan_type,
        "features": payload.features
        or {
            "dns_checks": True,
            "web_checks": True,
            "port_scan": True,
            "whois_checks": True,
        },
        "concurrency": payload.concurrency or 20,
        "scan_timeout": payload.scan_timeout or 10,
        "max_hosts": payload.max_hosts or 0,  # 0 = unlimited
        # The BIA as it stands now: on these targets the scanner raises a refused
        # hybrid post-quantum key exchange from INFO to MEDIUM.
        "pq_high_risk_targets": await pq_high_risk_targets(db, org_id, assets),
    }

    try:
        config_snapshot = ScanConfigSnapshot.model_validate(
            config_snapshot
        ).model_dump()
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "The selected assets produced no scannable target. "
                f"({exc.errors()[0].get('msg', 'invalid scan configuration')})"
            ),
        )

    scan = Scan(
        organization_id=org_id,
        created_by=user.id,
        name=payload.name,
        scan_type=payload.scan_type,
        config_snapshot=config_snapshot,
        status="pending",
    )
    db.add(scan)
    await db.flush()

    # Enqueue Celery task
    try:
        from app.tasks.scan_tasks import run_scan_task

        task = run_scan_task.delay(str(scan.id), str(scan.organization_id))
        scan.celery_task_id = task.id
        await db.flush()
    except Exception as exc:
        # P2-02 audit fix: don't silently leave the scan in 'pending'
        # forever. Mark it as 'error' so the UI shows a clear failure
        # and the user can retry. Pre-fix, a Celery/Redis outage left
        # scans in limbo with no feedback.
        import logging

        logging.getLogger(__name__).error(
            "Failed to enqueue scan %s: %s",
            scan.id,
            exc,
            exc_info=True,
        )
        scan.status = "error"
        scan.error_message = "Task queue unavailable — please retry later"
        await db.flush()

    # Refresh so DB-side defaults (created_at, updated_at, server_default
    # columns) are present on the instance BEFORE Pydantic serialises it.
    # Without the refresh, `ScanResponse.model_validate(scan)` triggers a
    # lazy-load on `updated_at` that fails with `MissingGreenlet:
    # greenlet_spawn has not been called` because the async session is not
    # in an attribute-load context here. Reported as "Failed to create
    # scan" / 500 by Davide and another user during round 3.
    await db.refresh(scan)
    return ScanResponse.model_validate(scan)


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: uuid.UUID,
    org_id: uuid.UUID = Depends(dual_auth_with_scope("scan:read")),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> ScanResponse:
    # Dual-auth read — see list_scans for the rationale.
    scan = await db.get(Scan, scan_id)

    if not scan or scan.organization_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )

    return ScanResponse.model_validate(scan)


@router.get("/{scan_id}/results", response_model=ScanResultListResponse)
async def get_scan_results(
    scan_id: uuid.UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    org_id: uuid.UUID = Depends(dual_auth_with_scope("scan:read")),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> ScanResultListResponse:
    # Dual-auth read — primary CI/CD use case (poll a scan's per-host
    # results once it completes). See list_scans for the wiring note.
    scan = await db.get(Scan, scan_id)
    if not scan or scan.organization_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )

    count_query = select(func.count(ScanResult.id)).where(ScanResult.scan_id == scan_id)
    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    query = (
        select(ScanResult)
        .where(ScanResult.scan_id == scan_id)
        .order_by(ScanResult.created_at)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    result = await db.execute(query)
    results = result.scalars().all()

    return ScanResultListResponse(
        items=[ScanResultResponse.model_validate(r) for r in results],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/{scan_id}/findings", response_model=FindingListResponse)
async def get_scan_findings(
    scan_id: uuid.UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    org_id: uuid.UUID = Depends(dual_auth_with_scope("scan:read")),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> FindingListResponse:
    # Dual-auth read — see list_scans for the wiring note.
    scan = await db.get(Scan, scan_id)
    if not scan or scan.organization_id != org_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )

    count_query = select(func.count(Finding.id)).where(Finding.scan_id == scan_id)
    total_result = await db.execute(count_query)
    total = total_result.scalar() or 0

    query = (
        select(Finding)
        .where(Finding.scan_id == scan_id)
        .order_by(Finding.severity, Finding.created_at)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    result = await db.execute(query)
    findings = result.scalars().all()

    return FindingListResponse(
        items=[FindingResponse.model_validate(f) for f in findings],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post(
    "/{scan_id}/cancel",
    response_model=ScanResponse,
    dependencies=[Depends(require_role("admin", "auditor"))],
)
async def cancel_scan(
    scan_id: uuid.UUID,
    current_org: tuple[User, Membership] = Depends(get_current_org),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> ScanResponse:
    user, membership = current_org

    scan = await db.get(Scan, scan_id)
    if not scan or scan.organization_id != membership.organization_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )

    if scan.status not in ("pending", "running"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot cancel scan in '{scan.status}' status",
        )

    # Attempt to revoke Celery task
    if scan.celery_task_id:
        try:
            from app.tasks.celery_app import celery_app

            celery_app.control.revoke(scan.celery_task_id, terminate=True)
        except Exception as exc:
            # P2-01 audit fix: log revoke failure. The scan still gets
            # marked 'cancelled' in the DB, but the Celery task may
            # continue running if the broker couldn't deliver the
            # revoke signal (e.g. Redis down). Logging gives operators
            # visibility into this orphaned-task scenario.
            import logging

            logging.getLogger(__name__).warning(
                "Failed to revoke Celery task %s for scan cancel: %s",
                scan.celery_task_id,
                exc,
            )

    scan.status = "cancelled"
    await db.flush()
    # `updated_at` carries onupdate=func.now(), so the UPDATE flush above expires
    # it. Pydantic then reads it while validating, which triggers a lazy refresh
    # in a synchronous context and raises MissingGreenlet — a 500 on every call.
    # Refreshing explicitly loads it inside the async session instead.
    await db.refresh(scan)

    return ScanResponse.model_validate(scan)


@router.delete(
    "/{scan_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_role("admin"))],
)
async def delete_scan(
    scan_id: uuid.UUID,
    current_org: tuple[User, Membership] = Depends(get_current_org),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> None:
    user, membership = current_org

    scan = await db.get(Scan, scan_id)
    if not scan or scan.organization_id != membership.organization_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found"
        )

    await db.delete(scan)
    await db.flush()


@router.get("/{scan_id}/compare/{other_id}")
async def compare_scans(
    scan_id: uuid.UUID,
    other_id: uuid.UUID,
    org_id: uuid.UUID = Depends(dual_auth_with_scope("scan:read")),
    db: AsyncSession = Depends(get_db, scope="function"),
):
    """Compare two scans: score delta, new/resolved/persistent findings.
    Dual-auth read — see list_scans for the wiring note."""
    scan_a = await db.get(Scan, scan_id)
    scan_b = await db.get(Scan, other_id)

    if not scan_a or scan_a.organization_id != org_id:
        raise HTTPException(status_code=404, detail="Scan not found")
    if not scan_b or scan_b.organization_id != org_id:
        raise HTTPException(status_code=404, detail="Comparison scan not found")

    # Load findings for both scans
    findings_a_q = await db.execute(select(Finding).where(Finding.scan_id == scan_id))
    findings_b_q = await db.execute(select(Finding).where(Finding.scan_id == other_id))
    findings_a = findings_a_q.scalars().all()
    findings_b = findings_b_q.scalars().all()

    fps_a = {f.fingerprint for f in findings_a}
    fps_b = {f.fingerprint for f in findings_b}

    new_fps = fps_a - fps_b  # in A but not B
    resolved_fps = fps_b - fps_a  # in B but not A
    persistent_fps = fps_a & fps_b  # in both

    def serialize_findings(findings, fps_set):
        return [
            {
                "severity": f.severity,
                "category": f.category,
                "message": f.message,
                "target": f.target,
            }
            for f in findings
            if f.fingerprint in fps_set
        ]

    return {
        "scan_a": {
            "id": str(scan_a.id),
            "name": scan_a.name,
            "score": scan_a.total_score,
            "date": scan_a.created_at.isoformat() if scan_a.created_at else None,
        },
        "scan_b": {
            "id": str(scan_b.id),
            "name": scan_b.name,
            "score": scan_b.total_score,
            "date": scan_b.created_at.isoformat() if scan_b.created_at else None,
        },
        "score_delta": (scan_a.total_score or 0) - (scan_b.total_score or 0),
        "new_findings": serialize_findings(findings_a, new_fps),
        "resolved_findings": serialize_findings(findings_b, resolved_fps),
        "persistent_findings": len(persistent_fps),
        "summary": {
            "new": len(new_fps),
            "resolved": len(resolved_fps),
            "persistent": len(persistent_fps),
        },
    }
