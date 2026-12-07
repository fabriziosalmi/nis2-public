# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
BIA (Business Impact Analysis) API.
Maps business processes to IT assets and criticality for ACN BIA template.
"""

import uuid
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.dependencies import get_current_user_org, require_role
from app.models.asset import Asset
from app.models.bia import BusinessProcess

router = APIRouter(prefix="/bia", tags=["bia"])

# The EU PQC Coordinated Implementation Roadmap v1.1 (2025) counts data that
# must stay confidential for 10 years or more as high quantum risk, to be
# protected by the end of 2030 (sec. 4.2 and 5).
HIGH_QUANTUM_RISK_YEARS = 10
# An upper bound so a typo (a year such as 2035 in place of a duration) is
# refused instead of stored.
MAX_CONFIDENTIALITY_YEARS = 100


async def _org_asset_ids(db: AsyncSession, org_id: uuid.UUID, ids: Optional[list]) -> Optional[list[str]]:
    """The dependent assets as stored: strings, each an asset of this
    organization. 422 names the ones that are not."""
    if ids is None:
        return None
    wanted = list(dict.fromkeys(ids))
    if not wanted:
        return []
    found = set(
        (await db.execute(
            select(Asset.id).where(Asset.organization_id == org_id, Asset.id.in_(wanted))
        )).scalars().all()
    )
    unknown = [str(i) for i in wanted if i not in found]
    if unknown:
        raise HTTPException(
            status_code=422,
            detail=f"dependent_asset_ids: not an asset of this organization: {', '.join(unknown)}",
        )
    return [str(i) for i in wanted]


async def pq_high_risk_targets(db: AsyncSession, org_id: uuid.UUID, assets: list) -> list[dict]:
    """The scanned assets the BIA puts at high quantum risk, for the scan
    configuration: each asset a process depends on whose data must stay
    confidential for HIGH_QUANTUM_RISK_YEARS or more, with the longest such
    duration. One query for the organization's processes."""
    rows = (await db.execute(
        select(BusinessProcess.dependent_asset_ids, BusinessProcess.confidentiality_years).where(
            BusinessProcess.organization_id == org_id,
            BusinessProcess.confidentiality_years >= HIGH_QUANTUM_RISK_YEARS,
        )
    )).all()
    years_by_asset: dict[uuid.UUID, int] = {}
    for ids, years in rows:
        for raw in ids or []:
            try:
                asset_id = uuid.UUID(str(raw))
            except ValueError:
                continue
            years_by_asset[asset_id] = max(years_by_asset.get(asset_id, 0), years)
    return sorted(
        ({"target": a.target_value, "years": years_by_asset[a.id]} for a in assets if a.id in years_by_asset),
        key=lambda e: e["target"],
    )


# --- Schemas ---


class ProcessCreate(BaseModel):
    name: str
    description: Optional[str] = None
    process_owner: Optional[str] = None
    department: Optional[str] = None
    criticality_level: int = Field(ge=1, le=4, default=3)
    rto_hours: Optional[int] = None
    rpo_hours: Optional[int] = None
    mtpd_hours: Optional[int] = None
    confidentiality_years: Optional[int] = Field(None, ge=0, le=MAX_CONFIDENTIALITY_YEARS)
    impact_financial: int = Field(ge=1, le=4, default=1)
    impact_operational: int = Field(ge=1, le=4, default=1)
    impact_reputational: int = Field(ge=1, le=4, default=1)
    impact_regulatory: int = Field(ge=1, le=4, default=1)
    impact_safety: int = Field(ge=1, le=4, default=1)
    dependent_asset_ids: Optional[list[uuid.UUID]] = Field(None, max_length=500)
    dependent_vendor_ids: Optional[list] = None
    acn_servizio_essenziale: bool = False
    acn_codice_servizio: Optional[str] = None
    acn_settore: Optional[str] = None
    has_bcp: bool = False
    has_drp: bool = False
    notes: Optional[str] = None


class ProcessUpdate(BaseModel):
    """Partial update of a business process.

    The router shipped create, read and delete but no update, so a BIA entry
    could only be corrected by deleting and re-entering it — losing its id and
    any dependency mapping pointing at it. RTO/RPO/MTPD in particular are values
    an organisation revises as it learns, which is the point of maintaining a
    BIA at all.
    """

    name: Optional[str] = None
    description: Optional[str] = None
    process_owner: Optional[str] = None
    department: Optional[str] = None
    criticality_level: Optional[int] = Field(None, ge=1, le=4)
    rto_hours: Optional[int] = None
    rpo_hours: Optional[int] = None
    mtpd_hours: Optional[int] = None
    confidentiality_years: Optional[int] = Field(None, ge=0, le=MAX_CONFIDENTIALITY_YEARS)
    impact_financial: Optional[int] = Field(None, ge=1, le=4)
    impact_operational: Optional[int] = Field(None, ge=1, le=4)
    impact_reputational: Optional[int] = Field(None, ge=1, le=4)
    impact_regulatory: Optional[int] = Field(None, ge=1, le=4)
    impact_safety: Optional[int] = Field(None, ge=1, le=4)
    dependent_asset_ids: Optional[list[uuid.UUID]] = Field(None, max_length=500)
    dependent_vendor_ids: Optional[list] = None
    acn_servizio_essenziale: Optional[bool] = None
    acn_codice_servizio: Optional[str] = None
    acn_settore: Optional[str] = None
    has_bcp: Optional[bool] = None
    has_drp: Optional[bool] = None
    notes: Optional[str] = None


class ProcessOut(BaseModel):
    id: uuid.UUID
    name: str
    description: Optional[str]
    process_owner: Optional[str]
    department: Optional[str]
    criticality_level: int
    rto_hours: Optional[int]
    rpo_hours: Optional[int]
    mtpd_hours: Optional[int]
    confidentiality_years: Optional[int] = None
    impact_financial: int
    impact_operational: int
    impact_reputational: int
    impact_regulatory: int
    impact_safety: int
    dependent_asset_ids: Optional[list]
    dependent_vendor_ids: Optional[list]
    acn_servizio_essenziale: bool
    acn_codice_servizio: Optional[str]
    acn_settore: Optional[str]
    has_bcp: bool
    has_drp: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


def _high_quantum_risk(process) -> bool:
    """True when the process's data must stay confidential for
    HIGH_QUANTUM_RISK_YEARS or more. Not assessed (None) is not high risk:
    the matrix counts it apart, so it is not read as low risk either."""
    years = process.confidentiality_years
    return years is not None and years >= HIGH_QUANTUM_RISK_YEARS


# --- Endpoints ---


@router.get("")
async def list_processes(
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """List all business processes for the organization."""
    user, org_id = auth
    result = await db.execute(
        select(BusinessProcess)
        .where(BusinessProcess.organization_id == org_id)
        .order_by(BusinessProcess.criticality_level, BusinessProcess.name)
    )
    processes = result.scalars().all()
    return {
        "items": [ProcessOut.model_validate(p) for p in processes],
        "total": len(processes),
    }


@router.post(
    "", status_code=201, dependencies=[Depends(require_role("admin", "auditor"))]
)
async def create_process(
    data: ProcessCreate,
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """Register a business process for BIA."""
    user, org_id = auth
    values = data.model_dump()
    values["dependent_asset_ids"] = await _org_asset_ids(db, org_id, data.dependent_asset_ids)
    process = BusinessProcess(organization_id=org_id, **values)
    db.add(process)
    await db.flush()
    await db.refresh(process)
    return ProcessOut.model_validate(process)


@router.get("/matrix")
async def bia_matrix(
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """BIA impact matrix: overview of all processes with their impact scores."""
    user, org_id = auth
    result = await db.execute(
        select(BusinessProcess)
        .where(BusinessProcess.organization_id == org_id)
        .order_by(BusinessProcess.criticality_level)
    )
    processes = result.scalars().all()

    matrix = []
    for p in processes:
        max_impact = max(
            p.impact_financial,
            p.impact_operational,
            p.impact_reputational,
            p.impact_regulatory,
            p.impact_safety,
        )
        matrix.append(
            {
                "id": str(p.id),
                "name": p.name,
                "criticality_level": p.criticality_level,
                "rto_hours": p.rto_hours,
                "rpo_hours": p.rpo_hours,
                "max_impact_score": max_impact,
                "confidentiality_years": p.confidentiality_years,
                "high_quantum_risk": _high_quantum_risk(p),
                "has_bcp": p.has_bcp,
                "has_drp": p.has_drp,
                "acn_servizio_essenziale": p.acn_servizio_essenziale,
                "gaps": [],
            }
        )

        # Identify gaps
        if not p.has_bcp:
            matrix[-1]["gaps"].append("Missing Business Continuity Plan")
        if not p.has_drp:
            matrix[-1]["gaps"].append("Missing Disaster Recovery Plan")
        if not p.rto_hours:
            matrix[-1]["gaps"].append("RTO not defined")
        if not p.rpo_hours:
            matrix[-1]["gaps"].append("RPO not defined")
        if p.criticality_level <= 2 and not p.last_test_date:
            matrix[-1]["gaps"].append("Critical process never tested")

    stats = {
        "total_processes": len(processes),
        "mission_critical": sum(1 for p in processes if p.criticality_level == 1),
        "without_bcp": sum(1 for p in processes if not p.has_bcp),
        "without_drp": sum(1 for p in processes if not p.has_drp),
        "essential_services": sum(1 for p in processes if p.acn_servizio_essenziale),
        "high_quantum_risk": sum(1 for p in processes if _high_quantum_risk(p)),
        "confidentiality_not_assessed": sum(
            1 for p in processes if p.confidentiality_years is None
        ),
    }

    return {"matrix": matrix, "stats": stats}


@router.get("/{process_id}")
async def get_process(
    process_id: uuid.UUID,
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """Get business process details."""
    user, org_id = auth
    result = await db.execute(
        select(BusinessProcess).where(
            BusinessProcess.id == process_id, BusinessProcess.organization_id == org_id
        )
    )
    process = result.scalar_one_or_none()
    if not process:
        raise HTTPException(status_code=404, detail="Business process not found")
    return ProcessOut.model_validate(process)


@router.patch(
    "/{process_id}",
    response_model=ProcessOut,
    dependencies=[Depends(require_role("admin", "auditor"))],
)
async def update_process(
    process_id: uuid.UUID,
    payload: ProcessUpdate,
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """Revise a business process in place."""
    user, org_id = auth
    result = await db.execute(
        select(BusinessProcess).where(
            BusinessProcess.id == process_id, BusinessProcess.organization_id == org_id
        )
    )
    process = result.scalar_one_or_none()
    if not process:
        raise HTTPException(status_code=404, detail="Process not found")

    changes = payload.model_dump(exclude_unset=True)
    if "dependent_asset_ids" in changes:
        changes["dependent_asset_ids"] = await _org_asset_ids(db, org_id, payload.dependent_asset_ids)
    for field, value in changes.items():
        setattr(process, field, value)
    await db.flush()
    await db.refresh(process)
    return ProcessOut.model_validate(process)


@router.delete(
    "/{process_id}", status_code=204, dependencies=[Depends(require_role("admin"))]
)
async def delete_process(
    process_id: uuid.UUID,
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """Remove a business process."""
    user, org_id = auth
    result = await db.execute(
        select(BusinessProcess).where(
            BusinessProcess.id == process_id, BusinessProcess.organization_id == org_id
        )
    )
    process = result.scalar_one_or_none()
    if not process:
        raise HTTPException(status_code=404, detail="Business process not found")
    await db.delete(process)
