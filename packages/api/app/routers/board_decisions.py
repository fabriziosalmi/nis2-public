# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
Register of decisions taken by the management bodies (D.Lgs 138/2024, art. 23;
NIS2 Art. 20).

Append-only. There is no update and no delete: a correction is a new decision
whose `supersedes_id` names the one it replaces, and both stay readable. Every
POST is recorded in the audit log by the audit middleware.

The coverage view answers one question for an auditor: for each ACN baseline
measure that requires approval by the management bodies, when was it last
approved?
"""

import re
import uuid
from datetime import date, datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.dependencies import get_current_org, require_role
from app.models.board_decision import BoardDecision
from app.models.membership import Membership
from app.models.user import User
from app.routers.governance import CHECKLIST_TEMPLATE

router = APIRouter(prefix="/board-decisions", tags=["board-decisions"])

# What the decision is about, by the paragraph of D.Lgs 138/2024, art. 23.
KINDS = {
    "measures_approval": "art. 23, c. 1, lett. a): approval of how the risk-management measures are implemented",
    "oversight": "art. 23, c. 1, lett. b): oversight of the obligations",
    "training": "art. 23, c. 2: training of the management bodies and of staff",
    "incident_briefing": "art. 23, c. 3: information on incidents and notifications",
    "other": "another decision of the management bodies",
}

# ACN baseline measures whose text asks for approval by the management bodies,
# in both annex 1 and annex 2 of Determinazione ACN 379907/2025.
ACN_APPROVAL_MEASURES = {
    "GV.RR-02": "Security organization, roles and responsibilities (point 1)",
    "GV.PO-01": "Security policies (point 3)",
    "ID.RA-05": "Risk assessment (point 3)",
    "ID.RA-06": "Risk treatment plan, including accepted residual risk (point 3)",
    "ID.RA-08": "Vulnerability management plan (point 4)",
    "ID.IM-04": "Business continuity, disaster recovery and crisis plans (point 4)",
    "PR.AT-01": "Training plan (point 2)",
    "RS.MA-01": "Incident management plan (point 2)",
}

ACN_MEASURE_CODE = re.compile(r"[A-Z]{2}\.[A-Z]{2}-\d{2}")
GOVERNANCE_ITEM_IDS = frozenset(row[0] for row in CHECKLIST_TEMPLATE)


def _clean_list(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        v = v.strip().upper()
        if v and v not in out:
            out.append(v)
    return out


class BoardDecisionCreate(BaseModel):
    decided_on: date
    body: str = Field(..., min_length=1, max_length=255)
    kind: str
    title: str = Field(..., min_length=1, max_length=512)
    text: str = Field(..., min_length=1, max_length=20000)
    minutes_ref: Optional[str] = Field(None, max_length=255)
    governance_items: list[str] = Field(default_factory=list, max_length=50)
    acn_measures: list[str] = Field(default_factory=list, max_length=50)
    supersedes_id: Optional[uuid.UUID] = None

    @field_validator("decided_on")
    @classmethod
    def _not_in_future(cls, v: date) -> date:
        if v > datetime.now(timezone.utc).date():
            raise ValueError("decided_on: a decision cannot be dated in the future")
        return v

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str) -> str:
        if v not in KINDS:
            raise ValueError(f"kind: expected one of {', '.join(KINDS)}")
        return v

    @field_validator("governance_items")
    @classmethod
    def _items(cls, v: list[str]) -> list[str]:
        v = _clean_list(v)
        unknown = [i for i in v if i not in GOVERNANCE_ITEM_IDS]
        if unknown:
            raise ValueError(f"governance_items: unknown item(s) {', '.join(unknown)}")
        return v

    @field_validator("acn_measures")
    @classmethod
    def _measures(cls, v: list[str]) -> list[str]:
        v = _clean_list(v)
        bad = [m for m in v if not ACN_MEASURE_CODE.fullmatch(m)]
        if bad:
            raise ValueError(f"acn_measures: expected codes like GV.PO-01, got {', '.join(bad)}")
        return v


class BoardDecisionOut(BaseModel):
    id: uuid.UUID
    decided_on: date
    body: str
    kind: str
    title: str
    text: str
    minutes_ref: Optional[str] = None
    governance_items: list[str]
    acn_measures: list[str]
    recorded_by: Optional[uuid.UUID] = None
    supersedes_id: Optional[uuid.UUID] = None
    superseded_by: Optional[uuid.UUID] = None
    created_at: datetime

    model_config = {"from_attributes": True}


def _out(row: BoardDecision, superseded_by: dict) -> BoardDecisionOut:
    out = BoardDecisionOut.model_validate(row)
    out.superseded_by = superseded_by.get(row.id)
    return out


def coverage(rows: list) -> list[dict]:
    """For each ACN approval measure, the latest decision still in force."""
    replaced = {r.supersedes_id for r in rows if r.supersedes_id}
    current = [r for r in rows if r.id not in replaced]
    result = []
    for code, label in ACN_APPROVAL_MEASURES.items():
        linked = [r for r in current if code in (r.acn_measures or [])]
        latest = max(linked, key=lambda r: (r.decided_on, r.created_at), default=None)
        result.append(
            {
                "measure": code,
                "label": label,
                "last_approved_on": latest.decided_on.isoformat() if latest else None,
                "decision_id": str(latest.id) if latest else None,
            }
        )
    return result


async def _org_rows(db: AsyncSession, org_id: uuid.UUID) -> list:
    result = await db.execute(
        select(BoardDecision)
        .where(BoardDecision.organization_id == org_id)
        .order_by(BoardDecision.decided_on.desc(), BoardDecision.created_at.desc())
    )
    return list(result.scalars().all())


@router.get("")
async def list_board_decisions(
    governance_item: Optional[str] = Query(None, description="e.g. G-03"),
    acn_measure: Optional[str] = Query(None, description="e.g. GV.PO-01"),
    current_org: tuple[User, Membership] = Depends(get_current_org),
    db: AsyncSession = Depends(get_db, scope="function"),
):
    """The register, newest decision first, with what replaced what."""
    _, membership = current_org
    rows = await _org_rows(db, membership.organization_id)
    superseded_by = {r.supersedes_id: r.id for r in rows if r.supersedes_id}
    if governance_item:
        rows = [r for r in rows if governance_item.upper() in (r.governance_items or [])]
    if acn_measure:
        rows = [r for r in rows if acn_measure.upper() in (r.acn_measures or [])]
    return {
        "items": [_out(r, superseded_by) for r in rows],
        "total": len(rows),
        "kinds": KINDS,
        "acn_approval_measures": ACN_APPROVAL_MEASURES,
    }


@router.get("/coverage")
async def board_decision_coverage(
    current_org: tuple[User, Membership] = Depends(get_current_org),
    db: AsyncSession = Depends(get_db, scope="function"),
):
    """Last approval date for each ACN measure that requires one."""
    _, membership = current_org
    rows = await _org_rows(db, membership.organization_id)
    measures = coverage(rows)
    return {
        "measures": measures,
        "approved": sum(1 for m in measures if m["last_approved_on"]),
        "total": len(measures),
        "reference": "Determinazione ACN 379907/2025, allegati 1 e 2",
    }


@router.get("/{decision_id}", response_model=BoardDecisionOut)
async def get_board_decision(
    decision_id: uuid.UUID,
    current_org: tuple[User, Membership] = Depends(get_current_org),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> BoardDecisionOut:
    _, membership = current_org
    row = await db.get(BoardDecision, decision_id)
    if not row or row.organization_id != membership.organization_id:
        raise HTTPException(status_code=404, detail="Decision not found")
    newer = await db.execute(
        select(BoardDecision.id).where(BoardDecision.supersedes_id == row.id)
    )
    return _out(row, {row.id: newer.scalar_one_or_none()})


@router.post(
    "",
    status_code=201,
    response_model=BoardDecisionOut,
    dependencies=[Depends(require_role("admin", "auditor"))],
)
async def record_board_decision(
    data: BoardDecisionCreate,
    current_org: tuple[User, Membership] = Depends(get_current_org),
    db: AsyncSession = Depends(get_db, scope="function"),
) -> BoardDecisionOut:
    """Record a decision. To correct one, record a new one with `supersedes_id`."""
    user, membership = current_org
    org_id = membership.organization_id
    if data.supersedes_id is not None:
        old = await db.get(BoardDecision, data.supersedes_id)
        if not old or old.organization_id != org_id:
            raise HTTPException(status_code=404, detail="The decision to supersede was not found")
        newer = await db.execute(
            select(BoardDecision.id).where(BoardDecision.supersedes_id == old.id)
        )
        if newer.scalar_one_or_none() is not None:
            raise HTTPException(
                status_code=409,
                detail="That decision is already superseded; supersede the newer one instead",
            )
    row = BoardDecision(
        organization_id=org_id,
        recorded_by=user.id,
        **data.model_dump(),
    )
    db.add(row)
    await db.flush()
    await db.refresh(row)
    return _out(row, {})
