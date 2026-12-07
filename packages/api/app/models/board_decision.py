# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
Register of decisions taken by the management bodies.

D.Lgs 138/2024, art. 23 (NIS2 Art. 20): the management bodies approve how the
risk-management measures are implemented (c. 1, lett. a), oversee the
obligations (lett. b), answer for breaches (lett. c), follow training (c. 2)
and are informed of incidents and notifications (c. 3). The ACN baseline
measures (Determinazione 379907/2025, annexes 1 and 2) ask for their approval
in GV.RR-02, GV.PO-01, ID.RA-05, ID.RA-06, ID.RA-08, ID.IM-04, PR.AT-01 and
RS.MA-01. Each of those approvals has a date; this table is where it is kept.

The register is append-only: a row is never updated or deleted by the
application. A correction is a new row whose `supersedes_id` names the row it
replaces. The application role loses UPDATE and DELETE on the table
(migration 011 and setup_row_level_security); deleting the organization still
removes its rows through the foreign-key cascade.
"""

import uuid
from datetime import date
from typing import Optional

from sqlalchemy import Date, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import TimestampMixin


class BoardDecision(TimestampMixin, Base):
    __tablename__ = "board_decisions"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    decided_on: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    body: Mapped[str] = mapped_column(String(255), nullable=False)  # e.g. "Consiglio di amministrazione"
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    minutes_ref: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    governance_items: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    acn_measures: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    recorded_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # No foreign key to board_decisions.id on purpose. Checking a foreign key
    # takes a FOR KEY SHARE lock on the referenced row, which Postgres allows
    # only to a role with UPDATE on the table, and the application role has
    # none here. The router checks that the superseded row exists in the same
    # organization; UNIQUE keeps a decision from being superseded twice; rows
    # are never deleted, so the reference cannot dangle.
    supersedes_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), nullable=True, unique=True
    )
