# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
Vendor Risk Management model: supply chain security under NIS2 Art. 21(2)(d)
(art. 24, c. 2, lett. d) of D.Lgs 138/2024).
Tracks critical suppliers and their security posture for supply chain risk.
"""

import uuid
from datetime import date, datetime
from typing import Optional

from sqlalchemy import Boolean, Date, DateTime, ForeignKey, Integer, String, Text, false
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.base import TimestampMixin


class Vendor(TimestampMixin, Base):
    __tablename__ = "vendors"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    vendor_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="ict_service"
    )  # ict_service, cloud, managed_security, hw_supplier, sw_supplier, other
    criticality: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2
    )  # 1=critical, 2=important, 3=standard, 4=low
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default="active"
    )  # active, under_review, suspended, terminated

    # Contact and contract
    contact_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    contact_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    contract_ref: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    contract_expiry: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Supplier risk fields
    services_provided: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    data_access_level: Mapped[str] = mapped_column(
        String(30), nullable=False, default="none"
    )  # none, metadata, operational, confidential, critical
    geographic_location: Mapped[Optional[str]] = mapped_column(
        String(100), nullable=True
    )  # EU, EEA, adequacy_decision, third_country
    has_security_certification: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )  # ISO27001, SOC2, CSA_STAR, etc.
    last_audit_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_audit_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Security assessment
    security_score: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True
    )  # 0-100
    risk_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    security_clauses: Mapped[Optional[dict]] = mapped_column(
        JSONB, nullable=True
    )  # SLA, audit_rights, incident_notification, data_breach_clause

    # ACN fields. acn_rilevanza_art18 marks a relevant NIS supplier, listed under
    # art. 18 of Determinazione ACN 314287/2026, which replaced Determinazione
    # 127437/2026 from 2026-10-25.
    acn_codice_servizio: Mapped[Optional[str]] = mapped_column(
        String(100), nullable=True
    )  # ACN service code mapping
    acn_rilevanza_art18: Mapped[bool] = mapped_column(
        default=False
    )  # Relevant NIS supplier (ACN Determinazione 314287/2026, art. 18)

    # Art. 18, c. 1 of Determinazione ACN 314287/2026 asks for each relevant NIS
    # supplier: b) codice fiscale, c) country of the registered office, d) CPV
    # codes of the supplies, e) the relevance criterion used. Letter a), the
    # name, is `name`. Validation lives in app/routers/vendors.py.
    acn_codice_fiscale: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    acn_paese_sede_legale: Mapped[Optional[str]] = mapped_column(
        String(2), nullable=True
    )  # ISO 3166-1 alpha-2, e.g. IT
    acn_codici_cpv: Mapped[Optional[list]] = mapped_column(
        JSONB, nullable=True
    )  # ["72000000-5", ...]: eight digits, hyphen, check digit
    acn_criteri_rilevanza: Mapped[Optional[list]] = mapped_column(
        JSONB, nullable=True
    )  # subset of ["fornitura_ict", "fornitura_non_fungibile"]

    # Post-quantum migration, as governance item G-34 asks a supplier contract
    # to state it. Not part of the security_score formula, whose factors and
    # weights stay as published. Validation lives in app/routers/vendors.py.
    pqc_roadmap_received_on: Mapped[Optional[date]] = mapped_column(
        Date, nullable=True
    )  # when the supplier's migration roadmap was received; None = not received
    pqc_contract_clause: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )  # the contract states algorithms, migration timeline, cost and liability
    pqc_migration_deadline: Mapped[Optional[date]] = mapped_column(
        Date, nullable=True
    )  # the date the supplier committed to complete its migration
    pqc_cost_bearer: Mapped[Optional[str]] = mapped_column(
        String(20), nullable=True
    )  # one of PQC_COST_BEARERS in app/routers/vendors.py
