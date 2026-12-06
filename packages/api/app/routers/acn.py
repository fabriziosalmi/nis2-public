# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
ACN Export and Compliance Deadlines API.

Endpoints:
- /acn-export: ACN-oriented JSON for the list of relevant NIS
  suppliers (art. 18 of Determinazione ACN 314287/2026, which replaced
  Determinazione 127437/2026 from 2026-10-25), with the five fields of its
  comma 1 and the ones each supplier still lacks, and a BIA export.
- /deadlines: Compliance timeline: the fixed dates for entities first listed in
  2026 and the annual windows of Determinazione ACN 314287/2026, each with its
  source.
- /csirt/emergency: "Red Button" — declares the incident and returns the Art. 23
  Early Warning payload, ready for manual submission to csirt.gov.it.
"""

from datetime import date, datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.dependencies import get_current_user_org, require_role
from app.models.incident import Incident
from app.routers.vendors import missing_art18_fields
from app.routers.incident_monitor import (
    _EARLY_WARNING_WINDOW,
    _NOTIFICATION_WINDOW,
    final_report_deadline_for,
)

router = APIRouter(tags=["acn"])


# -------------------------------------------------------------------------
# Compliance Deadlines
# -------------------------------------------------------------------------

# Two kinds of date, each with the text that sets it.
#
# Fixed dates hold for entities first listed in the NIS list during 2026
# (D.Lgs 138/2024, art. 7, c. 3, lett. a). Entities listed in 2025 that stay on
# the list keep the relative terms of Determinazione ACN 379907/2025, art. 3:
# eighteen months for the baseline measures and nine months for incident
# notification, counted from receipt of the listing communication. The
# platform does not store that date, so it cannot count those terms for them.
#
# Annual windows recur every year for every NIS entity (Determinazione ACN
# 314287/2026, in force from 2026-10-25). Their deadline is the close of the
# next window that has not closed yet.
#
# Titles and descriptions stay in Italian: they name Italian instruments.

COHORT_2026 = "Soggetti inseriti nell'elenco NIS nel 2026 (art. 7, c. 3, lett. a), D.Lgs 138/2024)"
ALL_NIS_ENTITIES = "Tutti i soggetti NIS, ogni anno"

FIXED_DEADLINES = [
    {
        "id": "csirt_referent",
        "title": "Designazione del referente CSIRT",
        "description": (
            "Il punto di contatto designa il referente CSIRT sul Portale ACN entro il "
            "31 dicembre dell'anno di inserimento nell'elenco NIS."
        ),
        "deadline": "2026-12-31",
        "article": "Determinazione ACN 314287/2026, art. 7, c. 1",
        "category": "governance",
        "applies_to": COHORT_2026,
    },
    {
        "id": "incident_notification",
        "title": "Obbligo di notifica degli incidenti significativi",
        "description": (
            "Decorre l'obbligo di notifica a CSIRT Italia: pre-notifica entro 24 ore da "
            "quando si viene a conoscenza dell'incidente significativo."
        ),
        "deadline": "2027-01-01",
        "article": (
            "Determinazione ACN 127434/2026, art. 1, c. 2; "
            "D.Lgs 138/2024, art. 25, c. 5, lett. a)"
        ),
        "category": "incident_response",
        "applies_to": COHORT_2026,
    },
    {
        "id": "security_measures_base",
        "title": "Adozione delle misure di sicurezza di base",
        "description": (
            "Termine per adottare le misure di sicurezza degli allegati 1 e 2 della "
            "Determinazione ACN 379907/2025."
        ),
        "deadline": "2027-07-31",
        "article": "Determinazione ACN 127434/2026, art. 1, c. 1",
        "category": "technical",
        "applies_to": COHORT_2026,
    },
]

ANNUAL_WINDOWS = [
    {
        "id": "annual_update",
        "title": "Aggiornamento annuale delle informazioni, con l'elenco dei fornitori rilevanti NIS",
        "description": (
            "Finestra dal 15 aprile al 31 maggio. Comprende l'elenco dei fornitori "
            "rilevanti NIS con denominazione, codice fiscale, Paese della sede legale, "
            "codici CPV e criterio di rilevanza."
        ),
        "opens": (4, 15),
        "closes": (5, 31),
        "article": "Determinazione ACN 314287/2026, art. 16, c. 1 e c. 3, lett. g); art. 18",
        "category": "supply_chain",
        "applies_to": ALL_NIS_ENTITIES,
    },
    {
        "id": "activity_categorization",
        "title": "Elencazione e categorizzazione delle attività e dei servizi",
        "description": (
            "Finestra dal 1° maggio al 30 giugno, con le categorie di rilevanza del "
            "modello ACN."
        ),
        "opens": (5, 1),
        "closes": (6, 30),
        "article": "Determinazione ACN 314287/2026, art. 20, c. 1",
        "category": "governance",
        "applies_to": ALL_NIS_ENTITIES,
    },
]


def _next_window(today: date, opens: tuple, closes: tuple) -> tuple:
    """The (opens, closes) dates of the first window whose close is today or later."""
    year = today.year
    if date(year, *closes) < today:
        year += 1
    return date(year, *opens), date(year, *closes)


def _urgency(days_remaining: int) -> str:
    if days_remaining < 0:
        return "overdue"
    if days_remaining <= 90:
        return "critical"
    if days_remaining <= 180:
        return "urgent"
    if days_remaining <= 365:
        return "warning"
    return "on_track"


def build_deadlines(today: date) -> list:
    """Every deadline as of `today`, soonest first.

    A deadline is met on its own day ("entro il 31 dicembre"), so it is overdue
    only from the day after.
    """
    rows = []
    for d in FIXED_DEADLINES:
        rows.append({**d, "window_opens": None})
    for w in ANNUAL_WINDOWS:
        opens, closes = _next_window(today, w["opens"], w["closes"])
        row = {k: v for k, v in w.items() if k not in ("opens", "closes")}
        rows.append({**row, "deadline": closes.isoformat(), "window_opens": opens.isoformat()})

    enriched = []
    for d in rows:
        days_remaining = (date.fromisoformat(d["deadline"]) - today).days
        enriched.append(
            {
                **d,
                "days_remaining": days_remaining,
                "urgency": _urgency(days_remaining),
                "months_remaining": round(days_remaining / 30.44, 1),
            }
        )
    enriched.sort(key=lambda x: x["days_remaining"])
    return enriched


@router.get("/deadlines")
async def get_deadlines():
    """
    NIS2 compliance timeline with countdown.

    Fixed dates for entities first listed in 2026 and the annual windows of
    Determinazione ACN 314287/2026, each with the article that sets it, days
    remaining and an urgency band.
    """
    now = datetime.now(timezone.utc)
    enriched = build_deadlines(now.date())
    return {
        "reference_date": now.isoformat(),
        "cohort_note": (
            "Le date fisse valgono per i soggetti inseriti nell'elenco NIS nel 2026. "
            "Per i soggetti inseriti nel 2025 restano i termini dell'art. 3 della "
            "Determinazione ACN 379907/2025: diciotto mesi per le misure di base e nove "
            "mesi per la notifica degli incidenti, dalla ricezione della comunicazione "
            "di inserimento."
        ),
        "deadlines": enriched,
        "overdue_count": sum(1 for d in enriched if d["urgency"] == "overdue"),
        "critical_count": sum(1 for d in enriched if d["urgency"] == "critical"),
    }


# -------------------------------------------------------------------------
# CSIRT Emergency — "Tasto Rosso" (Art. 23)
# -------------------------------------------------------------------------


class EmergencyIncidentRequest(BaseModel):
    """Minimal fields for panic-mode incident declaration."""

    what_happened: str
    affected_services: str
    is_ongoing: bool = True
    estimated_users_affected: Optional[int] = None
    detected_at: Optional[datetime] = None


@router.post(
    "/csirt/emergency", dependencies=[Depends(require_role("admin", "auditor"))]
)
async def csirt_emergency_payload(
    data: EmergencyIncidentRequest,
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """CSIRT "Red Button" — declare the incident and generate its Early Warning.

    Under stress at 3 AM the operator fills three fields; the payload is built
    from the current asset inventory and the Art. 23 clocks start.

    They did not, before. This endpoint composed a JSON document and returned
    it, persisting nothing — no `incidents` row, so no countdown, no 24-hour
    alert, nothing for the dossier and nothing for an auditor. The operator who
    pressed the emergency button in the worst hour of their year received a
    file and the impression that the process had started, and the deadline
    monitor never knew the incident existed. A control that produces confidence
    without producing the obligation it represents is worse than no control.

    Declaring is now part of pressing it, so the row the monitor watches exists
    before the payload is returned. Submission to CSIRT Italia stays a manual
    step — there is no API to submit to — and is recorded through
    `POST /incident-monitor/{id}/submissions`.
    """
    user, org_id = auth
    now = datetime.now(timezone.utc)
    detected = data.detected_at or now
    if detected.tzinfo is None:
        detected = detected.replace(tzinfo=timezone.utc)

    # Fetch org name
    from app.models.organization import Organization

    org_result = await db.execute(select(Organization).where(Organization.id == org_id))
    org = org_result.scalar_one_or_none()
    org_name = org.name if org else "Unknown Organization"

    # Fetch latest asset inventory
    from app.models.asset import Asset

    asset_result = await db.execute(
        select(Asset).where(Asset.organization_id == org_id)
    )
    assets = asset_result.scalars().all()
    asset_inventory = [
        {"name": a.name, "target": a.target_value, "type": a.target_type}
        for a in assets
    ]

    # Declare the incident BEFORE building the payload. If this fails the
    # operator gets an error rather than a document that looks like a filing;
    # the failure mode to avoid is a payload in hand and no clock running.
    incident = Incident(
        organization_id=org_id,
        reported_by=user.id,
        title=(data.what_happened or "Emergency incident").strip()[:500],
        # "other", not "unknown": the panic form asks three questions and cannot
        # ask for a classification, but the value still has to be one the wire
        # vocabulary accepts, or the incident it creates cannot afterwards be
        # patched without changing its type first.
        incident_type="other",
        severity="high",
        status="detected",
        detected_at=detected,
        early_warning_deadline=detected + _EARLY_WARNING_WINDOW,
        notification_deadline=detected + _NOTIFICATION_WINDOW,
        final_report_deadline=final_report_deadline_for(detected),
        description=data.what_happened,
        affected_systems=data.affected_services,
        impact_category="availability",
        # The panic form asks three questions; it cannot ask for a severity
        # assessment. 3 is the mid point, and the classification block below
        # says "to_be_determined" rather than pretending otherwise.
        estimated_impact_level=3,
        users_affected_count=data.estimated_users_affected,
    )
    db.add(incident)
    await db.flush()
    await db.refresh(incident)

    # Generate Early Warning payload (ACN CSIRT format)
    early_warning = {
        "schema_version": "1.0",
        "document_type": "early_warning",
        "generated_at": now.isoformat(),
        "generator": "NIS2 Compliance Platform (nis2-public)",
        "reporting_entity": {
            "organization_name": org_name,
            "organization_id": str(org_id),
            "contact_email": user.email if hasattr(user, "email") else None,
        },
        "incident": {
            # The declared incident this payload belongs to. Without it the
            # document could not be traced back to the record the deadline
            # monitor watches.
            "incident_id": str(incident.id),
            "detection_timestamp": detected.isoformat(),
            "early_warning_deadline": incident.early_warning_deadline.isoformat(),
            "notification_deadline": incident.notification_deadline.isoformat(),
            # NIS2 Art. 23(4)(d): the final report is due 1 month from the
            # *notification* (the 72h report), NOT from detection. Was
            # `detected + 30d`, which told operators it was due ~a month early.
            "final_report_deadline": incident.final_report_deadline.isoformat(),
            "description": data.what_happened,
            "affected_services": data.affected_services,
            "is_ongoing": data.is_ongoing,
            "estimated_users_affected": data.estimated_users_affected,
            "hours_remaining_early_warning": max(
                0,
                round((incident.early_warning_deadline - now).total_seconds() / 3600, 1),
            ),
            "hours_remaining_notification": max(
                0,
                round((incident.notification_deadline - now).total_seconds() / 3600, 1),
            ),
        },
        "asset_inventory_snapshot": asset_inventory,
        "classification": {
            "severity": "to_be_determined",
            "csirt_taxonomy": "to_be_classified",
            "cross_border_impact": False,
            "supply_chain_impact": False,
        },
        "instructions": {
            "next_step": "Submit this payload to CSIRT Italia within the early_warning_deadline.",
            "notification_portal": "https://www.csirt.gov.it/",
            "after_submitting": (
                "Record the submission via POST /api/v1/incident-monitor/"
                f"{incident.id}/submissions so the deadline monitor stops "
                "alerting on an obligation you have already discharged."
            ),
            "note": "This is an auto-generated Early Warning. Complete incident details in the full notification within 72 hours.",
        },
    }

    return early_warning


# -------------------------------------------------------------------------
# ACN Export: list of relevant NIS suppliers (Determinazione 314287/2026, art. 18)
# -------------------------------------------------------------------------


@router.get("/acn-export/art18")
async def export_art18_vendors(
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """
    Export the relevant NIS suppliers in a shape oriented to art. 18 of
    Determinazione ACN 314287/2026.
    Downloads as structured JSON ready for ACN portal data entry.
    """
    user, org_id = auth

    from app.models.vendor import Vendor

    result = await db.execute(
        select(Vendor)
        .where(
            Vendor.organization_id == org_id,
            Vendor.acn_rilevanza_art18,
        )
        .order_by(Vendor.criticality)
    )
    vendors = result.scalars().all()

    from app.models.organization import Organization

    org_result = await db.execute(select(Organization).where(Organization.id == org_id))
    org = org_result.scalar_one_or_none()

    export = {
        "schema_version": "1.1",
        "schema_status": (
            "carries the five fields of art. 18, c. 1 of Determinazione ACN 314287/2026 "
            "(denominazione as nome_fornitore, codice_fiscale, paese_sede_legale, "
            "codici_cpv, criterio_rilevanza). The layout is this platform's own; the list is "
            "submitted through the ACN Portal annual update (art. 16, art. 18). "
            "campi_art18_mancanti names what each supplier still lacks."
        ),
        "document_type": "acn_art18_vendor_inventory",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": "NIS2 Compliance Platform (nis2-public)",
        "reference": "Determinazione ACN 314287/2026, art. 18 (elencazione dei fornitori rilevanti NIS)",
        "reporting_entity": {
            "organization_name": org.name if org else "Unknown",
            "organization_id": str(org_id),
        },
        "vendor_inventory": [
            {
                "nome_fornitore": v.name,
                "codice_fiscale": v.acn_codice_fiscale,
                "paese_sede_legale": v.acn_paese_sede_legale,
                "codici_cpv": v.acn_codici_cpv or [],
                "criterio_rilevanza": v.acn_criteri_rilevanza or [],
                "campi_art18_mancanti": missing_art18_fields(v),
                "tipologia": v.vendor_type,
                "livello_criticita": v.criticality,
                "servizi_forniti": v.services_provided,
                "livello_accesso_dati": v.data_access_level,
                "localizzazione_geografica": v.geographic_location,
                "certificazioni_sicurezza": v.has_security_certification,
                "data_ultimo_audit": v.last_audit_date.isoformat()
                if v.last_audit_date
                else None,
                "codice_servizio_acn": v.acn_codice_servizio,
                "stato": v.status,
                "punteggio_sicurezza": v.security_score,
                "clausole_contrattuali": v.security_clauses,
            }
            for v in vendors
        ],
        "summary": {
            "total_vendors_art18": len(vendors),
            "incomplete_for_art18": sum(1 for v in vendors if missing_art18_fields(v)),
            "critical_count": sum(1 for v in vendors if v.criticality == 1),
            "without_certification": sum(
                1 for v in vendors if not v.has_security_certification
            ),
            "without_audit": sum(1 for v in vendors if not v.last_audit_date),
        },
    }

    return export


@router.get("/acn-export/bia")
async def export_bia(
    db: AsyncSession = Depends(get_db, scope="function"),
    auth: tuple = Depends(get_current_user_org),
):
    """
    Export BIA data in ACN-compatible format.
    Ready for future ACN BIA template integration.
    """
    user, org_id = auth

    from app.models.bia import BusinessProcess

    result = await db.execute(
        select(BusinessProcess)
        .where(BusinessProcess.organization_id == org_id)
        .order_by(BusinessProcess.criticality_level)
    )
    processes = result.scalars().all()

    from app.models.organization import Organization

    org_result = await db.execute(select(Organization).where(Organization.id == org_id))
    org = org_result.scalar_one_or_none()

    export = {
        "schema_version": "1.0-preliminary",
        "schema_status": "preliminary — internal model; alignment to the official ACN BIA template pending publication",
        "document_type": "acn_bia_export",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generator": "NIS2 Compliance Platform (nis2-public)",
        "reference": "NIS2 Art. 21(2)(c); D.Lgs 138/2024, art. 24, c. 2, lett. c) (continuità operativa)",
        "reporting_entity": {
            "organization_name": org.name if org else "Unknown",
            "organization_id": str(org_id),
        },
        "business_processes": [
            {
                "nome_processo": p.name,
                "descrizione": p.description,
                "responsabile": p.process_owner,
                "dipartimento": p.department,
                "livello_criticita": p.criticality_level,
                "rto_ore": p.rto_hours,
                "rpo_ore": p.rpo_hours,
                "mtpd_ore": p.mtpd_hours,
                "impatto_finanziario": p.impact_financial,
                "impatto_operativo": p.impact_operational,
                "impatto_reputazionale": p.impact_reputational,
                "impatto_regolatorio": p.impact_regulatory,
                "impatto_sicurezza": p.impact_safety,
                "servizio_essenziale_acn": p.acn_servizio_essenziale,
                "codice_servizio_acn": p.acn_codice_servizio,
                "settore_acn": p.acn_settore,
                "piano_continuita": p.has_bcp,
                "piano_disaster_recovery": p.has_drp,
            }
            for p in processes
        ],
        "summary": {
            "total_processes": len(processes),
            "mission_critical": sum(1 for p in processes if p.criticality_level == 1),
            "essential_services": sum(
                1 for p in processes if p.acn_servizio_essenziale
            ),
            "without_bcp": sum(1 for p in processes if not p.has_bcp),
            "without_drp": sum(1 for p in processes if not p.has_drp),
            "without_rto": sum(1 for p in processes if not p.rto_hours),
        },
    }

    return export
