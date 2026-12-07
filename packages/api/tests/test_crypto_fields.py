# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""Post-quantum fields on suppliers and BIA processes.

Suppliers carry what governance item G-34 asks a contract to state: the
migration roadmap and when it arrived, the clause, the committed migration
date and who pays. They must not move security_score, whose formula auditors
rely on.

BIA processes carry `confidentiality_years`. The EU PQC Coordinated
Implementation Roadmap v1.1 (2025) counts 10 years or more as high quantum
risk (sec. 4.2 and 5); the BIA matrix counts those processes, and counts the
unassessed ones apart so a blank is not read as low risk.
"""
from __future__ import annotations

import asyncio
import importlib.util
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import ValidationError

from app.routers import bia as bia_router
from app.routers.bia import HIGH_QUANTUM_RISK_YEARS, ProcessCreate, ProcessOut, ProcessUpdate
from app.routers.vendors import (
    PQC_COST_BEARERS,
    SCORE_FACTORS,
    VendorCreate,
    VendorOut,
    VendorUpdate,
    compute_vendor_score,
)

# ---------------------------------------------------------------------------
# Supplier fields
# ---------------------------------------------------------------------------


def test_the_three_cost_bearers_are_the_only_values():
    for bearer in PQC_COST_BEARERS:
        assert VendorCreate(name="x", pqc_cost_bearer=bearer).pqc_cost_bearer == bearer


@pytest.mark.parametrize("bad", ["Supplier", "nobody", "both"])
def test_unknown_cost_bearer_is_refused(bad):
    with pytest.raises(ValidationError):
        VendorCreate(name="x", pqc_cost_bearer=bad)
    with pytest.raises(ValidationError):
        VendorUpdate(pqc_cost_bearer=bad)


def test_blank_cost_bearer_from_the_form_is_stored_as_none():
    assert VendorCreate(name="x", pqc_cost_bearer="").pqc_cost_bearer is None


def test_a_roadmap_cannot_be_received_in_the_future():
    with pytest.raises(ValidationError):
        VendorCreate(name="x", pqc_roadmap_received_on=date.today() + timedelta(days=1))
    with pytest.raises(ValidationError):
        VendorUpdate(pqc_roadmap_received_on=date.today() + timedelta(days=1))
    assert VendorCreate(name="x", pqc_roadmap_received_on=date.today()).pqc_roadmap_received_on == date.today()


def test_the_migration_deadline_may_be_in_the_future():
    """It is a commitment, so a future date is the normal case."""
    later = date.today() + timedelta(days=900)
    assert VendorCreate(name="x", pqc_migration_deadline=later).pqc_migration_deadline == later


def test_the_form_sends_dates_as_text():
    v = VendorCreate(name="x", pqc_roadmap_received_on="2026-11-30", pqc_migration_deadline="2030-12-31")
    assert v.pqc_roadmap_received_on == date(2026, 11, 30)
    assert v.pqc_migration_deadline == date(2030, 12, 31)


def test_create_stores_false_for_the_clause_when_not_sent():
    """The column is NOT NULL and create passes every field to the model."""
    assert VendorCreate(name="x").model_dump()["pqc_contract_clause"] is False


def test_update_does_not_touch_the_clause_when_not_sent():
    assert "pqc_contract_clause" not in VendorUpdate(name="y").model_dump(exclude_unset=True)


def _vendor(**kw) -> SimpleNamespace:
    base = dict(
        id=uuid.uuid4(), name="Fornitore", vendor_type="cloud", criticality=1,
        status="active", contact_name=None, contact_email=None, services_provided=None,
        data_access_level="metadata", geographic_location="EU",
        has_security_certification="ISO27001", security_score=None,
        acn_rilevanza_art18=True, acn_codice_servizio=None,
        last_audit_date=datetime.now(timezone.utc) - timedelta(days=30),
        security_clauses={"sla": True, "audit_rights": True},
        acn_codice_fiscale=None, acn_paese_sede_legale=None, acn_codici_cpv=None,
        acn_criteri_rilevanza=None,
        pqc_roadmap_received_on=None, pqc_contract_clause=False,
        pqc_migration_deadline=None, pqc_cost_bearer=None,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    base.update(kw)
    return SimpleNamespace(**base)


PQC_SET = dict(
    pqc_roadmap_received_on=date(2026, 11, 30),
    pqc_contract_clause=True,
    pqc_migration_deadline=date(2030, 12, 31),
    pqc_cost_bearer="supplier",
)


def test_vendor_out_returns_the_fields_so_the_edit_form_can_show_them():
    out = VendorOut.model_validate(_vendor(**PQC_SET))
    assert out.pqc_roadmap_received_on == date(2026, 11, 30)
    assert out.pqc_contract_clause is True
    assert out.pqc_migration_deadline == date(2030, 12, 31)
    assert out.pqc_cost_bearer == "supplier"


def test_the_score_does_not_move_with_the_pqc_fields():
    """The 100-point formula is published and auditors recompute it."""
    without = compute_vendor_score(_vendor())
    with_pqc = compute_vendor_score(_vendor(**PQC_SET))
    assert without["computed_score"] == with_pqc["computed_score"]
    assert without["breakdown"] == with_pqc["breakdown"]


def test_no_score_factor_reads_a_pqc_field():
    assert not [f for f in SCORE_FACTORS if f["source_field"].startswith("pqc_")]
    assert sum(f["max_weight"] for f in SCORE_FACTORS) == 100


# ---------------------------------------------------------------------------
# BIA confidentiality
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [-1, 101, 2035])
def test_confidentiality_years_out_of_range_is_refused(bad):
    with pytest.raises(ValidationError):
        ProcessCreate(name="p", confidentiality_years=bad)
    with pytest.raises(ValidationError):
        ProcessUpdate(confidentiality_years=bad)


def test_confidentiality_years_is_optional():
    assert ProcessCreate(name="p").confidentiality_years is None


def _process(**kw) -> SimpleNamespace:
    base = dict(
        id=uuid.uuid4(), name="Processo", description=None, process_owner=None,
        department=None, criticality_level=2, rto_hours=4, rpo_hours=1, mtpd_hours=None,
        confidentiality_years=None,
        impact_financial=1, impact_operational=1, impact_reputational=1,
        impact_regulatory=1, impact_safety=1, dependent_asset_ids=None,
        dependent_vendor_ids=None, acn_servizio_essenziale=False,
        acn_codice_servizio=None, acn_settore=None, has_bcp=True, has_drp=True,
        last_test_date=None, notes=None,
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_process_out_returns_the_years():
    assert ProcessOut.model_validate(_process(confidentiality_years=12)).confidentiality_years == 12


def _matrix(processes: list) -> dict:
    result = MagicMock()
    result.scalars.return_value.all.return_value = processes
    db = MagicMock()
    db.execute = AsyncMock(return_value=result)
    return asyncio.run(bia_router.bia_matrix(db=db, auth=(object(), uuid.uuid4())))


def test_ten_years_is_high_quantum_risk_and_nine_is_not():
    assert HIGH_QUANTUM_RISK_YEARS == 10
    body = _matrix([
        _process(name="a", confidentiality_years=9),
        _process(name="b", confidentiality_years=10),
        _process(name="c", confidentiality_years=30),
    ])
    flags = {row["name"]: row["high_quantum_risk"] for row in body["matrix"]}
    assert flags == {"a": False, "b": True, "c": True}
    assert body["stats"]["high_quantum_risk"] == 2
    assert body["stats"]["confidentiality_not_assessed"] == 0


def test_an_unassessed_process_is_counted_apart_not_as_low_risk():
    body = _matrix([_process(name="a"), _process(name="b", confidentiality_years=0)])
    assert body["stats"]["high_quantum_risk"] == 0
    assert body["stats"]["confidentiality_not_assessed"] == 1
    row = {r["name"]: r for r in body["matrix"]}["a"]
    assert row["confidentiality_years"] is None and row["high_quantum_risk"] is False


# ---------------------------------------------------------------------------
# The migration matches the models
# ---------------------------------------------------------------------------


def test_migration_012_follows_011_and_adds_the_model_columns():
    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "012_crypto_fields.py"
    spec = importlib.util.spec_from_file_location("m012", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.down_revision == "011_board_decisions"

    from app.models.bia import BusinessProcess
    from app.models.vendor import Vendor

    source = path.read_text()
    for column in ("pqc_roadmap_received_on", "pqc_contract_clause",
                   "pqc_migration_deadline", "pqc_cost_bearer"):
        assert column in Vendor.__table__.columns
        assert source.count(f'"{column}"') == 2, column  # added, then dropped
    assert "confidentiality_years" in BusinessProcess.__table__.columns
    assert source.count('"confidentiality_years"') == 2


# ---------------------------------------------------------------------------
# Every form label exists in the five languages
# ---------------------------------------------------------------------------

WEB = Path(__file__).resolve().parents[2] / "web"
LANGUAGES = ("en", "it", "de", "fr", "es")
NEW_KEYS = {
    "vendors": ("pqcRoadmapReceivedOn", "pqcRoadmapHint", "pqcContractClause",
                "pqcMigrationDeadline", "pqcCostBearer", "costSupplier",
                "costCustomer", "costShared"),
    "bia": ("confidentialityYears", "confidentialityHint"),
}


@pytest.mark.parametrize("lang", LANGUAGES)
def test_the_new_labels_exist_in_every_language(lang):
    import json

    messages = json.loads((WEB / "messages" / f"{lang}.json").read_text())
    for namespace, keys in NEW_KEYS.items():
        for key in keys:
            value = messages[namespace].get(key)
            assert isinstance(value, str) and value.strip(), f"{lang}: {namespace}.{key}"
            assert "—" not in value, f"{lang}: {namespace}.{key} has an em dash"


def test_the_pages_use_the_labels_and_send_the_api_field_names():
    vendors = (WEB / "src/app/dashboard/vendors/page.tsx").read_text()
    bia = (WEB / "src/app/dashboard/bia/page.tsx").read_text()
    for key in NEW_KEYS["vendors"]:
        assert f't("{key}")' in vendors, key
    for key in NEW_KEYS["bia"]:
        assert f't("{key}")' in bia, key
    for field in ("pqc_roadmap_received_on", "pqc_contract_clause",
                  "pqc_migration_deadline", "pqc_cost_bearer"):
        assert f'name: "{field}"' in vendors, field
    for bearer in PQC_COST_BEARERS:
        assert f'value: "{bearer}"' in vendors, bearer
    assert 'name: "confidentiality_years"' in bia
    assert "max: 100" in bia.split('name: "confidentiality_years"')[1].split("}")[0]


def test_vendor_out_returns_the_contract_audit_and_notes_fields_the_edit_form_shows():
    expiry = datetime(2027, 1, 31, tzinfo=timezone.utc)
    last = datetime(2026, 6, 1, tzinfo=timezone.utc)
    nxt = datetime(2027, 6, 1, tzinfo=timezone.utc)
    out = VendorOut.model_validate(_vendor(
        contract_ref="CTR-2026-07", contract_expiry=expiry,
        last_audit_date=last, next_audit_date=nxt, risk_notes="Reviewed",
    )).model_dump()
    assert out["contract_ref"] == "CTR-2026-07"
    assert out["contract_expiry"] == expiry
    assert out["last_audit_date"] == last
    assert out["next_audit_date"] == nxt
    assert out["risk_notes"] == "Reviewed"


def test_vendor_out_leaves_the_contract_audit_and_notes_fields_empty_when_unset():
    out = VendorOut.model_validate(_vendor(last_audit_date=None)).model_dump()
    for key in ("contract_ref", "contract_expiry", "last_audit_date", "next_audit_date", "risk_notes"):
        assert key in out and out[key] is None, key


@pytest.mark.parametrize("model", [VendorCreate, VendorUpdate])
@pytest.mark.parametrize("key", ["contract_expiry", "last_audit_date", "next_audit_date"])
def test_a_plain_day_from_the_form_is_midnight_utc(model, key):
    """Without a time zone asyncpg would read the value in the API process's
    zone, and on a host set to Europe/Rome store the day before."""
    v = model(name="x", **{key: "2027-01-31"})
    assert getattr(v, key) == datetime(2027, 1, 31, tzinfo=timezone.utc)


def test_a_date_with_its_own_offset_is_kept_as_sent():
    v = VendorUpdate(contract_expiry="2027-01-31T00:00:00+02:00")
    assert v.contract_expiry.utcoffset() == timedelta(hours=2)
    assert VendorUpdate(contract_expiry=None).contract_expiry is None
