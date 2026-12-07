# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
The supplier fields of art. 18, c. 1 of Determinazione ACN 314287/2026.

Each relevant NIS supplier is listed with a) its name, b) its codice fiscale,
c) the country of its registered office, d) the CPV codes of the supplies and
e) the relevance criterion used. The platform stored only the name, so its
export said "preliminary". These tests pin the validation of b) to e), the
export keys, and the list of what each supplier still lacks.
"""
from __future__ import annotations

import asyncio
import importlib.util
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import ValidationError

from app.routers.acn import export_art18_vendors
from app.routers.vendors import (
    ART18_CRITERIA,
    VendorCreate,
    VendorOut,
    VendorUpdate,
    missing_art18_fields,
)


def _create(**kw) -> VendorCreate:
    return VendorCreate(name="Fornitore", **kw)


# ---------------------------------------------------------------------------
# d) CPV codes: eight digits, a hyphen, the check digit (Reg. 213/2008, Annex I)
# ---------------------------------------------------------------------------

def test_cpv_codes_are_kept_in_order_without_duplicates():
    v = _create(acn_codici_cpv=["72000000-5", "48000000-8", "72000000-5"])
    assert v.acn_codici_cpv == ["72000000-5", "48000000-8"]


def test_cpv_codes_accept_the_comma_separated_text_the_form_sends():
    v = _create(acn_codici_cpv=" 72000000-5 , 48000000-8 ,")
    assert v.acn_codici_cpv == ["72000000-5", "48000000-8"]


@pytest.mark.parametrize("bad", ["72000000", "7200000-5", "72000000-55", "72OOOOOO-5", "72000000 5"])
def test_cpv_code_without_the_regulation_shape_is_refused(bad):
    with pytest.raises(ValidationError):
        _create(acn_codici_cpv=[bad])


def test_empty_cpv_list_is_stored_as_none():
    assert _create(acn_codici_cpv="").acn_codici_cpv is None


# ---------------------------------------------------------------------------
# c) Country of the registered office
# ---------------------------------------------------------------------------

def test_country_is_upper_cased():
    assert _create(acn_paese_sede_legale=" it ").acn_paese_sede_legale == "IT"


@pytest.mark.parametrize("bad", ["ITA", "I", "Italia", "1T"])
def test_country_that_is_not_two_letters_is_refused(bad):
    with pytest.raises(ValidationError):
        _create(acn_paese_sede_legale=bad)


# ---------------------------------------------------------------------------
# b) Codice fiscale
# ---------------------------------------------------------------------------

def test_codice_fiscale_loses_spaces_and_is_upper_cased():
    assert _create(acn_codice_fiscale="ab 123 cd").acn_codice_fiscale == "AB123CD"


@pytest.mark.parametrize("bad", ["0123-4567", "IT/0123", "X" * 33])
def test_codice_fiscale_with_other_characters_or_too_long_is_refused(bad):
    with pytest.raises(ValidationError):
        _create(acn_codice_fiscale=bad)


# ---------------------------------------------------------------------------
# e) Relevance criterion (art. 1, c. 1, lett. nn): ICT supply, non-fungible supply
# ---------------------------------------------------------------------------

def test_the_two_criteria_are_the_only_values():
    assert ART18_CRITERIA == ("fornitura_ict", "fornitura_non_fungibile")
    v = _create(acn_criteri_rilevanza=["fornitura_non_fungibile", "fornitura_ict"])
    assert v.acn_criteri_rilevanza == ["fornitura_non_fungibile", "fornitura_ict"]


@pytest.mark.parametrize("bad", ["ict", "critical", "fornitura_critica"])
def test_unknown_criterion_is_refused(bad):
    with pytest.raises(ValidationError):
        _create(acn_criteri_rilevanza=[bad])


def test_update_validates_the_same_way():
    with pytest.raises(ValidationError):
        VendorUpdate(acn_codici_cpv=["72000000"])
    assert VendorUpdate(acn_paese_sede_legale="de").acn_paese_sede_legale == "DE"


# ---------------------------------------------------------------------------
# What each supplier still lacks
# ---------------------------------------------------------------------------

def _vendor(**kw) -> SimpleNamespace:
    base = dict(
        id=uuid.uuid4(),
        name="Fornitore",
        vendor_type="cloud",
        criticality=1,
        status="active",
        contact_name=None,
        contact_email=None,
        services_provided=None,
        data_access_level="none",
        geographic_location="EU",
        has_security_certification=None,
        security_score=None,
        acn_rilevanza_art18=True,
        acn_codice_servizio=None,
        last_audit_date=None,
        security_clauses=None,
        acn_codice_fiscale=None,
        acn_paese_sede_legale=None,
        acn_codici_cpv=None,
        acn_criteri_rilevanza=None,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    base.update(kw)
    return SimpleNamespace(**base)


COMPLETE = dict(
    acn_codice_fiscale="AB123CD",
    acn_paese_sede_legale="IT",
    acn_codici_cpv=["72000000-5"],
    acn_criteri_rilevanza=["fornitura_ict"],
)


def test_complete_supplier_lacks_nothing():
    assert missing_art18_fields(_vendor(**COMPLETE)) == []


def test_name_only_supplier_lacks_the_four_new_fields_by_export_key():
    assert missing_art18_fields(_vendor()) == [
        "codice_fiscale",
        "paese_sede_legale",
        "codici_cpv",
        "criterio_rilevanza",
    ]


def test_vendor_out_returns_the_fields_so_the_edit_form_can_show_them():
    out = VendorOut.model_validate(_vendor(**COMPLETE))
    assert out.acn_codici_cpv == ["72000000-5"]
    assert out.acn_criteri_rilevanza == ["fornitura_ict"]
    assert out.acn_paese_sede_legale == "IT"
    assert out.acn_codice_fiscale == "AB123CD"


# ---------------------------------------------------------------------------
# The export
# ---------------------------------------------------------------------------

def _run_export(vendors: list) -> dict:
    vendor_result = MagicMock()
    vendor_result.scalars.return_value.all.return_value = vendors
    org_result = MagicMock()
    org_result.scalar_one_or_none.return_value = SimpleNamespace(name="Ente")
    db = MagicMock()
    db.execute = AsyncMock(side_effect=[vendor_result, org_result])
    return asyncio.run(export_art18_vendors(db=db, auth=(object(), uuid.uuid4())))


def test_export_carries_the_five_fields_and_what_is_missing():
    body = _run_export([_vendor(**COMPLETE), _vendor(name="Altro")])
    first, second = body["vendor_inventory"]
    assert first["nome_fornitore"] == "Fornitore"
    assert first["codice_fiscale"] == "AB123CD"
    assert first["paese_sede_legale"] == "IT"
    assert first["codici_cpv"] == ["72000000-5"]
    assert first["criterio_rilevanza"] == ["fornitura_ict"]
    assert first["campi_art18_mancanti"] == []
    assert second["codici_cpv"] == [] and second["criterio_rilevanza"] == []
    assert len(second["campi_art18_mancanti"]) == 4
    assert body["summary"]["incomplete_for_art18"] == 1
    assert "preliminary" not in body["schema_status"]
    assert body["schema_version"] == "1.1"


# ---------------------------------------------------------------------------
# The migration matches the model
# ---------------------------------------------------------------------------

def test_migration_010_follows_009_and_adds_the_model_columns():
    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "010_vendor_art18_fields.py"
    spec = importlib.util.spec_from_file_location("m010", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.down_revision == "009_final_report_anchor"

    from app.models.vendor import Vendor

    source = path.read_text()
    for column in ("acn_codice_fiscale", "acn_paese_sede_legale", "acn_codici_cpv", "acn_criteri_rilevanza"):
        assert column in Vendor.__table__.columns
        assert source.count(f'"{column}"') == 2, column  # added in upgrade, dropped in downgrade
