# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
The register of management-body decisions (D.Lgs 138/2024, art. 23).

What must hold: a decision carries a date that is not in the future, a known
kind and only known checklist items; the register cannot be edited or deleted
through the API; a correction supersedes exactly one decision; and the coverage
view reports, for each ACN measure that requires approval by the management
bodies, the latest decision still in force.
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
from fastapi import HTTPException
from pydantic import ValidationError

from app.routers import board_decisions as bd
from app.routers.board_decisions import (
    ACN_APPROVAL_MEASURES,
    BoardDecisionCreate,
    coverage,
    record_board_decision,
)


def _create(**kw) -> BoardDecisionCreate:
    base = dict(
        decided_on=date(2026, 11, 20),
        body="Consiglio di amministrazione",
        kind="measures_approval",
        title="Approvazione delle politiche di sicurezza",
        text="Il CdA approva le politiche GV.PO-01 nella versione 3.",
    )
    base.update(kw)
    return BoardDecisionCreate(**base)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def test_a_valid_decision_is_accepted_and_lists_are_normalised():
    d = _create(governance_items=["g-03", "G-03 "], acn_measures=["gv.po-01", "GV.PO-01"])
    assert d.governance_items == ["G-03"]
    assert d.acn_measures == ["GV.PO-01"]


def test_a_decision_dated_in_the_future_is_refused():
    tomorrow = datetime.now(timezone.utc).date() + timedelta(days=1)
    with pytest.raises(ValidationError):
        _create(decided_on=tomorrow)


def test_today_is_allowed():
    assert _create(decided_on=datetime.now(timezone.utc).date())


@pytest.mark.parametrize("kind", ["approval", "", "board"])
def test_an_unknown_kind_is_refused(kind):
    with pytest.raises(ValidationError):
        _create(kind=kind)


def test_the_kinds_follow_article_23():
    assert set(bd.KINDS) == {"measures_approval", "oversight", "training", "incident_briefing", "other"}


def test_an_unknown_checklist_item_is_refused():
    with pytest.raises(ValidationError):
        _create(governance_items=["G-99"])


@pytest.mark.parametrize("bad", ["GVPO01", "GV.PO-1", "gv-po-01x"])
def test_a_malformed_acn_code_is_refused(bad):
    with pytest.raises(ValidationError):
        _create(acn_measures=[bad])


def test_empty_body_title_or_text_is_refused():
    for field in ("body", "title", "text"):
        with pytest.raises(ValidationError):
            _create(**{field: ""})


# ---------------------------------------------------------------------------
# Append-only
# ---------------------------------------------------------------------------

def test_the_router_has_no_update_or_delete():
    methods = {m for route in bd.router.routes for m in getattr(route, "methods", set())}
    assert methods <= {"GET", "POST", "HEAD"}


def test_migration_011_creates_the_table_with_rls_and_revokes_update_and_delete():
    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "011_board_decisions.py"
    spec = importlib.util.spec_from_file_location("m011", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.down_revision == "010_vendor_art18_fields"
    source = path.read_text()
    assert "FORCE ROW LEVEL SECURITY" in source
    assert "CREATE POLICY tenant_isolation ON board_decisions" in source
    assert "REVOKE UPDATE, DELETE ON board_decisions FROM nis2_app" in source

    from app.models.board_decision import BoardDecision

    for column in BoardDecision.__table__.columns:
        assert f'"{column.name}"' in source, column.name


def test_boot_setup_also_revokes_update_and_delete():
    source = (Path(__file__).resolve().parents[1] / "app" / "database.py").read_text()
    assert "REVOKE UPDATE, DELETE ON board_decisions FROM nis2_app" in source


# ---------------------------------------------------------------------------
# Coverage of the ACN approval measures
# ---------------------------------------------------------------------------

def _row(decided_on: date, measures: list[str], supersedes=None, created=None) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid.uuid4(),
        decided_on=decided_on,
        acn_measures=measures,
        supersedes_id=supersedes,
        created_at=created or datetime(2026, 12, 1, tzinfo=timezone.utc),
    )


def test_the_eight_measures_that_require_approval():
    assert list(ACN_APPROVAL_MEASURES) == [
        "GV.RR-02", "GV.PO-01", "ID.RA-05", "ID.RA-06", "ID.RA-08", "ID.IM-04", "PR.AT-01", "RS.MA-01",
    ]


def test_coverage_reports_the_latest_decision_per_measure():
    old = _row(date(2025, 11, 3), ["GV.PO-01"])
    new = _row(date(2026, 11, 20), ["GV.PO-01", "ID.RA-05"])
    by = {m["measure"]: m for m in coverage([old, new])}
    assert by["GV.PO-01"]["last_approved_on"] == "2026-11-20"
    assert by["GV.PO-01"]["decision_id"] == str(new.id)
    assert by["ID.RA-05"]["last_approved_on"] == "2026-11-20"
    assert by["RS.MA-01"]["last_approved_on"] is None


def test_a_superseded_decision_does_not_count():
    wrong = _row(date(2026, 11, 20), ["GV.PO-01"])
    fixed = _row(date(2026, 11, 20), ["ID.RA-05"], supersedes=wrong.id)
    by = {m["measure"]: m for m in coverage([wrong, fixed])}
    assert by["GV.PO-01"]["last_approved_on"] is None
    assert by["ID.RA-05"]["decision_id"] == str(fixed.id)


# ---------------------------------------------------------------------------
# Recording and superseding
# ---------------------------------------------------------------------------

def _db(get_result=None, newer=None) -> MagicMock:
    db = MagicMock()
    db.get = AsyncMock(return_value=get_result)
    scalar = MagicMock()
    scalar.scalar_one_or_none.return_value = newer
    db.execute = AsyncMock(return_value=scalar)
    db.flush = AsyncMock()

    async def _refresh(row):
        row.id = row.id or uuid.uuid4()
        row.created_at = datetime.now(timezone.utc)
    db.refresh = AsyncMock(side_effect=_refresh)
    return db


def _org():
    user = SimpleNamespace(id=uuid.uuid4())
    membership = SimpleNamespace(organization_id=uuid.uuid4())
    return user, membership


def test_recording_stamps_the_organization_and_the_author():
    user, membership = _org()
    db = _db()
    out = asyncio.run(record_board_decision(data=_create(), current_org=(user, membership), db=db))
    row = db.add.call_args.args[0]
    assert row.organization_id == membership.organization_id
    assert row.recorded_by == user.id
    assert out.decided_on == date(2026, 11, 20)


def test_superseding_a_decision_of_another_organization_is_404():
    user, membership = _org()
    other = SimpleNamespace(id=uuid.uuid4(), organization_id=uuid.uuid4())
    db = _db(get_result=other)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(record_board_decision(data=_create(supersedes_id=other.id), current_org=(user, membership), db=db))
    assert exc.value.status_code == 404
    db.add.assert_not_called()


def test_superseding_an_already_superseded_decision_is_409():
    user, membership = _org()
    old = SimpleNamespace(id=uuid.uuid4(), organization_id=membership.organization_id)
    db = _db(get_result=old, newer=uuid.uuid4())
    with pytest.raises(HTTPException) as exc:
        asyncio.run(record_board_decision(data=_create(supersedes_id=old.id), current_org=(user, membership), db=db))
    assert exc.value.status_code == 409
    db.add.assert_not_called()


# ---------------------------------------------------------------------------
# The web page and the five languages follow the API
# ---------------------------------------------------------------------------

WEB = Path(__file__).resolve().parents[2] / "web"
LANGUAGES = ("en", "it", "de", "fr", "es")


def _messages(lang: str) -> dict:
    import json

    return json.loads((WEB / "messages" / f"{lang}.json").read_text())


@pytest.mark.parametrize("lang", LANGUAGES)
def test_every_language_names_every_kind_and_measure(lang):
    block = _messages(lang)["boardDecisions"]
    assert set(block["kinds"]) == set(bd.KINDS)
    assert set(block["measures"]) == {c.replace(".", "_").replace("-", "_") for c in ACN_APPROVAL_MEASURES}
    assert _messages(lang)["nav"]["boardDecisions"]


def test_every_language_has_the_same_keys_as_english():
    def keys(d, prefix=""):
        out = set()
        for k, v in d.items():
            out |= keys(v, f"{prefix}{k}.") if isinstance(v, dict) else {prefix + k}
        return out

    english = keys(_messages("en")["boardDecisions"])
    for lang in LANGUAGES[1:]:
        assert keys(_messages(lang)["boardDecisions"]) == english, lang


def test_the_page_offers_the_kinds_and_measures_of_the_api():
    import re

    source = (WEB / "src" / "app" / "dashboard" / "board-decisions" / "page.tsx").read_text()
    kinds = re.search(r"const KINDS = \[([^\]]*)\]", source).group(1)
    measures = re.search(r"const MEASURES = \[([^\]]*)\]", source).group(1)
    assert re.findall(r'"([^"]+)"', kinds) == list(bd.KINDS)
    assert re.findall(r'"([^"]+)"', measures) == list(ACN_APPROVAL_MEASURES)
