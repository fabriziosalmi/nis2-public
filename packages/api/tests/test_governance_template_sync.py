# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
The governance template reaches organizations that already have a checklist.

/governance/seed creates the checklist only for an organization with no items,
so items added to the template later (G-31 to G-34, cryptography and
post-quantum readiness) never reached anyone who had seeded before. The sync
adds what is missing and refreshes the template-owned fields by item_id. It
must never touch what the organization wrote: status, owner, evidence.

The item texts are also shown in five languages, keyed by item_id in
packages/web/messages/*.json. The English file must match the template, and
every language must carry every item, or the page falls back to English for
that row without anyone noticing.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.routers.governance import (
    CHECKLIST_TEMPLATE,
    TEMPLATE_FIELDS,
    sync_governance_template,
    template_diff,
    template_rows,
)

MESSAGES = Path(__file__).resolve().parents[2] / "web" / "messages"
LOCALES = ("en", "it", "fr", "de", "es")


def _item(row: dict, **kw) -> SimpleNamespace:
    base = dict(row, id=uuid.uuid4(), status="not_started", assigned_to_name=None, evidence_notes=None)
    base.update(kw)
    return SimpleNamespace(**base)


def _org_with(rows: list[dict]) -> list[SimpleNamespace]:
    return [_item(r) for r in rows]


# ---------------------------------------------------------------------------
# The template
# ---------------------------------------------------------------------------

def test_template_has_the_cryptography_items():
    ids = [row[0] for row in CHECKLIST_TEMPLATE]
    assert len(ids) == 34
    for item_id in ("G-31", "G-32", "G-33", "G-34"):
        assert item_id in ids
    by_id = {r["item_id"]: r for r in template_rows()}
    assert by_id["G-31"]["subparagraph"] == "21.2.h"
    assert by_id["G-32"]["subparagraph"] == "21.2.h"
    assert by_id["G-33"]["subparagraph"] == "21.2.h"
    assert by_id["G-34"]["subparagraph"] == "21.2.d"


def test_board_items_cite_the_italian_article_on_management_bodies():
    by_id = {r["item_id"]: r for r in template_rows()}
    assert "art. 23, c. 1, D.Lgs 138/2024" in by_id["G-03"]["nis2_reference"]
    assert "art. 23, c. 2, D.Lgs 138/2024" in by_id["G-04"]["nis2_reference"]


# ---------------------------------------------------------------------------
# The diff
# ---------------------------------------------------------------------------

def test_an_up_to_date_checklist_needs_nothing():
    to_create, to_update = template_diff(_org_with(template_rows()))
    assert (to_create, to_update) == ([], [])


def test_a_checklist_seeded_from_the_30_item_template_gets_the_new_items():
    old = [r for r in template_rows() if r["item_id"] not in {"G-31", "G-32", "G-33", "G-34"}]
    to_create, _ = template_diff(_org_with(old))
    assert sorted(r["item_id"] for r in to_create) == ["G-31", "G-32", "G-33", "G-34"]


def test_a_changed_template_field_is_updated():
    rows = template_rows()
    items = _org_with(rows)
    g24 = next(i for i in items if i.item_id == "G-24")
    g24.description = "Keys managed securely and separated from data."
    _, to_update = template_diff(items)
    assert [(i.item_id, set(changed)) for i, changed in to_update] == [("G-24", {"description"})]


def test_the_organization_fields_are_not_template_fields():
    for field in ("status", "assigned_to_name", "evidence_notes", "organization_id", "id"):
        assert field not in TEMPLATE_FIELDS


def test_an_item_the_template_dropped_is_left_alone():
    items = _org_with(template_rows()) + [_item({**template_rows()[0], "item_id": "G-99"})]
    to_create, to_update = template_diff(items)
    assert to_create == [] and to_update == []


# ---------------------------------------------------------------------------
# The endpoint
# ---------------------------------------------------------------------------

def _run_sync(items: list) -> tuple[dict, MagicMock]:
    result = MagicMock()
    result.scalars.return_value.all.return_value = items
    db = MagicMock()
    db.execute = AsyncMock(return_value=result)
    db.flush = AsyncMock()
    membership = SimpleNamespace(organization_id=uuid.uuid4())
    body = asyncio.run(sync_governance_template(current_org=(object(), membership), db=db))
    return body.model_dump(), db


def test_sync_adds_missing_items_and_keeps_what_the_organization_wrote():
    old = [r for r in template_rows() if r["item_id"] not in {"G-31", "G-32", "G-33", "G-34"}]
    items = _org_with(old)
    g24 = next(i for i in items if i.item_id == "G-24")
    g24.description = "Keys managed securely and separated from data."
    g24.status, g24.assigned_to_name, g24.evidence_notes = "done", "CISO", "Policy v3, approved 2026-11-02"

    body, db = _run_sync(items)

    assert sorted(body["created"]) == ["G-31", "G-32", "G-33", "G-34"]
    assert "G-24" in body["updated"]
    added = [c.args[0] for c in db.add.call_args_list]
    assert sorted(a.item_id for a in added) == ["G-31", "G-32", "G-33", "G-34"]
    assert all(a.status == "not_started" for a in added)
    assert g24.description == next(r for r in template_rows() if r["item_id"] == "G-24")["description"]
    assert (g24.status, g24.assigned_to_name, g24.evidence_notes) == (
        "done", "CISO", "Policy v3, approved 2026-11-02",
    )


def test_sync_twice_changes_nothing_the_second_time():
    body, db = _run_sync(_org_with(template_rows()))
    assert body == {"created": [], "updated": []}
    db.add.assert_not_called()


# ---------------------------------------------------------------------------
# The five languages
# ---------------------------------------------------------------------------

def _messages(locale: str) -> dict:
    return json.loads((MESSAGES / f"{locale}.json").read_text())["governance"]["items"]


def test_english_item_texts_match_the_template():
    en = _messages("en")
    for row in template_rows():
        assert en[row["item_id"]] == {"title": row["title"], "description": row["description"]}, row["item_id"]


@pytest.mark.parametrize("locale", LOCALES)
def test_every_language_carries_every_item(locale):
    texts = _messages(locale)
    assert set(texts) == {r["item_id"] for r in template_rows()}
    for item_id, text in texts.items():
        assert text.get("title") and text.get("description"), (locale, item_id)
