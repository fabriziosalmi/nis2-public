# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The dossier's register of decisions of the management bodies.

The register is append-only: a correction supersedes a decision and both
stay listed. Coverage counts only decisions in force, so a measure approved
by a decision that a later correction dropped reads "not recorded".
"""
from __future__ import annotations

import json
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.routers.board_decisions import ACN_APPROVAL_MEASURES
from app.tasks import report_board, report_tasks
from app.utils import web_messages

LANGUAGES = ("en", "it", "fr", "de", "es")
WEB_MESSAGES = Path(__file__).resolve().parents[2] / "web" / "messages"


def _row(decided_on, kind, title, measures, supersedes=None, minutes=None):
    return SimpleNamespace(
        id=uuid.uuid4(), decided_on=decided_on, created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        body="Consiglio di amministrazione", kind=kind, title=title, minutes_ref=minutes,
        acn_measures=measures, supersedes_id=supersedes,
    )


FIRST = _row(date(2025, 3, 10), "measures_approval", "Policy e ruoli", ["GV.PO-01", "GV.RR-02"], minutes="Verbale 4")
TRAINING = _row(date(2025, 6, 1), "training", "Piano di formazione", ["PR.AT-01"])
# The correction replaces FIRST and approves the policies again, not the roles.
CORRECTION = _row(date(2025, 9, 15), "measures_approval", "Policy (rettifica)", ["GV.PO-01"], supersedes=FIRST.id)
ROWS = [FIRST, TRAINING, CORRECTION]


def _ctx(rows=ROWS):
    return {"board": report_board.board_context(rows)}


def _cov(board, code):
    return next(m for m in board["coverage"] if m["measure"] == code)


# ---------------------------------------------------------------------------
# Context
# ---------------------------------------------------------------------------


def test_every_decision_is_listed_newest_first_with_its_status():
    board = report_board.board_context(ROWS)
    assert [d["title"] for d in board["decisions"]] == ["Policy (rettifica)", "Piano di formazione", "Policy e ruoli"]
    assert [d["status"] for d in board["decisions"]] == ["correction", "in_force", "superseded"]


def test_coverage_counts_only_decisions_in_force():
    board = report_board.board_context(ROWS)
    assert _cov(board, "GV.PO-01")["last_approved_on"] == "2025-09-15"
    assert _cov(board, "PR.AT-01")["last_approved_on"] == "2025-06-01"
    # Approved only by the superseded decision.
    assert _cov(board, "GV.RR-02")["last_approved_on"] is None
    assert len(board["coverage"]) == len(ACN_APPROVAL_MEASURES)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def test_the_coverage_count_and_the_gaps_are_shown():
    html = report_board.section_html(_ctx(), "en")
    assert "ACN measures approved: 2 of 8" in html
    roles = html.split("<code>GV.RR-02</code>")[1].split("</tr>")[0]
    assert 'pill gap">Not recorded' in roles
    policies = html.split("<code>GV.PO-01</code>")[1].split("</tr>")[0]
    assert "2025-09-15" in policies and "pill gap" not in policies


def test_the_register_rows_carry_date_body_kind_minutes_and_status():
    html = report_board.section_html(_ctx(), "it")
    first = html.split("Policy e ruoli")[1].split("</tr>")[0]
    assert "Verbale 4" in first and "GV.PO-01, GV.RR-02" in first
    assert "Sostituita" in first and "pill" not in first
    row = html.split("2025-03-10")[1].split("</tr>")[0]
    assert "Consiglio di amministrazione" in row
    assert "Approvazione delle misure (art. 23, c. 1, lett. a)" in row
    correction = html.split("Policy (rettifica)")[1].split("</tr>")[0]
    assert 'pill partial">Correzione' in correction


def test_an_empty_register_still_shows_the_eight_measures_as_gaps():
    html = report_board.section_html(_ctx([]), "en")
    assert "ACN measures approved: 0 of 8" in html
    assert html.count('pill gap">Not recorded') == 8
    assert "No decisions recorded." in html


def test_org_data_is_escaped():
    row = _row(date(2025, 1, 1), "other", "<script>x</script>", [], minutes="<b>")
    html = report_board.section_html(_ctx([row]), "en")
    assert "<script>" not in html and "&lt;script&gt;" in html and "&lt;b&gt;" in html


def test_no_register_in_the_context_no_section():
    assert report_board.section_html(None, "en") == ""
    assert report_board.section_html({"governance": []}, "en") == ""


@pytest.mark.parametrize("lang", LANGUAGES)
def test_labels_come_from_the_web_catalogue_in_every_locale(lang):
    cat = json.loads((WEB_MESSAGES / f"{lang}.json").read_text())["boardDecisions"]
    html = report_board.section_html(_ctx(), lang)
    assert f"<h2>{cat['title']}</h2>".replace("'", "&#x27;") in html
    assert cat["coverageTitle"].replace("{approved}", "2").replace("{total}", "8").replace("'", "&#x27;") in html
    assert cat["kinds"]["training"].replace("'", "&#x27;") in html
    assert cat["measures"]["ID_IM_04"].replace("'", "&#x27;") in html
    for key in ("h_measure", "h_last"):
        assert report_board._HEADERS[lang][key] in html
        assert "\u2014" not in report_board._HEADERS[lang][key]


@pytest.mark.parametrize("lang", LANGUAGES)
def test_every_fallback_key_is_in_the_catalogue(lang):
    cat = json.loads((WEB_MESSAGES / f"{lang}.json").read_text())["boardDecisions"]
    assert set(report_board._FALLBACK) <= set(cat)
    measures = {code.replace(".", "_").replace("-", "_") for code in ACN_APPROVAL_MEASURES}
    assert measures <= set(cat["measures"])
    assert set(report_board.KINDS) <= set(cat["kinds"])


def test_the_fallback_is_the_english_catalogue():
    cat = json.loads((WEB_MESSAGES / "en.json").read_text())["boardDecisions"]
    assert report_board._FALLBACK == {k: cat[k] for k in report_board._FALLBACK}


def test_without_a_catalogue_the_section_is_in_english(monkeypatch, tmp_path):
    monkeypatch.setattr(web_messages, "_MESSAGE_DIRS", (tmp_path,))
    web_messages.catalogue.cache_clear()
    try:
        html = report_board.section_html(_ctx(), "it")
    finally:
        web_messages.catalogue.cache_clear()
    assert "ACN measures approved: 2 of 8" in html
    assert ACN_APPROVAL_MEASURES["ID.IM-04"] in html
    assert "Misura ACN" in html  # the report's own headers need no catalogue


# ---------------------------------------------------------------------------
# In the dossier
# ---------------------------------------------------------------------------


def test_the_section_follows_the_governance_checklist():
    ctx = {
        "governance": [{"item_id": "G-01", "title": "x", "priority": "HIGH", "status": "done", "ref": "Art. 20"}],
        "incidents": [{"title": "inc", "type": "t", "severity": "high", "status": "open",
                       "detected": None, "notif_deadline": None}],
        **_ctx(),
    }
    html = report_tasks._nis2_sections_html(ctx, "it")
    gov = html.index(f"<h2>{report_tasks._nl('it', 'sec_gov')}</h2>")
    board = html.index("<h2>Registro delle delibere</h2>")
    inc = html.index(f"<h2>{report_tasks._nl('it', 'sec_inc')}</h2>")
    assert gov < board < inc
