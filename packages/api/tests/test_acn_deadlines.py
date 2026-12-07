# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
GET /deadlines: every date is pinned to the text that sets it.

The table used to carry dates no text supported (BIA and risk assessment by
2027-07-01), a measures deadline a month early (2027-07-01 instead of
2027-07-31) and the CSIRT referent cited to D.Lgs 138/2024 art. 23, which is
about the management bodies. Each test below names its source, so a date that
drifts from it fails here.
"""
from __future__ import annotations

import asyncio
from datetime import date

from app.routers.acn import build_deadlines, get_deadlines


def _by_id(today: date) -> dict:
    return {d["id"]: d for d in build_deadlines(today)}


# ---------------------------------------------------------------------------
# Fixed dates for entities first listed in 2026
# ---------------------------------------------------------------------------

def test_csirt_referent_by_31_december_of_the_listing_year():
    # Determinazione ACN 314287/2026, art. 7, c. 1: "entro il 31 dicembre
    # dell'anno in cui il soggetto NIS è stato inserito".
    d = _by_id(date(2026, 12, 6))["csirt_referent"]
    assert d["deadline"] == "2026-12-31"
    assert "314287/2026, art. 7" in d["article"]
    assert "Art. 23" not in d["article"]


def test_incident_notification_from_1_january_2027():
    # Determinazione ACN 127434/2026, art. 1, c. 2: "decorre dal 1° gennaio
    # 2027"; the 24 hours are D.Lgs 138/2024, art. 25, c. 5, lett. a).
    d = _by_id(date(2026, 12, 6))["incident_notification"]
    assert d["deadline"] == "2027-01-01"
    assert "127434/2026, art. 1, c. 2" in d["article"]
    assert "art. 25, c. 5, lett. a)" in d["article"]


def test_baseline_measures_by_31_july_2027():
    # Determinazione ACN 127434/2026, art. 1, c. 1: "scade il 31 luglio 2027".
    d = _by_id(date(2026, 12, 6))["security_measures_base"]
    assert d["deadline"] == "2027-07-31"
    assert "127434/2026, art. 1, c. 1" in d["article"]


def test_fixed_dates_say_which_entities_they_bind():
    for key in ("csirt_referent", "incident_notification", "security_measures_base"):
        assert "2026" in _by_id(date(2026, 12, 6))[key]["applies_to"]


def test_no_unsourced_deadlines():
    ids = set(_by_id(date(2026, 12, 6)))
    assert ids == {
        "csirt_referent",
        "incident_notification",
        "security_measures_base",
        "annual_update",
        "activity_categorization",
    }


# ---------------------------------------------------------------------------
# Annual windows (Determinazione ACN 314287/2026, artt. 16, 18 and 20)
# ---------------------------------------------------------------------------

def test_annual_update_window_15_april_to_31_may():
    d = _by_id(date(2026, 12, 6))["annual_update"]
    assert (d["window_opens"], d["deadline"]) == ("2027-04-15", "2027-05-31")
    assert "art. 16" in d["article"] and "art. 18" in d["article"]


def test_categorization_window_1_may_to_30_june():
    d = _by_id(date(2026, 12, 6))["activity_categorization"]
    assert (d["window_opens"], d["deadline"]) == ("2027-05-01", "2027-06-30")
    assert "art. 20" in d["article"]


def test_window_stays_on_this_year_through_its_last_day():
    d = _by_id(date(2027, 5, 31))["annual_update"]
    assert d["deadline"] == "2027-05-31"
    assert d["days_remaining"] == 0
    assert d["urgency"] == "critical"


def test_window_rolls_to_next_year_the_day_after_it_closes():
    d = _by_id(date(2027, 6, 1))["annual_update"]
    assert (d["window_opens"], d["deadline"]) == ("2028-04-15", "2028-05-31")


def test_window_open_today_keeps_its_own_dates():
    d = _by_id(date(2027, 5, 10))["annual_update"]
    assert (d["window_opens"], d["deadline"]) == ("2027-04-15", "2027-05-31")


# ---------------------------------------------------------------------------
# Countdown
# ---------------------------------------------------------------------------

def test_deadline_day_is_in_time_and_the_next_day_is_overdue():
    on_the_day = _by_id(date(2026, 12, 31))["csirt_referent"]
    assert (on_the_day["days_remaining"], on_the_day["urgency"]) == (0, "critical")
    after = _by_id(date(2027, 1, 1))["csirt_referent"]
    assert (after["days_remaining"], after["urgency"]) == (-1, "overdue")


def test_days_remaining_and_order_on_a_known_day():
    rows = build_deadlines(date(2026, 12, 6))
    got = [(d["id"], d["days_remaining"], d["urgency"]) for d in rows]
    assert got == [
        ("csirt_referent", 25, "critical"),
        ("incident_notification", 26, "critical"),
        ("annual_update", 176, "urgent"),
        ("activity_categorization", 206, "warning"),
        ("security_measures_base", 237, "warning"),
    ]


def test_endpoint_shape_and_cohort_note():
    body = asyncio.run(get_deadlines())
    assert {"reference_date", "cohort_note", "deadlines", "overdue_count", "critical_count"} <= set(body)
    assert "379907/2025" in body["cohort_note"]
    for d in body["deadlines"]:
        assert d["article"] and d["applies_to"] and d["deadline"]
