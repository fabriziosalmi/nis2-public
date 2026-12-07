# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The dossier's "Cryptographic readiness" section and its translated
governance titles.

The TLS rows are read from stored `tls_info` JSON. The shapes below are the
ones the scanner writes: `chain_keys` entries carry position, algorithm,
curve and bits (nis2scan/chain.py), `group` is the name OpenSSL reports
('X25519MLKEM768', 'x25519'), `pq_hybrid` is True, False or None. A scan
recorded before those fields existed must read "not assessed", never "no".
"""
from __future__ import annotations

import json
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.tasks import report_crypto, report_tasks

LANGUAGES = ("en", "it", "fr", "de", "es")
WEB_MESSAGES = Path(__file__).resolve().parents[2] / "web" / "messages"

P256_CHAIN = [
    {"position": "leaf", "algorithm": "EC", "curve": "secp256r1", "bits": 256, "subject": "a.example"},
    {"position": "intermediate", "algorithm": "EC", "curve": "secp256r1", "bits": 256, "subject": "CA"},
]


def _result(target, tls_info):
    return SimpleNamespace(target=target, ip="192.0.2.1", tls_info=tls_info)


RESULTS = [
    _result("b.example", {"443": {"handshake_ok": True, "version": "TLSv1.3", "group": "X25519MLKEM768",
                                  "pq_hybrid": True, "chain_keys": P256_CHAIN}}),
    _result("a.example", {
        "443": {"handshake_ok": True, "version": "TLSv1.3", "group": "x25519", "pq_hybrid": False,
                "chain_keys": [{"position": "leaf", "algorithm": "RSA", "curve": None, "bits": 2048, "subject": "a"}]},
        # Recorded before the probe existed: no pq_hybrid, no group, no chain.
        "8443": {"handshake_ok": True, "version": "TLSv1.2"},
    }),
    # A port that never completed a handshake is not a TLS endpoint row.
    _result("c.example", {"443": {"handshake_ok": False, "version": "unknown"}}),
]


# The other dossier sections read these keys too: the same shape as the
# context _generate_report builds.
VEN = dict(criticality=2, type="cloud", access="none", score=None, art18=True)
PROC = dict(crit=2, rto=4, rpo=1, mtpd=None, bcp=True, drp=False, essential=False)


def _ctx(**over):
    ctx = {
        "tls_endpoints": report_crypto.tls_endpoints(RESULTS),
        "vendors": [
            {"name": "Cloud S.p.A.", "pqc_roadmap": date(2026, 11, 30), "pqc_clause": True,
             "pqc_deadline": date(2030, 12, 31), "pqc_cost": "shared", **VEN},
            {"name": "Software S.r.l.", "pqc_roadmap": None, "pqc_clause": False,
             "pqc_deadline": None, "pqc_cost": None, **VEN},
        ],
        "bia": [
            {"name": "Archivio clinico", "conf_years": 30, **PROC},
            {"name": "Contabilita", "conf_years": 10, **PROC},
            {"name": "Sito", "conf_years": 9, **PROC},
            {"name": "Da valutare", "conf_years": None, **PROC},
        ],
    }
    ctx.update(over)
    return ctx


# ---------------------------------------------------------------------------
# TLS endpoints
# ---------------------------------------------------------------------------


def test_endpoints_are_read_from_tls_info_and_sorted():
    rows = report_crypto.tls_endpoints(RESULTS)
    assert [r["endpoint"] for r in rows] == ["a.example:443", "a.example:8443", "b.example:443"]
    assert [r["pq_hybrid"] for r in rows] == [False, None, True]
    assert rows[0]["chain"] == "leaf RSA 2048"
    assert rows[2]["chain"] == "leaf EC secp256r1, intermediate EC secp256r1"
    assert rows[2]["group"] == "X25519MLKEM768"


def test_a_scan_without_the_probe_fields_is_not_assessed_not_no():
    html = report_crypto.section_html(_ctx(), "en")
    assert "accept the hybrid post-quantum key exchange X25519MLKEM768 (RFC 10024): 1 of 2." in html
    assert "Not assessed: 1." in html
    row = html.split("a.example:8443")[1].split("</tr>")[0]
    assert "pill manual" in row and "pill gap" not in row


def test_no_tls_endpoint_is_said():
    html = report_crypto.section_html(_ctx(tls_endpoints=[]), "en")
    assert "No TLS endpoint completed a handshake in this scan." in html


# ---------------------------------------------------------------------------
# Suppliers and BIA
# ---------------------------------------------------------------------------


def test_suppliers_without_a_roadmap_are_counted():
    html = report_crypto.section_html(_ctx(), "en")
    assert "Suppliers without a post-quantum migration roadmap: 1 of 2." in html
    cloud = html.split("Cloud S.p.A.")[1].split("</tr>")[0]
    assert "2026-11-30" in cloud and "2030-12-31" in cloud and "Shared" in cloud


def test_ten_years_counts_and_nine_does_not_and_blank_is_apart():
    html = report_crypto.section_html(_ctx(), "en")
    assert "must stay confidential for 10 years or more: 2 of 4." in html
    assert "Not assessed: 1." in html.split("Business processes")[1]
    assert "Archivio clinico" in html and "Contabilita" in html
    assert ">Sito<" not in html


def test_org_data_is_escaped():
    ctx = _ctx(vendors=[{"name": "<script>x</script>", "pqc_roadmap": None, "pqc_clause": False,
                         "pqc_deadline": None, "pqc_cost": None}])
    html = report_crypto.section_html(ctx, "en")
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_no_context_no_section():
    assert report_crypto.section_html(None, "en") == ""


@pytest.mark.parametrize("lang", LANGUAGES)
def test_every_label_exists_in_every_locale_without_an_em_dash(lang):
    assert set(report_crypto._LABELS[lang]) == set(report_crypto._LABELS["en"])
    for key, value in report_crypto._LABELS[lang].items():
        assert value.strip(), (lang, key)
        assert "\u2014" not in value, (lang, key)
    html = report_crypto.section_html(_ctx(), lang)
    assert report_crypto._LABELS[lang]["sec"] in html


def test_the_section_is_part_of_the_dossier():
    html = report_tasks._nis2_sections_html(_ctx(), "it")
    assert "<h2>Prontezza crittografica</h2>" in html


# ---------------------------------------------------------------------------
# Translated governance titles
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("lang", LANGUAGES)
def test_governance_titles_come_from_the_web_catalogue(lang):
    expected = json.loads((WEB_MESSAGES / f"{lang}.json").read_text())["governance"]["items"]
    titles = report_crypto.governance_titles(lang)
    assert titles["G-34"] == expected["G-34"]["title"]
    assert len(titles) == len(expected)


def test_a_missing_catalogue_falls_back_to_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(report_crypto, "_MESSAGE_DIRS", (tmp_path,))
    report_crypto.governance_titles.cache_clear()
    try:
        assert report_crypto.governance_titles("it") == {}
    finally:
        report_crypto.governance_titles.cache_clear()


def test_the_image_copies_the_catalogues():
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text()
    assert "COPY packages/web/messages /app/packages/web/messages" in dockerfile
    assert Path("/app/packages/web/messages") in report_crypto._MESSAGE_DIRS


# ---------------------------------------------------------------------------
# End to end through the HTML renderer
# ---------------------------------------------------------------------------


def test_the_html_dossier_carries_the_section_and_translated_titles(tmp_path, monkeypatch):
    monkeypatch.setattr(report_tasks, "REPORTS_DIR", str(tmp_path))
    titles = report_crypto.governance_titles("it")
    ctx = _ctx(
        governance=[{"item_id": "G-34", "title": titles["G-34"], "priority": "HIGH",
                     "status": "not_started", "ref": "Art. 21(2)(d)"}],
        incidents=[],
    )
    now = datetime.now(timezone.utc)
    scan = SimpleNamespace(
        id=uuid.uuid4(), name="pqc", completed_at=now, created_at=now, duration_seconds=3,
        compliance_matrix={}, findings_critical=0, findings_high=0, findings_low=0,
        findings_medium=0, hosts_alive=2, hosts_scanned=2, total_score=80,
        executive_summary="",
    )
    results = [SimpleNamespace(target=r.target, ip=r.ip, is_alive=True, open_ports=[443],
                               tls_info=r.tls_info) for r in RESULTS]
    org = str(uuid.uuid4())
    (tmp_path / org).mkdir()  # _generate_report creates the org directory first
    out = report_tasks._gen_html(scan, results, [], f"{org}/r", "it", "Ente", ctx)
    page = Path(out["file_path"]).read_text(encoding="utf-8")
    assert "Prontezza crittografica" in page
    assert "Clausole post-quantum con i fornitori" in page
    assert "X25519MLKEM768" in page
