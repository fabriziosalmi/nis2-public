# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The hybrid post-quantum finding is MEDIUM on a high quantum risk target.

The API lists, in `Config.pq_high_risk_targets`, the assets its business
impact analysis links to a process whose data must stay confidential for 10
years or more. The scanner matches each host against that list by name, by
address or by address inside a range, and raises the refusal from INFO to
MEDIUM there. Everything else about the finding stays the same, including the
message, so the finding keeps its fingerprint across scans.
"""
from __future__ import annotations

import pytest

from nis2scan.compliance import ComplianceEngine
from nis2scan.config import Config, Targets
from nis2scan.scanner import ScanResult

NOT_ACCEPTED = "does not accept the hybrid post-quantum key exchange"
NOT_ASSESSED = "Hybrid post-quantum key exchange not assessed"

REFUSED = {"handshake_ok": True, "version": "TLSv1.3", "group": "x25519", "pq_hybrid": False,
           "pq_probe_supported": True}


def _engine(high_risk=None) -> ComplianceEngine:
    return ComplianceEngine(Config(targets=Targets(domains=["www.example.it"]), features={},
                                   pq_high_risk_targets=high_risk or []))


def _hybrid(high_risk=None, tls=REFUSED, target="www.example.it", ip="192.0.2.10"):
    host = ScanResult(target=target, ip=ip, is_alive=True, tls_info={443: dict(tls)})
    found = _engine(high_risk)._evaluate_tls(host)
    return [f for f in found if NOT_ACCEPTED in f.message or NOT_ASSESSED in f.message]


def _severity(high_risk, **kw):
    found = _hybrid(high_risk, **kw)
    assert len(found) == 1, found
    return found[0].severity


# ---------------------------------------------------------------------------
# Fires
# ---------------------------------------------------------------------------


def test_a_domain_in_the_list_raises_the_refusal_to_medium():
    found = _hybrid([{"target": "www.example.it", "years": 30}])
    assert [f.severity for f in found] == ["MEDIUM"]
    assert "must stay confidential for 30 years" in found[0].technical_detail
    assert found[0].message == "Port 443 does not accept the hybrid post-quantum key exchange X25519MLKEM768"


@pytest.mark.parametrize("target", ["WWW.Example.it", "www.example.it."])
def test_a_domain_matches_regardless_of_case_and_trailing_dot(target):
    assert _severity([{"target": target, "years": 10}]) == "MEDIUM"


def test_an_address_in_the_list_matches():
    assert _severity([{"target": "192.0.2.10", "years": 12}]) == "MEDIUM"


def test_an_address_inside_a_range_matches():
    assert _severity([{"target": "192.0.2.0/24", "years": 12}]) == "MEDIUM"


def test_the_longest_confidentiality_is_reported():
    found = _hybrid([{"target": "www.example.it", "years": 10},
                     {"target": "192.0.2.0/24", "years": 50}])
    assert "for 50 years" in found[0].technical_detail


def test_the_escalation_costs_the_host_score():
    """The score is computed by the scanner from the severities, so it agrees
    with the finding: a MEDIUM costs the host 10 points, an INFO nothing."""
    host = ScanResult(target="www.example.it", ip="192.0.2.10", is_alive=True,
                      tls_info={443: dict(REFUSED)})
    plain = _engine().evaluate([host], scan_id="s")
    raised = _engine([{"target": "www.example.it", "years": 30}]).evaluate([host], scan_id="s")
    assert plain.total_score - raised.total_score == 10


# ---------------------------------------------------------------------------
# Stays quiet
# ---------------------------------------------------------------------------


def test_without_a_list_the_refusal_stays_info():
    assert _severity(None) == "INFO"


def test_another_target_does_not_match():
    assert _severity([{"target": "mail.example.it", "years": 30},
                      {"target": "192.0.2.11", "years": 30},
                      {"target": "198.51.100.0/24", "years": 30}]) == "INFO"


def test_a_parent_domain_does_not_match_a_subdomain():
    assert _severity([{"target": "example.it", "years": 30}]) == "INFO"


def test_not_assessed_stays_info_on_a_high_risk_target():
    tls = {"handshake_ok": True, "version": "TLSv1.3", "group": "x25519", "pq_hybrid": None,
           "pq_probe_supported": False}
    found = _hybrid([{"target": "www.example.it", "years": 30}], tls=tls)
    assert [(f.severity, NOT_ASSESSED in f.message) for f in found] == [("INFO", True)]


def test_an_accepting_server_has_no_finding_even_on_a_high_risk_target():
    tls = dict(REFUSED, pq_hybrid=True, group="X25519MLKEM768")
    assert _hybrid([{"target": "www.example.it", "years": 30}], tls=tls) == []


@pytest.mark.parametrize("entry", [
    {"target": "www.example.it", "years": "30"},
    {"target": "www.example.it", "years": True},
    {"target": "", "years": 30},
    {"years": 30},
    {"target": "192.0.2.0/99", "years": 30},
    "www.example.it",
])
def test_a_malformed_entry_is_ignored(entry):
    assert _severity([entry]) == "INFO"


def test_a_host_without_an_address_matches_only_by_name():
    assert _severity([{"target": "192.0.2.0/24", "years": 30}], ip="") == "INFO"
    assert _severity([{"target": "www.example.it", "years": 30}], ip="") == "MEDIUM"
