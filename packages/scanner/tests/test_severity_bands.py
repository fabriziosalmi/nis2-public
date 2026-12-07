# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""Six findings whose label disagreed with the band of their own CVSS vector.

Each now follows its vector (CVSS v3.1, Table 14), except the domain expiry,
which publishes no vector: an expiry date is not a vulnerability with an attack
vector. The host score follows the label (HIGH -20, MEDIUM -10, LOW -5,
CRITICAL -50), so these tests pin both.
"""
from __future__ import annotations

import pytest
from nis2scan.compliance import ComplianceEngine
from nis2scan.config import Config, Targets
from nis2scan.scanner import ScanResult

CASES = {
    "Weak TLS Versions Supported": (
        {"tls_info": {443: {"handshake_ok": True, "version": "TLSv1.3", "weak_versions": ["TLSv1.0"],
                             "chain_valid": True, "hostname_match": True}}},
        "MEDIUM", 5.9),
    "DNS Zone Transfer (AXFR) Allowed": (
        {"dns_info": {"zone_transfer_exposed": True, "dnssec_enabled": True}}, "HIGH", 8.6),
    "DNSSEC Not Enabled": ({"dns_info": {"dnssec_enabled": False}}, "LOW", 3.7),
    "Domain Expiring Soon": (
        {"whois_info": {"warning": True, "days_remaining": 12, "expiry_date": "2026-12-19"}}, "HIGH", None),
    "Leaked Secret Detected": (
        {"http_info": {443: {"secrets": [{"type": "AWS Access Key", "position": 10}]}}}, "HIGH", 7.5),
    "Sensitive File Exposed": ({"http_info": {443: {"sensitive_files": [".env"]}}}, "HIGH", 7.5),
}


def _evaluate(**kw):
    host = ScanResult(target="h.example.it", ip="192.0.2.1", is_alive=True, **kw)
    engine = ComplianceEngine(Config(targets=Targets(domains=[host.target]), features={}))
    return engine.evaluate([host], scan_id="s")


@pytest.mark.parametrize("message", list(CASES))
def test_the_finding_carries_the_band_of_its_vector(message):
    kw, severity, score = CASES[message]
    found = [f for f in _evaluate(**kw).findings if message in f.message]
    assert [(f.severity, f.cvss_base_score) for f in found] == [(severity, score)]


def test_a_host_with_an_exposed_file_is_no_longer_a_critical_risk_host():
    report = _evaluate(**CASES["Sensitive File Exposed"][0])
    assert report.stats["critical_risk_hosts"] == 0
    assert report.stats["high_risk_hosts"] == 1


@pytest.mark.parametrize("message", list(CASES))
def test_a_host_without_the_condition_has_no_such_finding(message):
    clean = {
        "tls_info": {443: {"handshake_ok": True, "version": "TLSv1.3", "weak_versions": [],
                        "chain_valid": True, "hostname_match": True}},
        "dns_info": {"zone_transfer_exposed": False, "dnssec_enabled": True},
        "whois_info": {"warning": False},
        "http_info": {443: {"secrets": [], "sensitive_files": []}},
    }
    assert [f for f in _evaluate(**clean).findings if message in f.message] == []
