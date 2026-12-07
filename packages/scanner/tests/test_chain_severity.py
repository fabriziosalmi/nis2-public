# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""A chain that does not validate has one severity, wherever it is reported.

The scan reported it HIGH, with a CVSS vector that computes 7.4 (High in Table
14 of the CVSS v3.1 specification). The certificates page reported the same
certificate CRITICAL, with no vector behind the label. Both now take the
severity from `chain.UNTRUSTED_CHAIN_VECTOR`. These tests serve one real chain
from a local TLS server and read it through both paths.
"""
from __future__ import annotations

import asyncio
import ssl

import pytest
from nis2scan import chain as tls_chain
from nis2scan import cvss
from nis2scan.certificate import CertificateAnalyzer, CertificateInfo
from nis2scan.config import Config, Targets
from nis2scan.scanner import Scanner
from test_chain_keys import HOST, ChainServer, build_chain, findings, scan, trust


@pytest.fixture
def scanner(monkeypatch) -> Scanner:
    """The scanner probes TLS only on its known ports; the test server's is random."""
    inst = Scanner(Config(targets=Targets(ip_ranges=["127.0.0.1"]), features={}))
    monkeypatch.setattr(Scanner, "TLS_PORTS", tuple(range(1024, 65536)), raising=True)
    return inst

NOT_VALID = "TLS certificate chain does not validate"
PAGE_MESSAGE = "Chain validation failed"


def _page(files) -> CertificateInfo:
    """The certificates page's chain check, against the served chain."""
    with ChainServer(files["served"], files["key"]) as srv:
        info = CertificateInfo(domain=HOST, port=srv.port)
        info.connect_ip = "127.0.0.1"
        asyncio.run(CertificateAnalyzer(timeout=5)._analyze_chain(info))
    return info


def _page_chain_findings(info: CertificateInfo):
    return [f for f in info.findings if PAGE_MESSAGE in f["message"]]


def test_the_shared_vector_is_high():
    assert cvss.score_for(tls_chain.UNTRUSTED_CHAIN_VECTOR) == 7.4
    assert cvss.severity_band(7.4) == "HIGH"


# ---------------------------------------------------------------------------
# Fires
# ---------------------------------------------------------------------------


def test_an_untrusted_chain_is_high_on_the_certificates_page_as_in_the_scan(scanner, tmp_path):
    files = build_chain(tmp_path, "p384", "rsa2048", "p384")

    page = _page(files)
    assert page.chain_valid is False
    on_page = _page_chain_findings(page)
    assert [f["severity"] for f in on_page] == ["HIGH"]

    tls = scan(scanner, files)
    assert tls["chain_valid"] is False
    in_scan = [f for f in findings(tls) if NOT_VALID in f.message]
    assert [f.severity for f in in_scan] == ["HIGH"]
    assert in_scan[0].cvss_vector == tls_chain.UNTRUSTED_CHAIN_VECTOR
    assert in_scan[0].cvss_base_score == 7.4


def test_the_page_score_loses_the_high_deduction_not_the_critical_one(tmp_path):
    files = build_chain(tmp_path, "p384", "rsa2048", "p384")
    info = _page(files)
    CertificateAnalyzer()._calculate_score(info)
    # 100 minus 20 for a HIGH; the CRITICAL label took 40.
    assert info.score == 80


# ---------------------------------------------------------------------------
# Stays quiet
# ---------------------------------------------------------------------------


def test_a_trusted_chain_has_no_chain_finding_on_the_page(tmp_path, monkeypatch):
    files = build_chain(tmp_path, "p384", "rsa2048", "p384")
    real = ssl.create_default_context

    def with_test_root(*args, **kwargs):
        ctx = real(*args, **kwargs)
        ctx.load_verify_locations(cafile=files["root"])
        return ctx

    monkeypatch.setattr("nis2scan.certificate.ssl.create_default_context", with_test_root)
    info = _page(files)
    assert info.chain_valid is True
    assert _page_chain_findings(info) == []


def test_a_trusted_chain_has_no_chain_finding_in_the_scan(scanner, tmp_path, monkeypatch):
    files = build_chain(tmp_path, "p384", "rsa2048", "p384")
    trust(monkeypatch, files["root"])
    tls = scan(scanner, files)
    assert tls["chain_valid"] is True, tls["chain_error"]
    assert [f for f in findings(tls) if NOT_VALID in f.message] == []
