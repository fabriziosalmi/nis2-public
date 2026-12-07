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


def _page(files, domain: str = HOST) -> CertificateInfo:
    """The certificates page's chain check, against the served chain."""
    with ChainServer(files["served"], files["key"]) as srv:
        info = CertificateInfo(domain=domain, port=srv.port)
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


# ---------------------------------------------------------------------------
# A certificate for another name is the same failed verification
# ---------------------------------------------------------------------------

MISMATCH = "TLS certificate does not match the hostname"
OTHER = "other.test"


def test_a_certificate_for_another_name_has_the_same_vector_and_severity(scanner, tmp_path, monkeypatch):
    files = build_chain(tmp_path, "p384", "rsa2048", "p384")
    trust(monkeypatch, files["root"])
    with ChainServer(files["served"], files["key"]) as srv:
        tls = asyncio.run(scanner.check_tls("127.0.0.1", srv.port, OTHER))
    assert tls["chain_valid"] is False and tls["hostname_match"] is False, tls
    in_scan = [f for f in findings(tls) if MISMATCH in f.message]
    assert [f.severity for f in in_scan] == ["HIGH"]
    assert in_scan[0].cvss_vector == tls_chain.UNTRUSTED_CHAIN_VECTOR
    assert in_scan[0].cvss_base_score == 7.4


def test_the_certificates_page_reports_another_name_as_the_same_high(tmp_path, monkeypatch):
    files = build_chain(tmp_path, "p384", "rsa2048", "p384")
    real = ssl.create_default_context

    def with_test_root(*args, **kwargs):
        ctx = real(*args, **kwargs)
        ctx.load_verify_locations(cafile=files["root"])
        return ctx

    monkeypatch.setattr("nis2scan.certificate.ssl.create_default_context", with_test_root)
    info = _page(files, domain=OTHER)
    assert info.chain_valid is False
    assert [f["severity"] for f in _page_chain_findings(info)] == ["HIGH"]


# ---------------------------------------------------------------------------
# Every scan finding with a vector: the label is the vector's band.
# Six disagreed until 2026-12-07; each now follows its vector, or (domain
# expiry) publishes no vector because it has no attack vector.
# ---------------------------------------------------------------------------

def _findings_with_a_vector():
    import ast
    from pathlib import Path

    from nis2scan import compliance

    tree = ast.parse(Path(compliance.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "ComplianceFinding":
            kw = {k.arg: k.value for k in node.keywords}
            if "cvss_vector" in kw:
                yield node.lineno, kw


def _vector_of(expr):
    import ast

    if isinstance(expr, ast.Constant):
        return expr.value
    text = ast.unparse(expr)
    if text.startswith("tls_chain."):
        return getattr(tls_chain, text.split(".", 1)[1], None)
    return None


def test_every_scan_finding_is_labelled_with_the_band_of_its_vector():
    import ast

    checked, wrong = 0, []
    for line, kw in _findings_with_a_vector():
        vector = _vector_of(kw["cvss_vector"])
        if not vector:
            continue
        band = cvss.severity_band(cvss.score_for(vector))
        sev = kw["severity"]
        if isinstance(sev, ast.Constant):
            label = sev.value
        else:
            # Derived in place: it must be derived from the vector it publishes.
            expected = f"cvss.severity_band(cvss.score_for({ast.unparse(kw['cvss_vector'])}))"
            label = band if ast.unparse(sev) == expected else ast.unparse(sev)
        checked += 1
        if label != band:
            wrong.append((line, label, band, ast.unparse(kw["message"])[:70]))
    # 21 findings publish a vector (measured 2026-12-07); far fewer means the
    # parse missed them and the check below proves nothing.
    assert checked > 10, checked
    assert wrong == []
