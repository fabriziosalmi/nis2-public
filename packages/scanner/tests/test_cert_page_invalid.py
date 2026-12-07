# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The certificates page reads the certificates it exists to report.

It connected with CERT_OPTIONAL, which in client mode means CERT_REQUIRED, so
an expired, self-signed or untrusted certificate aborted the handshake: score
0, "TLS handshake failed", and none of its own findings. It now reads without
verifying and judges trust on a separate, verifying connection. A fault with
its own finding (expired leaf, self-signed leaf) is not reported a second time
as a chain that does not validate, on the page or in the scan.

Real certificates, served by a local TLS server that waits for the client to
close, as a real server does. The page's network lookups (revocation, CT logs,
pinning headers, protocol probe) are stubbed.
"""
from __future__ import annotations

import asyncio
import datetime
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from nis2scan import chain as tls_chain
from nis2scan import cvss
from nis2scan.certificate import CertificateAnalyzer
from nis2scan.compliance import ComplianceEngine
from nis2scan.config import Config, Targets
from nis2scan.scanner import Scanner, ScanResult
from test_chain_keys import ChainServer

HOST = "chain.test"
NOW = datetime.datetime.now(datetime.UTC)
DAY = datetime.timedelta(days=1)


class PoliteServer(ChainServer):
    """After the handshake it waits for the client to close."""

    def _handle(self, conn):
        try:
            conn.settimeout(5)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                while tls.recv(1024):
                    pass
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def _cert(cn, key, issuer_cn, issuer_key, *, ca, before, after):
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(before)
        .not_valid_after(after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if ca:
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
    else:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def build(tmp: Path, kind: str) -> dict:
    root_key, int_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root = _cert("Test Root", root_key, "Test Root", root_key, ca=True, before=NOW - 400 * DAY, after=NOW + 400 * DAY)
    served = []
    if kind == "valid":
        served = [_cert(HOST, leaf_key, "Test Root", root_key, ca=False, before=NOW - DAY, after=NOW + 90 * DAY)]
    elif kind == "expiring":
        served = [_cert(HOST, leaf_key, "Test Root", root_key, ca=False, before=NOW - 80 * DAY,
                        after=NOW + 3 * DAY + datetime.timedelta(hours=1))]
    elif kind == "expired":
        served = [_cert(HOST, leaf_key, "Test Root", root_key, ca=False, before=NOW - 100 * DAY, after=NOW - 5 * DAY)]
    elif kind == "selfsigned":
        served = [_cert(HOST, leaf_key, HOST, leaf_key, ca=False, before=NOW - DAY, after=NOW + 90 * DAY)]
    elif kind == "untrusted":
        other = ec.generate_private_key(ec.SECP256R1())
        served = [_cert(HOST, leaf_key, "Other Root", other, ca=False, before=NOW - DAY, after=NOW + 90 * DAY)]
    elif kind == "expired_intermediate":
        inter = _cert("Test Intermediate", int_key, "Test Root", root_key, ca=True,
                      before=NOW - 100 * DAY, after=NOW - 5 * DAY)
        leaf = _cert(HOST, leaf_key, "Test Intermediate", int_key, ca=False, before=NOW - 50 * DAY, after=NOW + 90 * DAY)
        served = [leaf, inter]
    files = {"served": tmp / "served.pem", "key": tmp / "leaf.key", "root": tmp / "root.pem"}
    files["served"].write_bytes(b"".join(_pem(c) for c in served))
    files["key"].write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    files["root"].write_bytes(_pem(root))
    return {k: str(v) for k, v in files.items()}


@pytest.fixture
def trusted(monkeypatch):
    """Trust the test root on both verifying connections, page and scan."""
    def install(root_pem: str):
        real = ssl.create_default_context

        def with_root(*args, **kwargs):
            ctx = real(*args, **kwargs)
            ctx.load_verify_locations(cafile=root_pem)
            return ctx

        monkeypatch.setattr("nis2scan.certificate.ssl.create_default_context", with_root)
        monkeypatch.setattr("nis2scan.scanner.ssl.create_default_context", with_root)
    return install


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    async def nothing(self, info):
        return None

    for name in ("_check_revocation", "_query_ct_logs", "_check_pinning_headers", "_check_weak_protocols"):
        monkeypatch.setattr(CertificateAnalyzer, name, nothing)
    monkeypatch.setattr(Scanner, "TLS_PORTS", tuple(range(1024, 65536)), raising=True)


def page(files, server=PoliteServer):
    with server(files["served"], files["key"]) as srv:
        return asyncio.run(CertificateAnalyzer(timeout=5).analyze(HOST, srv.port, pinned_ip="127.0.0.1"))


def scan(files):
    with PoliteServer(files["served"], files["key"]) as srv:
        scanner = Scanner(Config(targets=Targets(ip_ranges=["127.0.0.1"]), features={}))
        tls = asyncio.run(scanner.check_tls("127.0.0.1", srv.port, HOST))
    host = ScanResult(target=HOST, ip="127.0.0.1", is_alive=True, tls_info={443: tls})
    engine = ComplianceEngine(Config(targets=Targets(domains=[HOST]), features={}))
    trust = ("does not validate", "Certificate Expired", "does not match the hostname", "Verification Failed")
    found = [f for f in engine._evaluate_tls(host) if any(t in f.message for t in trust)]
    return tls, [(f.severity, f.message.split(" on port")[0].split(" on ")[0]) for f in found]


def page_findings(info):
    return [(f["severity"], f["message"].split(":")[0]) for f in info.findings]


# ---------------------------------------------------------------------------
# Fires: the page reads what it used to refuse, each fault reported once
# ---------------------------------------------------------------------------


def test_an_expired_certificate_is_read_and_reported_once(tmp_path, trusted):
    files = build(tmp_path, "expired")
    trusted(files["root"])
    info = page(files)
    assert info.errors == []
    assert info.chain_valid is False
    assert info.is_expired is True
    assert [s for s, _ in page_findings(info)] == ["HIGH"]
    assert "EXPIRED" in info.findings[0]["message"]
    assert info.score == 80


def test_a_self_signed_certificate_is_read_and_reported_once(tmp_path, trusted):
    files = build(tmp_path, "selfsigned")
    trusted(files["root"])
    info = page(files)
    assert info.errors == []
    assert page_findings(info) == [("HIGH", "Self-signed certificate detected")]
    assert info.score == 80


def test_an_untrusted_certificate_is_read_and_its_chain_reported(tmp_path, trusted):
    files = build(tmp_path, "untrusted")
    trusted(files["root"])
    info = page(files)
    assert info.errors == []
    assert page_findings(info) == [("HIGH", "Chain validation failed")]
    assert info.subject == {"commonName": HOST} and info.issuer == {"commonName": "Other Root"}


def test_an_expired_intermediate_keeps_the_chain_finding(tmp_path, trusted):
    """Same verify code as an expired leaf, but the leaf is valid: nothing else
    reports the fault, so the chain finding stays, on the page and in the scan."""
    files = build(tmp_path, "expired_intermediate")
    trusted(files["root"])
    info = page(files)
    assert info.is_expired is False
    assert page_findings(info) == [("HIGH", "Chain validation failed")]
    tls, found = scan(files)
    assert tls["chain_verify_code"] == tls_chain.VERIFY_CERT_HAS_EXPIRED
    assert tls["expired"] is False
    assert found == [("HIGH", "TLS certificate chain does not validate")]


def test_the_scan_reports_an_expired_certificate_as_expired_once(tmp_path, trusted):
    files = build(tmp_path, "expired")
    trusted(files["root"])
    tls, found = scan(files)
    assert tls["expired"] is True
    assert tls["chain_verify_code"] == tls_chain.VERIFY_CERT_HAS_EXPIRED
    assert found == [("HIGH", "SSL Certificate Expired")]


def test_a_reset_on_close_does_not_lose_the_certificate(tmp_path, trusted):
    files = build(tmp_path, "valid")
    trusted(files["root"])
    info = page(files, server=ChainServer)  # closes with a reset after the handshake
    assert info.errors == [] and info.subject == {"commonName": HOST}


# ---------------------------------------------------------------------------
# Stays quiet
# ---------------------------------------------------------------------------


def test_a_valid_certificate_has_no_finding_on_the_page_or_in_the_scan(tmp_path, trusted):
    files = build(tmp_path, "valid")
    trusted(files["root"])
    info = page(files)
    assert info.chain_valid is True and info.findings == [] and info.score == 100
    tls, found = scan(files)
    assert tls["expired"] is False and found == []


# ---------------------------------------------------------------------------
# The DER reading gives what getpeercert() gave for a verified certificate
# ---------------------------------------------------------------------------


def test_leaf_fields_match_getpeercert(tmp_path, trusted):
    files = build(tmp_path, "valid")
    ctx = ssl.create_default_context(cafile=files["root"])
    with PoliteServer(files["served"], files["key"]) as srv:
        async def read():
            _, writer = await asyncio.open_connection("127.0.0.1", srv.port, ssl=ctx, server_hostname=HOST)
            obj = writer.get_extra_info("ssl_object")
            out = obj.getpeercert(), obj.getpeercert(binary_form=True)
            writer.close()
            await writer.wait_closed()
            return out
        peer, der = asyncio.run(read())
    fields = tls_chain.leaf_fields(der)
    assert fields["subject"] == {k: v for rdn in peer["subject"] for k, v in rdn}
    assert fields["issuer"] == {k: v for rdn in peer["issuer"] for k, v in rdn}
    assert fields["serial_number"] == peer["serialNumber"]
    assert fields["not_after"] == datetime.datetime.strptime(
        peer["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.UTC)
    assert fields["dns_names"] == [v for t, v in peer["subjectAltName"] if t == "DNS"]


def test_leaf_fields_of_nothing_is_none():
    assert tls_chain.leaf_fields(None) is None
    assert tls_chain.leaf_fields(b"not a certificate") is None


# ---------------------------------------------------------------------------
# An expired certificate has one severity, from one vector
# ---------------------------------------------------------------------------


def test_an_expired_certificate_has_the_same_severity_in_the_analysis_and_the_scan(tmp_path, trusted):
    files = build(tmp_path, "expired")
    trusted(files["root"])
    on_page = [f["severity"] for f in page(files).findings if "EXPIRED" in f["message"]]
    _, found = scan(files)
    in_scan = [sev for sev, msg in found if msg == "SSL Certificate Expired"]
    band = cvss.severity_band(cvss.score_for(tls_chain.EXPIRED_LEAF_VECTOR))
    assert band == "HIGH" and cvss.score_for(tls_chain.EXPIRED_LEAF_VECTOR) == 8.2
    assert on_page == in_scan == [band]


def test_a_certificate_that_still_works_does_not_rank_above_an_expired_one(tmp_path, trusted):
    order = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    files = build(tmp_path, "expiring")
    trusted(files["root"])
    info = page(files)
    assert info.expiry_risk == "CRITICAL_7D"
    soon = [f["severity"] for f in info.findings if "expires in" in f["message"]]
    expired = cvss.severity_band(cvss.score_for(tls_chain.EXPIRED_LEAF_VECTOR))
    assert len(soon) == 1 and order.index(soon[0]) <= order.index(expired)
    assert info.score == 85
