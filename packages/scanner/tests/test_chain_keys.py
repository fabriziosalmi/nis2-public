# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""The public keys of the whole certificate chain, read from a real handshake.

Two findings depend on CA certificates, which the scanner never looked at:

* **ECDSA P-256 CA keys.** Chrome stops trusting CA keys on P-256 from
  2027-03-15 (blog.google, 2026-12-03). The rule names CA keys, so a P-256
  leaf under a P-384 CA must stay silent, and a P-256 intermediate under any
  root must fire. Measured on 2026-12-06: cloudflare.com, www.google.com and
  github.com all served a P-256 leaf under a P-256 intermediate and a P-384
  root.
* **RSA below 2048 bits**, in any position (CA/B Forum BR 6.1.5, NIST SP
  800-131A Rev. 2).

Every chain here is built with `cryptography`, served by a real TLS server on
127.0.0.1 and read back through `Scanner.check_tls`, the same path a scan
takes. Nothing is mocked between the socket and the finding.
"""
from __future__ import annotations

import asyncio
import datetime
import socket
import ssl
import threading
from pathlib import Path

import pytest

from nis2scan import chain as tls_chain
from nis2scan import compliance
from nis2scan.compliance import ComplianceEngine
from nis2scan.config import Config, Targets
from nis2scan.scanner import ScanResult, Scanner

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

HOST = "chain.test"


# ---------------------------------------------------------------------------
# Building real chains
# ---------------------------------------------------------------------------


def _key(kind: str):
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    if kind.startswith("rsa"):
        return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))
    raise ValueError(kind)


def _cert(subject_cn, key, issuer_cn, issuer_key, *, ca: bool, san: str | None = None):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        # Key identifiers, as every real certificate carries: Python 3.13+
        # verifies with VERIFY_X509_STRICT, which rejects a chain without them.
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                          content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False,
                          encipher_only=False, decipher_only=False),
            critical=True,
        )
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def build_chain(tmp: Path, root: str, intermediate: str, leaf: str) -> dict:
    """Root -> intermediate -> leaf. Returns file paths for the server and client."""
    root_key, int_key, leaf_key = _key(root), _key(intermediate), _key(leaf)
    root_cert = _cert("Test Root", root_key, "Test Root", root_key, ca=True)
    int_cert = _cert("Test Intermediate", int_key, "Test Root", root_key, ca=True)
    leaf_cert = _cert(HOST, leaf_key, "Test Intermediate", int_key, ca=False, san=HOST)

    served = tmp / "served.pem"     # leaf + intermediate, as a real server sends it
    served.write_bytes(_pem(leaf_cert) + _pem(int_cert))
    key_path = tmp / "leaf.key"
    key_path.write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    root_path = tmp / "root.pem"
    root_path.write_bytes(_pem(root_cert))
    return {"served": str(served), "key": str(key_path), "root": str(root_path)}


class ChainServer:
    """Serves the given chain on 127.0.0.1 until closed."""

    def __init__(self, certfile: str, keyfile: str):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # SECLEVEL=0 so the server can present a deliberately weak RSA key;
        # otherwise OpenSSL refuses to load it and the test would measure the
        # server's limits instead of the scanner.
        self.ctx.set_ciphers("ALL:@SECLEVEL=0")
        self.ctx.load_cert_chain(certfile, keyfile)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _handle(self, conn):
        try:
            conn.settimeout(5)
            with self.ctx.wrap_socket(conn, server_side=True):
                pass
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()


@pytest.fixture
def scanner(monkeypatch) -> Scanner:
    inst = Scanner(Config(targets=Targets(ip_ranges=["127.0.0.1"]), features={}))
    monkeypatch.setattr(Scanner, "TLS_PORTS", tuple(range(1024, 65536)), raising=True)
    return inst


def trust(monkeypatch, root_pem: str) -> None:
    """Make the scanner's validating connection trust the test root."""
    real = ssl.create_default_context

    def with_test_root(*args, **kwargs):
        ctx = real(*args, **kwargs)
        ctx.load_verify_locations(cafile=root_pem)
        return ctx

    monkeypatch.setattr("nis2scan.scanner.ssl.create_default_context", with_test_root)


def scan(scanner, files) -> dict:
    with ChainServer(files["served"], files["key"]) as srv:
        return asyncio.run(scanner.check_tls("127.0.0.1", srv.port, HOST))


def findings(tls: dict):
    host = ScanResult(target=HOST, ip="127.0.0.1", is_alive=True, tls_info={8443: tls})
    engine = ComplianceEngine(Config(targets=Targets(ip_ranges=["127.0.0.1"]), features={}))
    return engine._evaluate_tls(host)


def by_message(found, needle):
    return [f for f in found if needle in f.message]


P256_CA = "ECDSA P-256 CA key"
WEAK_RSA = "RSA key below 2048 bits"


# ---------------------------------------------------------------------------
# The chain is read from the handshake
# ---------------------------------------------------------------------------


class TestChainIsRead:
    def test_served_chain_is_described_when_untrusted(self, scanner, tmp_path):
        files = build_chain(tmp_path, "p384", "p256", "p256")
        tls = scan(scanner, files)
        assert tls["chain_valid"] is False          # test root not trusted
        assert tls["chain_keys_source"] == "served"
        positions = [(e["position"], e["algorithm"], e["curve"]) for e in tls["chain_keys"]]
        assert positions == [("leaf", "EC", "secp256r1"), ("intermediate", "EC", "secp256r1")]

    def test_verified_path_includes_the_root(self, scanner, tmp_path, monkeypatch):
        files = build_chain(tmp_path, "p384", "rsa2048", "p256")
        trust(monkeypatch, files["root"])
        tls = scan(scanner, files)
        assert tls["chain_valid"] is True, tls["chain_error"]
        assert tls["chain_keys_source"] == "verified"
        assert [e["position"] for e in tls["chain_keys"]] == ["leaf", "intermediate", "root"]
        assert tls["chain_keys"][2]["curve"] == "secp384r1"
        assert (tls["chain_keys"][1]["algorithm"], tls["chain_keys"][1]["bits"]) == ("RSA", 2048)


# ---------------------------------------------------------------------------
# P-256 CA keys: must fire on a CA, must stay silent on the leaf
# ---------------------------------------------------------------------------


class TestP256CaKey:
    def test_fires_on_a_p256_intermediate(self, scanner, tmp_path):
        """The shape measured on cloudflare.com, www.google.com and github.com."""
        found = findings(scan(scanner, build_chain(tmp_path, "p384", "p256", "p256")))
        hits = by_message(found, P256_CA)
        assert len(hits) == 1, [f.message for f in found]
        assert hits[0].severity == "HIGH"
        assert "intermediate Test Intermediate" in hits[0].rationale
        assert "2027-03-15" in hits[0].message
        assert hits[0].cvss_base_score is None

    def test_fires_on_a_p256_root_seen_only_in_the_verified_path(self, scanner, tmp_path, monkeypatch):
        """The root is not served; only the verified path shows it."""
        files = build_chain(tmp_path, "p256", "p384", "p384")
        trust(monkeypatch, files["root"])
        hits = by_message(findings(scan(scanner, files)), P256_CA)
        assert len(hits) == 1
        assert "root Test Root" in hits[0].rationale

    def test_silent_on_a_p256_leaf_under_p384_cas(self, scanner, tmp_path, monkeypatch):
        """Chrome's rule is about CA keys. A P-256 leaf is outside it."""
        files = build_chain(tmp_path, "p384", "p384", "p256")
        trust(monkeypatch, files["root"])
        found = findings(scan(scanner, files))
        assert by_message(found, P256_CA) == [], [f.message for f in found]

    def test_silent_on_an_rsa_chain(self, scanner, tmp_path, monkeypatch):
        """The shape measured on www.acn.gov.it: RSA all the way."""
        files = build_chain(tmp_path, "rsa4096", "rsa2048", "rsa2048")
        trust(monkeypatch, files["root"])
        found = findings(scan(scanner, files))
        assert by_message(found, P256_CA) == []
        assert by_message(found, WEAK_RSA) == []

    def test_the_message_changes_tense_after_the_date(self, scanner, tmp_path, monkeypatch):
        tls = scan(scanner, build_chain(tmp_path, "p384", "p256", "p256"))
        monkeypatch.setattr(compliance, "_today", lambda: datetime.date(2027, 3, 16))
        hits = by_message(findings(tls), P256_CA)
        assert len(hits) == 1 and hits[0].severity == "HIGH"
        assert "has not trusted since 2027-03-15" in hits[0].message


# ---------------------------------------------------------------------------
# RSA below 2048 bits, any position
# ---------------------------------------------------------------------------


class TestWeakRsa:
    def test_fires_on_a_1024_bit_leaf(self, scanner, tmp_path):
        found = findings(scan(scanner, build_chain(tmp_path, "rsa2048", "rsa2048", "rsa1024")))
        hits = by_message(found, WEAK_RSA)
        assert len(hits) == 1, [f.message for f in found]
        assert hits[0].severity == "HIGH"
        assert "leaf chain.test (1024 bits)" in hits[0].rationale

    def test_fires_on_a_1024_bit_intermediate(self, scanner, tmp_path):
        found = findings(scan(scanner, build_chain(tmp_path, "rsa2048", "rsa1024", "rsa2048")))
        hits = by_message(found, WEAK_RSA)
        assert len(hits) == 1
        assert "intermediate Test Intermediate (1024 bits)" in hits[0].rationale

    def test_silent_at_exactly_2048(self, scanner, tmp_path):
        found = findings(scan(scanner, build_chain(tmp_path, "rsa2048", "rsa2048", "rsa2048")))
        assert by_message(found, WEAK_RSA) == []


# ---------------------------------------------------------------------------
# An unreadable chain is undetermined, never clean
# ---------------------------------------------------------------------------


class TestUndetermined:
    def test_unsupported_python_is_reported(self):
        found = findings({"handshake_ok": True, "chain_keys": None, "chain_keys_supported": False})
        assert [f.severity for f in found if "not assessed" in f.message] == ["INFO"]

    def test_no_chain_no_key_findings(self):
        found = findings({"handshake_ok": True, "chain_keys": None, "chain_keys_supported": True})
        assert by_message(found, P256_CA) == [] and by_message(found, WEAK_RSA) == []

    def test_read_chain_without_any_chain_api_is_none(self):
        class Bare:
            pass
        assert tls_chain.read_chain(Bare(), verified=False) is None
        assert tls_chain.read_chain(None, verified=True) is None

    def test_this_python_can_read_the_chain(self):
        """CI runs 3.12; if this ever fails there, every chain test above
        would be reading None and asserting on nothing."""
        assert tls_chain.chain_supported() is True
