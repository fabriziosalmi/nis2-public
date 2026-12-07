# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""Does the server accept the hybrid post-quantum group X25519MLKEM768?

The probe offers ONLY that group in a TLS 1.3 handshake (RFC 10024). Measured
on Python 3.15.2 before writing this file:

* a server that offers the group completes the handshake on it;
* a server with only classical groups answers TLS_ALERT_HANDSHAKE_FAILURE;
* a TLS 1.2-only server answers TLSV1_ALERT_PROTOCOL_VERSION;
* a closed port raises ConnectionRefusedError, which is not an answer from
  the server and must stay undetermined.

Every server here is real and speaks TLS on 127.0.0.1. The probe needs Python
3.15 and an OpenSSL with ML-KEM; where those are missing the handshake tests
skip, and the CI job that runs this suite in the trixie image sets
NIS2_REQUIRE_PQ_PROBE=1 so that a skip there is a failure instead.
"""
from __future__ import annotations

import asyncio
import os
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest

from nis2scan.compliance import ComplianceEngine
from nis2scan.config import Config, Targets
from nis2scan.scanner import ScanResult, Scanner

PQ = Scanner.PQ_HYBRID_GROUP
NOT_ACCEPTED = "does not accept the hybrid post-quantum key exchange"
NOT_ASSESSED = "Hybrid post-quantum key exchange not assessed"

needs_probe = pytest.mark.skipif(
    not Scanner._pq_probe_available(),
    reason="this Python/OpenSSL cannot offer X25519MLKEM768 (needs Python 3.15, OpenSSL 3.5)",
)


def _self_signed(tmp: Path) -> tuple[str, str]:
    key, crt = tmp / "k.pem", tmp / "c.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(crt), "-days", "1", "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )
    return str(crt), str(key)


class GroupServer:
    """A TLS server on 127.0.0.1 with a chosen group list or maximum version."""

    def __init__(self, cert: str, key: str, *, groups: str | None = None,
                 max_version: ssl.TLSVersion | None = None):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        if groups:
            self.ctx.set_groups(groups)
        if max_version:
            self.ctx.maximum_version = max_version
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


def scan(scanner, tmp_path, **server) -> dict:
    cert, key = _self_signed(tmp_path)
    with GroupServer(cert, key, **server) as srv:
        return asyncio.run(scanner.check_tls("127.0.0.1", srv.port, "localhost"))


def findings(tls: dict):
    host = ScanResult(target="localhost", ip="127.0.0.1", is_alive=True, tls_info={8443: tls})
    engine = ComplianceEngine(Config(targets=Targets(ip_ranges=["127.0.0.1"]), features={}))
    return engine._evaluate_tls(host)


def by_message(found, needle):
    return [f for f in found if needle in f.message]


# ---------------------------------------------------------------------------
# Real handshakes
# ---------------------------------------------------------------------------


@needs_probe
class TestProbe:
    def test_silent_when_the_server_offers_the_hybrid_group(self, scanner, tmp_path):
        tls = scan(scanner, tmp_path, groups=f"{PQ}:X25519")
        assert tls["pq_hybrid"] is True, tls
        found = findings(tls)
        assert by_message(found, NOT_ACCEPTED) == [], [f.message for f in found]
        assert by_message(found, NOT_ASSESSED) == []

    def test_fires_when_the_server_has_only_classical_groups(self, scanner, tmp_path):
        tls = scan(scanner, tmp_path, groups="X25519:secp256r1")
        assert tls["pq_hybrid"] is False, tls
        hits = by_message(findings(tls), NOT_ACCEPTED)
        assert len(hits) == 1
        assert hits[0].severity == "INFO"
        assert hits[0].cvss_base_score is None
        assert "RFC 10024" in hits[0].rationale
        # The group a default client got is reported, as OpenSSL names it.
        assert tls["group"] == "x25519"
        assert "negotiated x25519" in hits[0].technical_detail

    def test_fires_when_the_server_stops_at_tls_1_2(self, scanner, tmp_path):
        """RFC 10024 defines the group for TLS 1.3 only."""
        tls = scan(scanner, tmp_path, max_version=ssl.TLSVersion.TLSv1_2)
        assert tls["version"] == "TLSv1.2"
        assert tls["pq_hybrid"] is False, tls
        assert len(by_message(findings(tls), NOT_ACCEPTED)) == 1

    def test_the_reading_connection_reports_the_hybrid_group(self, scanner, tmp_path):
        """Measured: a default 3.15 client and a default server agree on it."""
        tls = scan(scanner, tmp_path)
        assert tls["group"] == PQ

    def test_a_closed_port_is_undetermined_not_refused(self, scanner):
        """A connection error is not the server declining the group."""
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        assert asyncio.run(scanner._probe_pq_hybrid("127.0.0.1", port, "localhost")) is None


def test_the_trixie_ci_job_cannot_skip_the_probe():
    """In the job that runs on the image's base, the probe must exist; without
    this, every test above could skip there and the job would still pass."""
    if os.environ.get("NIS2_REQUIRE_PQ_PROBE") != "1":
        pytest.skip("only enforced where NIS2_REQUIRE_PQ_PROBE=1")
    assert Scanner._pq_probe_available() is True


# ---------------------------------------------------------------------------
# Undetermined is reported, never read as clean
# ---------------------------------------------------------------------------


class TestUndetermined:
    def test_a_build_without_the_probe_says_so(self):
        found = findings({"handshake_ok": True, "version": "TLSv1.3", "group": None,
                          "pq_hybrid": None, "pq_probe_supported": False})
        hits = by_message(found, NOT_ASSESSED)
        assert [f.severity for f in hits] == ["INFO"]
        assert "Python 3.15" in hits[0].technical_detail
        assert by_message(found, NOT_ACCEPTED) == []

    def test_a_failed_probe_on_a_capable_build_says_so(self):
        found = findings({"handshake_ok": True, "version": "TLSv1.3", "group": "x25519",
                          "pq_hybrid": None, "pq_probe_supported": True})
        hits = by_message(found, NOT_ASSESSED)
        assert len(hits) == 1
        assert "other than a TLS refusal" in hits[0].technical_detail

    def test_no_handshake_no_finding(self):
        """The host told us nothing; other findings already cover that."""
        found = findings({"handshake_ok": False, "pq_hybrid": None, "pq_probe_supported": True})
        assert by_message(found, NOT_ASSESSED) == [] and by_message(found, NOT_ACCEPTED) == []

    def test_a_result_without_the_probe_fields_adds_nothing(self):
        """A tls_info produced before this check existed."""
        found = findings({"handshake_ok": True, "version": "TLSv1.3"})
        assert by_message(found, NOT_ASSESSED) == [] and by_message(found, NOT_ACCEPTED) == []

    def test_a_build_without_the_api_reports_the_probe_unavailable(self, monkeypatch):
        """Python before 3.15 has no SSLObject.group."""
        monkeypatch.delattr(ssl.SSLObject, "group", raising=False)
        assert Scanner._pq_probe_available() is False
