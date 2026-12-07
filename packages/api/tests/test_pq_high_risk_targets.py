# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""From the BIA to the scanner, and from the scanner to the dossier.

* The scan configuration carries the assets the BIA puts at high quantum risk
  (`pq_high_risk_targets`); the scanner raises the refused hybrid post-quantum
  key exchange from INFO to MEDIUM on them.
* The contract between the scanner and the dossier: the scanner's real TLS
  check, run against a local server, writes every `tls_info` key the dossier's
  cryptographic readiness section reads.
"""
from __future__ import annotations

import asyncio
import socket
import ssl
import subprocess
import threading
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.routers import bia
from app.schemas.scan import ScanConfigSnapshot
from app.services import scan_service
from app.tasks import report_crypto

BASE = {"name": "s", "domains": ["www.example.it"]}


# ---------------------------------------------------------------------------
# The snapshot
# ---------------------------------------------------------------------------


def test_a_snapshot_written_before_the_field_has_no_high_risk_target():
    assert ScanConfigSnapshot.model_validate(BASE).pq_high_risk_targets == []


def test_the_snapshot_keeps_the_targets():
    cfg = ScanConfigSnapshot.model_validate({**BASE, "pq_high_risk_targets": [{"target": "www.example.it", "years": 30}]})
    assert [e.model_dump() for e in cfg.pq_high_risk_targets] == [{"target": "www.example.it", "years": 30}]


@pytest.mark.parametrize("entry", [{"target": "", "years": 30}, {"target": "a", "years": 101}, {"target": "a"}])
def test_a_malformed_target_is_refused(entry):
    with pytest.raises(ValidationError):
        ScanConfigSnapshot.model_validate({**BASE, "pq_high_risk_targets": [entry]})


def test_the_scan_service_hands_the_targets_to_the_scanner(monkeypatch):
    seen = {}

    class FakeScanner:
        def __init__(self, config):
            seen["config"] = config

        async def run(self):
            return []

    class FakeEngine:
        def __init__(self, config):
            pass

        def evaluate(self, results, scan_id=None):
            return SimpleNamespace(total_score=None, findings=[])

    monkeypatch.setattr(scan_service, "Scanner", FakeScanner)
    monkeypatch.setattr(scan_service, "ComplianceEngine", FakeEngine)
    snapshot = {**BASE, "pq_high_risk_targets": [{"target": "www.example.it", "years": 30}]}
    asyncio.run(scan_service.ScanService.execute_scan(scan_id="s", config_snapshot=snapshot, org_id="o"))
    assert seen["config"].pq_high_risk_targets == [{"target": "www.example.it", "years": 30}]


# ---------------------------------------------------------------------------
# From the BIA rows to the targets
# ---------------------------------------------------------------------------


class _Rows:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return self._rows


class _Db:
    """Returns the rows the query would select: processes at or above the
    threshold (the threshold itself is exercised against Postgres in
    tests/test_integration.py)."""

    def __init__(self, rows):
        self.rows = rows

    async def execute(self, _query):
        return _Rows(self.rows)


ARCHIVE, SITE, MAIL = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
ASSETS = [SimpleNamespace(id=SITE, target_value="www.example.it"),
          SimpleNamespace(id=ARCHIVE, target_value="192.0.2.10"),
          SimpleNamespace(id=MAIL, target_value="mail.example.it")]


def test_each_asset_takes_the_longest_confidentiality_and_only_scanned_assets_count():
    other = uuid.uuid4()  # depended on, but not in this scan
    rows = [([str(ARCHIVE)], 30), ([str(ARCHIVE), str(SITE)], 12), ([str(other)], 50)]
    got = asyncio.run(bia.pq_high_risk_targets(_Db(rows), uuid.uuid4(), ASSETS))
    assert got == [{"target": "192.0.2.10", "years": 30}, {"target": "www.example.it", "years": 12}]


def test_stored_junk_in_the_dependencies_is_skipped():
    rows = [(["not-a-uuid", None, str(SITE)], 20), (None, 40)]
    got = asyncio.run(bia.pq_high_risk_targets(_Db(rows), uuid.uuid4(), ASSETS))
    assert got == [{"target": "www.example.it", "years": 20}]


def test_dependent_assets_must_be_uuids():
    with pytest.raises(ValidationError):
        bia.ProcessCreate(name="p", dependent_asset_ids=["not-a-uuid"])
    assert bia.ProcessCreate(name="p", dependent_asset_ids=[str(SITE)]).dependent_asset_ids == [SITE]


# ---------------------------------------------------------------------------
# Contract: what the scanner writes is what the dossier reads
# ---------------------------------------------------------------------------


def _self_signed(tmp: Path) -> tuple[str, str]:
    key, crt = tmp / "k.pem", tmp / "c.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(crt), "-days", "1", "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )
    return str(crt), str(key)


class _TlsServer:
    def __init__(self, cert: str, key: str):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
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
            conn.close()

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


def test_the_dossier_reads_every_tls_key_the_scanner_writes(tmp_path, monkeypatch):
    from nis2scan.config import Config, Targets
    from nis2scan.scanner import Scanner

    scanner = Scanner(Config(targets=Targets(ip_ranges=["127.0.0.1"]), features={}))
    monkeypatch.setattr(Scanner, "TLS_PORTS", tuple(range(1024, 65536)), raising=True)
    cert, key = _self_signed(tmp_path)
    with _TlsServer(cert, key) as srv:
        info = asyncio.run(scanner.check_tls("127.0.0.1", srv.port, "localhost"))

    # The keys the section reads, all written by the scanner.
    assert {"handshake_ok", "version", "group", "pq_hybrid", "chain_keys"} <= set(info)
    assert info["handshake_ok"] is True

    [row] = report_crypto.tls_endpoints([SimpleNamespace(target="localhost", ip="127.0.0.1",
                                                         tls_info={str(srv.port): info})])
    assert row["version"] == info["version"] and row["version"].startswith("TLSv1.")
    assert row["group"] == info["group"]
    if hasattr(ssl.SSLObject, "group"):  # Python 3.15: the negotiated group is known
        assert row["group"]
    assert row["pq_hybrid"] is info["pq_hybrid"]
    # The chain entries carry the fields the dossier formats.
    assert row["chain"] == "leaf RSA 2048"
