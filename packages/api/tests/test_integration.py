# Copyright (c) 2026 Fabrizio Salmi <fabrizio.salmi@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-only
# NIS2 Compliance Platform — https://github.com/fabriziosalmi/nis2-public
"""
Integration tests against a real Postgres instance.

These tests close the "honest limits" we noted in the v2.4 release:

  * RLS-enforced cross-tenant isolation (a forgotten WHERE clause must
    still return zero rows from the database).
  * Refresh-token rotation and revocation (replay of a consumed refresh
    token must fail; /logout must invalidate the current session).
  * Audit-log auto-application (every successful state-changing request
    must produce an audit_logs row, without per-route boilerplate).
  * CSRF enforcement on cookie-authenticated state changes.

Run locally:

    docker compose -f infra/docker/docker-compose.dev.yml up -d postgres

    INTEGRATION_DB=1 \\
    ENVIRONMENT=production \\
    DATABASE_URL=postgresql+asyncpg://nis2:nis2secret@localhost:5433/nis2_test \\
    DATABASE_URL_SYNC=postgresql://nis2:nis2secret@localhost:5433/nis2_test \\
    JWT_SECRET="$(openssl rand -base64 32)" \\
    CORS_ORIGINS=http://localhost:3000 \\
    pytest tests/test_integration.py -v

CI runs the same flow via the integration-tests job in .github/workflows/ci.yml.
"""
from __future__ import annotations

import asyncio
import os
import secrets
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.database import (
    Base,
    IS_POSTGRES,
    async_session_factory,
    privileged_engine_scope,
    setup_row_level_security,
)
from app.main import create_app
from app.models.audit_log import AuditLog
from app.models.revoked_token import RevokedToken


pytestmark = pytest.mark.skipif(
    not os.environ.get("INTEGRATION_DB"),
    reason="Set INTEGRATION_DB=1 (with DATABASE_URL pointing to Postgres) to run.",
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

async def _bootstrap_async() -> None:
    """Drop and recreate the schema, then apply RLS policies.

    DDL runs as the privileged identity when MIGRATION_DATABASE_URL is set, as
    at production boot: the migration role owns the schema and nis2_app keeps
    DML only. Without it, this falls back to the runtime engine.
    """
    async with privileged_engine_scope() as ddl_engine, ddl_engine.begin() as conn:
        await conn.execute(text("""
            DO $$
            DECLARE
                pol record;
            BEGIN
                FOR pol IN SELECT policyname, tablename FROM pg_policies WHERE schemaname = 'public' LOOP
                    EXECUTE 'DROP POLICY IF EXISTS ' || quote_ident(pol.policyname) || ' ON ' || quote_ident(pol.tablename);
                END LOOP;
            END $$;
        """))
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    await setup_row_level_security()


@pytest.fixture(scope="session", autouse=True)
def bootstrap_schema():
    """Bring the test database to a known clean state once per session."""
    if not IS_POSTGRES:
        pytest.skip("integration suite requires Postgres")
    asyncio.run(_bootstrap_async())
    yield


# In production the auth cookies are set with Secure=True. httpx (under
# TestClient) honours that and refuses to send Secure cookies over plain
# http://testserver, which makes every state-changing request fail auth.
# Pinning base_url to https://testserver keeps the cookie path identical
# to a real deployment behind Caddy.
TEST_BASE_URL = "https://testserver"


def _new_client() -> TestClient:
    return TestClient(
        create_app(),
        raise_server_exceptions=False,
        base_url=TEST_BASE_URL,
    )


@pytest.fixture
def fresh_client() -> TestClient:
    """A TestClient with no preset cookies — useful for replay tests."""
    return _new_client()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _register_org(client: TestClient, slug: str) -> dict[str, Any]:
    """Register a brand-new (user, organization) pair and return the body."""
    suffix = secrets.token_hex(4)
    payload = {
        "email": f"{slug}-{suffix}@test.example.com",
        "password": "Pa$$w0rd-test-12345",
        "full_name": f"User {slug}",
        "org_name": f"Org-{slug}-{suffix}",
    }
    r = client.post("/api/v1/auth/register", json=payload)
    assert r.status_code == 201, r.text
    return r.json()


def _csrf_headers(client: TestClient) -> dict[str, str]:
    csrf = client.cookies.get("csrf_token")
    assert csrf, "csrf_token cookie missing — did /register set it?"
    return {"X-CSRF-Token": csrf}


def _async_run(coro):
    """Run a coroutine inside a sync test, fresh event loop each time."""
    return asyncio.run(coro)


async def _select_audit_rows(org_id: uuid.UUID) -> list[AuditLog]:
    async with async_session_factory() as session:
        await session.execute(
            text("SELECT set_config('app.current_org_id', :v, true)"),
            {"v": str(org_id)},
        )
        result = await session.execute(
            select(AuditLog).where(AuditLog.organization_id == org_id)
        )
        return list(result.scalars().all())


async def _count_revoked_tokens() -> int:
    async with async_session_factory() as session:
        result = await session.execute(select(RevokedToken))
        return len(list(result.scalars().all()))


# ---------------------------------------------------------------------------
# RLS — tenant isolation enforced at the database layer
# ---------------------------------------------------------------------------

class TestRowLevelSecurity:
    def test_two_orgs_cannot_see_each_others_assets(self, fresh_client):
        client_a = fresh_client
        client_b = _new_client()

        _register_org(client_a, "alpha")
        _register_org(client_b, "beta")

        # A creates an asset
        r = client_a.post(
            "/api/v1/assets",
            json={
                "name": "alpha-www",
                "target_type": "domain",
                "target_value": "example.com",
            },
            headers=_csrf_headers(client_a),
        )
        assert r.status_code == 201, r.text
        asset_id = r.json()["id"]

        # A sees its own asset
        r = client_a.get("/api/v1/assets")
        assert r.status_code == 200
        a_items = r.json()["items"]
        assert len(a_items) == 1
        assert a_items[0]["id"] == asset_id

        # B sees zero assets — RLS enforced even at the SQL layer
        r = client_b.get("/api/v1/assets")
        assert r.status_code == 200
        assert r.json()["total"] == 0

        # B cannot read A's asset by direct id either
        r = client_b.get(f"/api/v1/assets/{asset_id}")
        assert r.status_code == 404

    def test_force_rls_unset_org_returns_zero(self, fresh_client):
        """A raw query in a session that did NOT set app.current_org_id
        must return zero rows from any tenant table — that is the
        actual failsafe behaviour we want."""
        _register_org(fresh_client, "force-rls")
        r = fresh_client.post(
            "/api/v1/assets",
            json={"name": "x", "target_type": "domain", "target_value": "example.org"},
            headers=_csrf_headers(fresh_client),
        )
        assert r.status_code == 201

        async def _query():
            async with async_session_factory() as session:
                # Deliberately do NOT call SET LOCAL app.current_org_id.
                # FORCE RLS + the tenant policy should yield zero rows.
                result = await session.execute(text("SELECT COUNT(*) FROM assets"))
                return result.scalar()

        count = _async_run(_query())
        assert count == 0, (
            "RLS failsafe broken: a session without app.current_org_id saw "
            f"{count} rows. Either the policy is missing or FORCE RLS is "
            "disabled."
        )

    def test_user_id_alone_does_not_grant_data_access(self, fresh_client):
        """L1: data tables are scoped to the ACTIVE org (app.current_org_id) only.

        Setting just app.current_user_id (no org context) must NOT expose data
        rows — the old "any org the user is a member of" OR was removed from the
        data-table predicate. That user_id access path now lives ONLY on the
        `memberships` table, so the user can still read their own memberships to
        enumerate / switch orgs."""
        from app.models.user import User
        _register_org(fresh_client, "user-access")
        fresh_client.post(
            "/api/v1/assets",
            json={
                "name": "x",
                "target_type": "domain",
                "target_value": "user-access-example.com",
            },
            headers=_csrf_headers(fresh_client),
        )

        async def _query():
            async with async_session_factory() as session:
                user_res = await session.execute(select(User).limit(1))
                user = user_res.scalar_one()
                # Set ONLY the user id — no app.current_org_id.
                await session.execute(
                    text("SELECT set_config('app.current_user_id', :v, true)"),
                    {"v": str(user.id)},
                )
                assets = (
                    await session.execute(text("SELECT COUNT(*) FROM assets"))
                ).scalar()
                memberships = (
                    await session.execute(text("SELECT COUNT(*) FROM memberships"))
                ).scalar()
                return assets, memberships

        assets, memberships = _async_run(_query())
        # L1: data tables are invisible without an active-org context.
        assert assets == 0, (
            "L1 regression: a data table was visible via app.current_user_id "
            "alone — the active-org-only predicate is not in effect"
        )
        # The memberships table keeps the user_id access path.
        assert memberships >= 1, (
            "memberships must stay visible via the user_id clause so a user can "
            "enumerate their orgs"
        )


# ---------------------------------------------------------------------------
# Refresh-token rotation + revocation
# ---------------------------------------------------------------------------

class TestRefreshTokenRotation:
    def test_consumed_refresh_token_is_revoked(self, fresh_client):
        _register_org(fresh_client, "rotate")
        original_refresh = fresh_client.cookies.get("refresh_token")
        assert original_refresh

        # First /refresh — succeeds and rotates.
        r1 = fresh_client.post("/api/v1/auth/refresh")
        assert r1.status_code == 200, r1.text
        new_refresh = fresh_client.cookies.get("refresh_token")
        assert new_refresh != original_refresh, "refresh did not rotate the cookie"

        # Replay the original refresh token in a fresh client — must fail.
        replay = _new_client()
        replay.cookies.set("refresh_token", original_refresh)
        r2 = replay.post("/api/v1/auth/refresh")
        assert r2.status_code == 401, r2.text
        detail = (r2.json().get("detail") or "").lower()
        assert "revoke" in detail or "invalid" in detail or "expired" in detail

    def test_logout_revokes_current_refresh_token(self, fresh_client):
        _register_org(fresh_client, "logout-revoke")
        original_refresh = fresh_client.cookies.get("refresh_token")
        assert original_refresh

        before = _async_run(_count_revoked_tokens())

        r = fresh_client.post("/api/v1/auth/logout")
        assert r.status_code == 204

        after = _async_run(_count_revoked_tokens())
        assert after == before + 1, (
            f"/logout did not write a row to revoked_tokens "
            f"(before={before}, after={after})"
        )

        # The original refresh token cannot be reused.
        replay = _new_client()
        replay.cookies.set("refresh_token", original_refresh)
        r = replay.post("/api/v1/auth/refresh")
        assert r.status_code == 401


# ---------------------------------------------------------------------------
# Audit-log auto-application
# ---------------------------------------------------------------------------

class TestAuditMiddleware:
    def test_state_changing_request_writes_audit_row(self, fresh_client):
        body = _register_org(fresh_client, "audit")
        org_id = uuid.UUID(body["org_id"])

        r = fresh_client.post(
            "/api/v1/assets",
            json={
                "name": "audited-asset",
                "target_type": "domain",
                "target_value": "example.com",
            },
            headers=_csrf_headers(fresh_client),
        )
        assert r.status_code == 201

        rows = _async_run(_select_audit_rows(org_id))
        # /register and /login are exempt from audit logging by design.
        # The asset POST must produce exactly one row.
        asset_rows = [
            row for row in rows
            if row.details and row.details.get("path") == "/api/v1/assets"
        ]
        assert len(asset_rows) >= 1, f"no audit row for asset POST; rows={rows}"
        row = asset_rows[0]
        assert row.action == "post"
        assert row.resource_type == "assets"
        assert row.details["status"] == 201

    def test_safe_methods_are_not_audited(self, fresh_client):
        body = _register_org(fresh_client, "audit-safe")
        org_id = uuid.UUID(body["org_id"])

        # Hit a few GETs.
        fresh_client.get("/api/v1/assets")
        fresh_client.get("/api/v1/findings")
        fresh_client.get("/api/v1/auth/me")

        rows = _async_run(_select_audit_rows(org_id))
        # No GET should appear.
        for row in rows:
            method = (row.details or {}).get("method", "")
            assert method != "GET", f"GET should not be audited, got: {row.details}"


# ---------------------------------------------------------------------------
# CSRF enforcement on cookie-authenticated state changes
# ---------------------------------------------------------------------------

class TestCSRF:
    def test_state_change_without_csrf_header_returns_403(self, fresh_client):
        _register_org(fresh_client, "csrf-block")

        # Missing X-CSRF-Token header even though session cookie is set.
        r = fresh_client.post(
            "/api/v1/assets",
            json={
                "name": "csrf-block",
                "target_type": "domain",
                "target_value": "csrf-block-example.com",
            },
        )
        assert r.status_code == 403
        detail = r.json().get("detail", "")
        assert "CSRF" in detail

    def test_mismatched_csrf_header_returns_403(self, fresh_client):
        _register_org(fresh_client, "csrf-mismatch")

        r = fresh_client.post(
            "/api/v1/assets",
            json={
                "name": "csrf-mismatch",
                "target_type": "domain",
                "target_value": "csrf-mismatch-example.com",
            },
            headers={"X-CSRF-Token": "wrong-value"},
        )
        assert r.status_code == 403

    def test_csrf_token_rotates_on_refresh(self, fresh_client):
        """v2.5.4 (Tier 2-A): the double-submit CSRF cookie is rotated
        on every /auth/refresh, alongside the access + refresh tokens.

        Why this is a regression-grade invariant: if rotation breaks,
        a CSRF token captured once (e.g. from a same-site sub-resource
        leak) keeps working for the entire refresh-token lifetime —
        days, not minutes. The token is JS-readable by design (the SPA
        echoes it back as `X-CSRF-Token`), so a brief leak window must
        not become a long-lived foothold.
        """
        _register_org(fresh_client, "csrf-rotate")
        csrf_before = fresh_client.cookies.get("csrf_token")
        assert csrf_before, "csrf_token cookie not set after /register"

        r = fresh_client.post("/api/v1/auth/refresh")
        assert r.status_code == 200, r.text

        csrf_after = fresh_client.cookies.get("csrf_token")
        assert csrf_after, "csrf_token cookie missing after /refresh"
        assert csrf_after != csrf_before, (
            "CSRF token did not rotate on /refresh — "
            "_build_token_response must mint a fresh secrets.token_urlsafe(32)"
        )
        # And the response body advertises the same value as the cookie,
        # so SDK clients (which can't read cookies) get it too.
        body = r.json()
        assert body.get("csrf_token") == csrf_after


class TestDataSubjectRights:
    """GDPR art. 20 export and art. 17 erasure, as the restricted runtime role.

    Erasure pseudonymises the user's audit rows through a SECURITY DEFINER
    function, so it only works when the function's owner keeps UPDATE on
    audit_logs: the production layout, where the migration identity owns the
    schema and nis2_app has DML only. CI runs that layout.
    """

    def test_export_returns_the_users_own_api_keys(self, fresh_client):
        client = fresh_client
        _register_org(client, "gdpr-export")
        r = client.post(
            "/api/v1/api-keys", json={"name": "ci-pipeline"}, headers=_csrf_headers(client)
        )
        assert r.status_code == 201, r.text
        r = client.get("/api/v1/auth/me/export")
        assert r.status_code == 200, r.text
        body = r.json()
        assert [k["name"] for k in body["api_keys"]] == ["ci-pipeline"]
        assert all("key_hash" not in k and "raw_key" not in k for k in body["api_keys"])

    def test_erasure_removes_the_account_and_pseudonymises_its_audit_rows(self, fresh_client):
        client = fresh_client
        password = "Pa$$w0rd-test-12345"
        _register_org(client, "gdpr-erase")
        # One audited write, so the pseudonymisation step has a row to scrub.
        r = client.post(
            "/api/v1/api-keys", json={"name": "to-be-erased"}, headers=_csrf_headers(client)
        )
        assert r.status_code == 201, r.text

        # The 204 is the proof: pseudonymize_user_audit_logs() runs before the
        # deletes, and a permission error there turns the whole call into a 500.
        r = client.request(
            "DELETE",
            "/api/v1/auth/me",
            json={"current_password": password, "new_password": password},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 204, r.text
        assert client.get("/api/v1/auth/me").status_code == 401


class TestVendorArt18Fields:
    """Art. 18, c. 1 of Determinazione ACN 314287/2026 through the real stack:
    the four supplier fields are stored, returned, validated on update and
    exported, with what each supplier still lacks."""

    def test_round_trip_and_export(self, fresh_client):
        client = fresh_client
        _register_org(client, "art18")
        r = client.post(
            "/api/v1/vendors",
            json={
                "name": "Fornitore Cloud",
                "acn_rilevanza_art18": True,
                "acn_codice_fiscale": "ab 123 cd",
                "acn_paese_sede_legale": "it",
                "acn_codici_cpv": "72000000-5, 48000000-8",
                "acn_criteri_rilevanza": ["fornitura_ict"],
            },
            headers=_csrf_headers(client),
        )
        assert r.status_code == 201, r.text
        vendor_id = r.json()["id"]

        r = client.post(
            "/api/v1/vendors",
            json={"name": "Solo Nome", "acn_rilevanza_art18": True},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 201, r.text

        items = {v["name"]: v for v in client.get("/api/v1/vendors").json()["items"]}
        stored = items["Fornitore Cloud"]
        assert stored["acn_codice_fiscale"] == "AB123CD"
        assert stored["acn_paese_sede_legale"] == "IT"
        assert stored["acn_codici_cpv"] == ["72000000-5", "48000000-8"]
        assert stored["acn_criteri_rilevanza"] == ["fornitura_ict"]

        r = client.patch(
            f"/api/v1/vendors/{vendor_id}",
            json={"acn_codici_cpv": ["72000000"]},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 422, r.text

        r = client.patch(
            f"/api/v1/vendors/{vendor_id}",
            json={"acn_criteri_rilevanza": ["fornitura_ict", "fornitura_non_fungibile"]},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 200, r.text

        body = client.get("/api/v1/acn-export/art18").json()
        rows = {row["nome_fornitore"]: row for row in body["vendor_inventory"]}
        full = rows["Fornitore Cloud"]
        assert full["codice_fiscale"] == "AB123CD"
        assert full["paese_sede_legale"] == "IT"
        assert full["codici_cpv"] == ["72000000-5", "48000000-8"]
        assert full["criterio_rilevanza"] == ["fornitura_ict", "fornitura_non_fungibile"]
        assert full["campi_art18_mancanti"] == []
        assert rows["Solo Nome"]["campi_art18_mancanti"] == [
            "codice_fiscale", "paese_sede_legale", "codici_cpv", "criterio_rilevanza",
        ]
        assert body["summary"]["incomplete_for_art18"] == 1


class TestVendorContractAndAuditFields:
    """The contract reference, contract expiry, audit dates and risk notes are
    returned by the API after create and update, so the edit form opens them
    with what was saved."""

    def test_round_trip(self, fresh_client):
        client = fresh_client
        _register_org(client, "vendor-contract")
        r = client.post(
            "/api/v1/vendors",
            json={
                "name": "Fornitore Contratto",
                "contract_ref": "CTR-2026-07",
                "contract_expiry": "2027-01-31",
                "last_audit_date": "2026-06-01",
                "risk_notes": "Reviewed",
            },
            headers=_csrf_headers(client),
        )
        assert r.status_code == 201, r.text
        created = r.json()
        assert created["contract_ref"] == "CTR-2026-07"
        assert created["contract_expiry"].startswith("2027-01-31")
        assert created["last_audit_date"].startswith("2026-06-01")
        assert created["next_audit_date"] is None

        r = client.patch(
            f"/api/v1/vendors/{created['id']}",
            json={"next_audit_date": "2027-06-01", "contract_ref": "CTR-2027-01"},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 200, r.text

        items = {v["name"]: v for v in client.get("/api/v1/vendors").json()["items"]}
        stored = items["Fornitore Contratto"]
        assert stored["contract_ref"] == "CTR-2027-01"
        assert stored["contract_expiry"].startswith("2027-01-31")
        assert stored["last_audit_date"].startswith("2026-06-01")
        assert stored["next_audit_date"].startswith("2027-06-01")
        # The server prepends its own audit lines (the score computed at creation).
        assert stored["risk_notes"].endswith("Reviewed")


class TestGovernanceTemplateSync:
    """An organization seeded before G-31 to G-34 existed receives them from
    /governance/sync-template, keeps its own status, owner and evidence, and a
    second sync changes nothing."""

    def test_old_checklist_is_brought_up_to_the_template(self, fresh_client):
        client = fresh_client
        _register_org(client, "govsync")
        r = client.post("/api/v1/governance/seed", headers=_csrf_headers(client))
        assert r.status_code == 200, r.text
        items = {i["item_id"]: i for i in client.get("/api/v1/governance").json()["items"]}
        assert len(items) == 34

        # Turn this into a checklist seeded from the old 30-item template:
        # drop the four new items and put back the old G-24 text.
        async def _age():
            from app.routers.governance import GovernanceItem
            async with async_session_factory() as session:
                await session.execute(text("SELECT set_config('app.current_org_id', :o, false)"), {"o": items["G-01"]["organization_id"]})
                for gid in ("G-31", "G-32", "G-33", "G-34"):
                    await session.execute(
                        text("DELETE FROM governance_items WHERE id = :i"), {"i": items[gid]["id"]}
                    )
                g24 = await session.get(GovernanceItem, uuid.UUID(items["G-24"]["id"]))
                g24.description = "Keys managed securely and separated from data."
                await session.commit()
        _async_run(_age())

        r = client.patch(
            f"/api/v1/governance/{items['G-24']['id']}",
            json={"status": "done", "assigned_to_name": "CISO", "evidence_notes": "Policy v3"},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 200, r.text

        listed = client.get("/api/v1/governance").json()
        assert listed["total"] == 30
        assert listed["stats"]["template_new"] == 4
        assert listed["stats"]["template_changed"] >= 1

        r = client.post("/api/v1/governance/sync-template", headers=_csrf_headers(client))
        assert r.status_code == 200, r.text
        body = r.json()
        assert sorted(body["created"]) == ["G-31", "G-32", "G-33", "G-34"]
        assert "G-24" in body["updated"]

        after = {i["item_id"]: i for i in client.get("/api/v1/governance").json()["items"]}
        assert len(after) == 34
        g24 = after["G-24"]
        assert "cryptography policy (G-33)" in g24["description"]
        assert (g24["status"], g24["assigned_to_name"], g24["evidence_notes"]) == ("done", "CISO", "Policy v3")
        assert after["G-31"]["status"] == "not_started"

        r = client.post("/api/v1/governance/sync-template", headers=_csrf_headers(client))
        assert r.json() == {"created": [], "updated": []}
        stats = client.get("/api/v1/governance").json()["stats"]
        assert (stats["template_new"], stats["template_changed"]) == (0, 0)


class TestBoardDecisionRegister:
    """The register of management-body decisions through the real stack: record,
    correct by superseding, coverage of the ACN approval measures, audit trail,
    tenant isolation, and no UPDATE or DELETE for the application role."""

    def test_record_supersede_and_coverage(self, fresh_client):
        client = fresh_client
        _register_org(client, "board")
        client.post("/api/v1/governance/seed", headers=_csrf_headers(client))
        org_id = client.get("/api/v1/governance").json()["items"][0]["organization_id"]
        body = {
            "decided_on": "2026-11-20",
            "body": "Consiglio di amministrazione",
            "kind": "measures_approval",
            "title": "Approvazione delle politiche",
            "text": "Approvate le politiche di sicurezza, versione 3.",
            "minutes_ref": "Verbale 12/2026",
            "governance_items": ["G-03"],
            "acn_measures": ["GV.PO-01"],
        }
        r = client.post("/api/v1/board-decisions", json=body, headers=_csrf_headers(client))
        assert r.status_code == 201, r.text
        first = r.json()

        r = client.post(
            "/api/v1/board-decisions",
            json={**body, "acn_measures": ["GV.PO-01", "ID.RA-05"], "supersedes_id": first["id"]},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 201, r.text
        second = r.json()

        r = client.post(
            "/api/v1/board-decisions",
            json={**body, "supersedes_id": first["id"]},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 409, r.text

        listed = client.get("/api/v1/board-decisions").json()
        assert listed["total"] == 2
        by_id = {d["id"]: d for d in listed["items"]}
        assert by_id[first["id"]]["superseded_by"] == second["id"]
        assert by_id[second["id"]]["superseded_by"] is None
        assert client.get("/api/v1/board-decisions?governance_item=G-03").json()["total"] == 2

        cov = client.get("/api/v1/board-decisions/coverage").json()
        by_measure = {m["measure"]: m for m in cov["measures"]}
        assert by_measure["GV.PO-01"]["decision_id"] == second["id"]
        assert by_measure["ID.RA-05"]["last_approved_on"] == "2026-11-20"
        assert cov["approved"] == 2 and cov["total"] == 8

        r = client.patch(f"/api/v1/board-decisions/{first['id']}", json={"title": "x"}, headers=_csrf_headers(client))
        assert r.status_code == 405
        r = client.delete(f"/api/v1/board-decisions/{first['id']}", headers=_csrf_headers(client))
        assert r.status_code == 405

        rows = _async_run(_select_audit_rows(uuid.UUID(org_id)))
        assert sum(1 for a in rows if a.resource_type == "board-decisions") == 2

        other = _new_client()
        _register_org(other, "board-other")
        assert other.get("/api/v1/board-decisions").json()["total"] == 0
        assert other.get(f"/api/v1/board-decisions/{first['id']}").status_code == 404

    def test_the_application_role_cannot_update_or_delete_rows(self, fresh_client):
        client = fresh_client
        _register_org(client, "board-ro")
        r = client.post(
            "/api/v1/board-decisions",
            json={
                "decided_on": "2026-11-20",
                "body": "CdA",
                "kind": "training",
                "title": "Piano di formazione",
                "text": "Approvato il piano di formazione 2027.",
                "acn_measures": ["PR.AT-01"],
            },
            headers=_csrf_headers(client),
        )
        assert r.status_code == 201, r.text
        decision_id = r.json()["id"]

        async def _try(sql: str) -> str:
            async with async_session_factory() as session:
                try:
                    await session.execute(text(sql), {"i": decision_id})
                    await session.commit()
                    return "allowed"
                except Exception as exc:  # permission denied
                    await session.rollback()
                    return type(exc.__cause__ or exc).__name__ + ": " + str(exc).splitlines()[0]

        update = _async_run(_try("UPDATE board_decisions SET title = 'edited' WHERE id = :i"))
        delete = _async_run(_try("DELETE FROM board_decisions WHERE id = :i"))
        assert "permission denied" in update.lower(), update
        assert "permission denied" in delete.lower(), delete


class TestCryptoFields:
    """Post-quantum supplier fields and BIA confidentiality years through the
    real stack: stored, returned, validated, and counted by the BIA matrix."""

    def test_supplier_and_process_round_trip(self, fresh_client):
        client = fresh_client
        _register_org(client, "pqc")
        r = client.post(
            "/api/v1/vendors",
            json={"name": "Fornitore PQC", "pqc_roadmap_received_on": "2026-11-30",
                  "pqc_contract_clause": True, "pqc_migration_deadline": "2030-12-31",
                  "pqc_cost_bearer": "shared"},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 201, r.text
        vendor = r.json()
        assert (vendor["pqc_roadmap_received_on"], vendor["pqc_contract_clause"],
                vendor["pqc_migration_deadline"], vendor["pqc_cost_bearer"]) == (
            "2026-11-30", True, "2030-12-31", "shared")

        r = client.post("/api/v1/vendors", json={"name": "Senza Roadmap"},
                        headers=_csrf_headers(client))
        assert r.status_code == 201, r.text
        assert r.json()["pqc_contract_clause"] is False

        r = client.patch(f"/api/v1/vendors/{vendor['id']}", json={"pqc_cost_bearer": "nobody"},
                         headers=_csrf_headers(client))
        assert r.status_code == 422, r.text
        r = client.patch(f"/api/v1/vendors/{vendor['id']}", json={"name": "Rinominato"},
                         headers=_csrf_headers(client))
        assert r.status_code == 200, r.text
        assert r.json()["pqc_contract_clause"] is True  # untouched by a partial update

        for name, years in (("Archivio clinico", 30), ("Sito vetrina", 1), ("Da valutare", None)):
            payload = {"name": name}
            if years is not None:
                payload["confidentiality_years"] = years
            r = client.post("/api/v1/bia", json=payload, headers=_csrf_headers(client))
            assert r.status_code == 201, r.text
        r = client.post("/api/v1/bia", json={"name": "Errore", "confidentiality_years": 2035},
                        headers=_csrf_headers(client))
        assert r.status_code == 422, r.text

        stats = client.get("/api/v1/bia/matrix").json()["stats"]
        assert stats["high_quantum_risk"] == 1
        assert stats["confidentiality_not_assessed"] == 1


class TestCryptoReadinessDossier:
    """The HTML dossier built by the report worker from the real database:
    governance titles in the report language and the cryptographic readiness
    section, read through the application role under RLS."""

    def test_the_dossier_reads_the_section_from_the_database(self, fresh_client, tmp_path, monkeypatch):
        from datetime import datetime, timezone

        from app.models.scan import Scan
        from app.models.scan_result import ScanResult
        from app.tasks import report_tasks

        client = fresh_client
        _register_org(client, "dossier")
        client.post("/api/v1/governance/seed", headers=_csrf_headers(client))
        org_id = client.get("/api/v1/governance").json()["items"][0]["organization_id"]
        r = client.post("/api/v1/vendors", json={"name": "Senza Roadmap"}, headers=_csrf_headers(client))
        assert r.status_code == 201, r.text
        r = client.post("/api/v1/bia", json={"name": "Archivio clinico", "confidentiality_years": 30},
                        headers=_csrf_headers(client))
        assert r.status_code == 201, r.text

        async def _scan() -> str:
            async with async_session_factory() as session:
                await session.execute(text("SELECT set_config('app.current_org_id', :v, true)"),
                                      {"v": org_id})
                scan = Scan(organization_id=uuid.UUID(org_id), name="pqc", status="completed",
                            total_score=80, completed_at=datetime.now(timezone.utc))
                session.add(scan)
                await session.flush()
                session.add(ScanResult(
                    scan_id=scan.id, target="www.example.it", ip="192.0.2.1", is_alive=True,
                    open_ports=[443],
                    tls_info={"443": {"handshake_ok": True, "version": "TLSv1.3", "group": "x25519",
                                      "pq_hybrid": False}},
                ))
                await session.commit()
                return str(scan.id)

        scan_id = _async_run(_scan())
        monkeypatch.setattr(report_tasks, "REPORTS_DIR", str(tmp_path))
        out = _async_run(report_tasks._generate_report(scan_id, org_id, "html", "it"))
        page = open(out["file_path"], encoding="utf-8").read()
        assert "Prontezza crittografica" in page
        assert "Clausole post-quantum con i fornitori" in page      # G-34, translated
        assert "Fornitori senza una roadmap di migrazione post-quantum: 1 su 1." in page
        assert "Archivio clinico" in page
        assert "www.example.it:443" in page


class TestBoardDecisionsDossier:
    """The register of decisions of the management bodies in the HTML dossier,
    read by the report worker through the application role under RLS."""

    def test_the_dossier_lists_the_register_and_its_coverage(self, fresh_client, tmp_path, monkeypatch):
        from datetime import datetime, timezone

        from app.models.scan import Scan
        from app.tasks import report_tasks

        client = fresh_client
        _register_org(client, "dossier-board")
        client.post("/api/v1/governance/seed", headers=_csrf_headers(client))
        org_id = client.get("/api/v1/governance").json()["items"][0]["organization_id"]
        body = {
            "decided_on": "2026-03-10",
            "body": "Consiglio di amministrazione",
            "kind": "measures_approval",
            "title": "Politiche e ruoli",
            "text": "Approvate le politiche e i ruoli di sicurezza.",
            "minutes_ref": "Verbale 4/2026",
            "acn_measures": ["GV.PO-01", "GV.RR-02"],
        }
        r = client.post("/api/v1/board-decisions", json=body, headers=_csrf_headers(client))
        assert r.status_code == 201, r.text
        first = r.json()
        r = client.post(
            "/api/v1/board-decisions",
            json={**body, "decided_on": "2026-09-15", "title": "Politiche (rettifica)",
                  "minutes_ref": "Verbale 9/2026", "acn_measures": ["GV.PO-01"], "supersedes_id": first["id"]},
            headers=_csrf_headers(client),
        )
        assert r.status_code == 201, r.text

        async def _scan() -> str:
            async with async_session_factory() as session:
                await session.execute(text("SELECT set_config('app.current_org_id', :v, true)"),
                                      {"v": org_id})
                scan = Scan(organization_id=uuid.UUID(org_id), name="board", status="completed",
                            total_score=80, completed_at=datetime.now(timezone.utc))
                session.add(scan)
                await session.commit()
                return str(scan.id)

        scan_id = _async_run(_scan())
        monkeypatch.setattr(report_tasks, "REPORTS_DIR", str(tmp_path))
        out = _async_run(report_tasks._generate_report(scan_id, org_id, "html", "it"))
        page = open(out["file_path"], encoding="utf-8").read()
        assert "Registro delle delibere" in page
        assert "Misure ACN approvate: 1 su 8" in page
        policies = page.split("<code>GV.PO-01</code>")[1].split("</tr>")[0]
        assert "2026-09-15" in policies
        roles = page.split("<code>GV.RR-02</code>")[1].split("</tr>")[0]
        assert "Non registrata" in roles  # only the superseded decision approved it
        assert "Verbale 4/2026" in page and "Verbale 9/2026" in page
        assert "Sostituita" in page and "Correzione" in page


class TestPqHighRiskTargets:
    """The BIA decides which scan targets are at high quantum risk: the scan
    configuration, manual and scheduled, carries the assets a process with 10
    or more years of confidentiality depends on."""

    STATEMENT = "Integration test attesting authority over this address."

    def _asset(self, client, ip: str) -> str:
        r = client.post("/api/v1/assets", json={"name": ip, "target_type": "ip", "target_value": ip},
                        headers=_csrf_headers(client))
        assert r.status_code == 201, r.text
        asset_id = r.json()["id"]
        r = client.post(f"/api/v1/assets/{asset_id}/attest", json={"statement": self.STATEMENT},
                        headers=_csrf_headers(client))
        assert r.status_code == 200, r.text
        return asset_id

    def _process(self, client, name: str, years: int, assets: list[str]):
        r = client.post("/api/v1/bia", json={"name": name, "confidentiality_years": years,
                                             "dependent_asset_ids": assets},
                        headers=_csrf_headers(client))
        assert r.status_code == 201, r.text
        return r.json()

    def test_manual_and_scheduled_scans_carry_the_high_risk_targets(self, fresh_client, monkeypatch):
        from types import SimpleNamespace

        from app.tasks import scan_tasks

        client = fresh_client
        _register_org(client, "pq-targets")
        archive, site = self._asset(client, "93.184.216.34"), self._asset(client, "93.184.216.35")
        self._process(client, "Archivio clinico", 30, [archive])
        self._process(client, "Contabilita", 10, [archive, site])  # exactly the threshold
        self._process(client, "Sito", 9, [site])  # below the threshold: no effect

        monkeypatch.setattr(scan_tasks.run_scan_task, "delay", lambda *a, **k: SimpleNamespace(id="t"))
        r = client.post("/api/v1/scans", json={"name": "pq", "asset_ids": [archive, site]},
                        headers=_csrf_headers(client))
        assert r.status_code == 201, r.text
        assert r.json()["config_snapshot"]["pq_high_risk_targets"] == [
            {"target": "93.184.216.34", "years": 30},
            {"target": "93.184.216.35", "years": 10},
        ]
        org_id = r.json()["organization_id"]

        r = client.post("/api/v1/schedules", json={"name": "weekly-pq", "cron_expression": "0 9 * * 1",
                                                   "asset_ids": [site]},
                        headers=_csrf_headers(client))
        assert r.status_code == 201, r.text
        schedule_id = r.json()["id"]

        async def _no_run(*_a, **_k):
            return None

        monkeypatch.setattr(scan_tasks, "_run_scan", _no_run)
        _async_run(scan_tasks._run_scheduled_scan(schedule_id, org_id))
        scans = client.get("/api/v1/scans").json()["items"]
        [scheduled] = [s for s in scans if s["name"].startswith("weekly-pq")]
        detail = client.get(f"/api/v1/scans/{scheduled['id']}").json()
        assert detail["config_snapshot"]["pq_high_risk_targets"] == [{"target": "93.184.216.35", "years": 10}]

    def test_a_process_can_depend_only_on_the_organizations_own_assets(self, fresh_client):
        other = _new_client()
        _register_org(other, "pq-other")
        foreign = self._asset(other, "93.184.216.36")

        client = fresh_client
        _register_org(client, "pq-own")
        own = self._asset(client, "93.184.216.34")
        r = client.post("/api/v1/bia", json={"name": "p", "dependent_asset_ids": [own, foreign]},
                        headers=_csrf_headers(client))
        assert r.status_code == 422, r.text
        assert foreign in r.text and own not in r.json()["detail"]

        created = self._process(client, "p", 30, [own, own])
        assert created["dependent_asset_ids"] == [own]  # duplicates collapse
        r = client.patch(f"/api/v1/bia/{created['id']}", json={"dependent_asset_ids": []},
                         headers=_csrf_headers(client))
        assert r.status_code == 200, r.text
        assert r.json()["dependent_asset_ids"] == []
