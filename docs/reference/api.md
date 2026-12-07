# API Reference

The NIS2 Platform exposes a REST API at `http://localhost:8000`. All routes are prefixed with `/api/v1/`. Interactive OpenAPI documentation is available at `/docs` (Swagger UI) and `/redoc` (ReDoc).

All endpoints return JSON. Two authentication paths are accepted on every protected route:

- **Cookie session (web)** — `access_token` httpOnly cookie set by `/auth/login` or `/auth/register`. State-changing requests must echo the `csrf_token` cookie back as the `X-CSRF-Token` header (double-submit pattern).
- **Bearer token (SDK / CLI)** — `Authorization: Bearer <jwt>` header. Mints from `/auth/login` are valid; the same access token from the cookie can be used here.

Read-only endpoints under **scans / findings / assets** additionally accept a long-lived **API key** as `Authorization: Bearer nis2_…` (no cookie required). Keys are minted via `POST /api/v1/api-keys` (admin only) and the raw value is shown exactly once. Mutation endpoints (POST / PATCH / DELETE) on those resources still require a session — the audit log + `created_by` columns want a user identity to attribute the change to.

## Authentication

| Method | Path | Description | Auth |
|---|---|---|---|
| POST | `/api/v1/auth/register` | Register a new user and create an organization. Returns access and refresh tokens (also set as httpOnly cookies for the web client) | No |
| POST | `/api/v1/auth/login` | Obtain access and refresh tokens | No |
| POST | `/api/v1/auth/refresh` | Rotate the access token using the refresh token cookie. Refresh tokens themselves are single-use (jti tracked in `revoked_tokens`); reusing one revokes the entire family | No |
| POST | `/api/v1/auth/logout` | Clear cookies and revoke the refresh token | Yes |
| GET | `/api/v1/auth/me` | Get current user profile | Yes |
| PATCH | `/api/v1/auth/me` | Update current user profile (name / locale / avatar). **Does not** accept `current_password` / `new_password` — see `/auth/change-password` | Yes |
| POST | `/api/v1/auth/change-password` | Rotate the user's password. Verifies `current_password`, hashes `new_password`, stamps `password_changed_at` so every other still-active session is invalidated on its next request, re-issues this session's cookies. `5/min/IP` rate-limited | Yes |
| POST | `/api/v1/auth/forgot-password` | Kick off the email-based reset flow. Always returns 204 regardless of whether the email exists, so the response can't be used to enumerate registered users. `5/min/IP` rate-limited | No |
| POST | `/api/v1/auth/reset-password` | Complete the reset flow with a single-use token (delivered out-of-band by email) and a new password. Tokens are sha256-hashed at rest, expire after `RESET_TOKEN_TTL_MINUTES` (default 30), and a single 400 covers `{unknown, expired, used}` — no oracle on which one applies. `10/min/IP` rate-limited | No |
| POST | `/api/v1/auth/accept-invite` | Activate an invited user's account by setting their password. The invite token is single-use | No |
| GET | `/api/v1/auth/me/export` | GDPR Art. 15 export: everything held about the calling user, as JSON | Yes |
| DELETE | `/api/v1/auth/me` | GDPR Art. 17 erasure of the calling user's account | Yes |
| POST | `/api/v1/auth/totp/setup` | Begin TOTP/MFA enrolment. Returns the provisioning URI; the seed is encrypted at rest with `DATA_ENCRYPTION_KEY` | Yes |
| POST | `/api/v1/auth/totp/verify` | Confirm enrolment (or a login challenge) with a 6-digit code | Yes |
| POST | `/api/v1/auth/totp/disable` | Disable TOTP/MFA for the calling user | Yes |
| POST | `/api/v1/auth/switch-org` | Switch the active organization for the current session. Body: `{"organization_id": "<uuid>"}`. Validates the caller has a membership for the target org (403 otherwise — the org may exist but the membership doesn't), then mints fresh access / refresh / csrf tokens with the new `org_id` claim and rotates the cookies. Returns `TokenResponse` (same shape as `/login`). Used by the web client's org-switcher dropdown; SDKs can call it the same way. `10/min/IP` rate-limited | Yes |

## Scans

`Auth` column legend: **Session** = cookie or `Bearer <jwt>`. **API key** = `Bearer nis2_…` also accepted (no cookie required).

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/scans` | List scans for current organization. Filterable by `status`. Paginated | Session or API key |
| POST | `/api/v1/scans` | Create and queue a new scan | Session |
| GET | `/api/v1/scans/{scan_id}` | Get scan details and status | Session or API key |
| DELETE | `/api/v1/scans/{scan_id}` | Delete a scan and its findings (admin only) | Session |
| GET | `/api/v1/scans/{scan_id}/results` | List raw scan results for a scan. Paginated | Session or API key |
| GET | `/api/v1/scans/{scan_id}/findings` | List findings for a scan. Paginated | Session or API key |
| POST | `/api/v1/scans/{scan_id}/cancel` | Cancel a pending or running scan | Session |
| GET | `/api/v1/scans/{scan_id}/compare/{other_id}` | Compare two scans: score delta, new/resolved/persistent findings | Session or API key |

## Findings

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/findings` | List all findings. Filterable by `severity`, `status`, `category`. Paginated | Session or API key |
| GET | `/api/v1/findings/stats` | Get finding counts grouped by severity and status | Session or API key |
| GET | `/api/v1/findings/{finding_id}` | Get finding details | Session or API key |
| PATCH | `/api/v1/findings/{finding_id}` | Update finding status or resolution note | Session |
| POST | `/api/v1/findings/bulk-update` | Bulk update status for multiple findings | Session |

## Assets

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/assets` | List assets for current organization. Paginated | Session or API key |
| POST | `/api/v1/assets` | Create a new asset | Session |
| GET | `/api/v1/assets/{asset_id}` | Get asset details | Session or API key |
| PATCH | `/api/v1/assets/{asset_id}` | Update an asset | Session |
| DELETE | `/api/v1/assets/{asset_id}` | Delete an asset | Session |
| POST | `/api/v1/assets/{asset_id}/verification/start` | Issue a DNS TXT challenge proving control of a domain. Returns the record name and value to publish | Admin/Auditor |
| POST | `/api/v1/assets/{asset_id}/verification/check` | Look for the challenge record and, if found, mark the asset `verified` | Admin/Auditor |
| POST | `/api/v1/assets/{asset_id}/attest` | For IP addresses and CIDR ranges, which have no DNS to prove anything with: a named, dated statement of authority, recorded in the audit log. Rejected for domains — those have evidence available | Admin |
| POST | `/api/v1/assets/import` | Import assets from a CSV file | Session |

## Schedules

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/schedules` | List scan schedules | Yes |
| POST | `/api/v1/schedules` | Create a scan schedule (cron expression). Admin or auditor only | Yes |
| PATCH | `/api/v1/schedules/{schedule_id}` | Update a schedule | Yes |
| DELETE | `/api/v1/schedules/{schedule_id}` | Delete a schedule | Yes |
| POST | `/api/v1/schedules/{schedule_id}/run` | Trigger an immediate run of a scheduled scan | Yes |

## Reports

| Method | Path | Description | Auth |
|---|---|---|---|
| POST | `/api/v1/reports/generate` | Queue report generation for a completed scan. Params: `scan_id`, `format` (pdf, html, markdown, json, csv, junit). Returns a `task_id`. **In-flight dedup**: a duplicate request for the same `(organization_id, scan_id, format)` triple within ~5 minutes returns the existing `task_id` with `deduplicated: true` instead of queuing a new task. The report is rendered in the calling user's locale (`user.locale`, e.g. `it` / `fr` / `de` / `es`) — document chrome (titles, table headers, footer) is translated; user-provided fields (scan name, finding messages) pass through unchanged. `5/min/IP` rate-limited. The HTML report carries the `lang` attribute matching the user's locale. | Yes |
| GET | `/api/v1/reports/status/{task_id}` | Check report generation status by Celery task ID | Yes |
| GET | `/api/v1/reports/download/{task_id}` | Download a generated report file by Celery task ID | Yes |

## Organizations

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/organizations` | List organizations the current user belongs to | Yes |
| POST | `/api/v1/organizations` | Create a new organization owned by the current user. Body: `{"name": "<string>"}` (1..256 chars). The slug is derived server-side from the name with a numeric suffix appended on collision. The caller is automatically added as an `accepted_at`-stamped admin member. `5/min/IP` rate-limited; audit-logged as `organization.created`. Returns the new `OrgResponse` with HTTP 201 | Yes |
| GET | `/api/v1/organizations/{org_id}` | Get organization details | Yes |
| PATCH | `/api/v1/organizations/{org_id}` | Update organization settings (admin only) | Yes |
| GET | `/api/v1/organizations/{org_id}/members` | List organization members | Yes |
| POST | `/api/v1/organizations/{org_id}/members` | Invite a member by email (admin only) | Yes |
| PATCH | `/api/v1/organizations/{org_id}/members/{member_id}` | Update a member's role (admin only). Body: `{"role": "admin" \| "auditor" \| "viewer"}`. Self-demotion and last-admin demotion are refused with 400 | Yes |
| DELETE | `/api/v1/organizations/{org_id}/members/{member_id}` | Remove a member (admin only). Cannot remove the last admin | Yes |

## Health

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/health` | Liveness check. Returns `{"status": "ok"}` | No |
| GET | `/api/v1/health/live` | Explicit liveness alias, for the k8s naming convention | No |
| GET | `/api/v1/health/ready` | Readiness check. Tests database and Redis connectivity | No |

## Certificates

| Method | Path | Description | Auth |
|---|---|---|---|
| POST | `/api/v1/certificates/check` | Deep certificate analysis for a single domain. Returns chain, OCSP, CT logs, key strength, 0-100 score | Yes |
| POST | `/api/v1/certificates/bulk-check` | Analyze up to 50 domains at once with summary statistics | Yes |
| GET | `/api/v1/certificates/ct-logs/{domain}` | Query Certificate Transparency logs via crt.sh | Yes |

## Remediation

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/remediation/playbooks` | List all available remediation playbooks | No |
| GET | `/api/v1/remediation/playbooks/{id}` | Get full playbook with steps, configs, and effort estimate | No |
| GET | `/api/v1/remediation/for-finding/{finding_id}` | Auto-match the best playbook for a specific finding | Yes |
| GET | `/api/v1/remediation/estimate/{scan_id}` | Calculate total remediation effort and cost for a scan | Yes |
| POST | `/api/v1/remediation/explain/{finding_id}` | AI-powered finding explanation with personalized remediation. Tries local LLM, then OpenAI, then playbook fallback | Yes |

## Incidents

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/incidents/taxonomy` | NIS2 incident taxonomy (types, severities, statuses) — the wire vocabulary the forms and the ACN export share | Yes |
| POST | `/api/v1/incidents` | Report an incident (CSIRT Art. 23 taxonomy) | Yes |
| GET | `/api/v1/incidents` | List incidents for the organization | Yes |
| GET | `/api/v1/incidents/{id}` | Get incident details | Yes |
| PATCH | `/api/v1/incidents/{id}` | Update incident status or details | Yes |
| DELETE | `/api/v1/incidents/{id}` | Delete an incident | Admin |
| POST | `/api/v1/incidents/{id}/export` | Render the incident as an ACN/CSIRT submission package | Admin/Auditor |
| GET | `/api/v1/incident-monitor` | Art. 23 deadline monitor — incidents with live 24h/72h/1-month countdowns (server-computed `seconds_remaining` / `breached`). Drives the Incidents dashboard page | Yes |
| GET | `/api/v1/incident-monitor/{id}` | Single incident with its computed Art. 23 deadline states | Yes |
| POST | `/api/v1/incident-monitor` | Open an Art. 23 clock for an incident: records the detection moment the 24h / 72h / 1-month deadlines run from | Yes |
| PATCH | `/api/v1/incident-monitor/{id}` | Update the tracked incident | Admin/Auditor |
| DELETE | `/api/v1/incident-monitor/{id}` | Stop tracking an incident | Admin |
| POST | `/api/v1/incident-monitor/{id}/submissions` | Record that a notification was actually sent. Art. 23(4)(d) anchors the final report on the notification, not on detection, so this is what makes the last deadline correct | Admin/Auditor |

## Governance

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/governance` | Get the 34-item NIS2 Art. 21 checklist with statuses + stats | Yes |
| PATCH | `/api/v1/governance/{item_id}` | Update a checklist item (status / assignee / evidence) | Yes |
| POST | `/api/v1/governance/seed` | Seed the checklist from the governance template | Yes |
| POST | `/api/v1/governance/sync-template` | Add the template items the organization lacks and refresh the template text of the others by item ID; status, owner and evidence are kept (admin) | Yes |
| GET | `/api/v1/governance/score` | Weighted compliance score (CRITICAL×3 / HIGH×2 / MEDIUM×1) | Yes |
| POST | `/api/v1/governance/sync-risk` | The scanner→compliance **bridge**: pulls open findings in as evidence and escalates the affected checklist items | Yes |
| POST | `/api/v1/governance/bulk-update` | Update several checklist items in one request | Yes |
| GET | `/api/v1/governance/subparagraphs` | Catalogue of the recognised Art. 21(2) sub-paragraphs | Yes |
| GET | `/api/v1/governance/by-subparagraph` | Checklist items grouped by Art. 21(2) sub-paragraph | Yes |
| GET | `/api/v1/governance/risk-summary` | Per-sub-paragraph risk signals derived from open findings | Yes |

## Board decisions

Decisions of the management bodies (D.Lgs 138/2024, art. 23; NIS2 Art. 20). The register is append-only: there is no PATCH and no DELETE, and the database role of the application has neither UPDATE nor DELETE on the table. A correction is a new decision whose `supersedes_id` names the one it replaces; both stay readable.

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/board-decisions` | The register, newest first, with `superseded_by` on each replaced decision. Filters: `governance_item` (e.g. `G-03`), `acn_measure` (e.g. `GV.PO-01`) | Yes |
| GET | `/api/v1/board-decisions/coverage` | For each of the eight ACN measures that require approval by the management bodies (Determinazione 379907/2025, annexes 1 and 2), the date of the latest decision in force | Yes |
| GET | `/api/v1/board-decisions/{id}` | One decision | Yes |
| POST | `/api/v1/board-decisions` | Record a decision: `decided_on` (not in the future), `body`, `kind`, `title`, `text`, optional `minutes_ref`, `governance_items`, `acn_measures`, `supersedes_id`. Superseding a decision that is already superseded returns 409 | Admin/Auditor |

## API Keys

API keys are long-lived `Bearer` tokens (`nis2_*` prefix) for CI/CD pipelines and SDK consumers. The raw value is shown **exactly once** in the create response — store it securely; only the prefix and sha256 hash are kept server-side. Keys honor `expires_at` (the route flips `is_active=False` on first expired use, so the list view stays consistent without a sweeper cron). Successful authentications stamp `last_used_at`.

Keys authenticate the **read endpoints** of scans / findings / assets (see those sections above). Mutation endpoints still require a session.

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/api-keys` | List API keys for the organization (admin or auditor) | Yes |
| POST | `/api/v1/api-keys` | Create a new API key (admin only). Response includes `raw_key` — shown once | Yes |
| DELETE | `/api/v1/api-keys/{key_id}` | Revoke an API key (admin only) | Yes |

## Notification Channels

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/notification-channels` | List the organization's channels. Credentials are never returned | Yes |
| POST | `/api/v1/notification-channels` | Create a channel (email / webhook / Slack). The credential is encrypted at rest with `DATA_ENCRYPTION_KEY` | Admin |
| PATCH | `/api/v1/notification-channels/{channel_id}` | Update a channel | Admin |
| DELETE | `/api/v1/notification-channels/{channel_id}` | Delete a channel | Admin |
| POST | `/api/v1/notification-channels/{channel_id}/test` | Send a test notification through the channel | Admin |

## Audit Log

Every state-changing action under organizations / api-keys / auth (and increasingly elsewhere) writes a row to the audit log. Reads are paginated and filterable; retention is 90 days.

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/audit-logs` | List audit entries for the organization (admin or auditor). Filterable by `action`, `resource_type`, `user_id`. Paginated. Hydrates actor (user) email + name in one batch query | Yes |

## Vendors (Art. 21(2)(d) Supply Chain)

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/vendors` | List vendors for the organization, ordered by criticality | Yes |
| POST | `/api/v1/vendors` | Register a new vendor/supplier | Yes |
| GET | `/api/v1/vendors/stats` | Supply chain risk overview: distribution by criticality, type, location | Yes |
| GET | `/api/v1/vendors/score-formula` | The vendor risk scoring formula this platform applies, published so a score can be checked by hand | Yes |
| GET | `/api/v1/vendors/{vendor_id}` | Get vendor details | Yes |
| GET | `/api/v1/vendors/{vendor_id}/score` | Computed supply-chain risk score for one vendor, with the contributing factors | Yes |
| POST | `/api/v1/vendors/{vendor_id}/score/apply` | Persist the computed score onto the vendor record | Admin/Auditor |
| PATCH | `/api/v1/vendors/{vendor_id}` | Update vendor details, status, or security assessment | Yes |
| DELETE | `/api/v1/vendors/{vendor_id}` | Remove a vendor | Yes |

Post-quantum fields, as governance item G-34 asks a supplier contract to state them: `pqc_roadmap_received_on` (date, not in the future; empty when no roadmap was received), `pqc_contract_clause` (boolean, default false), `pqc_migration_deadline` (the date the supplier committed to) and `pqc_cost_bearer` (`supplier`, `customer` or `shared`). They do not enter the vendor risk score.

`contract_expiry`, `last_audit_date` and `next_audit_date` are timestamps. A value sent without a time zone, such as the plain day `2027-01-31` the web form sends, is read as UTC midnight.

## Business Impact Analysis (BIA)

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/bia` | List business processes for the organization | Yes |
| POST | `/api/v1/bia` | Register a business process for BIA | Yes |
| GET | `/api/v1/bia/matrix` | BIA impact matrix with automatic gap detection | Yes |
| GET | `/api/v1/bia/{process_id}` | Get business process details | Yes |
| PATCH | `/api/v1/bia/{process_id}` | Update a business process (RTO / RPO / criticality / dependencies) | Yes |
| DELETE | `/api/v1/bia/{process_id}` | Remove a business process | Yes |

`confidentiality_years` (0 to 100, optional) records how long the data of a process must stay confidential. The matrix marks each process with `high_quantum_risk` at 10 years or more, as the EU PQC Coordinated Implementation Roadmap v1.1 (2025) counts it (sec. 4.2 and 5), and its stats count `high_quantum_risk` and `confidentiality_not_assessed` apart.

`dependent_asset_ids` lists the assets a process depends on. Each must be an asset of the organization, or the request is refused with 422 naming the ones that are not; duplicates are dropped and an empty list clears the field. When a scan is created, manually or by a schedule, the assets of a process with 10 or more years of confidentiality are written into its `config_snapshot` as `pq_high_risk_targets` (target and years), and the scanner reports a refused hybrid post-quantum key exchange on them as MEDIUM instead of INFO.

## ACN Export (Italy)

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/acn-export/art18` | Export the relevant NIS suppliers (ACN Determinazione 314287/2026, art. 18) as JSON with the five fields of its comma 1 | Yes |
| GET | `/api/v1/acn-export/bia` | Export BIA data in ACN-compatible JSON | Yes |

## Compliance Deadlines

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/deadlines` | NIS2 compliance timeline with countdown, urgency classification, and days remaining | No |

## CSIRT Emergency (Art. 23)

| Method | Path | Description | Auth |
|---|---|---|---|
| POST | `/api/v1/csirt/emergency` | Generate Art. 23 Early Warning payload from minimal input (3 fields). Uses latest asset inventory | Yes |

## MCP (Model Context Protocol)

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/v1/mcp/tools` | List available MCP tools | No |
| POST | `/api/v1/mcp/call` | Execute an MCP tool call via HTTP | No |

## Pagination

List endpoints accept `skip` (offset) and `limit` (page size) query parameters:

```
GET /api/v1/findings?skip=0&limit=50&severity=high
```

Responses include a `total` field for the unfiltered count.

---

## Error Responses

All errors follow a consistent format:

```json
{
  "detail": "Description of the error"
}
```

Common HTTP status codes:

| Code | Meaning |
|---|---|
| 400 | Bad request (validation error) |
| 401 | Unauthorized (missing or invalid token) |
| 403 | Forbidden (insufficient role permissions) |
| 404 | Resource not found |
| 409 | Conflict (duplicate resource) |
| 422 | Unprocessable entity (invalid request body) |
| 429 | Too many requests (rate limited) |
| 500 | Internal server error |

## SDK Examples

### Python (httpx)

```python
import httpx

BASE = "https://nis2.example.com/api/v1"

# Login and get tokens
resp = httpx.post(f"{BASE}/auth/login", json={
    "email": "user@example.com",
    "password": "StrongPassword1!"
})
token = resp.json()["access_token"]
headers = {"Authorization": f"Bearer {token}"}

# List high-severity findings
findings = httpx.get(f"{BASE}/findings", params={"severity": "high"}, headers=headers)
print(findings.json())
```

### Using an API key

```bash
curl -s \
  -H "Authorization: Bearer nis2_<key>" \
  https://nis2.example.com/api/v1/findings?severity=critical | jq .
```
