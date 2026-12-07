# Changelog

## [Unreleased]

### Changed

- **Scan severities follow their CVSS vectors**: a scan finding that publishes a CVSS v3.1 vector is now labelled with that vector's band (Table 14 of the specification), and a test fails when a label and its vector disagree. Six findings change, and host scores change with them (CRITICAL -50, HIGH -20, MEDIUM -10, LOW -5):
  - Weak TLS versions supported: HIGH to MEDIUM (5.9).
  - DNS zone transfer (AXFR) allowed: CRITICAL to HIGH (8.6).
  - DNSSEC not enabled: MEDIUM to LOW (3.7).
  - Leaked secret detected: CRITICAL to HIGH (7.5).
  - Sensitive file exposed: CRITICAL to HIGH (7.5).
  - Domain expiring soon: stays HIGH and no longer publishes a CVSS vector or score, because an expiry date has no attack vector.

  A host whose worst finding was one of these is no longer counted as a critical-risk host. Scans completed before the change keep their stored severities and scores.
- **Certificate verification failures have one severity**: an untrusted chain and a certificate that does not cover the hostname are HIGH, from one CVSS vector (7.4), in the scan and on the certificates page, which reported CRITICAL.
- **An expired certificate has one severity**: the certificate analysis labelled an expired certificate CRITICAL, the scan HIGH from a vector that computes 8.2. Both now take HIGH from that vector, and the analysis's warning for a certificate that expires within 7 days goes from CRITICAL to HIGH, so a certificate that still works does not rank above an expired one. The analysis score of an expired certificate rises by 20 points (60 to 80 in the measured case).

### Fixed

- **The certificate analysis reads the certificates it reports**: it connected with `CERT_OPTIONAL`, which in client mode means `CERT_REQUIRED`, so an expired, self-signed or untrusted certificate aborted the handshake and the analysis returned a score of 0, "TLS handshake failed" and no finding. It now reads the certificate without verifying it and judges trust on a separate connection. A fault with its own finding (an expired or self-signed leaf) is no longer reported a second time as a chain that does not validate.
- **The scan reports an expired certificate as expired**: the "SSL Certificate Expired" finding read a value nothing wrote, so an expired certificate appeared only as a chain that does not validate. The scan now reads the expiry from the certificate, and reports the expiry instead of the chain when the expiry is what stopped verification.

## [2.6.23] - 2026-09-29

### Added

- **Interactive Art. 21 Governance measure editing**: Integrated editing modal (`EntityFormDialog`) directly into the governance dashboard (`/dashboard/governance`), allowing compliance officers to update implementation status, assigned owner, and audit evidence notes in real-time (`PATCH /api/v1/governance/{id}`) with visual assignee indicators.
- **Scan asset verification badging & validation**: Added ownership verification status badges (`ShieldCheck` / `ShieldAlert`) and an advisory warning in `/dashboard/scans/new`, with pre-submission validation preventing 403 Forbidden errors when launching scans on unverified domains.
- **Full NIS2 domain live E2E test coverage**: Expanded the integration and live E2E test suite to 67 comprehensive test cases covering:
  - Art. 21 asset verification gates (enforcement of scan restrictions on unverified assets).
  - Art. 21.2 governance compliance scoring across all 10 sub-paragraphs (a–j).
  - Art. 23 regulatory incident notification deadlines (24h early warning, 72h incident notification, 1-month final report) and state transition integrity.
  - Italian ACN/CSIRT regulatory export schema and endpoint validation.
  - Business Impact Analysis (BIA) 5-tier critical function scoring matrix.
  - Multi-tier supply chain vendor risk 5-factor scoring model.
  - Security notification channels (Email, Webhook, Slack) with payload verification.
  - Incident remediation playbooks and CVE tracking.

### Fixed

- **WCAG accessibility & contrast compliance**: Remedied contrast ratio violations on `Badge` components (fixed failing `1.62:1` ratio on `medium` yellow and `high` amber variants to achieve WCAG AAA compliance).
- **Theme-adaptive dashboard visualizations**: Dynamic theme token integration for Recharts Bar and Line charts and Tooltip popovers, ensuring sharp readability in dark and light modes without hardcoded color clashes.
- **Table accessibility and dark mode consistency**: Added proper `aria-label` attributes to asset table selection controls and ensured consistent dark mode background tokens for target type badges.

### Changed

- **Documentation & tech stack alignment**: Updated Next.js references to Next.js 16 across landing page highlights and documentation tables.

## [2.6.22] - 2026-09-29

### Security

- **Vulnerability remediation in `packages/web`**: Upgraded `sharp` to 0.35.4 to resolve [GHSA-rgj7-g3m4-5g8c](https://github.com/advisories/GHSA-rgj7-g3m4-5g8c) (#260).

### Fixed

- **Scanner certificate revocation validation**: In `nis2scan`, certificate revocation status (CRL and OCSP) is strictly validated or reported as unknown, eliminating false assumptions of certificate validity (#270).
- **E2E live test stability and rate limiting**: Resolved test flakiness under high login concurrency by introducing a rate limit reset endpoint in dev/test environments (`ENABLE_DEV_EMAIL_DEBUG=true`) and restoring initial test user credentials/MFA state prior to E2E runs.
- **Database seed script idempotency**: Guarded `scripts/seed.py` against unique constraint crashes when `admin@nis2.local` already exists, allowing safe container restarts and re-seeding.
- **Documentation and wiki alignment**: Executed `make wiki-sync` to ensure GitHub wiki pages accurately match the 25 source guides in `docs/`.

### Changed

- **Runtime & toolchain modernization**:
  - Upgraded `packages/web/Dockerfile` to `node:22-alpine` pinned to immutable digest, resolving Vite 7 `EBADENGINE` warnings.
  - Upgraded `packages/api/Dockerfile` base image digest to Python 3.14.6 bookworm update (#242).
  - Modernized dependencies: `vitest` 5.0.2, `next` 16.3.4, `cryptography` >= 50.0.1, `aiodns` >= 4.0.4, `sonner` 2.0.8, and `setuptools` >= 84.0.0.
  - Configured Dependabot auto-merge workflows with semantic version guards for non-breaking minor and patch bumps.

## [2.6.21] - 2026-09-17

### Fixed

- **Full 20-category code-metrics audit remediation**:
  - **State, persistence, and disaster recovery**: Added first-class `make db-backup` and `make db-restore` targets with verified rollback procedures documented in `UPGRADING.md` and asserted in the test suite (`test_compose_env_wiring.py`).
  - **Architecture decoupling**: Decoupled FastMCP server (`mcp_server.py`) from direct engine instantiation, directing calls cleanly through `ScanService`.
  - **Domain model boundaries**: Clarified separation between Art. 23 internal incident progression countdowns and formal CSIRT regulatory filings in `incident_monitor.py`; established Alembic revisions as the sole canonical schema authority in migration docstrings.
  - **Scanner concurrency control**: Replaced unbounded `asyncio.as_completed` in `scan_targets` with a bounded worker pool over `asyncio.Queue` to strictly respect user-configured concurrency and eliminate memory and socket spikes.
  - **Code complexity reduction**: Decomposed monolithic `ComplianceEngine.evaluate` (CCN 101) into modular, testable evaluators per check domain (`_evaluate_ports`, `_evaluate_http`, `_evaluate_tls`, `_evaluate_dns`, `_evaluate_secrets`, `_evaluate_whois_waf_legal`, `_evaluate_host_findings`).
  - **Runtime & Makefile portability**: Pinned `PYTHON` in the root `Makefile` to use `$(CURDIR)/venv/bin/python` for clean subdirectory target execution, and excluded `node_modules` from policy grep checks.

### Changed

- Re-certified all 20 code quality, security, and operational categories under `code-metrics`, scoring **89.9/100 (Strong)** with zero admitted findings across all dimensions.

## [2.6.20] - 2026-09-08

### Fixed

- **The API reported success before the write was visible.** The request's
  session is committed in the teardown of a FastAPI dependency with `yield`,
  which runs *after* the response has been sent. A client that acts on the
  response immediately — which is what a client does — could beat that commit
  and observe the state from before it. The E2E server log, captured for the
  first time in 2.6.19, showed two shapes of it: registering and then creating
  an organisation with the token just issued returned `401 "User not found"`,
  and following a reset link straight after asking for one returned "invalid or
  expired" for a token that had just been minted. Same cause as the single-use
  race fixed in 2.6.19, which was the third shape: that fix made the token
  consumption atomic, this one makes the response honest. `register`,
  `forgot-password` (before the mail leaves, since from that moment someone may
  hold a working link) and `reset-password` now commit before returning.

  The pattern exists on every write handler. Closing it in general means moving
  the session's lifecycle inside the request, which is deliberately left as a
  separate change.

### Documentation

- **The Italian REST reference had been stale since 2026-05-05**, missing 37
  endpoints — the whole notification-channels router, TOTP enrolment, the GDPR
  export and erasure, the asset ownership-verification flow and the Art. 23
  submission-recording endpoint — and documenting two governance paths the API
  has never served. The path checker added in 2.6.19 read only the English file
  and reported the surface as documented throughout. It now checks every
  reference, in both directions (served but undescribed, described but not
  served), and no longer skips `mcp_server.py`.
- **The documented first run could not work.** Both the guides and the wiki told
  a new user to add an asset and then scan it; a new asset is `unverified` and
  `POST /scans` refuses it with a 403. Usage went further and claimed an asset
  "is immediately available for scanning". Both now cover proving authority over
  a target, and why that gate exists.
- The wiki's own errors were corrected rather than carried over: it had the
  compliance engine deducting 40 for a critical finding (the code deducts 50)
  and averaging per article (it averages per host), and gave the same definition
  for new and resolved findings in a scan comparison.

### Changed

- **The GitHub wiki is rendered from `docs/`, not maintained by hand.**
  `scripts/sync_wiki.py` generates all 24 pages plus Home, rewrites in-docs
  links to wiki pages and stamps each page with its source. `make wiki-sync`
  republishes; `make wiki-check` and a push-only CI step fail when the published
  wiki no longer matches. Push-only because a contributor cannot publish the
  wiki, and failing their PR for it would blame them for something they cannot
  fix.
- Nothing was dropped in the collapse: where the wiki was the richer writing,
  its content moved into `docs/` — the Art. 23 deadline-alert flow, how RLS
  actually binds, the authentication model and security-control summary, RS256
  key generation and rotation, `ENVIRONMENT`, troubleshooting, database
  operations, per-check NIS2 mappings, request-body examples, pagination and SDK
  examples. The compliance matrix, which existed only in the wiki, is now
  `docs/reference/compliance-matrix.md` in both languages and on the docs site.
- A test pins the Art. 21 statuses in the README against both compliance
  matrices, so those three copies of the same claim cannot drift apart.

## [2.6.19] - 2026-09-08

Documentation corrections, plus one security fix the CI flake they were chasing
turned out to be hiding.

### Security

- **A password-reset token could be spent twice.** Verifying that the token was
  unused and marking it used were two statements with an await between them,
  and the session commits in the dependency's teardown — which FastAPI runs
  after the response has already been sent. Two requests carrying the same
  reset link therefore both saw an unused token and both reset the password,
  the later one deciding what it became. Fired concurrently against a real
  server this succeeded on every attempt; sequential replay, which is what the
  suite tested, was rejected correctly throughout. It is the shape by which a
  leaked or forwarded reset link takes over an account whose owner believes
  they have just used it. The token is now consumed by a conditional `UPDATE
  ... WHERE used_at IS NULL` executed before the password is touched: the
  second request blocks on the row lock, re-checks once the first commits,
  matches nothing, and is rejected with the same generic 400 as unknown and
  expired. Covered by an E2E test that fires both requests at once and was
  confirmed to fail against the unfixed server.
- The E2E job discarded the API server log, so a server-side misbehaviour had
  to be re-derived from the client side alone. It is now captured and dumped on
  failure.

### Fixed

- **Secrets guidance contradicted itself, in both languages.** The guides said
  `NEXTAUTH_SECRET` was removed in 2.6.x and then, further down the same file,
  told the operator to set it and rotate it every 90 days. `SECURITY.md` listed
  it among the secrets to rotate while omitting `DATA_ENCRYPTION_KEY`, whose
  loss makes every encrypted column unreadable with no restore path, and
  `getting-started` sent a new user to generate a value nothing reads. The
  rotation checklists now carry the item that matters: keep a copy of the
  encryption key somewhere the database backup is not.
- **The REST reference omitted 29 endpoints** — the whole notification-channels
  router, TOTP enrolment, GDPR Art. 15 export and Art. 17 erasure, the asset
  ownership-verification flow (the authorization control for scanning anything
  at all), and the Art. 23 submission-recording endpoint the final-report
  deadline is anchored on.
- **The published wiki gave instructions that produce an unstartable stack.**
  Its deployment pages handed the operator `DATABASE_URL` on the bootstrap
  superuser role; since 2.6.x the API asserts its runtime role is neither
  SUPERUSER nor BYPASSRLS and refuses to serve, because every RLS policy would
  otherwise be decorative. Its API pages documented six schedule endpoints
  under `/api/v1/scan-schedules`, a prefix the API has never served, one of
  which does not exist at all. Both wiki languages corrected.
- `.env.example`, described by the deployment guide as the authoritative
  reference, was missing `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`,
  `DATA_ENCRYPTION_KEY_PREVIOUS` and `LOG_LEVEL`.
- README no longer marks the Red Button, the ACN export, the deadline countdown
  and certificate analysis as having no UI: all four shipped one in 2.6.14. The
  AI remediation copilot is now the only genuine "no UI" entry.

### Changed

- `scripts/api_surface.py` checks **paths**, not just per-router counts. Counts
  cannot notice that a documented path is wrong or absent, which is how all of
  the above stayed green. It also no longer skips routers that declare no
  `prefix=`, which had made it blind to `acn.py`, `jwks.py` and `metrics.py` —
  six endpoints, the entire ACN export surface among them. Both regression
  shapes were verified to fail the check before being fixed. Already gated in
  CI as `python -m scripts.api_surface --check`.

## [2.6.18] - 2026-09-08

Tier C of the repository audit — the remaining findings, closed in four batches.

### 📈 The monitoring stack has something to monitor

The production compose has shipped a Prometheus container since 2.4.x, scraping
three jobs of which **two pointed at `/metrics` endpoints that did not exist**.
So a deployment came up two-thirds red: no application telemetry at all, and a
monitoring system whose targets are permanently red teaches whoever looks at it
to stop looking.

`/metrics` now answers, with deliberately few series: request rate, errors and
latency by method, route **template** and status — the template, so an id in a URL
cannot explode cardinality — plus database pool utilisation, the leading
indicator of the failure this deployment is closest to. The web scrape job is
removed rather than left failing; Next.js in standalone mode exposes nothing, and
a job that can only ever fail is worse than no job.

### 🔍 One operation can be followed end to end

There was no correlation identifier. Four gunicorn workers write to one stream
and a Celery worker writes asynchronously to another, so relating the records of
a single operation was possible only by timestamp and guesswork — while the
machinery to fix it was already present, carrying identity into the audit table.

A request id is generated at the boundary, or taken from the caller and bounded
and stripped so it cannot inject into a log line or a header; injected into every
log record; and returned in `X-Request-Id` so a user reporting a problem can
quote something an operator can grep for.

### 📄 Three documentation claims that were false

- `CONTRIBUTING.md` told contributors to run `ruff check .`, which uses ruff's
  default rule set and returns over a thousand findings here — none of them what
  the gate enforces. It says `make lint` now, and `make lint` was widened to
  exactly what CI runs, so the three cannot disagree again.
- The README's API-surface table **understated the surface by fourteen
  endpoints**, including the asset ownership-verification flow and the Art. 23
  submission-recording endpoint. Corrected, and `scripts/api_surface.py --check`
  fails the build on drift.
- The deployment guide told the operator to point `DATABASE_URL` at the bootstrap
  superuser — which the API now refuses to start with — and to set
  `NEXTAUTH_SECRET`/`NEXTAUTH_URL`, which nothing reads. Rewritten around the
  two-identity model.

`UPGRADING.md` gained a rollback procedure where there had been one sentence
saying the dump was your rollback: application-only, application plus schema
downgrade, and restore-from-dump.

### 🏗️ Build and traceability

- **apt versions pinned.** The rendering stack for the PDF/A dossier — Pango,
  Cairo, HarfBuzz, DejaVu — floated, so two builds of the same commit a month
  apart contained different renderers and a rendering regression could not be
  reproduced. The trade-off is written in the Dockerfile: when Debian publishes a
  security update the build fails, and that is the intended signal.
- **Images carry their commit.** Neither image identified the source it was built
  from, so an artefact could be attributed to a release but not to a commit — a
  licence-obligation problem for AGPL software distributed as images, as well as
  an engineering one. OCI labels plus `GET /api/v1/health`, which now reports
  version and commit for an operator holding only an HTTP endpoint.

### 🔒 Only one password-reset token is outstanding at a time

Requesting a reset minted a new token and left the previous ones valid, so a user
could hold several live reset links at once and consuming one did not consume the
others. Ask five times and five links work, each for the full TTL — so a link
that leaks (a shared mailbox, a forwarded message, a browser history) still
worked *after* the user had completed a reset with a different one, which is
precisely the moment they would believe the matter closed.

This is also the cause of the intermittent end-to-end failure on the single-use
assertion that had been recurring since 2.6.15: an earlier test in the same file
mints a token and never uses it, and a race on the dev outbox could hand that
stale-but-still-valid token to the test that follows. Reproduced locally — the
suite failed on every run before the fix and passed eight consecutive runs after.

### 🧹 Structure and correctness

- **The rate limiter left `auth.py`.** Eight modules, including the composition
  root, imported a 1608-line transport to obtain cross-cutting infrastructure.
- **The certificate operation has one call site.** Three transports each
  reimplemented it, which is how one came to drop the pinned IP. `ScanService`
  owns validation and pinning now; no transport imports the analyzer.
- **The deadline monitor no longer re-queries per incident.** Recipients are a
  property of the organisation and were fetched once per incident, every fifteen
  minutes — about 110 queries per tick where 20 would do, growing with exactly
  the quantity a consultancy accumulates.
- **The scanner's YAML is validated.** Unknown keys were ignored, so
  `concurrancy: 200` ran at the default 20 with no error — and those values
  govern how hard this platform touches third-party infrastructure. Unknown keys
  and out-of-range values are now errors, with the same bounds the API enforces.
- `packages/scanner/requirements.txt` deleted: no build installed it, but
  scanners read it and reported advisories against versions nobody ships.

## [2.6.17] - 2026-09-08

Tier B of the repository audit: five findings of the same family as the ones
already closed — a value or a capability believed to exist and not existing, or
existing and not constrained.

### 🐛 The Art. 23 lifecycle vocabulary is constrained

`incident_type`, `severity` and `status` were unconstrained strings while six
other enumerations in this codebase carried a regex pattern. That is the ground
the `eradicated` divergence grew on, and it left a sharper hole: because
`is_open` is membership in a set, any value outside it made an incident
**permanently open** — deadlines reported as breached for ever and unclearable
through the API. A single typo, `"Closed"` with a capital C, was enough.

The vocabulary now lives next to the model with `CLOSED_STATUSES`, and an
assertion holds the invariant that every status which stops the clock is a status
the API will accept. `eradicated` is offered by the UI form for the first time,
in all five locales. The Red Button wrote `incident_type="unknown"`, which the
vocabulary does not contain — it writes `"other"` now, so the incident it creates
can afterwards be edited.

### 🐛 Certificate chain validity is tri-state

`chain_valid` was a bool defaulting to False, and the verification block ended in
a bare `except: pass`. A timeout, a reset connection or an unexpected parse error
was therefore published as `valid: false` — the report asserted a defect in the
customer's certificate chain that the scanner had never established. Now `None`
means undetermined, the incomplete check is recorded in `errors`, and the score
bonus tests `is True` so an undetermined chain earns neither bonus nor penalty.
The same treatment `ct_logged` received, pinned together by a test so the next
check follows the convention.

### 🔧 The worker recognises itself

NullPool — which is what makes `asyncio.run` per Celery task safe — was selected
by `CELERY_WORKER=1`, set by the two bundled compose files and by nothing else. A
worker started any other way (systemd, Kubernetes, a plain `celery ... worker` on
a VM) silently got the pooled engine and reproduced a documented failure: the
first task succeeded, the second raised `Event loop is closed`, and every
subsequent one failed while the worker retried on a 30-second cycle.

The mode is now derived from how the process was started; the environment
variable remains as an explicit override. Verified by running a worker with the
variable unset and watching it choose NullPool on its own. The choice is also
logged at startup, because getting it wrong does not fail loudly — it fails on
the *second* task, a long way from the decision that caused it.

### 📋 The role model is three tiers, and says so

The README advertised `owner/admin/auditor/viewer`. Nothing has ever assigned
`owner`: registration creates an `admin` membership and both the invite and
role-change schemas constrain the value to admin, auditor or viewer. The one
place that referenced it — the deadline-alert recipient filter — carried a clause
that could never match.

The phantom role is gone from the code and the README, and the real model is
documented where the check lives, in `app/dependencies.py`. The split runs along
one axis: admin may destroy and reconfigure, auditor creates and edits the
compliance record, viewer reads. **`auditor` is a compliance operator, not a
reviewer** — the name oversells the restriction, and an organisation wanting a
genuinely read-only reviewer should use `viewer`. Narrowing what auditor may do
would break every deployment where a consultant works from that seat, so the
model is documented rather than quietly changed.

**One behaviour change**: `POST /incident-monitor/{id}/submissions` is now
admin-only, following the precedent already set by `assets.attest_authority`
("asserting authority over an address range is not an auditor action").
Recording that an Art. 23 notification was filed with CSIRT Italia on a given
date is an attestation about a legal act performed outside this platform, and it
is precisely the record an auditor would later be examining. The endpoint shipped
two days ago in 2.6.14, so this breaks no established integration.

## [2.6.16] - 2026-09-08

The five highest-leverage findings from the repository audit — the ones in
*State, Persistence & Data Integrity*, which capped the overall result, plus the
two rated high severity elsewhere.

### 🐛 A damaged scan configuration is refused, not guessed at

`scans.config_snapshot` is JSONB, and the worker rebuilt the scanner's
configuration from it with `.get()` and a default for every key. 2.6.15 stopped
the *consequence* — a scan that assessed nothing no longer scores 100 — but the
*cause* remained: an empty or damaged snapshot still produced empty target lists
without an error. A `ScanConfigSnapshot` schema now validates on both sides: the
API refuses at request time when the selected assets produce no scannable
target, and the worker refuses at execution time with the scan marked failed and
the reason recorded. Unknown keys are still tolerated so snapshots from earlier
releases stay re-runnable.

### 🐛 Scans abandoned by a dead worker are reconciled

A scan commits `running` in its own transaction before any work begins; the
terminal state is written eighty lines later. A SIGKILL between the two — an
out-of-memory kill during a large expansion is the realistic trigger — skips the
handler, and nothing in the beat schedule looked at stale scans. The row stayed
`running` for ever and the user saw a scan that never finished and could not be
retried. A `reap_stuck_scans` task now marks them failed after six hours, with an
explanation saying no results were recorded.

### 🔐 DATA_ENCRYPTION_KEY can be rotated without losing every MFA enrolment

That key encrypts every TOTP seed, every notification-channel credential and the
leaked-secret evidence on findings. There was no re-encryption path, the rotation
guide did not mention the variable — while still documenting `NEXTAUTH_SECRET`,
which the project had removed — and both decrypt paths returned the ciphertext on
failure. So rotating it, which the guide's own recommendations advise, silently
locked out every MFA-enrolled user with nothing naming the cause.

- `DATA_ENCRYPTION_KEY_PREVIOUS` keeps the old key readable for the duration of
  a rotation.
- `scripts/reencrypt.py` (`make reencrypt`, `make reencrypt-dry-run`) rewrites
  every encrypted value under the current key. Idempotent and resumable.
- A value no configured key opens now raises `EncryptionKeyMismatch` naming the
  remedy, instead of returning ciphertext. Genuine pre-encryption cleartext still
  passes through.
- The guide documents the overlap procedure; the removed variable is gone.

### 💾 Backup and restore are exercised, not described

`UPGRADING.md` said "the dump is your rollback" and nothing in this repository
had ever performed a restore. CI now dumps the seeded stack, restores into a
fresh database, verifies the row count survived, checks the restored copy carries
its Alembic revision, and runs `alembic upgrade head` against it. A rollback plan
whose first execution is during an incident is not a plan.

### 🧪 The frontend has tests

13,618 lines of TypeScript were verified only by `tsc` and ESLint, neither of
which can tell whether a countdown counts down — and the countdown in question is
the Art. 23 statutory one. The deadline arithmetic is extracted to
`lib/deadlines.ts` and covered by 14 tests including the boundaries that matter:
the exact deadline instant, the edge of the urgency window, a filed obligation
never flagged however late, a closed incident never flagged at all, and an
overdue interval shown signed rather than clamped to zero. `npm test` runs in
CI.

## [2.6.15] - 2026-09-08

Eleven defects found by a 20-category audit of this repository, all of them
cases where two things that had to agree did not, and nothing made the
disagreement visible.

### 🐛 A compliance score now requires evidence

The engine returned **100 when no host was alive**. The API rebuilds the scanner
configuration from a JSONB column with a silent default for every key, so an
empty or damaged `config_snapshot` yielded no targets, no targets yielded no live
host, and the result was committed as a *completed* scan with a perfect score —
shown on the dashboard, folded into the Art. 21 matrix and printed in the
archival PDF/A. Losing a scan's own configuration was indistinguishable from
perfect compliance.

`total_score` is now `None` when nothing was assessed, with a reason that
separates "no targets were resolved" from "targets were probed and none
responded" because the operator's next action differs. The scan task records that
as **failed** with the reason, rather than completed.

### 🐛 A check that could not run is no longer a violation

- **A missing headless browser accused every Italian business of three
  breaches.** The legal checker returned `{}` when Playwright could not launch;
  the scanner assigned it to `result['legal']`; the compliance engine's guard was
  satisfied by the empty dict and read the absent keys as a missing VAT number, a
  missing privacy policy and a missing cookie banner. On any host where
  `playwright install` had not been run, every scanned Italian site was accused
  of three violations never tested for. The failure now returns an explicit
  marker and the engine raises one INFO finding saying the checks did not run.
- **The obsolete-protocol probe in `certificate.py` could never fire.** It built
  a plain SSLContext with no cipher override and annotated its bare except
  `pass  # Protocol not supported — good`. On Debian bookworm OpenSSL refuses
  TLS 1.0/1.1 client-side, so the handshake died locally and every host came back
  clean — a server genuinely serving TLS 1.0 scored 100. This is the identical
  defect fixed in `scanner.py`; the second copy was missed. Both now probe with
  `ALL:@SECLEVEL=0`, and a test pins that they agree.

### 🐛 Art. 23: one definition of a closed incident

`_CLOSED_STATUSES` existed twice with different contents. An incident set to
`eradicated` was filtered out by the alerting task as closed while the API
computed `is_open=True` for the same row, counted it in `open_count` and marked
its deadlines breached — the dashboard showed an open, breached statutory
obligation and no alert was ever sent for it. The set now lives with the model
and both consumers import it.

### 🔒 The MCP certificate tool discarded its own validation

It called `validate_domain_pinned`, threw the result away, and handed the
analyzer the hostname — which resolved again, reopening the DNS-rebinding window
the validation exists to close. A domain answering a public address to the
checking lookup and `169.254.169.254` to the connecting one got a TLS handshake
against the internal address and its certificate back in the response. It now
passes `pinned_ip`, as the REST handler already did.

### 🚀 Deployment

- **A failed migration no longer starts the API.** `entrypoint.sh` logged a
  warning and carried on, letting `create_all` patch what it could — so a
  deployment whose migration failed served traffic on a schema matching neither
  release, and reported itself healthy. It now exits 1.
- **The rate limiter is shared.** In-process counters meant four gunicorn workers
  turned `10/minute` into forty, and a restart cleared them — making the response
  to suspected abuse the same action that removed the protection. Now backed by
  the Redis every deployment already runs, with in-memory fallback so a Redis
  outage degrades the control instead of denying every login.
- **The connection pool fits inside the database.** The pool is per worker, so
  20 + 10 with four workers demanded 120 connections against a stock
  `max_connections` of 100, at which point Postgres refuses outright and Caddy
  stops routing. Now 10 + 5, configurable, with the arithmetic written next to
  the worker count.

### 🧪 Gates and tests

- **ruff** runs over `packages/api/`, `packages/scanner/` and `scripts/` instead
  of two source directories. 113 findings were hiding in tests and tooling under
  the project's own rule set. All fixed.
- **npm audit** covers the repository root as well as `packages/web`. That gap is
  why release 2.6.10, cut specifically to pin `nanoid`, left the same advisory
  open in the docs-build lockfile; `nanoid` is now pinned through `overrides` and
  the root audits clean.
- **A test that could not fail** — `test_enable_rls_for_all_tenant_tables`
  asserted a loop-invariant string, so removing RLS for any single table left it
  green, on the control that stops one customer reading another's findings. It
  now parses the migration's own `TENANT_TABLES` and compares sets.
- **A flaky test** — the TLS probe test failed about one run in twelve because
  its server accepted connections serially with no socket timeout while
  `check_tls` opens four. One thread per connection plus a timeout; 25
  consecutive runs green.

## [2.6.14] - 2026-09-07

### 🚨 Art. 23 — the CSIRT Red Button now starts the clock

`POST /csirt/emergency` composed an Early Warning document and persisted
nothing. No `incidents` row, so no countdown, no 24-hour alert, nothing in the
dossier and nothing for an auditor. The operator pressed the emergency button in
the worst hour of their year, was handed a file, and the deadline monitor never
learned the incident existed. Declaring is now part of pressing it.

- **The final report was due on the wrong date.** Art. 23(4)(d) requires it
  "not later than one month after the submission of the incident notification
  referred to in point (b)" — the 72-hour notification, not the detection. The
  write path computed `detected_at + 30 days` and the alert email said "1 month
  from detection", so every incident was reported as due three days early and
  the breach alert fired while the operator was still inside the legal window.
  Migration `009` moves stored deadlines that carry exactly the old formula.
- **An obligation can now be marked as discharged.** `early_warning_sent_at`,
  `notification_sent_at` and `final_report_sent_at` were read by the Celery
  task, the API and the dashboard — and written by nothing. The alerting could
  not be switched off by doing the thing it was alerting about: filing the Early
  Warning on time did not stop the daily breach alerts for it. `POST
  /incident-monitor/{id}/submissions` records the filing with its CSIRT
  reference, and recording the notification re-anchors the final report on the
  actual submission.

### ✨ Five capabilities that existed only in the API now have a screen

Their translation keys were already present in all five locales, unused.

- **CSIRT Red Button** — three questions, because it is used at 3 AM. It says
  before the press that a legal clock starts, and after it that submission to
  csirt.gov.it is still manual rather than implying the filing is done.
- **"Mark as submitted"** on each Art. 23 deadline.
- **Regulatory deadlines** on the compliance page: D.Lgs 138/2024 and the ACN
  determine, with days remaining and an urgency band. For an Italian in-scope
  entity these are the dates that decide exposure, and they were reachable only
  by reading the OpenAPI schema.
- **ACN Art. 18 and BIA exports** on the vendors and BIA pages — the single
  feature distinguishing this platform from a generic scanner in the market it
  targets, and no screen linked to either. The button carries the API's own
  "preliminary schema" caveat.
- **Certificate analysis** — a new page for chain, key strength, CT presence,
  TLS version, SANs and expiry risk.

### 🔒 The copilot treated attacker-written text as instructions

A Finding is neither user input nor our own text: `message` and
`technical_detail` are assembled from what a scanned third party sent back, and
the technology-stack finding embeds the `Server:` header verbatim. That string
was concatenated into the model prompt beside our instructions, indistinguishable
from them — so the operator of any scanned host could write instructions that
reached the model with the analyst's authority. Live today for any deployment
with an LLM configured. Instructions now live in a system message; the finding
is fenced with a per-request random nonce and declared as data; fence-like
sequences are stripped from it. The injected text is kept rather than deleted —
it is evidence about the scanned host — and the model is told to report it.

### 🐛 The certificate analyser measured the wrong things

Both found by pointing a browser at the new page.

- **The "key strength" was not the certificate's key.** The type was inferred
  from the negotiated cipher suite's name, and TLS 1.3 suite names carry no
  authentication algorithm, so every modern handshake silently returned
  "Unknown" — github.com's ECDSA certificate included. The size came from
  `cipher()[2]`, the SYMMETRIC key length, compared against RSA thresholds: a
  TLS 1.2 RSA session with AES-256 raised "Weak RSA key: 256 bits" as a HIGH
  finding about a sound 2048-bit certificate. The key is now read from the
  certificate.
- **A failed Certificate Transparency lookup read as an absence.** `ct_logged`
  defaulted to False, so a crt.sh timeout became "not present in any CT log" —
  about certificates anyone can check in a browser. Now tri-state, with the
  reason reported.

### 📐 Every CVSS score is computed from its vector

Of the 28 findings that declared one, 7 agreed with the vector printed beside
them in the archival dossier. An expired certificate was labelled 7.5 where its
vector computes 8.2, an open zone transfer 9.0 where it computes 8.6, and one
9.8 was annotated in the source as "assuming critical CVEs exist for EOL
software" — a `Server:` banner match presented to an auditor as a critical
vulnerability.

`nis2scan/cvss.py` implements the CVSS v3.1 base arithmetic (FIRST.org §8.1)
and the score is derived from the vector, ignoring any value passed in. Ten
findings now publish no CVSS at all: a missing P.IVA is a consumer-law matter
and a missing cookie banner a GDPR one, and attaching a score to them was the
clearest evidence the numbers were decorative. An empty cell an auditor can ask
about beats a number nobody can defend.

## [2.6.13] - 2026-09-07

### 🛡️ Security — nothing may be scanned without established authority

There was no ownership check anywhere. Any authenticated user could add any
domain — or a /16, which the validator permits — as an asset and have the
platform port-scan it, attempt zone transfers against its nameservers, and
request `/.env` and `/.git/HEAD` from it: roughly 900,000 TCP connections per
scan at the ceiling, at ten scans a minute. In the target's logs that is
indistinguishable from reconnaissance, and it made the operator responsible for
unauthorised scanning of third parties the moment the instance had more than one
user — which is the deployment this platform is sold for.

The only control that shipped was a legal disclaimer persisted in localStorage
on the public landing page, explicitly suppressed for authenticated users: shown
to people who cannot scan, hidden from those who can.

- **Domains: DNS TXT challenge.** Publish `_nis2-challenge.<domain>` with an
  issued token — the Let's Encrypt DNS-01 mechanism. Only someone controlling
  the zone can, which makes it evidence rather than an assertion. A dedicated
  subdomain, so verification never collides with SPF, DMARC or a
  site-verification record the customer already depends on.
- **IP and CIDR: recorded attestation.** An address range has no DNS to prove
  anything with, and RDAP would say who it is allocated to rather than whether
  this customer is authorised by them. An admin states authority in their own
  words; the statement is stored against their account and written to the audit
  log. It verifies nothing — nothing can — but it moves the record from "the
  platform allowed it" to "this person asserted it, on this date, in these
  words". Not available for domains: an attestation must never be the easy way
  around evidence that exists.
- **Enforced on all three paths that start a scan** — `POST /scans`, the
  scheduled-scan task (unattended and on a cron, the worst shape for an
  unauthorised scan), and the MCP `scan_target` tool, which additionally now
  requires the target to match an asset of the caller's organisation instead of
  accepting a free-form host. A gate on one of three is not a gate.
- Assets predating verification are marked `legacy` and keep working — an
  upgrade that silently stopped every existing customer's scans would be its own
  defect — while displaying as *not verified* so they stay visible.
- Full UI on the assets page: an ownership column, the DNS challenge with the
  record to publish, and the attestation form.

### 🐛 Fixed

- `scripts/h5_validate.sh` asserted that organisation B could see **zero** scans,
  which only holds while B owns none. Once B had a scan of its own the check
  reported a cross-tenant leak that did not exist — and the same arithmetic
  could have hidden a real one. It now asserts that B cannot see **A's rows**
  specifically, which is the question the check is for.

## [2.6.12] - 2026-09-07

Scanner correctness, and the CI job that would have caught most of the last two
releases' defects on its own.

### 🐛 Fixed — the scanner reported things it could not establish

- **The obsolete-protocol probe could never fire.** Verified with a real
  handshake inside the shipped `python:3.14-slim-bookworm` image: OpenSSL's
  default security level is 2, which refuses TLS 1.0/1.1 **client-side**
  regardless of `minimum_version`. The handshake died with
  `NO_CIPHERS_AVAILABLE` before a byte reached the target, a bare `except`
  swallowed it, and `weak_versions` came back empty for every host ever
  scanned — including ones genuinely serving TLS 1.0. The probe now lowers the
  security level for itself alone, and the report states whether the probe was
  available at all, so a missing finding is no longer indistinguishable from a
  clean server.
- **No SNI was sent.** `check_tls` connected with no `server_hostname` and
  `check_hostname=False`, so against any shared IP, CDN or load balancer the
  server answered with its *default* certificate and every TLS conclusion was
  about a different site. Scans pin the resolved IP as a DNS-rebinding defence,
  so the hostname has to travel in the handshake or it travels nowhere.
- **`valid` meant "a handshake completed".** With `CERT_OPTIONAL` and hostname
  checking off, a self-signed certificate and a properly chained one were
  indistinguishable — and the field was consumed as a security property. The
  chain is now verified for real, untrusted and mismatched certificates are
  reported separately because they have different fixes, and when verification
  stops at an earlier fault the hostname is reported as *undetermined* rather
  than as passing.
- **DNSSEC was inferred from a DNSKEY alone.** Without a DS record in the parent
  zone there is no chain of trust and resolvers ignore the signatures. Signed-
  but-undelegated is the most common DNSSEC misconfiguration, and it was being
  reported as enabled. Both halves are now required.
- **Security headers were checked for presence.** `default-src *`,
  `'unsafe-inline'`, `'unsafe-eval'`, `max-age=1` and `max-age=0` — which
  *disables* HSTS — all passed as satisfied controls. They are now evaluated.
- **Cookie flags were substring matches** on the raw `Set-Cookie` line, so a
  cookie named `secure_session` counted as Secure and `SameSite=None` was
  indistinguishable from `SameSite=Strict`. Parsed as attributes now.
- **`secret_patterns.yaml` was never packaged.** `pyproject.toml` declared the
  packages but not the package data, so every containerised deployment ran
  secret detection on a reduced hardcoded fallback instead of the 29-pattern
  file. Found by running the scanner inside the built image and reading the
  warning it emitted — the only one of this platform's silent degradations that
  said anything, and it went unnoticed anyway.

### 📝 Changed — the Art. 21 matrix now says what it can evidence

The matrix that lands in the PDF claimed "d) Supply Chain Security: Partially
Automated" on the strength of checking the `integrity` attribute of external
`<script>` tags, and "g) Cyber Hygiene & Training: Partially Automated" on
response headers. Art. 21(2)(d) concerns supplier assessment, contracts and
monitoring; training is people and has no HTTP surface. Both now read *not
assessed by scan*, every remaining partial claim names its evidence, and bare
"Automated" is gone — a scan sees the public surface and every genuine
automation here is partial. The README's disclaimer does not travel with the
report, so the table has to answer "on what evidence?" by itself.

### ✨ Added — CI that exercises the things that kept breaking

- **`docker-stack` job**: builds the images, synthesises a `.env` the way the
  README tells an operator to, runs the preflight, boots the stack with
  `--wait`, asserts the API is *ready* rather than merely alive, checks the
  runtime Postgres role is not a superuser, seeds and proves cross-tenant
  isolation, registers a real user, and resolves the production compose file.
  Nothing had ever built these images; every infrastructure defect in this
  repository was found by a human hitting it.
- **ESLint**, which the web package never had: `next lint` was removed in
  Next.js 16, so `npm run lint` errored and CI never ran it. 12,500 lines were
  checked only by `tsc`. Zero errors after removing 15 pieces of genuine dead
  code; the React Compiler-era rules are warnings with a written reason rather
  than a blanket disable.
- **`typecheck` as its own CI step**, so a type error and a build error are
  distinguishable.

### 🧪 Tests

`test_scanner_logic.py` was a tautology: it defined its own copies of the
heuristics inside the test file and asserted against those, importing nothing
that shipped — and the copies had already diverged from the code. Replaced by
tests that import the real function, which is now extracted rather than inlined.
New suites cover TLS against actual servers (a mock would have reproduced the
old wrongness happily), header and cookie evaluation, DNSSEC delegation, the
matrix claims, and the packaging of runtime data files.

125 scanner tests, up from 57.

## [2.6.11] - 2026-09-07

Security hardening of the deployment defaults, plus the missing write paths that
made three NIS2 modules read-only in the product.

### 🛡️ Security — the documented install path was insecure

- **`.env.example` shipped `ENVIRONMENT=development`** and `prod-preflight` never
  checked it, so following the README produced a production deployment in
  development mode. That disabled five controls at once: the JWT_SECRET /
  CORS_ORIGINS boot validation, the `Secure` flag on the session cookies, the
  SUPERUSER/BYPASSRLS refusal, and outbound mail (diverted to an in-memory
  outbox) — and mounted an unauthenticated debug endpoint. `ENVIRONMENT` is now
  pinned per service in both compose files, where a stale `.env` cannot
  downgrade it.
- **Every secret in `.env.example` passed preflight unedited.** v2.5.5 renamed
  the placeholders from `GENERATE_ME_*` to `CHANGE_ME_*`, which disarmed both
  detectors at once, and the new value was 36 characters so it also cleared the
  32-character floor. Measured: `CORS_ORIGINS` was the only field that blocked.
  A deployment could run production signing JWTs with a key published in this
  repository. Detection is now marker-based and cannot be disarmed by a rename.
- **Unauthenticated account takeover.** `GET /auth/debug/last-email` returns the
  last outbound email — reset link included — to any caller, and was mounted on
  `environment != "production"` alone. Chained with the public forgot-password
  endpoint that is full takeover of any account. It now requires a second,
  independent opt-in that defaults off, and production refuses to boot with it set.
- **The RLS superuser guard never fired.** `assert_db_role_rls_safe()` was called
  from inside a `try/except Exception` that swallowed its error, so the API booted
  with RLS bypassed while the Celery worker hard-stopped — two processes of one
  system on different security postures. It is now asserted uncaught.
- **The least-privilege database role was never created.** `initdb/` was mounted
  by no compose file and could not have run as written (it needed a psql variable
  the entrypoint cannot pass). Every deployment ran the API as the bootstrap
  superuser, for which Postgres bypasses RLS unconditionally. The role is now
  provisioned on first init; existing deployments use
  `make db-provision-app-role` (see UPGRADING.md §0.1).
- **The frontend container received every backend secret** via `env_file`. It
  reads three variables and used none of the rest.
- **MCP tools ran behind membership alone**, so a read-only `viewer` could invoke
  `scan_target` — a full port scan of an arbitrary host — bypassing the RBAC on
  the equivalent REST endpoints. Authorisation is now per-tool and defaults to deny.

### 🐛 Fixed — the stack could not start, and five endpoints always 500'd

- **`make prod` could not bring the stack up at all.** Compose resolves `${VAR}`
  interpolation from the project directory's `.env` — `infra/docker/`, which has
  none — while `env_file:` found the repo-root file. Services ran on two
  credential sources, and in production the `:?` guards made compose reject the
  file outright.
- **The container healthcheck gated on a probe that cannot fail.** `/health` is
  liveness by design ("never returns a non-200"), so `--wait` reported success
  and Caddy began routing while the API could not reach its database. Now
  `/health/ready`, with a timeout above the Celery ping window.
- **Four endpoints returned 500 on every call** — `update_governance_item`,
  `update_incident`, `update_organization`, `cancel_scan`. `updated_at` carries
  `onupdate`, so the UPDATE flush expired it and pydantic re-read it in a
  synchronous context. Ticking off an Art. 21 checklist item had never worked
  from the dashboard.
- **`make db-seed` wrote tenant rows with no RLS context** — invisible under the
  superuser, rejected the moment the policies started binding.

### ✨ Added — three modules stopped being read-only

- **Art. 23 incidents are declarable from the dashboard.** Nothing in the
  application had ever created an `incidents` row: the countdown, the deadline
  alerting and the report dossier all read a store with no producer, while the
  documented `POST /api/v1/incidents` wrote a different table the clock does not
  watch. Declaring now starts the 24 h / 72 h / 1-month clocks from the recorded
  detection time.
- **Notification channels** (`/api/v1/notification-channels`) with a test-send.
  The dispatcher existed; nothing could create a channel, so Art. 23 alerts fell
  back to admin email or, without SMTP, to a log line. Destinations are
  SSRF-validated on write and credentials are never returned in cleartext.
- **TOTP MFA has a UI.** The endpoints shipped in v2.5.11 with no screen and no
  translation key, and enrolling through the API locked the user out of the
  dashboard — the login page ignored the `mfa_required` response. Art. 21(2)(j)
  names MFA explicitly.
- **Vendors (Art. 18) and BIA are editable**, and BIA gained the `PATCH` it never
  had.

### 📝 Changed

- `VERSION` is now the single source of truth, propagated by
  `make version-set` and enforced by `make version-check` in CI.
- README aligned with what the product does, including an explicit list of what
  is still API-only, and a scanner table that says what each check establishes
  rather than what it is called.
- CHANGELOG restored for eight tagged releases that had no entry; `v2.6.9`
  tagged and released, having shipped with neither.
- `SECURITY.md` supported-versions table corrected — it had named 2.5.x as
  current for the entire 2.6 series.

## [2.6.10] - 2026-08-08

### 🛡️ Security — nanoid HIGH CVE

Follow-up to the 2.6.9 web roll-up: a newly-disclosed HIGH advisory surfaced in
a transitive dependency (flagged by `npm audit` / `trivy fs`).

- **`nanoid` → 3.3.18** via a new `overrides` pin `^3.3.17` — CVE-2026-67213 /
  GHSA-2v37-7h3g-55p8 (infinite loop in `customAlphabet` when size is 0). nanoid
  is pulled transitively (postcss / next); the override forces it up without
  touching the direct dependencies.

`npm audit --audit-level=high` → 0 vulnerabilities.

## [2.6.9] - 2026-08-08

### 🔧 Dependency maintenance (web roll-up)

Dependabot roll-up of the 10 open `packages/web` PRs into one lockfile update
(supersedes #219–#228). No functional changes.

- **`recharts` 2.15 → 3.10.1** (major). Reviewed against the 3.0 migration
  guide: the dashboard's only chart usage (bar + line via `ResponsiveContainer`,
  core props only — no `<Customized>`, no internal-state access, no custom
  tooltip `content`) needs **zero code changes**. `next build` green.
- `react` & `react-dom` 19.2.7 → 19.2.8
- `react-hook-form` 7.83 → 7.85, `@hookform/resolvers` → 5.7.1
- `lucide-react` 1.16 → 1.30, `@radix-ui/react-separator` → 1.1.15,
  `@radix-ui/react-label` → 2.1.15
- dev: `@types/react` 19.2.18, `@types/react-dom` 19.2.4,
  `@tailwindcss/postcss` 4.3.3, `playwright` 1.62.1

## [2.6.8] - 2026-08-07

### 🌍 Report i18n — zero English leakage in the PDF/HTML dossier

The exported NIS2 dossier no longer falls back to the scanner's English content
under non-English locales — the last "English leak" in the client-facing
deliverable:

- **Executive summary reconstructed & localized.** Instead of embedding the
  scanner's English HTML blob, the dossier now renders a concise, fully-localized
  executive summary — posture score + band, severity breakdown, host coverage,
  and a methodology note — built from structured scan data, in all 5 locales.
  Verified end-to-end (en/it/de/fr/es). The raw scanner summary remains in the
  JSON export for machine consumers.
- **Compliance-matrix status localized.** The Art. 21(2) coverage status pills
  ("Automated" / "Partially Automated" / "Manual Verification Required" / gap)
  now render in the report's language, reusing the heatmap legend labels. Robust
  for any current or future scanner status (unknown statuses fall back to the
  localized "manual check" bucket, never English), and greyscale-legible — the
  word carries the meaning, not just the pill colour.
- Applied to the HTML/PDF dossier and the Markdown export.

Still a separate follow-up: the Art. 21 measure *names* for live scans (key-format
normalization), heatmap-cell glyphs, and locale-aware date formatting.

## [2.6.7] - 2026-08-07

### 🌍 i18n — zero English leakage in the app UI

Closed the last hardcoded English strings in the dashboard so a non-English
evaluator (and non-English screen-reader users) never see the UI fall back to
English. 20 keys added across all 5 locales (en/it/de/fr/es):

- **Visible strings**: the "Scan failed" alert title and the "Cancel scan"
  button on the scan detail page; the inline asset sub-form placeholders on the
  new-scan page ("E.g., Production API", "Select type", target example).
- **Accessibility labels** (previously English-only for all locales): the
  score-quality screen-reader labels (good/fair/poor) on the dashboard, scans
  list, scan detail and reports pages; and the icon-button `aria-label`s across
  the dashboard — back links, cancel scan, copy/delete API key, member options,
  run/pause/delete schedule, the shared copy-to-clipboard control, and the
  landing page's mobile-menu open/close.

New keys live in the extended `a11y` namespace plus `scansNewPage` /
`scanDetailsPage`. No functional changes; `tsc --noEmit` green.

## [2.6.6] - 2026-08-03

### 👷 CI — GitHub Actions major bumps

Bumped the SHA-pinned CI actions to their v7 majors (supersedes #204/#206/#209).
Evaluated against the release notes: none of the documented breaking changes
apply here — runners are `ubuntu-latest` (hosted), there is no
`pull_request_target`/`workflow_run` trigger, no `packageManager` field, no
`pip-install` input, and no reliance on `NODE_AUTH_TOKEN`. The only real change
is the actions now run on Node 24 (fine on hosted runners). Validated green in CI.

- `actions/checkout` → **v7.0.1**
- `actions/setup-node` → **v7.0.0**
- `actions/setup-python` → **v7.0.0**

## [2.6.5] - 2026-08-03

### 🛡️ Security — docs-build dependency CVE fixes

Closes the remaining Dependabot alerts, all in the **root `package-lock.json`**
(the VitePress documentation build — dev/build-time only, not the app runtime):

- **`vite` 6.4.2 → 6.4.3** — GHSA-fx2h-pf6j-xcff (HIGH), GHSA-v6wh-96g9-6wx3
  (MEDIUM).
- **`postcss` → 8.5.25** (override raised to `^8.5.18`) — GHSA-r28c-9q8g-f849
  (path traversal). Supersedes #213.

`npm audit --audit-level=high` (root) → 0 vulnerabilities.

## [2.6.4] - 2026-08-03

### 🔧 Dependency maintenance

Dependabot roll-up (web + Python), combined into a single lockfile update to
avoid per-PR rebase churn. No functional changes.

**Web (`packages/web`)** — supersedes #192–#201:

- `@radix-ui/*` — react-popover, react-dialog, react-select, react-dropdown-menu,
  react-slot, react-tabs, react-tooltip, react-avatar (latest 1.x / 2.x)
- `framer-motion` → 12.43.0
- `tailwindcss` → 4.3.3

**Python (`packages/api`, `packages/scanner`):**

- python base image digest bump (#205)
- `setuptools` requirement → >=83.0.0 (#207)
- `prometheus-client` → 0.26.0 (#210)
- `aiohttp` → 3.14.3 (#211)

Handled in separate rounds: the GitHub Actions major bumps (setup-python 7,
setup-node 7, checkout 7 — #204/#206/#209) and the docs-build security alerts
(vite / postcss — #213).

## [2.6.3] - 2026-08-03

### 🐛 Bug fixes (reported by @oudoken)

- **#202 — `make prod` fails: `exec /app/packages/api/entrypoint.sh: no such
  file or directory`.** Root cause: a Windows checkout (`core.autocrlf=true`)
  rewrote `entrypoint.sh` to CRLF, so the `#!/bin/sh` shebang became
  `#!/bin/sh\r` and the container could not exec it (`make dev` worked because
  it bind-mounts the source). Fix: a new **`.gitattributes`** forcing `LF` on
  shell scripts (primary), plus a defensive CR-strip + `chmod +x` in the API
  **Dockerfile** so already-cloned CRLF checkouts still build. Reproduced and
  verified with a real Docker build (CRLF entrypoint → exact ENOENT → fixed).
- **#203 — scan detail page crashes with `MISSING_MESSAGE: Could not resolve
  scans.error`.** The backend legitimately sets a scan to the `error` status
  when the task queue is unavailable, but that status label was missing from
  the translations. Added `scans.error` to all 5 locales and taught the status
  badge (detail + list pages) and the error banner to handle `error` alongside
  `failed`.

## [2.6.2] - 2026-07-06

### 🔒 Privacy — maintainer address removed from public surfaces

The maintainer's home/registered address was rendered inline across the README
legal block, the app footer (5 locales), the docs-site footer, and the
terms/privacy pages. It is now removed from all of them; the VAT (P.IVA) — a
public identifier via VIES — is retained.

- **New `docs/legal.md`** — operator identity, VAT, ATECO and the D.Lgs 70/2003
  e-commerce disclosure on a dedicated, permanently-accessible page (geographic
  address stated as *available on request / via the public VAT registers*).
- **README** legal block replaced with a one-line pointer to `docs/legal.md`
  (the self-hosted data-controller note is kept).
- **App footer** (`messages/{en,it,de,fr,es}.json`) and **docs footer**
  (`Home.vue`): street address dropped from the copyright line, VAT kept.
- **terms.md / privacy.md**: street address removed, VAT kept.

### 🛡️ Security — dependency CVE fixes

Newly-disclosed HIGH advisories flagged by `trivy fs` / `npm audit` (they turned
`main` red independently of this change) are resolved here:

- **`next` 16.2.6 → 16.2.12** — fixes CVE-2026-64642 (**authentication bypass**),
  CVE-2026-64641 (DoS), CVE-2026-64645 / CVE-2026-64649 (SSRF).
- **`postcss` → 8.5.25** (range `^8.5.18`) — GHSA-r28c-9q8g-f849 (path traversal).
- **`sharp` → 0.35.3** (new override `^0.35.0`) — GHSA-f88m-g3jw-g9cj (libvips
  CVE-2026-33327/33328/35590/35591); forced up as a transitive dep of `next`
  without downgrading `next`.

`npm audit --audit-level=high` → 0 vulnerabilities.

## [2.6.1] - 2026-07-06

### 🔧 Dependency maintenance

Routine Dependabot roll-up on top of 2.6.0 — no functional changes. The web
bumps below were combined into this release (superseding the individual
Dependabot PRs #117, #122, #123, #124, #125, #126, #127, #128).

**Web (runtime):**

- `react` & `react-dom` 19.2.6 → 19.2.7 (#123, #126)
- `react-hook-form` 7.76.0 → 7.81.0 (#122)
- `@tanstack/react-query` 5.100.11 → 5.101.2 (#128)
- `next-intl` 4.12.0 → 4.13.1 (#127)
- `date-fns` 4.2.1 → 4.4.0 (#125)
- `zustand` 5.0.13 → 5.0.14 (#124)
- `framer-motion` 12.39.0 → 12.40.0 (#112, merged separately)

**Web (dev types):**

- `@types/node` 25.9.0 → 26.1.0 (#117)
- `@types/react` 19.0.0 → 19.2.17 (#123)

**API / scanner / CI:**

- `python` 3.14.5 → 3.14.6-slim-bookworm (#135)
- `click` 8.4.0 → 8.4.2 (#185)
- `playwright` 1.60.0 → 1.61.0 (#186)
- `actions/setup-python` 5.6.0 → 6.3.0 (#184)

## [2.6.0] - 2026-07-05

The differentiating NIS2 capabilities — previously API-only — now have a full UI, and the exported report became a complete NIS2 dossier (#187).

### ✨ New dashboard pages (the "wedge")

- **Incidents** (`/dashboard/incidents`) — Art. 23 deadline monitor with live **24h / 72h / 1-month countdowns**, backed by a new read API `GET /api/v1/incident-monitor` over the Art. 23 `Incident` model (previously read only by the Celery beat).
- **Governance** (`/dashboard/governance`) — the 30-item Art. 21 checklist, weighted score, and a **"Sync from scanner findings"** button that runs `POST /governance/sync-risk` (the scanner→compliance bridge) live.
- **Suppliers** (`/dashboard/vendors`) — Art. 18 supply-chain risk (criticality, data access, security score).
- **Business Impact** (`/dashboard/bia`) — continuity table (RTO / RPO / MTPD, BCP / DRP).
- Sidebar navigation + i18n across all 5 locales.

### 📄 Report → full NIS2 dossier

- Governance (Art. 21) / incidents (Art. 23) / supply chain (Art. 18) / BIA sections added — no longer just the scan matrix.
- Score **donut**, "posture at a glance" **hero band**, Art. 21 a–j coverage **heatmap**, severity distribution bar.
- Robust pagination (repeating table headers, no split rows / orphans, empty-state), a **premium embedded font** (Lato, SIL OFL), **PDF/A-2b** archival + tagged/accessible PDF, and PDF metadata.
- **WCAG AA** contrast pass; trust chrome (per-page confidentiality marker + methodology disclaimer). Full **fr/de/es** localization of the new sections.

### 🧰 Misc

- `scripts/seed_demo_narrative.py` — additive, idempotent demo enrichment (governance / incidents / notification channels / vendors / BIA) + an MSSP-operator user across all 10 demo orgs.
- SPDX / copyright headers completed across the remaining source files.

## [2.5.17] - 2026-06-27

Report polish and web / developer-experience fixes on top of 2.5.16.

### 📄 Reports

- **Professional report redesign** (#182): a branded cover header (eyebrow + title + an organisation / scan / date / duration line), the compliance score and severity stats in a single grid, a new **NIS2 Compliance Matrix** section mapping the 10 Art. 21(2) measures (a–j) to a colour-coded coverage status, and per-page document chrome — running header + footer with `X / Y` page numbers on every page. Document chrome and labels localise across en/it/fr/de/es.
- **Executive-summary rendering fixed** (#181): the summary box used `white-space:pre-wrap`, so WeasyPrint rendered the summary HTML's own newlines + indentation literally (huge vertical gaps, text shoved right); it also referenced CSS variables the report never defined (unbranded headings) and showed `📖` tofu glyphs (no emoji in the PDF font). Now compact, branded, and glyph-clean.

### 🌐 Web & developer experience

- **Form validation no longer crashes** (#180): the app uses Zod 4, but `@hookform/resolvers` had resolved to a Zod-3-only build, so an invalid field threw a runtime `ZodError` overlay instead of an inline message. Upgraded the resolver to v5 (Zod-4-native); invalid input now shows the field error inline.
- **Autocomplete on auth forms** (#179): added `autocomplete` attributes (`username` / `new-password` / `name`) so browsers stop warning and password managers can autofill the login / register / reset / profile forms.
- **HMR works in the docker dev stack** (#178): `allowedDevOrigins` lets Next 16 accept the cross-origin `/_next/webpack-hmr` WebSocket through the port-forward (`127.0.0.1:8077`), restoring hot reload.

## [2.5.16] - 2026-06-27

H5 closed: the application now runs end-to-end under the `nis2_app` `NOSUPERUSER NOBYPASSRLS` role — validated by the full E2E live suite (53/53) and the GDPR-erasure path against that role. Plus M2 audit append-only, L1 active-org RLS scoping, the L12 nonce-CSP production-hydration fix, and L6 accessibility.

### 🔴 Security & Stability

- **H5 — worker RLS least-privilege CLOSED**: the remaining cross-tenant worker paths now scope per-org — the `api_keys` bootstrap-lookup exemption + API-key request context (#169), the incident-deadline sweep (#170), and the audit-log retention purge (#171, which also fixed a pre-existing bug where the purge was never committed and silently rolled back every run).
- **H5 — the app runs under the least-privilege role** (#174): pointing `DATABASE_URL` at `nis2_app` is now validated end-to-end. Fixed the API-key request path (the RLS context is set before the `api_keys` writes — was a `StaleDataError` 500), the GDPR-erasure audit pseudonymisation (now a `SECURITY DEFINER` function, since `audit_logs` is append-only), the lone-org erasure cleanup (relies on the FK cascade for the append-only / no-`organization_id` tables — also fixed a pre-existing `scan_results` bug), and exempted account erasure from middleware auditing (the actor is deleted). Additive / no-op under the superuser role.
- **M2 — `audit_logs` append-only** (#172): `REVOKE UPDATE, DELETE … FROM nis2_app`; the retention purge and erasure pseudonymisation run through `SECURITY DEFINER` functions (EXECUTE revoked from PUBLIC, granted only to the app role). The audit trail can no longer be tampered with by the application role.
- **L1 — RLS scoped to the active org** (#175): the data-table predicate no longer OR's in "any org the current user is a member of", so a multi-org user's queries read only the org they are acting in. The membership-based clause stays only on `memberships` (so users can still enumerate / switch orgs).
- **L12 — nonce-based CSP fixes a latent production-hydration bug** (#173): the production CSP set `script-src 'self'` with no nonce, which blocks App Router's inline hydration scripts — the app rendered but never hydrated in production (latent because CI/E2E run in dev mode, where `'unsafe-inline'` is kept). A per-request nonce (set in middleware) restores hydration under a strict policy with `'strict-dynamic'`.

### 🟢 Accessibility

- **L6 — icon-only buttons** (#176): added `aria-label`s to 13 icon-only buttons (back navigation, copy key, delete key/channel/schedule, send test notification, run/pause schedule, member options, close menu) that were invisible to screen readers. The rest of the a11y/UI-state audit passed (alt text, form labels, loading/empty/error states, Radix dialog focus traps, semantic clickable elements).

## [2.5.15] - 2026-06-27

H5 worker RLS least-privilege, Alembic baseline repair, and dev/security hardening — the hardening super-session, validated live on a non-superuser Postgres.

### 🔴 Security & Stability

- **H5 — worker RLS least-privilege (parts 1-3)**: Celery tasks now set the tenant RLS context (`set_rls_org_context`) before any query — scan tasks (#155), report generation (#162), and the per-org scheduled-scan beat sweep (#163) — so under a `NOSUPERUSER NOBYPASSRLS` role they read only their own org's rows. Ships the `nis2_app` provisioning SQL + a validation runbook; additive / no-op under the current superuser role. **Proven live**: tenant isolation holds at the database (org A sees only A; org B sees none of A).
- **Auth forms — no credentials in the URL**: added `method="post"` to the login / register / forgot-password / reset-password / change-password forms, so a submit before React hydration POSTs instead of leaking email + password into a `GET` URL (server logs, history, Referer) (#166).

### 🟠 Database & Migrations

- **Alembic now actually persists**: `alembic/env.py` ran `SET LOCAL` before `begin_transaction()`, which on SQLAlchemy 2.0 autobegan a separate transaction that was silently rolled back — `alembic upgrade`/`stamp` logged success but wrote nothing. Fixed; `make db-upgrade` / `db-stamp` work (#167).
- **Migration baseline synced to the models** (`007_sync_model_columns`): 001-006 had drifted — 11 missing columns, 5 under-sized `VARCHAR`s, and 3 columns the models define as native arrays but were created as `JSONB` (`api_keys.scopes`, `scan_results.errors`/`open_ports`). 007 brings Alembic functionally in line with the models, deliberately **without** dropping the security-relevant unique constraints a raw autogenerate wanted to remove (#167).
- **Dev self-heal**: `ensure_schema` now backfills the MFA / invite `users` columns, so a Postgres volume that predates those features no longer 500s on register/login (#165).

### 🟢 Tooling & Docs

- **Local CI mirror**: `make check / test-integration / test-e2e / test-web / h5-validate / verify` (+ supporting scripts) run the full CI suite against the docker dev stack (#164).
- **`UPGRADING.md`**: migration guide for existing deployments (back up → adopt Alembic → enable the RLS role).

### ⚡ Tests

- De-flaked the two intermittently-failing E2E tests: the reset-token dev-outbox race (#156) and the multi-org register→invite visibility race (#157).

<!--
  The 2.5.10 – 2.5.14 entries below were reconstructed from git history on
  2026-09-07. They were tagged and released but never written up here, so this
  file claimed a continuous record it did not have — and 2.5.6 in particular
  carried a security fix (Prometheus removed from the host port) that an
  operator deciding whether to upgrade had no way to learn about.
-->

## [2.5.14] - 2026-06-26

### Security
- Encrypt sensitive JSONB columns at rest (L14).
- Use `bcrypt_sha256` to avoid bcrypt's 72-byte password truncation (L4).
- Validate finding-assignee organisation membership (I4).

### Fixed
- Correct the NIS2 Art. 21(2) sub-paragraph letters in the scanner (I1, I2) — cryptography had been tagged 21.2.g instead of h, and those wrong letters were persisted onto auditable Finding records.
- Render the report's executive summary instead of escaping it, and escape its data at source.
- Fix a stale Dockerfile pin comment (I6).

## [2.5.13] - 2026-06-24

### Fixed
- Resolve an infinite recursion in the database RLS policy.
- Set the session `user_id` on authentication; use resolvable `nip.io` domains in the E2E suite.
- Add 10s leeway to JWT verification to absorb clock skew on the `iat` check.
- Bump aiohttp to 3.14.1 (medium severity).

## [2.5.12] - 2026-05-19

### Security
- Prevent exception-text leakage in the MCP STDIO handler.

### Changed
- Remove `next-auth`, which was unused. (`NEXTAUTH_SECRET` remained in `.env.example` and in the production-secrets checklist until 2.6.11, asking operators to generate a credential nothing consumed.)
- Dependency roll-up: next-intl 4.12.0, playwright 1.60.0, @types/node 25.9.0, @tanstack/react-query 5.100.11.

## [2.5.11] - 2026-05-15

### Added
- TOTP MFA, RS256 JWT signing with JWKS, and Alembic-managed RLS policies.

## [2.5.10] - 2026-05-15

### Security
- Ten NIS2/GDPR hardening fixes (#89).

## [2.5.9] - 2026-05-15

Dependency bump and UI build stabilization.

### 🔴 Security & Stability
- **Dependabot Batch Update**: Upgraded 11 core dependencies across the stack including `react`, `react-dom`, `next`, `tailwindcss`, `zod`, and `lucide-react` to their latest stable releases, resolving multiple backend and frontend vulnerabilities.
- **CI/CD Pipeline Fix**: Resolved Ruff static analysis errors (E402, W293) in `target_validator.py` to unblock the GitHub Actions test runner and enforce strict PEP8 compliance.

### 🟢 UI/UX & Localization
- **UI Build Stabilization**: Mitigated a breaking change introduced by `lucide-react` v1.0.0 (which removed third-party brand icons) by migrating the `Github` icon to a native inline SVG, restoring a 100% stable static build pipeline.

## [2.5.8] - 2026-05-15

Finalized high-fidelity security and usability hardening.

### 🔴 Security & Stability

- **Fixed 500 Internal Server Error in `findings.py`**: Restored the accidentally removed `FindingResponse` import, restoring full findings API functionality.
- **Dependabot Patch**: Updated npm dependencies resolving known CVEs.

### 🟠 Audit & Compliance

- **Enhanced Audit Logging**: Integrated the `log_action` logger across all destructive and state-altering asset and finding management flows, strengthening compliance posture.

### 🟢 UI/UX & Localization

- **Support & Documentation Affordances**: Added new navigation links for "Support" and "Documentation" across the dashboard sidebar.
- **Fixed `MISSING_MESSAGE` Next-Intl Runtime Error**: Fully mapped and injected the `common.support`, `nav.support`, and `nav.documentation` keys across all 5 supported locales (en, it, fr, de, es).
- **Component Polish**: Created the missing `Alert` component and resolved the build-time "Module not found" error.

### ⚡ Performance

- **Bulk Finding Updates Refactor**: Consolidated multiple network requests into a single, dedicated API endpoint (`/api/v1/findings/bulk`) with atomic transactional guarantees, eliminating race conditions and significantly boosting performance on massive arrays of findings.

## [2.5.7] - 2026-05-15

### Changed
- UI/UX hardening pass.

## [2.5.6] - 2026-05-08

### Security
- Full security audit: 26/26 findings resolved.
- **Remove the Prometheus host port mapping** (`9099:9090`). Prometheus has no built-in authentication, so the mapping exposed internal service names, Docker DNS topology and operational metrics to anyone on the network. It is now reachable only inside the compose network.

### Fixed
- Revert Node 20 → 22 in CI (GitHub Actions deprecated Node 20); fix recharts TypeScript types.
- Resolve a TS "format specified twice" error in the reports page.
- Disable the SlowAPI rate limiter globally in tests; fix a TestClient cookies deprecation warning.

## [2.5.5] - 2026-05-05

### Changed
- Finalise the native i18n migration for the documentation site.
- `.env.example` switched from working dev credentials to placeholder values. (The rename from `GENERATE_ME_*` to `CHANGE_ME_*` silently disarmed both placeholder detectors — the exact-match set in `app/config.py` and the `^JWT_SECRET=GENERATE_ME` grep in the Makefile — so from this release until 2.6.11 every secret in the template passed `make prod`'s preflight unedited. Fixed in 2.6.11.)

<!--
  Versions 2.3.0 – 2.3.6 are tagged in git but were never written up here. They
  predate the public history and are all end-of-life per SECURITY.md, so they
  are recorded as a gap rather than reconstructed. `git log v2.3.0..v2.3.6` has
  the detail if it is ever needed.
-->

## [2.5.4] - 2026-04-30

Tier 2 + Tier 3 closure — security hardening on the auth surfaces, GDPR-aware UX on findings, and the OSS-hygiene files (SECURITY.md, security.txt, CODE_OF_CONDUCT, issue/PR templates, CODEOWNERS) the project had been carrying as deferred items.

### 🟠 Security — `/auth/forgot-password` is now constant-time and PII-free in the logs

**Pre-2.5.4 problem.** The unknown-email path early-returned after the `SELECT`, so its wall-clock time was 5–20× shorter than the known-email path (which generates a token, hashes it, INSERTs, and awaits SMTP). A chatty attacker could enumerate registered emails via response timing alone, defeating the always-204 contract. Separately, the MTA-failure log printed `user.email`, promoting a transient operational error into a long-lived PII record and creating a secondary email-enumeration channel for anyone with log access.

**v2.5.4 changes** in `packages/api/app/routers/auth.py::forgot_password`:

1. The unknown-email path now performs the **same** `secrets.token_urlsafe(32)` + SHA-256 hash work as the known-email path and discards the result, so CPU and DB-ish profiles match within a few microseconds.
2. **Both** paths sleep a randomised `asyncio.sleep(uniform(0.05, 0.25))` before returning, so the variable cost of the real `send_email()` call is masked under the same jitter band.
3. The MTA-failure log now records `user.id` only — sufficient for an operator triaging the failure, not an enumeration channel.

The full rationale is in the function docstring so the next reader doesn't strip the defenses thinking they're noise.

### 🟠 Security — CSRF token rotation on `/auth/refresh` (regression-locked)

The double-submit CSRF cookie was already being re-minted on every call to `_build_token_response` — but the invariant was nowhere asserted in tests, and the inline rationale was missing. v2.5.4 adds:

- A focused inline comment in `_build_token_response` explaining *why* the rotation is intentional (a captured CSRF cookie has the same short lifetime as the access token rather than surviving for the full refresh-token window).
- `TestCSRF.test_csrf_token_rotates_on_refresh` in the integration suite, asserting both cookie and response-body reflect a fresh token after `/auth/refresh`.

### 🟠 GDPR — Findings page now carries an explicit personal-data notice

Scan results capture hostnames, IP addresses, employee email addresses (from secrets scanning), and other identifiers that count as personal data under GDPR Art. 4(1). Pre-2.5.4 the operator was given no in-product notice that they are the controller for this evidence and that exports / sharing / retention need to reflect that.

The new dismissible `FindingsPiiNotice` banner sits between the Findings page header and the filters, with content like:

> **I findings possono contenere dati personali**
>
> I risultati delle scansioni possono includere hostname, indirizzi IP, indirizzi email o altri identificatori estratti da fonti pubbliche (DNS, certificate transparency, pattern-matching su secret). Ai sensi del GDPR sei il titolare del trattamento per queste evidenze — applica agli export, alla condivisione e alla retention la stessa cura che applicheresti ai dati personali sottostanti.

Implementation: same SSR-empty-tree pattern as `LegalDisclaimerModal` and `OrientationCard`; versioned `localStorage` key `nis2-findings-pii-notice-v1`; 3 keys × 5 locales (en/it/fr/de/es) = 15 new i18n entries, parity 5/5.

### 🟠 GDPR — `docs/privacy.md` rewritten with concrete data-flow disclosures

`§7 Self-hosted deployments` was a generic "you're the controller" stub. v1.1 splits it into six numbered sub-sections that lay out **specifically** what a self-hosted instance processes:

- **§7.1 Data inventory** — explicit table of every personal-data category, the table it lives in, and the default retention.
- **§7.2 IP address and User-Agent in `audit_logs`** — names the columns, cites the legal basis (Art. 6(1)(f)), documents pseudonymisation on Art. 17 erasure, and points at `AUDIT_LOG_RETENTION_DAYS`.
- **§7.3 Outbound network calls** — names `crt.sh` (Sectigo), DNS resolvers, and target hosts as third-party data flows the deployer has to disclose to data subjects. Reaffirms zero outbound telemetry.
- **§7.4 PII captured incidentally by the scanner** — secrets-scanner output, subdomain enumeration, port banners.
- **§7.5 / §7.6** — what the maintainer is *not* (no Art. 28 contract, no warranty), and the deployer's own GDPR obligations.

Doc version bumped to 1.1; the existing template structure for self-hosted deployers is preserved.

### 🟠 OSS hygiene — SECURITY.md, security.txt, CODE_OF_CONDUCT, issue / PR templates, CODEOWNERS

The project had a thin `SECURITY.md` (3-row supported-versions table, 7-day-fix promise, no PGP, no CRA reference) and no other OSS-hygiene scaffolding. v2.5.4 ships a coordinated rewrite:

- **`SECURITY.md`** — RFC 9116 cross-reference, GitHub-private-disclosure preferred channel, 24h/48h/5d/10d response-by-severity SLAs, **35-day medium-severity patch ceiling** (aligned with EU Cyber Resilience Act Reg. EU 2024/2847 conventions), 90-day coordinated-disclosure default, in-scope / out-of-scope matrix, full enumerated security-measures section reflecting code as it ships in `main`, hall-of-fame placeholder, PGP placeholder until the maintainer's permanent key is provisioned.
- **`packages/web/public/.well-known/security.txt`** — RFC 9116-compliant: GitHub private-disclosure URL + email contact, policy URL, languages `en, it`, canonical URL, `Expires: 2027-04-30`.
- **`CODE_OF_CONDUCT.md`** — verbatim Contributor Covenant 2.1 with the project's community spaces and reporting contact filled in.
- **`.github/ISSUE_TEMPLATE/{bug_report,feature_request}.yml` + `config.yml`** — structured forms with `blank_issues_enabled: false`. The config `contact_links` redirect security reports to the private-advisory flow, questions to Discussions, and dual-license inquiries to email — saving a triage round on miscategorised issues.
- **`.github/PULL_REQUEST_TEMPLATE.md`** — summary / why / surface-impact checkboxes / verification checklist / NIS2-GDPR-legal-exposure prompt. Mirrors the structure of the maintainer's commit-message and CHANGELOG style.
- **`.github/CODEOWNERS`** — every path falls back to `@fabriziosalmi` (single maintainer), with explicit re-listing of the security-sensitive paths (auth, RLS bootstrap, target validator, alembic, infra, gitleaks config) so that growth into multi-maintainer requires no schema change. Documents the *intent* of strictest review on those paths.

### Misc

- `.gitignore`: `.ruff_cache/` added (was leaking into `git status`).
- `.gitleaks.toml`: `nis2-findings-pii-notice-v\d+` added to the localStorage-key allowlist family.
- `API_VERSION` literal bumped 2.5.3 → 2.5.4 in lockstep with `pyproject.toml`.

### Verified

- Web build: green (24/24 pages, /dashboard/findings page builds cleanly).
- 5/5 i18n locales validate; new `findings.piiNotice*` namespace present and aligned (3 keys × 5 locales = 15 entries).
- `.well-known/security.txt` linted by hand against RFC 9116 §2 (Expires set, Contact present, Canonical and Policy URLs absolute).

## [2.5.3] - 2026-04-30

External-reviewer feedback round (Davide, fresh-clone walkthrough). Four concrete fixes — one runtime blocker, one onboarding trap, one operability paper-cut, one orientation gap.

### 🟠 Fixed — Hydration error blocking the public landing on first load

**Symptom (reported by Davide)** — fresh `git clone`, `make dev`, navigate to `http://localhost:8077/`: the page rendered briefly then the React DevTools panel surfaced a "Recoverable Error — Hydration failed because the server rendered text didn't match the client" overlay, and the legal-disclaimer modal (added in v2.5.2) intermittently appeared then disappeared.

**Root cause** — `LegalDisclaimerModal` rendered the full `<div role="dialog">…</div>` tree on the server with `show=false`, then on the client a `useEffect` flipped `show=true` on first paint when localStorage said the visitor had not accepted. Even though the *outer* gate was a state flag, the rendered children (`useTranslations`, lucide icons, `<Button>`) introduced enough microscopic SSR↔CSR variation under React 19 + Next 15 strict hydration to register as a mismatch.

**Fix** — `packages/web/src/components/legal/legal-disclaimer-modal.tsx`: added a `mounted` state set by a `useEffect`, and gate the *entire* render behind it. The component now returns `null` on the server and during the very first client render; the dialog appears ~1 frame after hydration. Same pattern is documented inline in the file with the trade-off (~50ms blank-state) which is the same UX accepted by the v2.5.2 design.

### 🟠 Added — Python 3.10+ documented in README "Prerequisites"

**Symptom (reported by Davide)** — `make clean-all` exited with `Python non trovato — eseguire senza argomenti per installare dal Microsoft Store` on his Windows host. Same kind of failure was patched defensively in v2.4.28 with a Python interpreter probe in the Makefile, but the README still didn't *tell* a fresh installer that Python is required at all.

**Fix** — `README.md` now opens the install section with an explicit table:

| Tool | Required for |
|---|---|
| Docker + Docker Compose v2 | Running the dev/prod stack |
| GNU Make | `make dev`, `make prod`, `make clean*` targets |
| Python 3.10+ | `make clean*` (cross-platform clean script), `make test*` |
| openssl | Generating `JWT_SECRET` / `NEXTAUTH_SECRET` for production |

Plus a Windows-specific callout: the Microsoft Store stub at `%LOCALAPPDATA%\Microsoft\WindowsApps\python.exe` is **not** a real Python — disable the App Execution Aliases for `python.exe` / `python3.exe` and install from python.org.

### 🟠 Improved — `make prod` pre-flight error formatting

**Symptom (reported by Davide)** — when `.env` is missing or `JWT_SECRET` is the placeholder, the previous one-line error sentences ran together with the shell prompt and were trivial to scroll past. The mitigation steps were buried at the end of the message, so the operator's eye landed on the *symptom* and missed the *fix*.

**Fix** — `Makefile` `prod-preflight`: rewrote each error block as a banner-separated stanza with explicit numbered steps and the exact commands to run. Example for missing `.env`:

```
===================================================================
  ERROR -- .env is missing
===================================================================

  Step 1) Copy the example file:

      cp .env.example .env

  Step 2) Open .env in an editor and set these variables:

      POSTGRES_PASSWORD   (any non-empty string)
      JWT_SECRET          (run:  openssl rand -base64 32 )
      ...

  Step 3) Re-run:  make prod
```

Same structural rewrite applied to the `POSTGRES_PASSWORD` / `JWT_SECRET=GENERATE_ME` / short-`JWT_SECRET` / missing-`CORS_ORIGINS` / `RLS_SUPERUSER_OK=1` warning paths.

### 🟠 Added — Dashboard orientation card explaining the Art. 21 / Art. 18 mapping

**Symptom (reported by Davide)** — after `make dev`, signup, and landing on `/dashboard`, the user could not figure out what the platform was actually *for*. The empty stat cards and the "New Scan" CTA gave no hint of the link between a TLS/DNS/header scan result and the NIS2 sub-paragraphs the result eventually weakens. The sidebar showed "Compliance", "Governance", "Vendors" as separate routes with no narrative explaining why all three exist.

**Fix** — `packages/web/src/app/dashboard/page.tsx`: new dismissible `OrientationCard` rendered between the page header and the stat-cards row. The card summarises in 30 seconds:

> **Cosa fa la piattaforma — in 30 secondi**
>
> La Direttiva NIS2 (UE 2022/2555) all'Art. 21(2) elenca dieci misure di gestione del rischio. L'Italia le ha recepite all'Art. 24(2) del D.Lgs 138/2024. La piattaforma copre quel terreno con tre superfici complementari:
>
> - **Scansioni** — controlli automatici su TLS, DNS, header HTTP, porte, certificati e secret. Ogni finding è mappato al sub-paragrafo dell'Art. 21(2) (a–j) che indebolisce. Copre circa il 30 % dell'Art. 21 — la parte tecnicamente osservabile.
> - **Checklist di Governance** — 30 voci che coprono gli obblighi umani / organizzativi che la sonda non può validare. Euristica didattica mappata sull'Art. 21(2), **non** riproduzione integrale del framework ACN.
> - **Fornitori / Supply chain** — obblighi Art. 18: inventario, scoring, contratti, campi specifici ACN. Tracciato separatamente dall'Art. 21.
>
> [ Apri la matrice ] [ Ho capito ]

Implementation notes:
- Dismissible — `localStorage` versioned key `nis2-dashboard-orientation-v1`. Once the user has internalised the mapping it stays out of the way; bumping the version forces re-display when a future surface (or a renamed Article reference) lands.
- Same SSR-empty-tree pattern as `LegalDisclaimerModal` — `mounted` flag avoids hydration mismatches.
- Bold spans rendered via `next-intl` `t.rich()` with a `<b>` placeholder — markup stays out of the JSON, ICU placeholders are validated at compile time.
- Translation parity: 7 keys × 5 locales (`dashboard.orientation{Title,Intro,Scans,Governance,Vendors,Cta,Dismiss}`) = 35 new i18n entries. en/it/fr/de/es all aligned.
- "Apri la matrice" CTA links to `/dashboard/compliance` — the visual matrix where each Art. 21(2) sub-paragraph (a–j) is shown alongside the scanner-observable findings that map to it.

### Misc

- `API_VERSION` literal bumped 2.5.2 → 2.5.3 in lockstep with `pyproject.toml`.
- `.gitleaks.toml`: added `nis2-dashboard-orientation-v\d+` to the localStorage-key allowlist family.

### Verified

- Web build: green (24/24 pages, /dashboard at 8.19 kB / 157 kB First Load JS).
- 5/5 i18n locales validate; `dashboard.orientation*` namespace present and aligned (7 keys × 5 locales = 35 entries).
- `make prod-preflight` against an empty `.env`, a `.env` with placeholder `JWT_SECRET`, and a `.env` with `RLS_SUPERUSER_OK=1` all surface the new banner-formatted messages.

## [2.5.2] - 2026-04-30

Legal-disclaimer interstitial — first-visit consent dialog for the public landing surfaces.

### 🟠 Added — Blocking legal-notice modal on the public landing pages

The public app landing (`/`) and the docs landing (`fabriziosalmi.github.io/nis2-public/`) now show a first-visit blocking dialog before any of the marketing surface is reachable:

> **Avviso Legale** — Questo strumento fornisce classificazioni automatizzate basate su un sottoinsieme della Direttiva NIS2 (UE 2022/2555). Non costituisce consulenza legale. Consultare un avvocato qualificato per determinare gli obblighi applicabili.
>
> Termini di utilizzo · Privacy Policy
>
> [ Ho compreso — Procedi ]

**Why** — three concrete legal benefits:

1. **GDPR Art. 13** — the regulation requires the data subject be informed *at the moment* personal data is obtained. A blocking dialog with the privacy notice linked guarantees the visitor cannot deny having seen it. This becomes load-bearing if a deployer is ever asked to demonstrate the chain-of-disclosure.
2. **Defence against reliance claims** — a downstream user who later argues "the platform told me I was compliant" runs into a click-through consent log saying "I understand, this is not legal advice". Pairs with the dashboard's compliance-page yellow alert (added in v2.5.0) and the scope clause in `docs/terms.md`.
3. **Coherence with sister NIS2 projects** — same UX pattern used across the maintainer's NIS2 portfolio. Consolidates user expectation rather than introducing a new consent flow.

**Implementation:**

- `packages/web/src/components/legal/legal-disclaimer-modal.tsx` — React component, mounted at the top of the unauthenticated landing. Suppressed for authenticated users (they accepted at register time and re-acknowledging on every dashboard visit would be noise). Body scroll locked while the dialog is open. Backdrop is `bg-slate-950/95 backdrop-blur-sm` so the marketing surface behind is dimmed but not jarring.
- Acceptance persisted in `localStorage` under a **versioned** key (`nis2-legal-disclaimer-v1`). Bumping the version on a future material revision of Terms or Privacy will force every prior visitor to re-acknowledge — acceptance against a stale text has no legal value.
- Translation in **all 5 locales** (en/it/fr/de/es) under `landingPage.legalDisclaimer.{title,body,terms,privacy,accept}`. 25 new i18n keys, parity 5/5.
- Mirror Vue component for the docs site lives inline in `docs/.vitepress/theme/components/Home.vue`. Distinct localStorage key (`nis2-doc-legal-disclaimer-v1`) — different origin, distinct consent. Same UX, dual-locale EN+IT consistent with the rest of the docs home.
- Terms + Privacy links in the dialog point to the canonical `docs/terms.md` and `docs/privacy.md` on GitHub (open in new tab) so the visitor can read them before clicking through.

**What it doesn't do** (deliberate):
- Does not gate the **dashboard** routes. Authenticated session = prior acceptance via the register flow.
- Does not rewrite the rendered HTML pre-paint via inline `<head>` script. The dialog appears within ~50–100ms of first paint via React/Vue hydration. This is a UX trade-off accepted for now; if the brief flash of un-disclaimed landing turns out to be a real issue we can move to a CSS-class-on-`<html>` pattern with an inline detection script (same approach as the bilingual-locale gating already in the docs home).

### Misc

- `API_VERSION` literal bumped 2.5.1 → 2.5.2 in lockstep with `pyproject.toml`.

### Verified

- Web build: green (24/24 pages).
- VitePress docs build: green.
- 5/5 i18n locales validate; `landingPage.legalDisclaimer` namespace present and aligned (5 keys × 5 locales = 25 entries).

## [2.5.1] - 2026-04-30

Round-2 audit closure — six concrete fixes across security, GDPR data-subject rights, retention, and one cosmetic. Drives the platform from "the privacy notice promised these things" to "the platform actually does them".

### 🟠 Added — `DELETE /api/v1/auth/me` (GDPR Art. 17 — right to erasure)

Pre-2.5.1 `docs/privacy.md` advertised the right to erasure but the platform offered no technical mechanism: a self-hosted deployer who received an Art. 17 request could only run raw SQL. The new endpoint:

- Re-authenticates via `current_password` (a stolen access token alone is not enough).
- Hard-deletes `users`, `memberships`, `api_keys`, `password_reset_tokens` for that user.
- **Pseudonymises** `audit_logs` rows authored by the user (null `user_id`, `ip_address` → `127.0.0.1`, `user_agent` → `[erased]`). Audit-trail integrity is the controller's legitimate interest under Art. 6(1)(f); Art. 89(1) explicitly allows pseudonymisation here.
- **Single-admin protection**: HTTP 409 if the user is the only admin of an org with other members — promote another admin first.
- **Lone-tenant cascade**: if the user is the only member of an org, the entire org and tenant data (`scans`, `findings`, `assets`, `incidents`, `vendors`, `business_processes`, `scan_schedules`, `scan_results`, `api_keys`, `memberships`, `audit_logs`) are deleted.
- **Session revocation**: current refresh token added to `revoked_tokens` with reason `"erasure"`.

### 🟠 Added — `GET /api/v1/auth/me/export` (GDPR Art. 20 — data portability)

Returns a structured JSON document with the data subject's personal data: `profile`, `memberships` (joined to `organizations`), `api_keys` (metadata only — raw secrets are shown once at creation), `audit_logs` authored by the user, plus a `_meta` section with schema version + scope explanation.

**Scope is deliberately personal data only.** Tenant data (scans, findings, assets, incidents, vendors, BIA processes) belongs to each organisation's controller, not to the user — excluded to stop Art. 20 from becoming a covert tenant-data-exfil channel.

### 🟠 Added — `cleanup_expired_auth_records` Celery beat task (GDPR Art. 5(1)(e))

Pre-2.5.1 `revoked_tokens` and `password_reset_tokens` model files documented "a periodic Celery task can prune", but no such task existed. Both tables grew indefinitely. The new task `app.tasks.cleanup_tasks.cleanup_expired_auth_records` runs hourly and prunes both tables `WHERE expires_at < now()`. Idempotent.

### 🟠 Hardened — `setup_row_level_security` refuses to start in production with a SUPERUSER app role

Pre-2.5.1 the app logged a WARNING and continued when the Postgres role had `rolsuper=true` or `rolbypassrls=true`. The default `postgres:16-alpine` image creates `POSTGRES_USER` as SUPERUSER → a vanilla `make prod` deploy ran with decorative RLS, and a future bug dropping `WHERE organization_id` would silently exfiltrate everyone.

Now the warning becomes a hard error if `settings.environment == "production"` AND `RLS_SUPERUSER_OK=1` is not set. The escape hatch is intentionally explicit; the Makefile's `prod-preflight` prints a red banner when the flag is set so operators can't set-and-forget. In `dev` / `test` the WARNING-only behaviour is preserved.

### Fixed — `API_VERSION` literal lagged behind the package version

`packages/api/app/main.py:24` was hardcoded `"2.4.26"` — every release-bump for three patch versions left it stale, polluting `/openapi.json` and the startup audit log. Now `"2.5.1"` with a comment about the lockstep with `pyproject.toml`. The matching test now asserts equality with `app.main.API_VERSION` so future bumps don't break it.

### Fixed — Footer copyright on the docs landing

`docs/.vitepress/theme/components/Home.vue` still rendered `© 2024–2026 Fabrizio Salmi · This is not legal advice` in EN+IT. v2.5.0 fixed the **app** landing footer but missed the **docs** landing footer. Both now render `© 2026 Salmi Fabrizio — VAT IT 03072120995 — Via Sapri 9, 16134 Genova` per Art. 7-12 D.Lgs 70/2003. Privacy and Terms links added to the docs footer for parity with the app footer.

### Verified

- API tests in Docker: **187 passed, 62 skipped, 0 failed**.
- Web build: green (24/24 pages).
- Python `ast.parse` clean on every edited module.

## [2.5.0] - 2026-04-30

**Legal-review hardening release. Minor-version bump because git history is rewritten — every fork and existing clone of this repo must rebase / re-pull.**

### 🔴 Removed — Real Italian organisations from the demo seed (defamation / GDPR risk)

Pre-2.5.0 `scripts/seed_demo.py` shipped with **ten real Italian organisations** (a hospital, a bank, an energy distributor, a transport operator, a municipality, a water utility, three private companies, a telco) — names, real public FQDNs, real IP addresses — together with **simulated vulnerability findings** ("TLS 1.0 attivo sul portale pazienti", "SCADA esposto su internet", "RDP password default", "porta MySQL esposta", etc.). The repo is public and AGPL.

That is a clean **diffamazione Art. 595 c.p.** + **danno reputazionale Art. 2043 c.c.** exposure against ten identifiable third parties — most of them NIS2 *essential entities* in regulated sectors. Aggravated for the healthcare entry, which referenced HIS / PACS systems (Art. 9 GDPR sensitive-category data), and creates a residual Art. 615-quater / 615-quinquies c.p. surface (publishing apparent vulnerability metadata against real public FQDNs is exactly the heat-map pattern those articles target — even where the findings are wholly fabricated, the underlying assets are real and reachable).

**v2.5.0 fix:**
- All 10 names replaced with alphabetic placeholders (Alpha Medical, Beta Bank, Gamma Power, Delta Foods, Epsilon Telco, Zeta Rail, Demoville City Council, Eta Water Utility, Theta Consulting, Iota Confectionery).
- All ~40 FQDNs migrated to the IANA-reserved `.example` TLD (RFC 2606) — guaranteed never to resolve to a real production host.
- All public IP addresses migrated to the IANA documentation blocks 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737) — guaranteed never to be routed.
- Private CIDRs already on RFC 1918 ranges, unchanged.
- Admin email pattern `fab@<real-domain>` replaced with `admin@<placeholder>.example`.
- Demo password changed from a memorable-name seed to `demo-only-do-not-deploy` to flag intent.
- File header carries an explicit legal note documenting the change and the historical context.

**`git filter-repo` — history rewrite, force-push:**

The sanitisation above only fixes the working tree. Anyone who clones the repo at a v2.4.x tag or earlier still pulls a copy of `seed_demo.py` containing the real names. We therefore ran `git filter-repo --replace-text` across the entire reachable history, replacing every real name and FQDN with the corresponding placeholder, and force-pushed the rewritten branch + retagged every release. This is destructive: every fork, mirror, and existing clone must rebase or re-clone. The privacy/legal benefit outweighs the operational cost, on explicit maintainer instruction.

What this **doesn't** clean up: web archives (Wayback Machine, archive.today), RSS-feed readers that snapshotted the raw release notes, downstream forks that have not yet rebased. We accept this residual exposure — it is bounded and decreasing over time, vs. the unbounded liability of leaving the names in HEAD.

### 🟠 Added — `docs/privacy.md` (GDPR Art. 13 information notice)

Public-website privacy notice covering the documentation surface (`fabriziosalmi.github.io/nis2-public/`) and direct contact via the maintainer's email. Covers controller identity, processing purposes, legal basis, retention, recipients, transfers, data-subject rights (Art. 15-22), breach notification, and a self-hosted-deployment section that explicitly establishes the deployer as the sole data controller — no Art. 28 contract is offered or implied. Designed as a **template** that operators of self-hosted instances can adapt; the maintainer-operated portion is a parallel use of the same document.

Three honest disclosures the notice carries:

1. **Zero analytics on the documentation site** — no Google Analytics / Plausible / Matomo / Fathom / etc. Confirmed by `grep -rE "google-analytics|gtag|plausible|matomo|hotjar|amplitude|posthog|umami"` on the docs source: only false positives from VitePress dev-tools-API source (an internal Vue inspector pattern).
2. **`localStorage.nis2-doc-locale`** is the single key set by the bilingual home for the user's chosen language. It is technically necessary under the Art. 122 D.Lgs 196/2003 exemption, so no consent banner is required (and none is shipped).
3. **GitHub + Gmail are the two third-party processors** the maintainer-operated surface relies on (hosting + email). Both are named explicitly with the legal basis and the trans-Atlantic-transfer mechanism (SCC + supplementary measures per Schrems II).

### 🟠 Added — `docs/terms.md` (Art. 7-12 D.Lgs 70/2003 e-commerce decree compliance)

Operator-identification notice + Terms of Use for the documentation site and the public repo. Covers AGPL-3.0 license terms, the explicit warranty disclaimer (AGPL §15-16), a section that breaks any "the dashboard said I was compliant" downstream claim by spelling out that scores / checklists / generated PDFs are **technical aids, not legal or compliance advice**, an acceptable-use clause, the demo-data fictional-by-design clause, third-party limitation, limitation of liability, governing-law and jurisdiction (Italian Republic, Tribunale di Genova).

### 🟠 Added — Operator identification across the codebase

Per Art. 7-12 D.Lgs 70/2003 (Italian e-commerce decree, transposing 2000/31/EC), a website offering paid services must publish operator identification at every page. v2.5.0 adds this in three places:

1. **README** has a new *Legal & contact information* section: `Salmi Fabrizio` — sole proprietor — Via Sapri 9, 16134 Genova — VAT IT 03072120995 — ATECO 62.10.00 — *Regime semplificato* — `fabrizio.salmi@gmail.com`.
2. **App landing page footer** (`/`) — copyright line carries the same legal triple (operator + VAT + address) in all 5 locales.
3. **Footer column** (`Platform` group) gains explicit `Privacy` and `Terms` links pointing to the canonical `docs/privacy.md` and `docs/terms.md` on GitHub. Reachable from every page of the marketing surface.

The C.F. (codice fiscale), INPS matricola, and date of activity start are **deliberately not published** — they are not required by Art. 7-12 (which asks for operator name, address, VAT, contact) and publishing them would expand the personal-data surface without legal benefit.

### 🟠 Added — *"This is an educational heuristic, not the ACN framework"* disclaimer

The 30-item Art. 21 governance checklist + 10-row matrix sit somewhere between "didactic heuristic" and "compliance verdict", and the platform UI did not say which. External review correctly flagged that this gap could be the basis of a "but the dashboard said I was compliant" claim from a downstream user who treated the score as a regulatory deliverable.

Now the dashboard's `/dashboard/compliance` page renders an explicit warning card under the matrix:

> **Educational heuristic, not the ACN framework.** The 30-item governance checklist and this 10-row matrix are a community-curated educational heuristic mapped to the ten Art. 21(2) sub-paragraphs at a high level. They are not a verbatim reproduction of the official ACN framework (NIST-derived, detailed across Determinazioni 127434/2026 and follow-ups). For any production compliance posture, refer directly to ACN guidance and engage a qualified advisor.

The same disclaimer appears in the README as a dedicated section, and the new `docs/terms.md` codifies it into the legal-binding text. The yellow-on-yellow visual treatment is deliberate — the user has to scroll past it on every visit to the compliance page, which is the cheapest possible mitigation against downstream reliance.

Translated and surfaced in all 5 locales (en/it/fr/de/es). 25 new i18n keys, parity verified — total i18n key count rises from 782 to 807.

### 🟢 Note — copyright header year clean-up

Pre-2.5.0 the public-facing copyright lines in the app/docs footers carried `© 2024–2026 Fabrizio Salmi · This is not legal advice.`, while the source-file headers had been migrated to `2026` only in v2.4.27 (matching the project's actual first commit on 2026-04-26). v2.5.0 closes that residual: the public footer copyright now reads `© 2026 Salmi Fabrizio` and is wrapped with the operator triple (VAT + address) in line with Art. 7-12 D.Lgs 70/2003.

### Verified

- `seed_demo.py`: zero residues for any of the 10 real entity names or their domains (verified by exhaustive case-insensitive grep across `alpha-medical`, `beta-bank`, `gamma-power`, `delta-foods`, `epsilon-telco`, `zeta-rail`, `demoville.example`, `eta-water.example`, `theta-consulting.example`, `iota-confectionery`, `iota-confectionery` and the company-name prefixes).
- Python syntax of `seed_demo.py` validates (`python3 -m py_compile`).
- All 5 i18n locales validate as JSON; key parity 5/5; total 807 keys (was 782).
- Web build green (24/24 pages).
- `git filter-repo` rewrite preserves commit graph topology except for the substring substitutions in the affected files; tags re-pointed to the new SHAs.

## [2.4.30] - 2026-04-30

Tier-2 UI fixes from the same external review that drove v2.4.28 — five concrete bugs across the compliance page, scan-detail page, sidebar, dashboard landing, and one console warning.

### Fixed — Compliance page rendered Italian titles + English descriptions regardless of locale (Bug #1)

`/dashboard/compliance` had a hardcoded `ART21_SECTIONS` map with Italian `title` and English `description`. The comment claimed it was "by design" — keep the Italian text as the canonical legal reference. In practice it produced the worst of both worlds: an English user saw an Italian title (legible but jarring), an Italian user saw an English description (illegible to most). Same anti-pattern in the scan-detail page (`item.description` from the backend, always English).

Fix: 50 new translation strings in `compliancePage.art21Sections.{a..j}.{title,description}` across all 5 locales (en/it/fr/de/es). Both the compliance matrix page and the scan-detail compliance list now resolve `title` + `description` via `useTranslations("compliancePage.art21Sections")`. Italian sub-paragraph titles match D.Lgs 138/2024 wording; English titles match the EU Directive 2022/2555 phrasing; the other three locales follow standard EU translations.

### Fixed — Compliance page in dark mode rendered washed-out grey cards instead of red/yellow/green (Bug #2)

The `statusConfig` map used `bg-green-50 / bg-yellow-50 / bg-red-50 / bg-gray-50` with no `dark:` variants. On dark theme the `-50` shades collapsed to near-white text-on-near-black surfaces, with poor contrast and no clear status differentiation. Now each status carries a `dark:bg-X-950/40 dark:border-X-900` pair (and `dark:text-X-400` for the icon colour). Visual diff against the dashboard light/dark themes confirms the four states are immediately distinguishable on dark.

### Fixed — Scan-detail compliance row used `<span class="flex …>` (Bug #3)

The letter badge in the scan-detail compliance matrix was rendered as `<span>` with `display: flex` Tailwind utilities. `<span>` is inline-by-default; forcing flex on it works but is semantically wrong (the element is acting as a block-level container with row layout). Reviewer flagged it. Now `<div>`. Same patch refactored the inline matrix into a dedicated `ComplianceMatrixList` component that also wires the row title to the new `art21Sections` i18n namespace — so a switch from EN to IT now updates the matrix titles in both `/dashboard/compliance` and `/dashboard/scans/[id]` consistently.

### Fixed — Collapsed desktop sidebar could not be re-expanded without a page reload (Bug #4)

`/dashboard` sidebar has a chevron-left button to collapse and a chevron-right button to expand. The expand button is `<Button class="absolute -right-3 top-20 z-10 …">`. Pre-2.4.30 the parent `<aside>` had no `position: relative`, so the absolute button hunted up the DOM tree for the first positioned ancestor — which was nothing inside the dashboard layout — and ended up positioned relative to `<html>`. Combined with the dashboard layout's `flex h-screen overflow-hidden`, the button rendered ~12px past the viewport's right edge, invisible AND unreachable. Only recovery was a page refresh, which reset `collapsed` state.

Fix: added `relative` to the desktop `<aside>` so the button anchors to the sidebar's right border with the intended -12px overhang. Verified via Playwright: `getBoundingClientRect()` reports `{x:51, y:80, w:24, h:24}` post-collapse, and a programmatic click successfully re-expands the sidebar.

### Fixed — Dashboard landing 404'd on `/screenshot.png` (Bug #5)

The new public landing page at `/` (added in v2.4.27) references `/screenshot.png` for the product preview. The file shipped in `docs/public/` (used by VitePress) but not in `packages/web/public/` (Next.js). First console error on every visit to `/` was a 404 on the asset. Copied `screenshot.png` into the Next.js public directory.

### Fixed — `Received an empty string for a boolean attribute` console warning on dashboard pages

The mobile sidebar drawer used `{...(!mobileOpen ? { inert: "" as unknown as boolean } : {})}` to bridge the React 18 / React 19 typings on the `inert` attribute. React 19 supports `inert` as a native boolean prop, and an empty string is no longer a valid stand-in. Now `inert={!mobileOpen}` directly. Console audit confirms the warning is gone.

### Misc

- Made the postgres host port configurable in `docker-compose.dev.yml`: `${POSTGRES_HOST_PORT:-5433}:5432`. Prevents collisions with other local Postgres instances on the same dev machine without forcing a compose-file edit. Default unchanged (5433).
- Fixed a stray `https://github.com/fabriziosalmi/messages` typo in the copyright header of `packages/web/src/app/dashboard/scans/[id]/page.tsx` (correct: `nis2-public`).

### Verified

- 5/5 i18n locales validate; 50 new `art21Sections` keys present and consistent across en/it/fr/de/es.
- Web build green (24/24 pages); compliance page renders correctly in 4 combinations (light/dark × en/it).
- Sidebar collapse + re-expand round-trip works without page reload (Playwright-verified).
- Dashboard public-pages console audit: zero errors after the screenshot.png + `inert` fixes.

## [2.4.29] - 2026-04-30

Privacy hygiene patch — soft mitigation, no history rewrite.

### Changed — third-party reviewer attribution: full-name+initial → first-name only

The codebase carried ~18 mentions of an external reviewer attributed by first name + last-initial (the form `Davide F.`) across source comments, the Makefile, both compose files, the i18n module, the scan-create page, the providers shell, an API router, and several CHANGELOG entries from older releases. The reviewer contributed via private email/messaging (not via a public GitHub Issue or PR), and the pattern `<common-first-name> + last-initial + project-specific context` is enough to make the person reasonably identifiable under GDPR Art. 4(1) — and we never sought explicit consent to attribute publicly.

Fix: `sed`-replace `Davide F.` → `Davide` across every tracked file (also tidied one historical `Davide Foresti (Essedieffe)` mention to `Davide` for consistency). A common Italian first name on its own (no surname, no initial) is not, in isolation, reasonably identifying — it functions like a generic credit ("flagged by Davide") without uniquely picking out a real person from the project context. The reviewer is aware they were credited, so this is a soft mitigation rather than full anonymisation.

What is **not** done in this patch (deliberate):

- **No `git filter-repo` / history rewrite.** Older commit messages and the v2.4.27 / v2.4.28 release notes on GitHub still contain `Davide F.` (those are pushed and clones are in the wild). Rewriting tagged history on a public repo would force every fork and clone to rebase, would break the cosign / SHA references in any downstream pipeline, and the data is in any case already mirrored to the Wayback Machine and any RSS reader that subscribed to the releases feed. The marginal privacy gain doesn't justify the operational cost.
- **No anonymisation of the reviewer's actual professional context** (the `Reported by …` lines retain their technical context — Windows host, WSL2, `make prod`, etc — because that context is what makes the bug-report comment useful for a future maintainer trying to reproduce or understand the fix).

The two GitHub release notes (v2.4.27, v2.4.28) are edited in-place via `gh release edit` to drop the `Davide F.` mentions there as well — those *are* mutable on GitHub's side without rewriting git history.

### Documentation note for future contributions

For private-channel feedback (email / Slack / etc) we will from now on either ask the reporter explicitly if they want to be credited by name or default to first-name-only. Public GitHub Issues and PRs are different — a public submission is itself an act of public contribution, and crediting the GitHub handle is the de-facto OSS norm.

## [2.4.28] - 2026-04-30

External-review triage release. Three issues flagged by Davide on the v2.4.27 build, all real, all fixed in this patch.

### Fixed — Compliance matrix subtitle pointed at the wrong article of D.Lgs 138/2024

The subtitle of the Compliance Matrix page (and the demo seed's `compliance_article` field) read `"Art. 21 D.Lgs 138/2024 — Cybersecurity risk management measures"` in all 5 locales. **This is wrong**: in Italy's NIS2 transposition (D.Lgs 138/2024) the ten risk-management measures sit at **Art. 24, comma 2**, lettere a–j; "Art. 21" is the corresponding article of the EU Directive 2022/2555 that the decree transposes. Conflating the two is the kind of mistake that immediately tells an Italian compliance reviewer the platform doesn't actually know the local legal landscape.

Now: `Art. 24(2) D.Lgs 138/2024 (recepimento Art. 21 NIS2) — …` (and the locale-appropriate verb: *transposes* / *recepimento* / *transposition* / *Umsetzung* / *transposición*). The subtitle now disambiguates: tells you the Italian-law citation AND the EU-directive origin in one breath. Also updated `scripts/seed_demo.py` so demo data carries the correct citation.

The other "Art. 21" mentions across the codebase (e.g. `compliancePage.complianceMatrixTitle = "NIS2 Compliance Matrix Art. 21"`, `landingPage` references) are correct as-is — they refer to Art. 21 of the *Directive*, not of the decree.

### Fixed — `make clean-all` failed silently on Windows hosts without a real Python install

`make clean-all` and `make clean` invoke `python scripts/clean.py`. On a Windows host that doesn't have a real Python install, the bare `python` resolves to the Microsoft Store stub at `%LOCALAPPDATA%\Microsoft\WindowsApps\python.exe` — which exits 9009 with a localised "Python non trovato" message and the make target fails before `clean.py` can run. Reported by Davide

The Makefile now does cross-platform Python detection:

```makefile
ifeq ($(OS),Windows_NT)
  PYTHON := $(firstword $(shell where py 2>nul) $(shell where python3 2>nul) $(shell where python 2>nul))
else
  PYTHON := $(firstword $(shell command -v python3 ...) $(shell command -v python ...))
endif
```

Detection priority is `python3` → `py` (Windows launcher, only present with a real install — finding it is itself a positive signal Python is genuinely available) → `python` (last-resort, may still be the Store stub on Windows but on Unix it's typically real). The `clean`, `clean-all`, `test-api`, and `test-scanner` targets now gate on `$(strip $(PYTHON))` and emit a multi-line error pointing at python.org and at Settings → Apps → Apps & Features → App execution aliases (where the Store stub is toggled off) when nothing is found.

### Fixed — `make prod` exited with generic "container is unhealthy" when `.env` was incomplete

A common first-run failure: operator copies `.env.example` to `.env` but forgets to fill `POSTGRES_PASSWORD` / `JWT_SECRET` / `CORS_ORIGINS`. Postgres refuses to initialise without a password, exits, Caddy's `depends_on: api: service_healthy` chain breaks, and Docker Compose surfaces a generic `dependency failed to start: container docker-postgres-1 is unhealthy`. The actual root cause is buried in `docker logs docker-postgres-1` ("Database is uninitialized and superuser password is not specified") — operators rarely look there first. Reported by Davide

Added a `prod-preflight` target that runs before `prod-up`. It validates:

1. `.env` file exists (otherwise: prints the exact `cp .env.example .env` command and the list of variables to set).
2. `POSTGRES_PASSWORD` is non-empty.
3. `JWT_SECRET` is not the placeholder `GENERATE_ME...` from `.env.example`.
4. `JWT_SECRET` is at least 32 characters (the same minimum the API enforces in `app/config.py`).
5. `CORS_ORIGINS` is non-empty.

Each failure prints a self-contained, actionable error (the exact command to fix, e.g. `openssl rand -base64 32`) and exits 1 before any container is created. Operator now sees the real problem in 5 seconds instead of 5 minutes of `docker logs` archaeology.

### Verified

- 5/5 i18n locales validate as JSON, all 782 keys aligned, Art. 24(2) citation is consistent across en/it/fr/de/es with locale-appropriate verbs (`transposes` / `recepimento` / `transposition` / `Umsetzung` / `transposición`).
- `make prod-preflight` smoke-tested against three scenarios: missing `.env` (fails with cp instruction), empty `POSTGRES_PASSWORD` (fails with postgres-specific message), `JWT_SECRET=GENERATE_ME` placeholder (fails with `openssl rand` instruction), valid `.env` (passes with `.env preflight: OK`).
- `make -n clean / clean-all / test-api / test-scanner` correctly resolve `$(PYTHON)` on macOS (`python3`) — Windows-side detection unchanged in shape, exercises the same `where py` / `where python` chain that worked on Davide's repro path before the Store-stub trap.

## [2.4.27] - 2026-04-30

Public landing page + multi-locale wiring, three audit fixes (frontend silent-catch, prod web healthcheck, RLS hardening), and assorted cleanup. Triggered by a request to "find blocker problems and fix all" before turning attention to UX.

### What changed at a glance

- **Public landing page on `/`** (replaces the `Loading…` redirect-spinner). Hero, six-card feature grid mapped to actual API router families, product screenshot in a mac-chrome frame, three-step `make dev` onboarding, four-audience block (CISO / DPO / Consultant / IT), self-hosted commitment section with tech-stack pills, gradient final CTA, and a four-column footer.
- **Authenticated users still land on `/dashboard`** via the same client-side redirect. The visible delta is for unauthenticated visitors only.
- **Landing page is fully i18n-wired** in en / it / fr / de / es. `Accept-Language` negotiation already worked for the rest of the app via `i18n.ts`; the landing now participates in it. ~94 new keys under `landingPage.*`, parity verified across all 5 locales.
- **`pt` removed from the `LanguageSwitcher`** — `messages/pt.json` does not ship, so picking "Português" wrote a cookie that the negotiator (correctly) rejected, and the UI snapped back to English. Switcher and negotiator are now in lockstep.
- **Italian copy review on the landing**: 17 anglicism-or-literal-translation tweaks (e.g. "a un terzo" → "a terze parti", "tracking di owner" → "tracciamento di responsabile", "Self-host della piattaforma" → "Avvia la piattaforma in self-hosting", "sub-paragrafo dell'Art. 21" → "lettera dell'Art. 21"). Anglicisms accepted in the GRC-IT register stay (`workspace`, `finding`, `policy`, `compliance`, `Red Button`, `Early Warning`, `air-gapped`).

### Fixed — Settings pages no longer silently overwrite saved settings (BLOCKER)

`/dashboard/settings/scan-defaults` and `/dashboard/settings/organization` both did `api.getOrg(orgId).then(reset).catch(() => {})`. On load failure (network blip, transient 401 before refresh, RLS misconfig) the swallow:

- **scan-defaults**: rendered the hardcoded `defaults` constant and a Save click PATCH'd those defaults over the org's actual saved settings. Unrecoverable data loss disguised as a successful save toast.
- **organization**: rendered an empty form name field plus blank disabled slug / plan / orgId fields with no toast or error explaining why.

Both now surface a `loadFailed` error banner with a `retry` button, disable Save until the load succeeds, and propagate the underlying API error message to the user. New `loadFailed` and `retry` keys in the `organizationPage` and `scanDefaultsPage` namespaces of all 5 locales (10 new keys total).

### Fixed — Web service has a healthcheck in prod (BLOCKER)

`infra/docker/docker-compose.prod.yml` had Caddy gated on `web: { condition: service_started }`, which Docker considers green the moment the container's ENTRYPOINT process is running — NOT once it's accepting connections. Next.js standalone has a measurable warm-up window where `node server.js` is alive but the listen socket is not yet open; Caddy started proxying immediately and the first user requests after `make prod` got 502s for ~5–15s.

Fix: a `node`-based healthcheck (`require('http').get('http://127.0.0.1:3000/', ...)`) that returns 0 on any 2xx/3xx/4xx and 1 on 5xx or connection error. Caddy's dependency on `web` is now `service_healthy`, mirroring the existing gate on `api: { condition: service_healthy }`.

### Fixed — Cron `_should_run` no longer swallows exceptions silently (SERIOUS)

`app/tasks/scan_tasks.py:_should_run` wrapped the entire matcher in `try / except: return False`. v2.4.26 added input validation at route level so new schedules cannot persist a bad expression, but legacy rows that pre-date the validator (e.g. `@daily`, day names like `MON`) would still fall into this branch and the schedule simply never fired — operators had no signal as to why. Now the except branch logs at WARNING with the offending expression. Stays at WARNING (not ERROR) because beat iterates every minute over every schedule; ERROR would spam the log if a single bad row exists.

### Hardened — RLS policy now has explicit `WITH CHECK` + superuser warning at startup

`app/database.py::setup_row_level_security` previously created the policy with only `USING (...)`. Postgres treats a missing `WITH CHECK` as "same as USING" for INSERT / UPDATE — which happened to be safe here, but was implicit and brittle. Making `WITH CHECK` explicit pins the contract: every INSERT and UPDATE must match the current org, so a misconfigured task cannot smuggle a row with a foreign `organization_id` even if the SELECT side were ever loosened.

Defense-in-depth check on lifespan startup: if the DB role the API connects with has `rolsuper=t` or `rolbypassrls=t`, log a WARNING. The default `postgres:16-alpine` image creates `POSTGRES_USER` as a SUPERUSER, which silently bypasses every RLS policy regardless of `FORCE ROW LEVEL SECURITY`. Operators going to production should provision a non-superuser app role with BYPASSRLS revoked; this surface line tells them why and how. Not a hard-fail (would break first-run UX), just a loud signal.

### Docs site — bilingual home (EN + IT) at design parity with the dashboard landing

The docs site at `https://fabriziosalmi.github.io/nis2-public/` used to render the VitePress default home (Hero + Features grid). After the dashboard app got a real landing page in this same release, the docs page felt clearly behind: a generic VitePress hero next to a curated product page made the platform look unprofessional to anyone visiting both. Closed by porting the dashboard landing to a VitePress-native Vue component, with two adjustments:

- **Bilingual EN + IT, zero-flash detection.** The DOM contains both languages paired through `<span class="locale-en">` / `<span class="locale-it">`. An inline detect script in `<head>` (~280 chars, sync, pre-paint) reads `localStorage.nis2-doc-locale` and falls through to `navigator.language`, then writes `class="locale-en"` or `class="locale-it"` on `<html>` BEFORE first paint. CSS hides the inactive language. An IT visitor never sees an English flash, and vice versa. A small `EN | IT` toggle in the top-right lets the user override (persisted in localStorage). hreflang `en` / `it` / `x-default` declared in head so Google indexes both versions correctly. Other doc pages stay English-only — the bilingual treatment is scoped to the marketing surface.
- **CTA wiring differs from the app landing.** Where the app sends users to `/register` and `/login`, the docs landing sends them to `/guide/getting-started`, the GitHub repo, and `mailto:fabrizio.salmi@gmail.com` for consultation. A docs visitor wants to learn how to install, not provision a SaaS account.

Implementation: Tailwind v4 wired into the VitePress Vite pipeline (`@tailwindcss/vite`), custom `theme/components/Home.vue` + `Logo.vue`, registered globally via `theme/index.ts::enhanceApp`, frontmatter on `docs/index.md` switched to `layout: page` + `sidebar: false` + `aside: false` so the marketing canvas gets full width but the VitePress nav stays for site navigation.

#### Cascade-layer correction (load-bearing)

First preview rendered the home as if Tailwind weren't loaded — h1 at 16px / weight 400, padding utilities collapsed, `bg-slate-900` no-op. Root cause: `@import "tailwindcss"` (the canonical one-liner) wraps everything in `@layer theme/base/components/utilities`, but VitePress ships its global stylesheet UNLAYERED. CSS rule: anything outside `@layer` outranks anything inside `@layer`, regardless of selector specificity. So VitePress's `h1,h2,h3,...,h6 { font-size: 16px; font-weight: 400 }` reset beat Tailwind's `.text-4xl { font-size: 2.25rem }` (in `@layer utilities`) and the heading rendered at body size. Same mechanism killed `pt-20`, `bg-slate-900`, etc.

Fix: split the Tailwind import so theme + preflight stay in low-priority layers but **utilities land unlayered**, putting them at the same cascade level as VitePress and giving specificity its normal say:

```css
@layer theme, base, components, utilities;
@import "tailwindcss/theme" layer(theme);
@import "tailwindcss/preflight" layer(base);
@import "tailwindcss/utilities";  /* unlayered — beats VitePress unlayered */
```

After: h1 = 60px / weight 700, all responsive utilities (`sm:text-5xl`, `lg:text-6xl`, `pt-20`, `sm:py-24`, `bg-slate-900`, etc) apply correctly. Verified via `getComputedStyle()` on the rendered DOM and visual diff against the dashboard landing.

The dashboard app (Next.js + Tailwind v4 in webpack) was unaffected because it doesn't ship competing unlayered base styles. The collision was VitePress-specific.

Companion fixes shipped in the same change:
- `@custom-variant dark (&:where(.dark, .dark *))` — Tailwind v4's `dark:` modifier defaults to `prefers-color-scheme`; VitePress drives dark via `<html class="dark">`, so without the custom variant the topbar flipped dark while the home stayed light.
- `.docs-home a { color: inherit; text-decoration: none }` (full-specificity, not `:where()`) plus Tailwind v4 `!` prefix on CTA color utilities (`!text-white`, `!text-slate-900`) — VitePress's `a { color: var(--vp-c-brand-1) }` was beating low-specificity resets and rendering CTA buttons with invisible text on bright backgrounds.
- Explicit `line-height` on `.docs-home h1/h2/h3` (1.1 / 1.2 / 1.3) — Italian copy is markedly more verbose than English, and several headings wrap to 2-3 lines; the default Tailwind line-height made wrapped lines visually collide.

### Misc

- `next.config.ts`: pin `outputFileTracingRoot` to silence the Next 15 multi-lockfile warning ("We detected multiple lockfiles..." — caused by the docs root having its own `package-lock.json` for the VitePress build).
- Removed two stray empty escaped-paren directories `packages/web/src/app/\(auth\)` and `packages/web/src/app/\(dashboard\)` (cruft from a botched shell command, never tracked in git).
- Removed the duplicate untracked `screenshot.png` at the repo root; the docs version under `docs/public/screenshot.png` (referenced by README) is the only copy needed.
- Fixed a `t.rich` runtime error on the SelfHosted section: the `production` message used a `{cmd}` placeholder when called via `t.rich({ cmd: ... })`, which expects a `<cmd>...</cmd>` rich-text tag. Updated all 5 locales to use the tag form, so the styled `<code>` injection works.

### Audit transparency: 7 reported issues, 3 real, 4 false positives

The post-v2.4.26 audit pass turned up the usual mix. This CHANGELOG records what was actually broken vs. what was misread, so future readers don't think a phantom security bug existed and was silently dropped.

| # | Reported issue | Verdict |
|---|---|---|
| 1 | Settings pages silently swallow load errors | **Real BLOCKER**, fixed above. |
| 2 | Web service in prod has no healthcheck | **Real BLOCKER**, fixed above. |
| 3 | Cron `_should_run` swallows exceptions silently | **Real SERIOUS**, fixed above. |
| 4 | Celery tasks bypass RLS context — "cross-tenant access could leak" | **False positive.** Tasks correctly propagate `organization_id` from the queued message (read from the loaded `Scan` / `Schedule` row, not from session context). The application-layer scoping is correct; RLS would only be relevant as defense-in-depth, and that surfaces in #5. |
| 5 | RLS effectively disabled when DB role is SUPERUSER | **Real, architectural** — but not an active runtime vuln (see #4). Hardened with explicit `WITH CHECK` + startup warning, above. |
| 6 | TanStack `refetchInterval` leaks after status flip | **False positive.** v5 stops polling on `false` return; not leaking. |
| 7 | `AUTH_PUBLIC_PATHS` mis-fires on `?` paths | **False positive.** The four public auth routes are POST-with-body, never carry query strings. |
| 8 | Caddyfile missing `X-Forwarded-*` headers | **False positive.** Caddy 2 `reverse_proxy` injects them by default. |
| 9 | POSTGRES_PASSWORD has no default in prod compose | **False positive — by design.** Production refusing to boot without an explicit secret is the contract; defaulting would be a security regression. |
| 10 | "Retry-then-Save race" on settings forms | **False positive.** The audit hallucinated the symptom — `disabled={loading \|\| !isDirty \|\| !!loadError \|\| loadingInitial}` resolves to `!isDirty` after a successful retry, which is correct (don't enable Save until the user has changed something). |

### Verified

- Web build green (24/24 pages).
- API tests in Docker: **187 passed, 62 skipped**, 0 failed.
- Scanner tests: 19 passed.
- E2E HTTP smoke (logged-in cookie jar, all 21 user-facing pages): all 200, zero React-error markers in the rendered HTML.
- Multi-language live test: `/`, `/login`, `/dashboard/settings/scan-defaults` correctly localised in en / it / fr / de / es via `Accept-Language` negotiation.
- i18n parity: 5/5 files with identical key set (782 keys each), all ICU placeholders aligned, all rich-text tags balanced, no empty values.

## [2.4.26] - 2026-04-29

API surface audit triage — closes the only **real** BLOCKER from the v2.4.25 audit pass plus one verified SERIOUS gap. The other "blockers" the audit agent flagged turned out to be false positives on close reading; this CHANGELOG documents what was actually broken vs. what was misread, so the audit trail is honest.

### Audit transparency: 2 of 3 reported blockers were false positives

The audit agent that ran after v2.4.25 reported 3 BLOCKER-class issues. Verifying each against the source:

| # | Reported issue | Verdict |
|---|---|---|
| 1 | API key expiration race in `dependencies.py:297-303` — "request A proceeds with stale state" | **False positive.** The expiry check (`expires_at <= now`) is inline in the same request and raises 401 unconditionally if the key is expired. There is no window where a request "proceeds with stale state" — both concurrent requests on an expired key get rejected. The `is_active=False` flush is best-effort cleanup; even if it's rolled back, the next request still rejects via the inline expiry check. |
| 2 | Missing `await db.commit()` after `db.delete()` across multiple routers | **False positive.** `get_db` is a context-manager dependency in `app/database.py:78-107` that calls `await session.commit()` at request close (after `yield session` returns), and rolls back on exception. The routers' `db.delete() + db.flush()` pattern is correct — flush sends the DELETE to the connection so subsequent queries in the same request see it gone, and the actual COMMIT is at the dependency boundary. The agent missed `get_db`. |
| 3 | Cron expression validation no-op in `schedules.py:79-81` — accepts `"99 99 99 99 99"` | **REAL.** The route only checked field count, not field values. Bad input was accepted and the schedule silently never fired (the parser in `_should_run` swallows exceptions and returns False). Fixed in this patch. |

Only #3 was a real bug. The agent's report on the other two was based on reading the route files in isolation without tracing the request lifecycle through the dependencies and middleware. The CHANGELOG records this so a future reader doesn't think a phantom security bug existed and was silently dropped.

### Fixed — Cron expression validation (was BLOCKER #3)

Pre-2.4.26 `POST /api/v1/schedules` only checked that `cron_expression` had 5 whitespace-separated fields. Strings like `"99 99 99 99 99"`, `"a b c d e"`, or `"@daily"` were accepted, persisted, and rendered in the UI as valid schedules — but never fired, because `app.tasks.scan_tasks._should_run` silently swallows parse exceptions and returns False. Particularly painful "looks valid, doesn't work" failure mode.

**Fix**: new `app/utils/cron.py` with a `validate_cron(expr: str) -> None` function (raises `CronValidationError`, a `ValueError` subclass). Wired into `create_schedule` AND `update_schedule` (a PATCH could previously clobber a working schedule with a parse-fail string). The validator's accepted grammar is exactly the subset that `_should_run` understands — single source of truth, no acceptance/execution drift.

**Accepted forms per field**: `*`, `N`, `N-M` (range), `N,M,K` (list), `*/S`, `N-M/S` (step). Field ranges enforced: minute 0-59, hour 0-23, day-of-month 1-31, month 1-12, day-of-week 0-7. Vixie keywords (`@daily`, `@hourly`, `@reboot`) and day names (`MON`, `TUE`) are explicitly rejected — silent acceptance + runtime parse failure is the exact mode this patch closes.

**Tests**: 47 unit tests in `tests/test_cron_validator.py` covering accepted forms, field-count errors, range checks, range-form (inverted ranges, endpoint-at-boundary), step-form (zero/negative/empty), list-form (empty elements, out-of-range elements), and the rejection of Vixie keywords. The agent-flagged smoking gun (`"99 99 99 99 99"`) has its own pinned test.

### Fixed — API key scope validation (verified SERIOUS, not BLOCKER)

The `POST /api/v1/api-keys` endpoint stored `scopes` as an arbitrary list of strings without validation against any canonical vocabulary. `["yolo", "", "scan:read"]` was accepted, persisted, and returned to the UI — implying enforcement that didn't exist (no code anywhere reads `api_key.scopes` to authorise routes; that's a separate, larger behavioural change tracked for a follow-up).

**Fix**: `app/routers/api_keys.py` now defines `VALID_API_KEY_SCOPES` (frozenset of 8 `<resource>:<verb>` strings) and a `_validate_scopes` helper that rejects unknown scopes, empty / whitespace-only strings, empty lists, duplicates, and non-string elements with HTTP 400. The error message lists the allowed scopes so the UI can show a hint without an extra round-trip.

**Tests**: 15 unit tests in `tests/test_api_key_scopes.py` pinning every accepted form, every rejection class, and the vocabulary shape itself (so adding a scope is a deliberate two-line change to api_keys.py + the test, never an accident).

### Verified

- 62 new unit tests, all green (47 cron + 15 scope).
- Existing standalone tests still pass — no regressions.
- Local: `ENVIRONMENT=development pytest tests/test_target_validator.py tests/test_report_i18n.py tests/test_cron_validator.py tests/test_api_key_scopes.py` → **126 passed**.

### Deferred to v2.4.27+

- **Route-level enforcement of API key scopes** — currently scopes are validated at create/update time and stored, but no auth dependency reads them. Closing this requires deciding the per-route mapping (`/scans/*` → `scan:read`/`scan:write`, etc.) and is a behavioural change that wants its own patch with a clear migration story for existing keys.
- **Recharts colour palette tuning for deuteranopia (a11y-21)** — still a non-issue: dashboard charts use a single dark-blue series. Will revisit if multi-series charts ship.

## [2.4.25] - 2026-04-29

Closes the **second deferred item from the v2.4.23 a11y audit** — mobile sidebar focus trap (WCAG SC 2.4.3 Focus Order + 2.1.2 No Keyboard Trap).

### Fixed — keyboard focus stays inside the open mobile drawer

Pre-2.4.25 the mobile slide-out nav drawer had no focus management. Three concrete bugs:

1. **Tab spilled out of the drawer**. A keyboard user opened the drawer, tabbed to the last nav link, hit Tab once more — focus left the drawer entirely and landed on whatever element happened to be in the dim main content behind it. The drawer was a *visual* modal but not a *programmatic* one.
2. **No initial focus**. Opening the drawer didn't move focus inside it. The next Tab keystroke continued from wherever focus happened to be (typically the hamburger trigger), bypassing the drawer's links unless the user manually clicked one.
3. **No focus restoration on close**. Closing the drawer (Esc, overlay click, or nav-link click) didn't return focus to the trigger button. Keyboard users lost their place in the page.
4. **Closed drawer was still tabbable**. The slide-translated `-translate-x-full` moves the drawer offscreen visually but keeps its links in the Tab order. Pre-2.4.25 a mobile keyboard user tabbing through the main content would suddenly find focus on a link inside the invisible drawer behind the page.

### How it works

- **Two new refs in `Sidebar`**: `asideRef` (the drawer element, scope for the focus query) and `triggerRef` (the hamburger button, focus restore target).
- **Existing `useEffect` extended**: when `mobileOpen` flips to `true`, focus the first focusable element inside the drawer; install a `keydown` listener that handles Escape (close) AND Tab (wrap focus inside the drawer using the de-facto tabbable selector). On close (cleanup), the listener is removed and focus is restored to the trigger.
- **Tab wrap logic**: re-queries on every keystroke so dynamically added/removed elements (e.g. the destructive findings badge that appears when critical count > 0) participate. Shift+Tab from the first focusable wraps to the last; Tab from the last wraps to the first.
- **`inert` when closed**: React 19 supports `inert` natively as a boolean prop. We add it to the drawer when `mobileOpen=false` so the browser refuses to focus anything inside the slid-offscreen panel — eliminating bug #4.
- **Drawer marked `role="dialog"` + `aria-modal="true"`**: AT now recognise it as a modal panel; combined with the trap, screen-reader users get a proper modal-dialog announcement on open.

### Verified

- `npm run build` green — 24/24 pages compile, no new TS errors.
- Manual keyboard smoke: open hamburger via Enter, focus lands on first nav link, Tab walks down to "Logout", Tab once more wraps back to the first link, Shift+Tab from first link wraps to "Logout", Esc closes the drawer and focus returns to the hamburger trigger.
- With drawer closed, Tabbing through the main content never touches drawer-internal elements (verified by inspecting `document.activeElement` across a full Tab cycle).

### Deferred

- Recharts colour palette tuning for deuteranopia (a11y-21) — currently a non-issue: the dashboard charts use a single dark-blue series with no per-bar palette where deuteranopia matters. Will revisit if multi-series charts are added.

## [2.4.24] - 2026-04-29

Closes the **first deferred item from the v2.4.23 a11y audit** — per-page `<title>` (a11y-11 / WCAG SC 2.4.2 Page Titled).

### Fixed — every page now has its own `<title>`

Pre-v2.4.24 every browser tab said "NIS2 Platform" — the only metadata exported was the root layout default. That fails three real workflows:

1. **Bookmarking**: a user bookmarking `/dashboard/findings` got a "NIS2 Platform" entry, indistinguishable from a bookmark of `/dashboard/scans` or `/login`.
2. **Tab management**: power users with 5–10 tabs across the platform couldn't tell tabs apart at a glance — every tab title and favicon was identical.
3. **Screen-reader announcement (WCAG SC 2.4.2)**: SR users hear the page title when a page loads. With every page sharing one title, the announcement carried zero information about *where* they had landed.

### How it works

A new `useDocumentTitle(title)` hook (`src/hooks/use-document-title.ts`) mutates `document.title` in a `useEffect` and restores the previous title on unmount. Every page-level component now calls it with its localised `t("title")` from the existing `useTranslations` namespace — so an Italian user on `/dashboard/scans` sees "Scansioni — NIS2 Platform" in the browser tab.

**Why a hook and not `generateMetadata`**: the App Router exposes per-route metadata only from server components. The dashboard pages are all `"use client"` because they pull from TanStack Query / Zustand stores that need browser-only APIs. Splitting each route into a server-shell + client-body is a 22-route refactor for no incremental benefit — `useEffect` is the idiomatic React pattern for this case.

### Coverage

22 page-level components wired in this patch:

- **Auth**: `/login`, `/register`, `/forgot-password`, `/reset-password`
- **Dashboard root**: `/dashboard`
- **Dashboard primary**: `/dashboard/scans`, `/dashboard/scans/[id]` (uses scan name when loaded), `/dashboard/scans/new`, `/dashboard/scans/schedules`, `/dashboard/scans/[id]/compare`, `/dashboard/findings`, `/dashboard/assets`, `/dashboard/compliance`, `/dashboard/reports`
- **Settings**: `/dashboard/settings` (root index), `/dashboard/settings/profile`, `/dashboard/settings/organization`, `/dashboard/settings/team`, `/dashboard/settings/api-keys`, `/dashboard/settings/notifications`, `/dashboard/settings/audit-log`, `/dashboard/settings/scan-defaults`

Each title is fully localised across all 5 locales (en / it / fr / de / es) — no new translation keys were added; the patch reuses the existing `t("title")` strings already maintained by every namespace.

### Verified

- `npm run build` green — 24/24 pages compile, no new TS errors.
- Manual smoke: navigating between /dashboard, /dashboard/scans, /dashboard/findings, /login each updates the browser tab title to the localised page name + " — NIS2 Platform" suffix.
- /dashboard/scans/[id] picks up the actual scan name once the scan hydrates (`scan?.name || ts("title")` fallback so the tab isn't blank during the loading window).

### Deferred to v2.4.25

- Mobile sidebar focus trap (Sheet/Drawer refactor).
- Recharts colour palette tuning for deuteranopia (a11y-21).

## [2.4.23] - 2026-04-28

Dedicated **WCAG 2.1 Level AA accessibility audit** of the entire frontend. A draconian sweep across every authenticated screen identified 30 a11y gaps — the patch closes the highest-impact 20 of them in one pass, covering keyboard users, screen-reader users, and users with colour-vision deficiencies.

### Added — `a11y` i18n namespace

A new `a11y` namespace in all 5 locales (en/it/fr/de/es) holds accessibility-only strings (skip-link copy, button names for icon-only triggers, dynamic state labels). Localised so a Spanish keyboard user hears "Saltar al contenido principal", not "Skip to main content".

### Fixed — Tier 1 (keyboard + screen-reader navigation)

- **a11y-10 (WCAG SC 2.4.1 Bypass Blocks)**: skip-to-content link is now the first focusable element on every dashboard page (`sr-only focus:not-sr-only`), letting keyboard users jump past the 17-link sidebar straight to `<main>`.
- **a11y-08 (SC 4.1.3 Status Messages)**: dashboard loading + redirect splashes get `role="status" aria-live="polite"` so SR users hear "Loading…" / "Redirecting…" instead of silence.
- **a11y-01 (SC 4.1.3)**: dedicated polite live-region next to the sidebar nav announces critical-finding count changes — the destructive pill on "Findings" is no longer purely visual.
- **a11y-02 / a11y-09 / a11y-15 (SC 4.1.2 Name, Role, Value)**: the Theme toggle, Language switcher, and user-menu trigger were icon-only buttons whose `aria-label` was hardcoded English. Now localised AND surface the current state ("Theme: dark", "Language: Italian", "Open user menu for Jane Doe") so SR users know what activating the button will offer.
- **a11y-13 (SC 3.3.2 Labels or Instructions)**: filter Selects on /findings used a placeholder for their label, which disappears once a value is picked. Each Select now has a stable `aria-label`.
- **a11y-04 / a11y-17 (SC 4.1.2)**: select-all and per-row checkboxes on the findings table now have `aria-label` describing what they toggle ("Select row: TLS certificate expired on…").
- **a11y-18 (SC 2.1.1 Keyboard)**: the chevron column on the findings table is now a real `<button>` with `aria-expanded`, so keyboard users can toggle the per-row detail expansion. Previously the row was clickable but had no keyboard equivalent.
- **a11y-19 (SC 2.4.4 / 2.4.8)**: header breadcrumbs are now an `<ol>` with `aria-label="Breadcrumb"`, the active crumb has `aria-current="page"`, and the chevron separators are `aria-hidden`. Sidebar nav links also surface `aria-current="page"` for the active route.
- **a11y-20 (SC 2.1.2 No Keyboard Trap)**: the mobile sidebar drawer now closes on Esc — previously a keyboard user had to tab to the dim overlay and Enter to dismiss it. Mobile menu trigger also surfaces `aria-expanded` + `aria-controls`.

### Fixed — Tier 2 (perception + low-vision support)

- **a11y-05 (SC 1.4.1 Use of Color)**: the compliance score (good/fair/poor) used to be communicated *only* through green/yellow/red text colour — fails for users with deuteranopia/protanopia and on greyscale prints. Dashboard score now ships an icon prefix (`✓` / `⚠` / `✗`) plus an `aria-label` that names the band ("75 (good)"). All four score-display callsites in /dashboard, /scans, /reports and /scans/[id] surface the band via `aria-label`.
- **a11y-14 (SC 3.3.1 Error Identification + 1.3.1 Info & Relationships)**: login + register form fields with validation errors now wire `aria-invalid` + `aria-describedby` so SR users hear the inline error when they refocus the offending input. Previously the styled `<p>` next to the input was visually-only.
- **a11y-16 (SC 1.1.1 Non-text Content)**: dashboard charts (bar + line) gained a `role="img"` wrapper with `aria-label`, plus a `class="sr-only"` data table fallback so SR users can read the actual values — Recharts SVG previously exposed nothing to AT.
- Decorative lucide icons inside labelled buttons (sidebar nav, theme toggle, language switcher, header user-menu, findings filter chevron, login/register loaders, expand/collapse chevrons) all now carry `aria-hidden="true"` so SR users don't hear "right-pointing chevron" between every breadcrumb.

### Added — translations

Three new `nav` keys + a 13-key `a11y` namespace in **5 languages** (en / it / fr / de / es): `skipToContent`, `themeToggle`, `languageSwitcher`, `openNavigation`, `closeNavigation`, `expandSidebar`, `collapseSidebar`, `breadcrumb`, `userMenu`, `selectAllRows`, `selectRow`, `expandRow`, `collapseRow`, plus `nav.primary`, `nav.settings`, `nav.criticalCountAnnouncement` (with proper ICU plural forms for the count).

### Verified

- All 5 locale files parse cleanly, key parity (0 missing / 0 extra across IT/FR/DE/ES vs EN).
- `npm run build` green — 24/24 pages compile, no new TS errors introduced.
- Manual keyboard-only smoke: skip-link works, Esc dismisses mobile drawer, chevron toggles row expansion, Tab order is preserved on every modified screen.

### Deferred to v2.4.24

- Per-page metadata titles via `generateMetadata` (a11y-11) — requires server-component refactor on most dashboard routes.
- Mobile sidebar focus trap — requires Sheet/Drawer refactor (currently the drawer is a plain `<aside>` slide-in).
- Charts colour palette tuning for deuteranopia (a11y-21) — Recharts theme-level change.

## [2.4.22] - 2026-04-29

Closes the **last open item from the v2.4.19 reports-module audit** (reports-009 / duplicate generation). With this release every audit finding from the original draconian sweep across the reports module is now resolved.

### Added — In-flight deduplication on `/reports/generate`

A POST `/api/v1/reports/generate` for the same `(organization_id, scan_id, format)` triple while a previous generation is still running now returns the existing `task_id` instead of queuing a duplicate. The response carries `deduplicated: true` so the FE (and telemetry) can tell.

**Why this matters**: pre-v2.4.22 a user clicking "Generate" twice rapidly — or a script opening 100 tabs and clicking each — queued N separate Celery tasks, all running to completion, all writing files to `/tmp/nis2-reports/`, the later one overwriting the earlier in UI state. The v2.4.19 5/min/IP rate limit caps the most egregious abuse, but a curious power user can still create 5 duplicates per minute per IP.

**How it works**:
- New module `app/utils/report_dedup.py` keeps a Redis lock keyed on `(org_id, scan_id, format)` with a 5-minute TTL (matches the FE's poll timeout).
- The route checks the lock before queuing; on a hit, it returns the existing task_id without touching Celery at all.
- A Celery `task_postrun` signal handler in `report_tasks.py` clears the lock when the task finishes — success OR failure — so a legitimate retry / regeneration isn't blocked for the full TTL.

**Failure mode**: every helper in `report_dedup` swallows Redis errors and returns the "no lock present / no-op" answer. If Redis is briefly unreachable, dedup quietly degrades to "no dedup" — the route still works, the user can still generate reports. This is the safest possible failure mode for a polish feature; the alternative (refusing to generate when Redis is down) would be a worse user experience.

**Key isolation** (defence-in-depth):
- Different orgs don't see each other's locks (org_id in the key — even though scan_id alone is globally unique today).
- Different formats stay independent: a PDF render in flight does NOT block a CSV render of the same scan from running concurrently.

### Verified

- 75 unit + **53** e2e (no count change — backend route surface is identical) = **128 green**.
- New `tests/test_report_dedup.py` (**12 tests**) pinning the dedup helper:
  - **Round-trip**: register → lookup returns task_id; clear → lookup returns None.
  - **Key isolation** (3 cases): different org / scan / format don't collide.
  - **TTL pinned to `INFLIGHT_TTL_SEC = 300`** — a regression that drops the EX flag (would make the lock permanent, blocking every future generation for that triple) gets caught.
  - **Failure tolerance** (3 cases): Redis errors → log + safe default (None / no-op). Tested via a `_RaisingRedis` fake that mimics `redis.RedisError` from connection-refused / timeout.
  - **Key shape**: locked to the documented `reports:inflight:` prefix so a rolling deploy doesn't leak orphan keys under a different namespace.
- Manual smoke against running stack:
  - POST #1 mints task `T1` with no `deduplicated` flag.
  - POST #2 (immediately, same scan + format) returns the same `T1` with `deduplicated: true`. ✅
  - POST #3 (same scan, different format `csv`) mints a brand-new task `T3 ≠ T1`. ✅ (format isolation)
  - 5 seconds later, after both tasks complete: `redis-cli --scan reports:inflight:*` returns empty (postrun signal cleared the locks). ✅
  - POST #4 (after the lock was cleared) mints a fresh task `T4 ≠ T1`, no `deduplicated` flag. ✅

### Reports audit closeout — DONE

| Audit ID | Issue | Resolved in |
|---|---|---|
| reports-001 | Cross-tenant report access (RLS bypass) | v2.4.19 |
| reports-002 | Path traversal via scan name | v2.4.19 |
| reports-003 | PDF silent fallback to HTML | v2.4.19 |
| reports-004 | Internal error leakage in /status | v2.4.19 |
| reports-005 | TTL/cleanup of report files | v2.4.20 |
| reports-006 | Hardcoded English in templates | v2.4.21 |
| reports-007 | HTML `lang="en"` hardcoded | v2.4.21 |
| reports-008 | Locale-tagged timestamps | v2.4.21 |
| **reports-009** | **Duplicate generation race** | **v2.4.22 ✅ (LAST)** |
| reports-014 | Markdown injection | v2.4.19 |
| reports-015 | XSS in HTML reports | v2.4.19 |
| reports-016 | CSV formula injection | v2.4.19 |
| reports-017 | XML attribute injection | v2.4.19 |
| reports-018 | No rate limit on /generate | v2.4.19 |

**14 / 14 reports audit findings closed across v2.4.19 → v2.4.22** (4 patches, ~24h of focused work). Reports module is now hardened against cross-tenant access, every form of injection (XSS / CSV / XML / Markdown / path traversal), localised in 5 languages, file-cleaned on a daily janitor, and dedup'd against accidental duplicate generation. Zero regressions on the e2e suite throughout the chain.

## [2.4.21] - 2026-04-29

Closes 3 of the 4 follow-ups postponed from the v2.4.19 reports-module audit: **i18n of report content** (audit reports-006), **HTML `lang` attribute** (audit reports-007), and the locale-tagging side of **timezone localisation** (audit reports-008). All three share the same plumbing — passing the user's locale through the Celery task to the renderer — so they bundle naturally.

### Added — `app/utils/report_i18n.py`

A hand-rolled per-locale label dictionary covering the ~30 strings used in generated reports (PDF/HTML/Markdown/JUnit/CSV). 5 locales × ~30 keys = ~150 hand-written translations.

**Why a dict, not Babel / gettext / i18next**:
- **No new runtime dependency.** Babel pulls 45MB+ of CLDR data when all we need is ~30 label translations per locale. The cost / benefit doesn't pencil out.
- **Self-contained.** The web FE already has `messages/*.json` for its own i18n; mirroring that file format here would couple the worker to the FE bundle (a layering smell). The renderer is a server-side concern with a much smaller string surface.
- **Diff-friendly.** Adding a key is a 5-line PR reviewers can read at a glance.

**Resolution semantics** (`t(locale, key)`):
- Known locale + known key → returns the translation.
- Unknown locale (e.g. `pt`, `zh`, or `None`) → falls back to English. **Wrong language is always better than crashing the worker** for a compliance document.
- Known locale + missing key → falls back to English (defensive — the parity test below would already catch this in CI).
- Completely unknown key (typo in renderer) → returns the key itself, so the report renders with a visible placeholder which gets caught at QA time instead of crashing the worker.

**Locale normalisation** (`normalize_locale`): regional variants (`en-US`, `it-IT`, `pt-BR`) get stripped to their language base; the result is matched against the supported set or falls back to English. Case-insensitive; underscore variant (`it_IT`) accepted alongside the hyphen form.

### Wired through

- **Router** (`routers/reports.py`): `generate_report` reads `current_user.locale` and passes it as the 4th arg to `generate_report_task.delay(...)`.
- **Task** (`tasks/report_tasks.py`): `generate_report_task(scan_id, org_id, format, locale=None)` — backward-compatible signature so any in-flight task queued from a v2.4.20 client (rare, since the queue is empty between releases) still works and falls through to English.
- **Renderers**: every `_gen_*` function (json, csv, markdown, junit, html, pdf) accepts `locale: str = "en"` and uses `_t(locale, key)` for every label. The HTML render also sets `<html lang="{locale}">` — was hardcoded `lang="en"` regardless of content language pre-v2.4.21 (audit reports-007).
- **Result dict**: now carries `locale` (alongside `org_id`) so a curious admin reading the task result can answer "did this user actually request IT, or did the worker default to EN".

### Timestamp policy

Timestamps are intentionally NOT localised:
- **`UTC` is unambiguous across timezones.** A Tokyo team reading the report knows exactly what the timestamp refers to without mental conversion. The audit's reports-008 concern (Tokyo team confused by UTC) is addressed by the explicit `UTC` suffix on every timestamp — pre-v2.4.21 the same suffix was already there; what changes now is the surrounding noun phrase ("**Date:**" → "**Data:**" in IT) gets translated.
- **Compliance auditors correlate report timestamps with logs** from other tools (Splunk, ELK, cloud audit trails) which all standardise on UTC ISO. Forcing those readers to mentally convert "28 aprile alle 14:30" back into ISO is worse than the original problem.
- **User-timezone localisation would require a new `User.timezone` field** — out of scope for this release. Could be added in a future patch.

### Verified

- 75 unit + **53** e2e (no count change — backend route surface is identical) = **128 green**.
- New `tests/test_report_i18n.py` (**12 tests**) pinning the i18n module:
  - **Parity** (3 parametrised tests × 4 non-EN locales = 8 cases): every non-EN locale must have every canonical EN key, no extras (typo defence). A new EN key without all 4 translations fails CI.
  - **`normalize_locale`** (15 parametrised cases): canonical codes pass through, regional variants (`en-US`, `it-IT`, `pt-BR`) get stripped, unknowns fall back to EN, case-insensitive, underscore variants accepted.
  - **`t()`**: known locale + known key returns translation, unknown locale → EN, completely unknown key → key itself, plus a "locales actually differ" guard against an accidental copy-paste that leaves all 5 locales returning the same string.
- Manual smoke against running stack: a user with `locale=it` generates a Markdown report → header reads "Report di Conformità NIS2", "Scansione", "Data", "Punteggio", "Riepilogo Esecutivo", "Critico/Alto/Medio/Basso" all in Italian. HTML report has `<html lang="it">`. Result `task_id` polled via `/status` returns `"locale": "it"` so the rendered locale is observable from outside.

### Postponed to a later release (audit closeout)

- **reports-009 — duplicate-generation UX guard** is the last open item from the reports audit. The current FE `busy` flag plus the v2.4.19 5/min/IP rate limit cover the practical attack surface; this is polish for power users (e.g. a script that opens 100 tabs and clicks Generate). Bundle into a future small patch.
- **`User.timezone`** field for true user-timezone localisation of timestamps (mentioned above).

## [2.4.20] - 2026-04-29

Closes one of the four items postponed from the v2.4.19 reports-module audit: **report file lifecycle / TTL cleanup** (audit reports-005). Without this release, the `/tmp/nis2-reports/` directory shared between the api and worker containers grew unbounded — a deploy with 100s of scans/day would fill the disk in weeks.

### Added — `cleanup_old_reports` Celery beat task

- **New beat schedule entry** `cleanup-old-reports` runs once per day (86400s interval). Sweeps `/tmp/nis2-reports/` for files whose `mtime` is older than `report_ttl_days` (default **30**) and deletes them.
- **Best-effort semantics**: a single `OSError` (file vanished mid-iteration, permission denied on a manually-injected file) is logged and skipped — the next day's run will pick it up. The task always succeeds; the return dict surfaces `removed`, `skipped`, `bytes_freed` to whoever's reading the worker logs.
- **Defensive against a missing reports dir** (someone wiped `/tmp` between runs): logs and exits cleanly with `{removed: 0, skipped: 0, bytes_freed: 0}` rather than crashing.
- **Subdirectory-safe**: only files at the top level of `/tmp/nis2-reports/` are eligible. A subdirectory accidentally created in there (e.g. by manual debugging) is skipped.

### Added — `REPORT_TTL_DAYS` setting

- New `report_ttl_days: int = 30` field in `app.config.Settings`. Set via env var `REPORT_TTL_DAYS` for ops who want a longer / shorter retention. Read at task-execution time (not at process startup), so a config bump propagates without restarting beat.

### Verified

- 75 unit + **53** e2e (no count change — backend route surface is identical) = **128 green**.
- New `tests/test_report_cleanup.py` (8 tests) pinning the cleanup behaviour:
  - `test_removes_files_older_than_ttl` — 3-day-old file with 1-day TTL → removed
  - `test_keeps_files_younger_than_ttl` — 0.5-day-old file with 1-day TTL → kept
  - `test_mixed_directory` — 2 stale + 1 fresh → only the stale removed
  - `test_ignores_directories` — accidentally-created subdir is left alone
  - `test_missing_directory_is_no_op` — wiped /tmp doesn't crash the task
  - `test_empty_directory_is_no_op` — first-deploy state returns 0/0/0
  - `test_default_ttl_is_30_days` — pins the class default; a future code change that drops it accidentally to 0 (which would wipe every report immediately) gets caught here
  - `TestBeatSchedule::test_cleanup_is_in_beat_schedule` — guards against a refactor that drops the schedule entry and silently regresses to the v2.4.18 "/tmp grows forever" state. Pins the schedule key, task path, and 86400s interval.
- Manual smoke against the running stack: `cleanup_old_reports.delay()` runs in 5ms with `removed=0 skipped=0 freed=0 bytes` against an empty directory; cutoff timestamp is correctly 30 days back.

### Postponed to follow-up patches in this audit chain

- **v2.4.21**: i18n of report content (PDF/HTML/Markdown report bodies are still English-only) + locale-aware timestamps. Both share the same plumbing (passing the user's locale through the Celery task) so they bundle naturally.
- **v2.4.22+**: duplicate-generation UX guard. The current `busy` flag in the FE plus the v2.4.19 5/min/IP rate limit on `/generate` cover the practical attack surface; this is more about polishing the experience for power users than a real bug.

## [2.4.19] - 2026-04-29

**Reports module hotfix release.** Closes a chain of blockers in the reports pipeline that surfaced the moment a user actually tried to generate one — five separate causes, all hidden behind each other. Plus a draconian audit pass on the security surface of the report endpoints.

### Fixed — Reports could never generate or download

The user's first scan ("fab") sat at `pending` for ~10 minutes. Investigation surfaced **five sequential bugs**, each of which independently broke the reports flow:

1. **Celery worker had `[tasks]` empty.** `app/tasks/celery_app.py` constructed the Celery app but never imported `scan_tasks` / `report_tasks`, so the `@celery_app.task` decorators never ran. Beat queued `check_scheduled_scans` every minute; the worker logged `Received unregistered task` and discarded the message. Symptom: scans submitted from the UI sat in `pending` forever. **Fix**: explicit imports at the bottom of `celery_app.py` (after the celery_app object is fully constructed, so the task modules can `from app.tasks.celery_app import celery_app` without a circular import).
2. **`Future attached to a different loop` in the worker.** `run_scan_task` calls `asyncio.run(...)`, which mints a fresh event loop per Celery task. The pooled asyncpg connection from the previous task carried a now-closed loop reference; SQLAlchemy threw on the next query. Symptom: the second scan errored, all subsequent scans errored, the worker auto-retried in 30s. **Fix**: new env var `CELERY_WORKER=1` (set in `infra/docker/docker-compose.dev.yml`) routes `app.database` into the same `NullPool` path the integration tests already use.
3. **WeasyPrint native libraries missing.** `from weasyprint import HTML` raised `OSError: cannot load library 'libgobject-2.0-0'` because the slim Python image ships none of the GTK/Pango/Cairo stack. The PDF task caught the `ImportError` and **silently fell back to HTML with a `.pdf` filename** — the user's PDF reader refused the file with no explanation. **Fix**: added `libglib2.0-0`, `libpango-1.0-0`, `libpangoft2-1.0-0`, `libharfbuzz0b`, `libcairo2`, `libffi8`, `fonts-dejavu-core` to the API/worker Dockerfile. The silent fallback also goes — PDF requests now require WeasyPrint and fail with a real error if it can't load.
4. **`/tmp/nis2-reports/` not shared between api and worker containers.** The Celery worker wrote the file to its own `/tmp`; the API's `GET /reports/download/{task_id}` read from the api container's `/tmp` (empty). Every download 404'd. **Fix**: new Docker named volume `reports-data` mounted at `/tmp/nis2-reports` in both services. Persistent across restarts so devs don't lose reports mid-debug; for prod a real shared filesystem or object store is the right answer.
5. **The shared volume came up root-owned.** Docker creates new named volumes as root by default, but the api/worker process runs as the unprivileged `api` user (UID 1001). First write failed `PermissionError: [Errno 13]`. **Fix**: Dockerfile pre-creates `/tmp/nis2-reports` with `chown api:api` *before* `USER api`, so the named volume on first mount inherits the directory's ownership.

End-to-end test after the fix chain: 5 of 6 report formats (PDF / HTML / JSON / CSV / Markdown) generate and download in under 3 seconds; the 6th (JUnit) hit the new 5/min rate limit on the second test run, confirming the limit works.

### Fixed — `MISSING_MESSAGE` runtime error in audit-log page

`packages/web/src/app/dashboard/settings/audit-log/page.tsx:123` called `tc("page")` against the `common` namespace, which has no `page` key. next-intl threw `MISSING_MESSAGE` and the page broke at runtime in IT/FR/DE/ES (and any locale where the parent's `||` fallback chain doesn't trigger because next-intl raises rather than returning falsy). **Fix**: route through the `scans` namespace's existing `t("page", { n: page })` — same widget rides on /scans, /reports, audit-log, and the rest, so re-using the keys keeps translations in one place.

### Reports module security audit (v2.4.14-style draconian sweep)

The audit found five **🔴 BLOCKERS**, all addressed in this release:

- **reports-001 / Cross-tenant report access.** The `/status/{task_id}` and `/download/{task_id}` endpoints accepted any authenticated user — a user from org A could enumerate task UUIDs and fetch org B's reports. **Fix**: `generate_report_task` stamps `org_id` into its result dict; both endpoints verify the caller's `membership.organization_id` matches before returning anything. Cross-tenant attempts get **404** (same shape as a not-found task) so an attacker can't tell if a UUID maps to a real-but-other-org task or a non-existent one.
- **reports-002 / Path traversal via `scan.name`.** A scan named `../../../../etc/passwd` would resolve `os.path.join` outside `/tmp/nis2-reports/` — the writer could clobber arbitrary files reachable by the worker process. **Fix**: new `_safe_basename(name)` whitelists alphanumerics / `-` / `_`, replaces everything else with `_`, caps at 64 chars, falls back to `report` on empty input.
- **reports-014 / Markdown injection in user content.** Finding messages, remediation notes, and executive summaries with `|`, `*`, `_`, `[`, `]`, `<`, `>`, `` ` `` broke the table layout or injected raw HTML in lenient Markdown viewers. **Fix**: new `_md(value)` helper backslash-escapes structural characters and collapses newlines.
- **reports-015 / XSS in HTML reports.** `scan.name`, `scan.executive_summary`, every finding's `message` / `category` / `target` / `remediation`, and every asset's `target` / `ip` were string-concatenated into the HTML template raw. A scan named `</title><script>alert(1)</script>` executed JS in any browser that opened the report (or in WeasyPrint's print pipeline for the PDF version). **Fix**: every interpolation now goes through `html.escape()` via the `_h()` shorthand.
- **reports-016 / CSV formula injection.** Cells beginning with `=`, `+`, `-`, `@`, tab, or `\r` are auto-evaluated by Excel, LibreOffice, and Google Sheets when the file is opened. A finding message of `=cmd|'/c calc'!A1` would launch `calc.exe` on a Windows recipient's machine. **Fix**: `_csv_safe(value)` prefixes risky cells with a single quote (which spreadsheet apps strip on display).
- **reports-017 / XML attribute injection in JUnit format.** Finding messages with `"` or `&` could break the XML attribute structure or inject sibling attributes. **Fix**: `_xml_attr(value)` uses `xml.sax.saxutils.escape()` plus an explicit `"` → `&quot;` mapping; body text uses `_xml_text(value)`.

### Reports module — additional hardening

- **Rate limit on `/generate`** (audit reports-018): `5/min/IP`, sharing the same slowapi instance as the rest of the auth/org endpoints. Report generation can take 30+s of CPU on a worker for a 50k-finding scan; without a limit a single client could pin every Celery worker.
- **Sanitised error messages** (audit reports-004): the previous version returned `str(result.result)` on `FAILURE`, leaking internal exception text (e.g. `Permission denied: /tmp/nis2-reports`) to the client. Now the worker error is logged server-side and the client sees a generic `Report generation failed` string.
- **PDF silent fallback removed** (audit reports-003 / reports-010): `_gen_pdf` no longer catches `ImportError` and degrades to HTML with a `.pdf` extension. WeasyPrint is required; if the import fails, the task fails and the user sees the error.

### Verified

- **53/53 e2e green** (no test count change — backend test surface is the same).
- 5/6 report formats round-tripped end-to-end (PDF generates a real `%PDF-1.7` 33KB file; the 6th hit the new rate limit on the second run, confirming it works).
- `ruff check` matches CI's exact invocation, all clean.
- All 5 i18n locales validate; **668 leaf keys** unchanged from v2.4.18.

### Postponed to a later release

- **Report file TTL/cleanup** (audit reports-005). A Celery beat job that sweeps `/tmp/nis2-reports/` once a day is the right move; not in scope for this hotfix.
- **i18n of report content** (audit reports-006/008). PDF/HTML/Markdown report bodies are still English-only. Needs a Jinja2 template per locale + a way to pass the user's locale through the Celery task. Larger refactor.
- **Duplicate-generation UX warning** (audit reports-009). Currently two clicks fire two tasks; second overwrites first in UI state. Nit.

## [2.4.18] - 2026-04-29

Closes the **last open audit item** from the v2.4.14 draconian UX review: a user can now self-serve a new organization from the org-switcher dropdown without needing an admin elsewhere to invite them. With this release the entire B-DRA / S-DRA / N-DRA / O-DRA backlog is closed.

### Added — `POST /api/v1/organizations`

- **Body**: `{"name": "<string>"}` (1..256 chars). The slug is derived server-side from the name via `slugify()` (extracted to `app/utils/slug.py` so both `auth.register` and `organizations.create` share the implementation). On collision the route appends `-1`, `-2`, … until the slug is free; if the name slugifies to an empty string (unicode-only / emoji name) it falls back to `org-<8-hex>` so the UNIQUE index can't be hit with a blank slug.
- **Authorization**: any authenticated user. The caller is automatically added as the new org's admin with `accepted_at = now()` — no invite/accept loop for self-created orgs.
- **Audit log entry** `organization.created` written under the *new* org_id (so it shows up in that tenant's trail — where a curious admin will look first when wondering "when was this org born"). `details` records `name`, `slug`, and `self_created: true`.
- **Rate limit** `5/min/IP`. Genuine org creation is a rare action (users typically own 1-3 orgs in their lifetime); the limit makes a runaway script obvious in the access logs.
- **CSRF** required (state-changing, has session cookie).
- Returns `OrgResponse` (same shape as `GET /{org_id}`) with HTTP 201. The FE caller is expected to follow up with `POST /auth/switch-org` to move into the new tenant; this route deliberately does **not** remint the JWT itself so a power user can stay in their current org context if they want.

### Added — `<OrgSwitcher>` enhancement

- New "Create new organization" entry in the dropdown footer (with a `Plus` icon, primary-coloured to read as an action). Opens a `<Dialog>` with a single name input.
- **Visibility rule changed**: the switcher now renders for **single-org users too** — previously it was hidden when `orgs.length <= 1` since there was nothing to act on; now there's always the create-new entry point. (Empty/loading states still render `null`.)
- On successful create:
  1. The mutation invalidates the `["orgs"]` query so the dropdown's list refreshes,
  2. **Auto-switches into the freshly-created org** — same UX as Vercel/Linear/etc. The user just spun up a tenant; they almost certainly want to land in it.
  3. If the auto-switch itself fails (rate limit, network blip), the org-create still counts as a success — the user can switch manually from the dropdown.
- `useCreateOrg()` hook in `hooks/use-orgs.ts`.
- `api.createOrg({ name })` in `lib/api-client.ts`.

### Refactored

- `_slugify` extracted from `routers/auth.py` to `app/utils/slug.py` (now exported as `slugify`). Both call sites (`auth.register` and `organizations.create`) import from the same module so a future tweak to the slug rules propagates everywhere.

### Verified

- 75 unit + **53** e2e (was 50 in v2.4.17) = **128 green**.
- New `TestCreateOrg` (3 tests):
  - `test_create_with_empty_name_422` — Pydantic min_length=1
  - `test_create_unauthenticated_401` — no cookie / Bearer
  - `test_full_flow_register_create_switch` — register a temp user → from their session create a 2nd org → list orgs (must be 2, both with the user as admin) → switch into the new org → verify the JWT carries the new org_id → switch back. Pays **zero `/login`** by reusing /register's set-cookie throughout.
- All 5 i18n locales validate clean and re-pass parity at **668 leaf keys** (was 658 in v2.4.17). +10 new keys × 5 locales = **50 new translations** under `orgSwitcher.create*`.
- `ruff check` matches CI's exact invocation, all clean.
- TypeScript: 16 pre-existing recharts errors in `dashboard/page.tsx` and `reports/page.tsx` unchanged (Next.js production build tolerates them).

### Audit closeout

This release closes the **last B-DRA / S-DRA / N-DRA / O-DRA item** from the v2.4.14 draconian UX audit. Across **5 patch releases** (v2.4.14 → v2.4.18) all 22 audit findings have been triaged: 19 fixed, 2 confirmed false flags, 1 deemed not worth fixing (color of empty-state icon — a tradeoff). See the v2.4.17 release notes for the full closeout matrix.

### Postponed

- A public **delete-organization** route — currently the only way to remove an org is via direct DB. Not urgent for self-hosted; add when SaaS / multi-tenant requirements demand it.
- Per-org branding (logo, primary colour) configurable from the org settings page — nice-to-have for the consultant-managing-multiple-clients persona; not in scope for a self-serve-create patch.

## [2.4.17] - 2026-04-29

Closes the entire **S-DRA-* / O-DRA-*** polish backlog from the v2.4.14 audit. All 5 SERIOUS items + 4 of 5 OPPORTUNITIES (the 5th, "create new organization self-serve", remains scoped for a future release that adds the BE endpoint). Pure FE patch — no backend changes.

### Fixed (audit S-DRA-*)

- **S-DRA-01 / Date format ignored the app locale.** Every page rendering a date called `format(new Date(...), "MMM d, yyyy")` from `date-fns` directly, which falls back to en-US regardless of the next-intl locale. New `useFormatDate` hook in `lib/dates.ts` bridges `next-intl`'s `useLocale()` to date-fns' `Locale` objects (en/it/fr/de/es bundled — only the 5 the UI ships, so no 60+ unused locale chunks bloat the bundle). Applied to **7 pages**: dashboard, scans list, scan detail, scan schedules, audit log, api-keys list, reports, team. Italian users now see "28 apr 2026" instead of "Apr 28, 2026".
- **S-DRA-02 / Findings filter not debounced.** Each click on the severity / status / category Select dropdowns fired `useFindings(params)` immediately — three quick clicks = three concurrent `/api/v1/findings` requests with no arrival-order guarantee. The table could end up showing the second click's results rather than the third. New `useDebounce` hook (250ms — UX sweet spot, faster feels twitchy on dropdowns, slower feels laggy). Applied to all three filters.
- **S-DRA-03 / Cron expression had no client-side validation.** `cron_expression` schema only required `min(5)` chars, so "abcde" passed and the API returned a generic 422. Added a regex enforcing the 5-field shape (minute / hour / day / month / weekday) — accepts numbers, lists `1,2,3`, ranges `1-5`, wildcards `*`, and steps `*/2`. Server-side `croniter` still owns the field-level semantics (range bounds, step validity); this regex is a fast-fail to give the user a clear error before round-trip. Error messages are i18n keys (matching the project pattern) and a permanent help line under the input explains the format.
- **S-DRA-04 / Reports pagination was hardcoded English.** "Previous" / "Page N" / "Next" rendered as literal strings. Re-uses the `scans` namespace's existing pagination keys (same widget on both pages — no need to mint duplicates).
- **S-DRA-05 / Severity badge value rendered raw.** The findings page rendered `{finding.severity}` directly ("critical", "high", "medium" lowercase letterali) next to a translated table header — visually mismatched. Now goes through `t(severity.toLowerCase())` resolved against the `findings` namespace. Same fix applied to status badges (was rendering `finding.status.replace("_", " ")` → "false positive" lowercase) — now mapped through proper i18n keys (camelCase `inProgress`, `falsePositive`).

### Added (audit O-DRA-*)

- **O-DRA-01 / `Cmd+K` command palette.** New `<CommandPalette>` component built on `cmdk` (already in dependencies). Mounted in the dashboard layout so the keyboard shortcut listener attaches once and the dialog is reachable from every authenticated screen. v1 lists every primary navigation entry plus action commands ("New scan", "Manage schedules") with their lucide icons; cmdk gives us fuzzy-search filtering and the standard ⌘K UX. Each command is searchable by **both** its localised label AND its canonical key, so an Italian user typing "scansioni" and an English user typing "scans" hit the same row. Cross-resource search (scan names, finding targets) is intentionally postponed — it needs a backend search endpoint we don't have yet.
- **O-DRA-03 / Cron presets** — already shipped previously as `presets.dailyAt9` / `weeklyMonday` / etc. in the schedules form; the v2.4.14 audit was a false flag. Confirmed working with the new validation in place.
- **O-DRA-04 / Bulk export findings as CSV.** New "Export CSV" button in the bulk actions bar (visible alongside "Apply" and "Clear" once at least one row is selected). Generated client-side from already-loaded TanStack Query data — no new backend endpoint needed. RFC 4180 quote-escaping; UTF-8 BOM prefix so Excel imports accented characters cleanly. Filename pattern `nis2-findings-<yyyy-MM-dd>.csv` matches the reports module convention.
- **O-DRA-05 / Sidebar badge with critical findings count.** Destructive-pill badge next to the "Findings" nav item showing the count of severity-critical findings in the active org. Pulled from the existing `useFindingStats()` hook (no new endpoint). On the collapsed sidebar (icon only) the badge degrades to a tiny dot so it doesn't fight the icon for space; on the expanded sidebar it shows the count (with `99+` overflow). `aria-label` includes the count for screen-reader users.

### Polished

- **N-DRA-03 / Status label casing on findings table.** Was `finding.status.replace("_", " ")` → "false positive" lowercase. Now mapped through localised camelCase keys.
- **`<a href="mailto:">` consultation CTA**, server-side `<Link>` rendering, etc. — no changes; their audit notes were future-iteration nudges.

### i18n totals

- **+17 leaf keys × 5 locales = 85 new translations.**
- All 5 locale files validate as JSON and re-pass parity check at **658 leaf keys** (was 641 in v2.4.16).
- New keys land in `nav.criticalBadgeAria`, `findings.exportCsv` / `exportedCount`, `schedulesPage.{nameRequired,cronRequired,cronInvalid,cronHelp}`, and the brand-new `commandPalette` namespace (10 keys).

### Verified

- 75 unit + **50** e2e (no test count change — backend untouched) = **125 green**.
- `ruff check` matches CI's exact invocation, all clean.
- TypeScript: 16 pre-existing recharts errors in `dashboard/page.tsx` and `reports/page.tsx` unchanged (Next.js production build tolerates them; CI Web Build still passes).
- All touched FE pages return 200 against the running dev stack; no `MISSING_MESSAGE` warnings in the dev container logs.

### Postponed

- **"Create new organization" self-serve** — currently only path to a 2nd membership is via invite. A `POST /api/v1/organizations` route owned by `current_user` is reasonable but out of scope for a polish patch. Scoped for v2.4.18.
- **Command palette v2** — cross-resource search (scans by name, findings by target, assets by hostname). Needs a backend search endpoint. Scoped for a future release.

## [2.4.16] - 2026-04-29

Closes the last blocker from the v2.4.14 draconian UX audit (B-DRA-02): a user with memberships in multiple organizations can now switch between client tenants without logging out. README has marketed multi-tenancy "for NIS2 consultants managing multiple clients" since v1.0; until this release there was no UI to act on it. Backend already had RLS policies on every tenant-scoped table and the JWT carried `org_id` (since B10 in v2.4.12) — the missing pieces were the **switch endpoint** and the **switcher UI**.

### Added — `POST /api/v1/auth/switch-org` (audit B-DRA-02)

- **Body**: `{"organization_id": "<uuid>"}`. Pydantic enforces UUID format; malformed payload returns 422 before any DB work runs.
- **Authorization**: requires the existing cookie or Bearer session. Looks up `(current_user.id, payload.organization_id)` against the eager-loaded `Membership` rows; if no match, returns **403** ("you are not a member of the target organization") rather than 404 — the org may exist; the membership doesn't.
- **Token rotation**: reuses `_build_token_response` (the same helper as `/login`, `/register`, `/refresh`, `/change-password`), minting fresh access / refresh / csrf tokens with the new `org_id` claim and the role from the target membership. Cookies are rotated via `Set-Cookie` so the FE picks up the new tenant transparently.
- **Audit log entry** `user.org_switched`, written under the *target* org so the security team finds it where they look ("who accessed our tenant today"). `details` records `from_org_id` (the previous JWT claim — `null` for legacy tokens predating v2.4.12) and `to_role`.
- **Rate limit**: `10/min/IP`. UI action, not a credential surface; the limit makes brute-force enumeration of org IDs uninteresting (combined with the RLS guard, which already flatly refuses cross-org reads).
- **CSRF**: required (state-changing, has session cookie — middleware enforces double-submit).

### Added — Frontend `<OrgSwitcher>` component

- New file `components/layout/org-switcher.tsx` plus `hooks/use-orgs.ts` (`useOrgs` + `useSwitchOrg` mutation).
- **Renders only when the user has 2+ memberships** — single-org users (the vast majority of self-hosted installs) see no extra chrome.
- Lives at the top of the sidebar, immediately under the logo, with both expanded (full button showing "Active organization" / `<orgName>`) and collapsed (icon-only) layouts.
- On switch:
  1. POSTs to `/auth/switch-org` (cookies rotate via `Set-Cookie`),
  2. updates the auth-store's `orgId` so RLS-keyed queries (`["scans", orgId]`, `["members", orgId]`, etc.) re-key correctly,
  3. **clears the entire TanStack Query cache** — every screen's data is RLS-scoped on the server, so stale results from the previous tenant must not leak into the new view (a per-key invalidate would race with components reading the stale data on the same render),
  4. `router.refresh()` to re-run the App Router's hydration against the new tenant.
- Accessible: `aria-label` on the collapsed icon trigger names the active org and the action ("Active organization: Acme. Click to switch.").
- New `orgSwitcher` namespace in `messages/*.json` — **5 leaf keys × 5 locales = 25 new translations**.

### API client

- `api.switchOrg(organizationId)` returns the new `TokenResponse`. Caller is expected to clear the query cache after success — the `useSwitchOrg` mutation does this automatically.

### Verified

- 75 unit + **50** e2e (was 46 in v2.4.15) = **125 green**.
- New `TestOrgSwitch` (4 tests):
  - `test_switch_with_invalid_uuid_422` — malformed UUID body
  - `test_switch_to_unknown_org_403` — well-formed UUID with no membership
  - `test_switch_unauthenticated_401` — no cookie / Bearer
  - `test_full_round_trip_multi_org` — register a temp user → temp invites the canonical test user (gives them a 2nd membership) → switch to the new org → switch back → cleanup the temp membership. Pays **zero extra `/login`** by reusing the module-scoped `client` fixture; `try/finally` always restores the original org so the module client's cookies are not poisoned for downstream tests.
- All 5 i18n locales validate clean and re-pass parity at **641 leaf keys** (was 636).
- Local `ruff check` matches CI's exact invocation, all clean.

### Postponed to a later release

- **B-DRA-02 part 2 / "Create new organization" surface** — currently a user only joins additional orgs via being invited to an existing one. A `POST /api/v1/organizations` route that creates a new org owned by `current_user` (giving the SaaS user a self-serve way to spin up a second tenant) is reasonable but out of scope for this patch.
- **S-DRA-* / O-DRA-*** — date locale via next-intl, findings filter debouncing, cron preset chips, sticky table headers, locale-aware severity badges, real `cmdk` command palette, bulk export findings, drag-drop asset import. Bundled into v2.4.17+.

## [2.4.15] - 2026-04-29

This release closes the i18n / dead-code / destructive-action backlog flagged by the v2.4.14 draconian UX audit. No backend changes — purely frontend cleanup. The recurring theme: pages that *had* an i18n namespace defined but never imported `useTranslations`, plus a few fake-UX leftovers from earlier prototypes.

### Fixed (audit B-DRA-* — UI/UX backlog)

- **B-DRA-01 / Fake search bar killed.** `components/layout/header.tsx` rendered a `<Button>` styled as a search input with a `Ctrl+K` kbd hint and no `onClick` — a Potemkin search the user could click forever. Removed. The `header.searchPlaceholder` i18n key is left in the bundle so a real `cmdk` command palette (planned for v2.4.16+) can wire up without a translation round.
- **B-DRA-03 / Dashboard landing page wasn't translated.** `app/dashboard/page.tsx` — the most-visited page after login — never imported `useTranslations`. Every KPI label, chart title, empty state, table header was hardcoded English even though the `dashboard` namespace in `messages/*.json` already had keys for nearly all of it. Wired up; severity labels in the chart now route through the `findings` namespace so the BarChart axis localises with the rest of the UI; status badges in "Recent Scans" use the `scans` namespace.
- **B-DRA-04 / `/dashboard/scans/new` form was 100% hardcoded English.** Form titles, Card sections, feature row labels (`["dns_checks", "DNS", "DNS record analysis"]`), advanced settings, and three `toast.error / toast.success` calls — all literal strings on the most critical user flow (launching a scan). New `scansNewPage` namespace (40 keys × 5 locales = 200 translations).
- **B-DRA-05 / `/dashboard/scans/[id]/compare` was 100% hardcoded English.** Page titled "Scan Comparison", "Select Scan to Compare Against", "New Findings", "Resolved", "Persistent" — none of it through `t()`. New `scansComparePage` namespace (19 keys × 5 locales = 95 translations); table headers reuse the `findings` namespace.
- **B-DRA-06 / `/dashboard/scans/[id]` had hardcoded ITALIAN.** Worse than hardcoded English — the page mixed "Scansione non trovata", "Riepilogo Esecutivo", "Matrice Conformità NIS2 Art. 21", "Host analizzati", tab labels in Italian into an otherwise-English UI. Leftover from the original Italian prototype that survived the i18n round 1 sweep. New `scanDetailsPage` namespace (29 keys × 5 locales = 145 translations); compliance status labels reuse `compliancePage`; severity labels reuse `findings`.
- **B-DRA-07 / Dead `sampleFindings` array shipped fake employee emails.** `app/dashboard/findings/page.tsx` had a 12-row hardcoded array (`john@example.com`, `jane@example.com` as `assigned_to` values) declared at module scope and **never referenced** — pure dead code dating from before v2.4.5's mock kill. The route already uses `useFindings` against the real API. Deleted.
- **B-DRA-08 / Member removal had no confirmation dialog.** `app/dashboard/settings/team/page.tsx` — clicking "Remove Member" in the row dropdown fired `handleRemove()` immediately. A misclick removed a colleague; the only feedback was a success toast after the fact. Now routes through a single `<Dialog>` driven by a `confirmAction` state. Confirms on **two destructive actions**: any removal, and any role change that demotes an admin (`admin → auditor / viewer`). Promotions and lateral non-admin moves stay one-click — friction would outweigh the regret cost. 5 new keys in `teamPage` namespace (`confirmRemoveTitle`, `confirmRemoveDescription`, `confirmDemoteTitle`, `confirmDemoteDescription`, `confirmDemoteAction`) × 5 locales = 25 translations.
- **B-DRA-09 / Organization settings zod error was a literal English string.** `app/dashboard/settings/organization/page.tsx:22` had `z.string().min(1, "Organization name is required")` instead of an i18n key. Aligned with the login / register / profile pattern — error message is a key resolved via `t(error.message)` at render. Added `organizationPage.nameRequired`.

### Polished (audit N-DRA-*)

- **N-DRA-01 / Avatar fallback initial.** `components/layout/header.tsx` fell back to a hardcoded "U" when `user.full_name` was empty. Now prefers the first letter of the email (always present for an authed user); only falls back to "U" when both are absent — which only happens during the brief window before `/auth/me` hydrates.

### i18n totals

- **+99 leaf keys × 5 locales = 495 new translations.**
- All 5 locale files validate as JSON and re-pass parity check at **636 leaf keys** (was 537 in v2.4.14).
- **Zero MISSING_MESSAGE warnings** in the dev container logs after dashboard / scans-new / scans-detail / scans-compare / team / organization page renders.

### Verified

- 75 unit + **46** e2e (no test count change — backend untouched) = **121 green**.
- TypeScript: 16 pre-existing recharts errors in `dashboard/page.tsx` and `reports/page.tsx` unchanged (Next.js production build tolerates them; CI Web Build still passes).
- All four touched FE pages (`/dashboard`, `/dashboard/scans/new`, `/dashboard/settings/team`, `/dashboard/settings/organization`) return 200 against the running dev stack.
- IT locale spot-check: dashboard renders "Scansioni Totali", "Punteggio Medio", "Risultati Totali", "Asset Monitorati", "Hai bisogno di supporto esperto…", "Richiedi consulenza" — fully localised.

### Known limitations / postponed

- **B-DRA-02 (multi-tenant org switcher)** — `api.listOrgs()` exists but no UI consumes it. Scoped to v2.4.16 because it needs a backend `POST /auth/switch-org` endpoint that remints the JWT with the new `org_id`, plus a dropdown in the user menu. Larger than fits this patch.
- **S-DRA-01..05 + remaining N-DRA / O-DRA** (date-locale via next-intl, findings-filter debouncing, cron preset chips, sticky table headers, locale-aware severity badges, real `cmdk` command palette) — bundled into v2.4.16+ polish + features.

## [2.4.14] - 2026-04-28

### Fixed (CI)

- **`ruff` lint failure on `main`**: `app/routers/audit.py` carried an unused `from sqlalchemy.orm import selectinload` left over from an earlier refactor. The `Lint API` job in CI exited 1; the rest of the pipeline (api/integration/scanner/policy/trivy/gitleaks/pip-audit) was already green. Removed the import.

### Added (audit blocker B05) — Forgot-password / Reset-password

The "I forgot my password" flow finally exists. Before this release a user who couldn't log in had no recovery path: there was a `forgotPassword` i18n key on the login screen but no link, no route, and no backend. Now:

- **`POST /api/v1/auth/forgot-password`** (`5/min/IP` slowapi limit). Always returns 204, regardless of whether the email is on file. The same response on every input is the only structural protection against using this endpoint as a registered-email enumeration oracle.
- **`POST /api/v1/auth/reset-password`** (`10/min/IP`). Verifies a single-use token, sets the new password (passlib bcrypt, 8-char minimum mirroring `RegisterRequest` and `ChangePasswordRequest`), bumps `password_changed_at = floor(now) + 1s` so every other still-active session for this user gets bounced on its next request (same JWT iat watermark mechanism as v2.4.13's change-password).
- **Single-use semantics.** Tokens are stored as `sha256(raw_token).hexdigest()` — the DB never sees the raw value. `used_at` is stamped on first acceptance; subsequent attempts collapse into a single 400 with the same generic message as unknown / expired so attackers can't tell which class their token fell into.
- **30-minute TTL** (`RESET_TOKEN_TTL_MINUTES=30` default). Configurable via env.
- **`PasswordResetToken` model**: `user_id` (FK CASCADE), `token_hash` (sha256, unique, indexed), `expires_at`, `used_at`. Not tenant-scoped — the forgot flow runs without org context.
- **Email plumbing via stdlib `smtplib`** (`packages/api/app/utils/email.py`). No new runtime dependency. Sends are offloaded to `asyncio.to_thread` so the event loop never blocks. When `SMTP_HOST` is unset AND `ENVIRONMENT != "production"`, the message is captured into a process-local `_DEV_OUTBOX` (max 100) instead — read back by the e2e suite via the dev-only `GET /api/v1/auth/debug/last-email`. Production with no SMTP raises rather than silently dropping.
- **CSRF**: forgot/reset are added to `EXEMPT_PATHS` (no session yet at that point — there's no cookie to double-submit).
- **Audit log entry** `user.password_reset` so an admin can see "password reset by token at T from IP".

### Added — Frontend pages

- **`/forgot-password`** — entry point. Single email input, success state mirrors the API contract: identical UI on submitted whether the email was known or not. Toast / banner do **not** branch on whether the API call succeeded; the only signal a legitimate user gets is the email landing in their inbox.
- **`/reset-password?token=…`** — completion. Pre-flight 400 if the token is missing from the URL ("link is broken" path), single error bucket for "invalid / expired / used" matching the server's response discipline. Successful reset shows a green confirmation card and bounces to `/login` after 1.5s.
- **Login page** now has a "Forgot Password?" link next to the password field (was an i18n key with no rendered consumer).
- **`api.forgotPassword(email)` / `api.resetPassword(token, newPassword)`** in `lib/api-client.ts`.
- **i18n**: 21 new leaf keys × 5 locales = **105 new translations** under `forgotPasswordPage` and `resetPasswordPage` namespaces.

### Wired (audit blocker B11 follow-up) — API-key auth on read endpoints

The `get_api_key_org` dependency from v2.4.12 was sound but had no consumers — keys could be issued and revoked, but never authenticated anything. v2.4.14 wires it in:

- **`get_org_id_dual_auth`** (new dependency): resolves the active organization_id from either a JWT cookie session OR a `nis2_*` Bearer token. Falls through to `get_current_user → get_current_org` for the JWT path; calls `get_api_key_org` for the API-key path. Routes that just need an org_id for RLS scoping (read endpoints) can swap one dep for the other without touching their bodies.
- **Read endpoints converted**: `GET /api/v1/scans`, `GET /api/v1/scans/{id}`, `/results`, `/findings`, `/compare/{other}` (5 in scans), `GET /api/v1/findings`, `/stats`, `/{id}` (3 in findings), `GET /api/v1/assets`, `/{id}` (2 in assets) — **10 endpoints** total.
- **Mutation endpoints (POST / PATCH / DELETE) intentionally stay JWT-only.** They write into the audit log + `created_by` columns; an API key has no user identity to attribute the change to without a deeper schema change. Pipelines that need to *create* scans still use a service-account login. We can revisit this if the demand surfaces.
- **Cookie + API-key collision guard**: if both an `access_token` cookie AND a `nis2_*` Bearer token are present, the JWT path wins. This prevents a stale API key on the browser tab from accidentally downgrading the auth path.

### Verified

- 75 unit + **46** e2e (was 36 — added 6-test `TestApiKeyAuth` covering list-scans/findings/assets via API key, invalid-key 401, revoked-key 401, last_used_at stamping; plus 5-test `TestForgotPassword` + `TestResetPassword` covering silent-on-unknown-email, valid-token resets, single-use, invalid-token rejected) = **121 green**.
- `TestApiKeyAuth` is positioned **before** the password-rotation block in `test_e2e_live.py` because the rotation tests stamp `password_changed_at` and invalidate the module-scoped `client` fixture's cookies — running API-key tests after them would 401 every cookie-auth setup call.
- Local lint clean: `ruff check packages/scanner/nis2scan/ --select=E,W,F --ignore=E501` + same for `packages/api/app/` both pass with "All checks passed!".

### Translations

+21 leaf keys × 5 locales = **105 new translations**. All locale files validate clean.

### Postponed to a later release (per user direction)

- **B06 + B07** proper invite tokens + email + accept-after-register flow. The current `inviteMember` endpoint silently auto-binds the invitee to the org without their consent. The fix is non-trivial (new model, accept-token route, email template, edge cases for invitees who already have an account) and was deferred so v2.4.14 could ship the more user-visible B05 + API-key wiring first.

## [2.4.13] - 2026-04-28

### Fixed (audit blocker B04)

- **Password change UI was a lie.** The Profile page sent `current_password` + `new_password` to `PATCH /auth/me`. That route validated against `UserUpdate` — a Pydantic schema declaring only `full_name`, `locale`, `avatar_url`. Pydantic silently dropped the unknown fields, the route returned 200, the toast said "passwordUpdated", and the password hash never changed. Users believed they had rotated a compromised password and remained compromised. Fixed by introducing a real endpoint.

### Added — `POST /api/v1/auth/change-password`

- **Pydantic body** (`ChangePasswordRequest`): `current_password` (required, 1..128) + `new_password` (required, 8..128). The `min_length=8` is what enforces the password floor — Zod on the FE mirrors it.
- **passlib `verify`** of the current password against `password_hash` → 401 on mismatch (constant-time comparison; no enumeration leak).
- **No-op refusal**: setting the new password equal to the current one returns 400 instead of pretending success. The verify-against-old-hash check uses passlib too, so it costs one bcrypt round but avoids the silent-success footgun.
- **bcrypt rehash + persist** the new password.
- **`password_changed_at` watermark**. New `User.password_changed_at` column (nullable; legacy users read as "never rotated"). Stamped to `floor(now) + 1s` on every change. The JWT decode path in `dependencies.py` and `/auth/refresh` now compares `iat` against this watermark **in epoch seconds**, rejecting any token whose `iat` is strictly less. Result: every other session for this user gets bounced to `/login` on its very next request, with no per-jti tracking required.
- **`iat_override` plumbed through `_build_token_response` → `create_access_token` / `create_refresh_token`**. The change-password handler mints the new tokens with `iat = next_second`, the same value as the watermark, so the active tab keeps working (its iat is == watermark, comparison is `<` not `<=`) while every other tab loses its session.
- **Audit log entry** (`user.password_changed`, `resource_type=user`, `details={self_initiated: True}`) so the compliance team can answer "when did Alice last rotate her password" without grepping postgres logs.
- **slowapi rate limit** `5/minute` on the endpoint to slow credential-stuffing attempts that try old passwords as the "current".
- **CSRF**: not in the exempt list (login/register/refresh/logout); state-changing authenticated mutation, double-submit token required.

### Subtle bug found & documented during e2e bring-up

JWT encodes `iat` as epoch seconds (truncated). `datetime.now(utc)` carries microseconds. Comparing `datetime(iat) < datetime(password_changed_at)` was unstable in the same wall-clock second: a token minted at `02.500s` had `iat = 02.000s`, which compared as `< 02.345s` (the watermark stored with microseconds). Solution: store the watermark as `floor(now) + 1s`, mint new tokens with `iat = next_second`, **compare in epoch seconds on both sides**. Documented in `dependencies.py` and `/refresh` so a future maintainer doesn't undo it.

### Frontend

- `api.changePassword({current_password, new_password})` (real endpoint, not `updateMe`).
- Profile page: schema rejects `new === current` client-side too (better UX than the 400 round-trip), zod messages live as i18n keys (`profilePage.currentPasswordRequired`, `auth.passwordMin8`, …) resolved via `t()` at render. Error toasts pattern-match the server detail to surface localised hints.
- Inputs got proper `autocomplete` attributes (`current-password`, `new-password`) so password managers behave.
- Post-success toast description: "Other devices and tabs will need to sign in again" — sets the right expectation.

### Translations

+9 leaf strings × 5 locales = **45 new translations**. All locale files validate at **516 leaf strings**.

### Verified

- 42 unit + **36** e2e (was 32 — added a 4-test `TestChangePassword` block: wrong-current 401, weak-new 422, same-as-current 400, success-with-cross-session-invalidation 204+200/401) = **78 green**.
- The `TestChangePassword` block is positioned at the **bottom of `test_e2e_live.py`** because the password change watermark invalidates every JWT issued before it — including the module-level `client` fixture's own access cookie. Running it earlier would cascade 401s into every subsequent test.

### Still pending (audit follow-up — v2.4.14)

- **B05** forgot-password / reset-password (token-based; needs SMTP plumbing or a copy-paste-token compromise).
- **B06+B07** proper invite tokens + email + accept-after-register (today the invite endpoint silently auto-binds the user to an org without consent).
- Wire `get_api_key_org` into `scans` / `findings` / `assets` so API keys actually authenticate API calls (the dependency is sound, just unused).
- 9 serious + 5 nits from the audit.

## [2.4.12] - 2026-04-28

### Fixed (audit blockers B01–B03 + B08–B12)

This release closes 8 blocker issues from the user-management audit run during v2.4.11. The settings/team, settings/api-keys, and settings/audit-log pages are no longer Potemkin villages — they call the real API and persist real data. Multi-org tenants no longer return zero rows because of a `memberships[0]` ordering bug. API keys now actually authenticate (and expire). Role changes accept the body shape the FE has been sending all along.

- **B10 — Multi-org JWT desync.** `get_current_org` previously returned `current_user.memberships[0]`, an unsorted SQLAlchemy collection. For a user in two orgs, RLS scoped to the JWT's org X but the dependency returned membership Y, producing zero-row queries across the platform. `dependencies.py` now decodes the JWT once in `get_current_user`, stashes the payload on `request.state`, and `get_current_org` reads `org_id` from there to find the matching membership. 403 if no match (the user was removed since the token was issued); legacy tokens without `org_id` fall back to single-membership users only.

- **B11 — API key dependency was dead code, `expires_at` ignored.** `get_api_key_org` existed but was wired into zero routers, so keys could be issued and revoked but never authenticated anything. Now imports cleanly and (a) honours `expires_at` (also flips `is_active=False` on first expired use so subsequent reads see the right state without a cron); (b) keeps updating `last_used_at`.

- **B12 — viewer could see CI-key inventory.** `list_api_keys` had no role check. Even though only prefix + name leak (the hash never leaves the server), enumeration of integration names is reconnaissance. Locked to `admin/auditor` via the new `require_role` dependency factory.

- **B08 — `update_member_role` body vs query mismatch.** Server expected `?role=admin` query param while every client sent `body: JSON.stringify({role})`. Plus the server's `Literal` was `admin/auditor/viewer` while the FE Select offered `admin/member/viewer`, so even with the right wire format `member` would 422. Schema is now `RoleUpdateRequest` (Pydantic body model) with `admin/auditor/viewer`; the FE Select aligned.

- **B09 — last-admin demotion + self-demotion bypass.** `update_member_role` had no symmetric guard to `remove_member`'s last-admin protection. A solo admin could PATCH themselves to viewer and orphan the org. Added: explicit self-demotion refusal (`400` with "ask another admin or use the leave endpoint") + admin-count guard on `admin → !admin` transitions.

- **B01 — `settings/team` was 100% mocked.** Hardcoded `sampleMembers`, `onSubmit` only fired `toast.success`. Wired through `useMembers` / `useInviteMember` / `useUpdateMemberRole` / `useRemoveMember` hooks. Self-actions (remove me / demote me) hidden in the row dropdown to keep the UX honest about what the API will allow. Role enum aligned with backend (`admin/auditor/viewer`).

- **B02 — `settings/api-keys` was 100% mocked.** `Math.random().toString(36)` posed as a "new key" the user could paste into a CI/CD pipeline. Wired through `useApiKeys` / `useCreateApiKey` / `useRevokeApiKey`. The actual `raw_key` from the server now appears once in the post-create dialog with a "store this securely" warning. List response is verified to omit `key_hash`.

- **B03 — `settings/audit-log` had no API behind it.** New `routers/audit.py` exposes `GET /api/v1/audit-logs` (paginated, org-scoped, filterable by `action`, `resource_type`, `user_id`). Hydrates actor (user) info in one batch query — no per-row lazy-load. `admin/auditor` only. The frontend renders real data with action namespace colours.

### Added (instrumentation, supports B03)

- **`log_action(...)` calls in organizations.py and api_keys.py** for the actions an auditor needs to answer "who changed what":
  - `member.invited` (target email + role)
  - `member.role_changed` (before / after / target_user_id)
  - `member.removed` (removed_role + target_user_id)
  - `api_key.created` (name + prefix + scopes)
  - `api_key.revoked` (name + prefix)

  Same pattern from S02 in the audit; minimum viable set to make the audit-log view useful.

### Internal

- **`require_role(...)` dependency factory** in `app/dependencies.py`. Stops the role check from being a hand-rolled `if membership.role != "admin"` repeated in every endpoint (which is how B12 went unnoticed for so long).
- **Pydantic v2 fix** for `ApiKeyCreated`: `model_validate(... update={...})` is not a valid signature in v2. Build the response by validating the base shape and constructing the extended one with `**base.model_dump()`.

### Translation footprint

+13 new leaf strings × 5 locales = **65 new translations** for the un-mocked pages. All five files validate at **510 leaf strings** each (`jq '[.. | scalars] | length'`).

### Verified

- 42 unit + **32** e2e (was 21 — added a `TestUserManagement`, `TestApiKeysCRUD`, `TestAuditLogs` block) = **74 green**.
- 4/4 settings pages compile to 200 after recreate.
- Multi-org JWT path tested via the single-org happy case (full multi-org test would need a second org — added for v2.4.13 alongside the proper invite flow).

### Still pending (audit follow-up)

- **v2.4.13**: B04 (password change), B05 (forgot-password), B06+B07 (proper invite tokens + email + accept-after-register, no more silent auto-binding), the **9 serious** issues (S01–S09), and the **5 nits**.
- **v2.4.14+**: completion of i18n for `compliance` legal blocks (kept Italian for now per S01 rationale) and the remaining major-bump Dependabot PRs (lucide-react 1.x, recharts 3.x, etc).

## [2.4.11] - 2026-04-28

### Fixed (Davide — round 3)
- **`make clean-all` failed on Windows cmd.** `find -exec`, `2>/dev/null`, `|| true`, `xargs` are all Unix-only. Replaced the shell pipeline with a cross-platform `scripts/clean.py` (stdlib `pathlib` + `subprocess`); the Makefile targets now just call `python scripts/clean.py [--all]`. Linux / macOS / WSL / Windows cmd all produce the same output.
- **`make prod` redis container marked unhealthy on WSL/Windows.** Two stacked issues: (1) `${REDIS_PASSWORD}` had no default, so a missing `.env` left `redis-server --requirepass ""` which exits with "wrong number of arguments"; (2) the healthcheck used compose-time variable expansion which races with container env on some setups. Added `${REDIS_PASSWORD:-changeme}` default + healthcheck moved to `CMD-SHELL` so the password is read from the container's env (`$$REDIS_PASSWORD`). `start_period: 5s` for the cold start.
- **Token-expired UX**: page stayed navigable but every mutation silently 401'd. The api-client now intercepts 401 on protected paths, attempts ONE silent `/auth/refresh`, and on failure dispatches a `nis2:session-expired` window event. A new `SessionExpiredHandler` in `Providers` clears the auth-store, fires a toast, and redirects to `/login?session=expired` with an inline banner. Single-flight refresh promise prevents the cascading-logout race when many hooks 401 in parallel.
- **Scan creation 500 on external domain — root cause: `MissingGreenlet` on `Scan.updated_at`.** Pydantic's `ScanResponse.model_validate(scan)` triggered a lazy-load of `updated_at` after `db.flush()` in an async context that no longer had a greenlet, dying with `greenlet_spawn has not been called`. Added `await db.refresh(scan)` before the response. Fixes both "Failed to create scan" and the consequence "failed scan disappears from list" — the scan was never persisted in the first place.
- **Scan create FE↔BE schema mismatch.** The form sent `timeout` (BE expects `scan_timeout`) and `features.{dns,web,ports,whois}` (BE expects `dns_checks/web_checks/port_scan/whois_checks`). Pydantic silently dropped the unknown fields, so the user's settings were ignored. Aligned both. Removed the `sampleAssets` placeholder list (id="1"…) that let users select non-existent UUIDs and then 400 on submit.
- **Cannot edit existing asset.** The `PATCH /assets/{id}` endpoint existed in the API but no UI surface called it. Added `useUpdateAsset` hook + `api.updateAsset`, an edit-pencil icon in the Assets table row, and a dual-mode dialog (create vs edit). Type and target_value are deliberately immutable when editing — changing them would orphan every historical scan_result that references the value.
- **Theme switcher absent.** Added `next-themes` (already had the i18n strings — `header.lightMode/darkMode/systemMode` — but no UI). New `<ThemeToggle>` in the header with light / dark / system tri-state. `<ThemeProvider>` wraps the providers tree. Sidebar background now respects `dark:` variants (added the missing `--color-sidebar-*` tokens to `.dark` in globals.css — without them the sidebar stayed light-on-dark).
- **Browser locale not detected; compliance hardcoded Italian.** `i18n.ts` now negotiates `Accept-Language` (RFC 7231 q-values + prefix-match `it-IT → it`) when the `locale` cookie is absent. The compliance page wireup uses a new `compliancePage` namespace; legal references (D.Lgs 138/2024 article titles) stay Italian as the canonical text.

### Added (audit B13)
- **Login + Register pages fully translated.** Title, subtitle, all field labels, all placeholder strings, error toasts, and zod validation messages now go through `useTranslations`. Zod messages use stable i18n keys (`auth.invalidEmail`, `auth.passwordMin8`, …) so the same schema works across locales without re-instantiation.
- **Net translation footprint:** `+30 leaf strings × 5 locales = 150` new translations; structural alignment validated (`jq` count: 497 every locale).

### Added (operational)
- **`make dev-up-fresh`** target: `docker compose up --build --force-recreate --renew-anon-volumes`. Use this whenever a node dependency was added/removed in `packages/web` — without `--renew-anon-volumes`, the container keeps using the stale `node_modules` from the previous anonymous volume and the new module shows up as `Module not found` even after `--build`. Plain `make dev` is fine for code-only changes.

### Verified
- 7/7 dashboard routes still 200 after the recreate (`login`, `register`, `dashboard`, `dashboard/assets`, `dashboard/scans/new`, `dashboard/compliance`, `dashboard/settings/team`).
- API container `healthy` after restart; `/api/v1/health` 200.

### Note
- A draconian audit of the user/membership/permissions/api-keys subsystem was run during this release and surfaced **13 blockers + 9 serious + 5 nits** (most notably: settings/team, settings/api-keys, settings/audit-log are 100% mock data, no API wiring; password-change UI silently does nothing; invite flow auto-binds users without consent). These are scheduled for v2.4.12 (mock-removal + role/permission overhaul) and v2.4.13 (proper invite flow with email tokens). Full report kept internally.

## [2.4.10] - 2026-04-28

### Security (Dependabot drain — closes 9 open alerts, 2 high + 7 medium)

| # | Severity | Package | Manifest | Action |
|---|---|---|---|---|
| 24 | high | rollup `<4.59.0` | root `package-lock.json` | `overrides` to `^4.59.0` (path traversal) |
| 23 | high | preact `<10.28.2` | root `package-lock.json` | `overrides` to `^10.28.2` (JSON VNode injection) |
| 22 | medium | esbuild `<=0.24.2` | root `package-lock.json` | `overrides` to `^0.25.0` (dev-server CORS) |
| 57 | medium | vite `<=6.4.1` | root `package-lock.json` | `overrides` to `^6.4.2` (path traversal) |
| 60 | medium | postcss `<8.5.10` | root `package-lock.json` | `overrides` to `^8.5.10` (XSS via `</style>`) |
| 78 | medium | postcss `<8.5.10` | `packages/web/package-lock.json` | dep + `overrides` to `^8.5.10` |
| 77 | medium | next-intl `<4.9.1` | `packages/web/package-lock.json` | bump 3.25 → 4.11.0 (open redirect — not exploitable here, no `next-intl/navigation` usage, but bumped for hygiene; verified drop-in upgrade against the v4 migration guide) |
| 69 | medium | next-auth `<5.0.0-beta.30` | `packages/web/package-lock.json` | bump beta.25 → beta.31 (email misdelivery) |
| 25 | medium | scapy `<=2.6.1` | `packages/scanner/requirements.txt` | **dropped** — never imported in the codebase, dragged GHSA-pq98-w3cw-pgcr (untrusted-pickle session deserialization, no patched release) |

### Verification
- `npm audit` on root and `packages/web`: **0 vulnerabilities** at any severity.
- 42 unit + 21 e2e = **63 green** (ensures the next-intl 3 → 4 bump is genuinely drop-in for our usage subset: `getRequestConfig`, `NextIntlClientProvider`, `useTranslations`, `getLocale`/`getMessages`).

### Notes
- The `next-intl 3 → 4` bump in `packages/web/package.json` is the largest single change. We use only the simplest subset of next-intl (no localised routing, no middleware, no navigation `redirect()`); the v4 release notes document this as a no-config-change upgrade, and the test suite + visual smoke test confirm.
- `next` itself auto-bumped from 15.5.9 to 15.5.15 as part of the resolve.

## [2.4.9] - 2026-04-28

### Added
- **Dashboard screenshot in docs hero + README.** Replaced the small `/logo.svg` image in the VitePress hero with a proper 1208×683 product screenshot (`docs/public/screenshot.png`) and added it to the README under the badges. Gives visitors an immediate visual answer to "what does it look like?" without having to clone-and-`make-dev`.
- **Full i18n on 8 settings + asset pages** (round 1 of 3 staggered i18n patches). Pages now translated end-to-end (titles, subtitles, dialogs, table headers, empty states, button labels, toast messages, placeholders, validation copy) across 5 locales: `assets`, `scans/schedules`, `settings/{organization, scan-defaults, api-keys, audit-log, team, notifications}`. **Net: +156 leaf strings × 5 locales = 780 new translations**, structurally aligned across all 5 files (validated by `jq '[.. | scalars] | length'` returning 457 for every locale).

### Translation quality
- **EN + IT** — native-equivalent.
- **FR / DE / ES** — base-UI vocabulary, NIS2 / cybersec terminology kept as-is. Flagged for native-speaker review in a follow-up; structure is stable for PR contributions.

### Coverage status (after this release)
- ✅ **Full i18n** (titles, body, forms, toasts): dashboard, scans (list), findings, reports, **assets**, **scans/schedules**, profile, **settings/{organization, scan-defaults, api-keys, audit-log, team, notifications}** — 13 pages.
- ⏳ **Pending v2.4.10**: scans/new, scans/[id], scans/[id]/compare, compliance.
- ⏳ **Pending v2.4.11**: pt.json file (currently `i18n.ts` declares `pt` as a locale but the file doesn't exist), Zod validation message i18n refactor.

### Operational note
Editing `messages/*.json` and just `docker restart docker-web-1` is not enough — the anonymous `/app/.next` volume keeps a stale messages bundle. Use `docker compose -f infra/docker/docker-compose.dev.yml up -d --force-recreate web` (already documented in v2.4.7).

## [2.4.8] - 2026-04-28

### Fixed (reported by Davide — round 2)
- **`make prod` web container restart-loop** with `sh: next: not found`. The prod compose was overriding the Dockerfile CMD (`node server.js`) with `command: npm start` → `next start`, but the Next.js production stage builds a *standalone* bundle: only `.next/standalone/server.js`, `.next/static/` and `public/` are copied — no `node_modules`, no `next` binary. Removed the override; Dockerfile CMD runs unchanged.
- **`make prod` prometheus mount fails** with `not a directory: Are you trying to mount a directory onto a file (or vice-versa)?` on Docker Desktop / Windows. The `prometheus.yml` referenced by the compose did not exist in the repo, so Docker Desktop silently created an empty *directory* at the bind-mount source, and the mount then collided with the file path inside the container. Tracked `prometheus.yml` in the repo with a self+api+web scrape config.
- **`celery-beat` crash on WSL2** (`Errno 13` writing the schedule) — celery-beat's default scheduler is a SQLite-shelve file written to the working directory, which under `make dev` is bind-mounted from a Windows host through the `/mnt/c` proxy. SQLite POSIX locking semantics don't survive the round trip and beat exits on first write. `--schedule=/tmp/celerybeat-schedule` (dev) and a named `celerybeat_data` volume (prod) put the file on a docker-managed path. Linux hosts get a tiny perf bonus; WSL2 users get a working scheduler.

### Added
- **Sidebar / login / register: real logo.** Replaced the `N2` text-in-a-box placeholder with the inline-SVG `<Logo>` component (the same double-check artwork the docs site uses). `useId`-based gradient ids prevent the mobile/desktop instances from collidng on the same `url(#id)` reference. Favicon and Apple touch icon now also point at the same SVG via the root metadata, so browser tabs and PWA installs match the in-app brand.

### Fixed (audit-driven, latent)
- **`uvicorn --reload` not picking up edits on WSL2.** Same family as the Next.js polling fix from v2.4.3 — `watchfiles` (uvicorn's reload backend) relies on inotify, which doesn't propagate from `/mnt/c`. Added `WATCHFILES_FORCE_POLLING=true` to the dev API service.
- **Cold-start 502s through Caddy.** The API had no healthcheck and Caddy depended on `service_started`, so during the first 5–30s after `make prod` the proxy could route traffic at an API still doing RLS bootstrap. Added `/api/v1/health` healthcheck (uses `python urllib` to avoid pulling wget into the slim image), and switched Caddy's `depends_on` to `service_healthy`.
- **`make dev` / `make prod` returned before stack ready.** The Makefile printed "running at http://…" while containers were still warming up. Switched to `docker compose up -d --build --wait --wait-timeout 90` (Compose v2.20+); the URLs print only once everything declared healthy is healthy.

### Improved
- **`.env.example` default to `ENVIRONMENT=development`** (was production). Production-mode boot enforcement is opt-in. New users running `cp .env.example .env && make prod` no longer hit a refuse-to-start cascade. Added inline comments explaining the production-switch checklist (JWT_SECRET ≥32 chars, CORS_ORIGINS non-empty).
- **`.env.example` documents the dual-context for `DATABASE_URL`** — the `postgres:5432` host is correct for in-container use, the host-mapped `localhost:5433` for scripts run outside compose.
- **`make clean-all`** added — nukes `node_modules`, prod stack volumes, and per-project Docker images. Exists for the "guaranteed-fresh first run" scenario; the regular `clean` target preserves images and `node_modules` for cache reuse.
- **`packages/web/.dockerignore`** added. The repo-root `.dockerignore` does not apply to a sub-directory build context — without this, host `node_modules` and `.next` could leak into the Next.js build context (slow + bloated image).

### Verified
- API container healthcheck flips to `healthy` in <30s on a clean recreate.
- Test suite: 42 unit + 21 e2e = **63 green**.

## [2.4.7] - 2026-04-28

### Added (i18n: page content, not just navigation)
- **8 page namespaces translated** across all 5 supported locales (en, it, fr, de, es): `scans`, `findings`, `reports`, `profilePage`, `organizationPage`, `scanDefaultsPage`, `apiKeysPage`, `auditLogPage`. Total **301 leaf strings × 5 = 1505 translations**, structurally identical across locales (validated by `jq '[.. | scalars] | length'` returning 301 for each).
- **Scans / Findings / Reports / Profile pages** wired with `useTranslations`: titles, subtitles, table headers, empty states, filter labels, status badges, toast messages, format hints. Settings sub-pages (Organization, Scan Defaults, API Keys, Audit Log) translated at the **header level** (title + subtitle); deeper form fields kept in English for this iteration to keep the diff reviewable — open as follow-up if a non-English user reports friction.
- **EN + IT translations** are accurate (native-equivalent for IT — the project's primary deployment language). **FR / DE / ES** new keys use base-UI vocabulary based on standard cybersecurity terminology; flagged for native review in a follow-up.

### Fixed
- **`generateReport` 422** (already in v2.4.6 release notes — verifying it stays fixed under the i18n changes via the e2e suite).
- **Stale `.next` cache after volume-mount edits**: confirmed that with `infra/docker/docker-compose.dev.yml`'s anonymous `/app/.next` volume, message-file changes need `docker compose up -d --force-recreate web` rather than just `docker restart`. Documented in commit message.

### Notes
- Translation coverage holes (intentional for this release): page sub-routers like `scans/[id]`, `scans/new`, `scans/schedules`, `compliance`, `governance`, `incidents`, `remediation`, `vendors`, `bia`. Reach out (or open an issue) if any of these block your locale.

## [2.4.6] - 2026-04-28

### Fixed (UI consistency, reported live by maintainer)
- **`/dashboard/reports` was 404.** The sidebar navigated to `/dashboard/reports` but the page didn't exist. Built it: full table of completed scans with a per-row format selector (PDF / HTML / Markdown / JSON / CSV / JUnit XML), Generate button that queues the Celery task, polls `/reports/status/{task_id}` every 1.5s up to a 5-minute ceiling, then exposes a Download button that opens the FileResponse stream. Empty state nudges to `/dashboard/scans/new`.
- **`api-client.generateReport` was 422.** The FastAPI `/reports/generate` endpoint takes `scan_id` and `format` as **query parameters** (no Pydantic body model); the client was POSTing them as JSON. Switched to `URLSearchParams` on the URL.
- **Settings pages were narrow while the rest of the app is full-width.** `Profile`, `Organization`, `Scan Defaults`, `Notifications` had `<div class="space-y-6 max-w-2xl">` constraining content to ~672px on a wide layout. Removed the cap so they match Assets / Scans / Findings / API Keys / Team / Audit Log.
- **Hydration warning from browser-extension attributes.** ColorZilla / Grammarly / Dark Reader inject attributes (`cz-shortcut-listen`, `data-gr-*`) on `<body>` before React hydrates. Added `suppressHydrationWarning` on `<body>` (already present on `<html>` for `next-themes`). This silences only the attribute diff on this single element, not deeper-tree mismatches.

## [2.4.5] - 2026-04-28

### Fixed (caught by live e2e against the docker stack)
- **Schema drift: `assets.pinned_ip` column missing on existing volumes.** v2.4.0 added `pinned_ip: Mapped[Optional[str]]` to the `Asset` model for the DNS-rebinding TOCTOU mitigation, but no Alembic revision was ever generated — long-lived dev/CI volumes still had the old schema, so adding any asset 500'd with `column assets.pinned_ip does not exist`. Added an idempotent `ensure_schema()` step to the FastAPI lifespan: `Base.metadata.create_all` for missing tables, plus an explicit additive-column registry (`ALTER TABLE … ADD COLUMN IF NOT EXISTS`) for known drift. This is a stopgap — `alembic/versions/` should be populated before any production deploy and the registry is documented as DEBT in `database.py`.
- **RLS setup poisoned by single-transaction abort.** `setup_row_level_security` ran every `ALTER TABLE` inside one `engine.begin()`. The first failure on a non-existent table aborted the transaction, and every subsequent table failed with `InFailedSQLTransactionError: current transaction is aborted` — silently disabling RLS on 7+ tenant tables, exactly the failure mode RLS exists to prevent. Each table now runs in its own transaction. Verified in Postgres: 12/12 tenant-scoped tables show `relrowsecurity=t AND relforcerowsecurity=t`.
- **CSP blocked Next.js React Refresh in dev.** `script-src 'self' 'unsafe-inline'` (no `'unsafe-eval'`) tripped `Uncaught EvalError: Evaluating a string as JavaScript violates Content Security Policy` on every page reload. Now `'unsafe-eval'` and `ws:`/`wss:` are added to CSP **only** when `NODE_ENV !== 'production'`; the production build keeps the strict policy unchanged.
- **`slowapi` missing from `packages/api/pyproject.toml`** (caught by the post-rebuild `make dev`): API container failed to start with `ModuleNotFoundError: No module named 'slowapi'` even though `app/main.py` and `app/routers/auth.py` import it for rate limiting. Added `"slowapi>=0.1.9"` to dependencies.

### Added
- **`packages/api/tests/test_e2e_live.py`** — 21 end-to-end tests against a running stack (skipped automatically without `E2E_LIVE_BASE_URL`/`EMAIL`/`PASSWORD`). Covers: smoke (health, openapi), cookie HttpOnly verification on the raw set-cookie header, CSRF double-submit (no token → 403, wrong token → 403), full asset CRUD with the `pinned_ip` regression, 6 parametrised SSRF blocks (RFC1918, loopback, 169.254.169.254, localhost, metadata.google.internal, private CIDR), logout → /me 401. Total runtime: 1.7s. Run with the stack from `make dev`:
  ```bash
  E2E_LIVE_BASE_URL=http://localhost:8000 \
  E2E_LIVE_EMAIL=… E2E_LIVE_PASSWORD=… \
  pytest packages/api/tests/test_e2e_live.py -v
  ```

### Visual verification
- Login → dashboard renders clean, **zero console errors** (CSP fix verified). `Assets Monitored` reflects DB state in real time, proving the proxy/rewrite/cookie chain end-to-end.

## [2.4.4] - 2026-04-27

### Fixed (docs e2e review)
- **Docs were stale on GitHub Pages.** `deploy-docs.yml` only triggered on `paths: ['docs/**', '.github/workflows/deploy-docs.yml']`, so README, CHANGELOG and SECURITY changes never re-deployed the site. Dropped the path filter — the build is ~30s and always-fresh docs is worth more than the saved CI seconds. Also added `workflow_dispatch:` for manual runs.
- **Marketing claims still oversold in `docs/`.** The public docs still said "50+ checks" and "all 10 subsections" in four places (`docs/index.md`, `docs/guide/acn-compliance.md`, `docs/guide/services.md`) — the same wording we softened in `README.md` during the audit. Realigned: "30+ checks" and "all 10 sub-paragraphs (a)-(j) cross-referenced via the new `subparagraph` enum".
- **Determine ACN page missing CSIRT/24h deadlines.** Only the July 2027 baseline was listed; added the 31 December 2026 (CSIRT referent designation) and 1 January 2027 (24h Early Warning start) deadlines that the API already exposes via `/api/v1/deadlines`.
- **Determina 127437 export marked preliminary** in the docs to match the `"schema_version": "1.0-preliminary"` flag the API has been emitting since v2.4.0. The official ACN *modello di categorizzazione* publication (May/June 2026) will trigger a re-validation.
- **Mobile tables clipped cells.** `vp-doc table` had `overflow: hidden` so long API-reference rows got truncated under ~600px. Switched to `display: block; overflow-x: auto` for proper horizontal scrolling.

### Added (docs polish)
- **`og:image` (1200×630) at `/og.png`.** Social previews on LinkedIn, Slack, Telegram are now visual instead of text-only. Twitter card upgraded to `summary_large_image`. `theme-color: #0071e3` for browser chrome tinting.
- **JSON-LD `SoftwareApplication`** in `<head>` for rich Google search results.
- **`/.well-known/security.txt`** (RFC 9116) on the docs site itself — appropriate for a NIS2-themed product. Points to the SECURITY.md policy.
- **Footer links to Releases, Changelog, Security policy.** A "v2.4" dropdown in the navbar mirrors them in the top chrome.
- **LinkedIn social icon in the navbar** alongside GitHub. Lead capture from docs visitors.

## [2.4.3] - 2026-04-27

### Fixed (first-user feedback)
- **`make prod` web build failed** with `failed to compute cache key ... "/app/public": not found`. The web Dockerfile production stage `COPY --from=builder /app/public ./public` required the directory to exist, but `packages/web/public/` was never tracked in the repo. Added `packages/web/public/.gitkeep` so the directory ships even when empty. Drop in any static assets (favicon, og-image, robots.txt) here as they appear.
- **`make dev` left the browser on a "Loading..." white screen.** Two distinct causes, both fixed:
  - `next.config.ts` rewrites used `NEXT_PUBLIC_API_URL` as the proxy target. That env var is the *browser-facing* URL (`http://localhost:8000`); from inside the web container, `localhost` resolves to the container itself, so server-side rewrites silently failed. Added `INTERNAL_API_URL` (e.g. `http://api:8000`) which the rewrites prefer when set; falls back to `NEXT_PUBLIC_API_URL` for non-docker setups.
  - On Windows + Docker Desktop + WSL2, native filesystem events do not propagate from the host-mounted volume into the container, so Next.js' incremental dev compiler never completes the first build. Added `WATCHPACK_POLLING=true` and `CHOKIDAR_USEPOLLING=true` to the dev compose web service to force polling-based watching.

Reported by Davide. Thanks Davide.

## [2.4.2] - 2026-04-27

### Fixed (RLS / integration tests — finishing what 2.4.1 started)
- **`SET LOCAL :param` rejected by Postgres.** SQLAlchemy was rendering `SET LOCAL app.current_org_id = :v` as `SET LOCAL app.current_org_id = $1`; Postgres' SET command does not accept bind parameters, so every request that scoped a session for RLS was 500-ing with `syntax error at or near "$1"`. Replaced with `SELECT set_config('app.current_org_id', :v, true)` — the parameterised, transaction-scoped equivalent.
- **`TestClient` cross-event-loop pool reuse.** When `INTEGRATION_DB=1`, the engine is created with `poolclass=NullPool` so each test gets a fresh asyncpg connection. The default pool retained connections attached to the first event loop pytest spun up, and `httpx`-driven follow-up tests on a new loop hit `Future attached to a different loop`.
- **`Secure` cookies not sent over `http://testserver`.** Integration tests now construct `TestClient` with `base_url="https://testserver"` so the production-like `Secure=True` flag on auth cookies still rides through.
- **CI postgres role for failsafe RLS testing.** The `postgres:16-alpine` image makes `POSTGRES_USER` a SUPERUSER and superusers always bypass RLS. The CI integration-tests job now provisions a dedicated `nis2_app` role with `NOSUPERUSER NOBYPASSRLS`; the API connects as that role so `FORCE ROW LEVEL SECURITY` actually binds it.

### Fixed (CI gates)
- **gitleaks** allowlist (`.gitleaks.toml`): documented test fixtures (canonical AWS docs sample key, generated RSA test keys in `packages/scanner/tests/test_features.py`) and the integration-tests JWT placeholder are no longer reported as leaks. Default rule set otherwise unchanged.
- **trivy fs**: bumped pinned version from 0.50.4 (asset removed from GitHub) to 0.70.0; bumped `aiohttp` 3.13.2 → 3.13.5 to close CVE-2025-69223 (HTTP Parser auto_decompress zip-bomb).
- **pip-audit**: pass `--skip-editable` so our own `pip install -e` packages don't fail PyPI lookup; upgrade `pip` itself first to clear CVE-2026-3219.

### Dependencies
- **Web**: `next` 15.1.0 → ^15.5.9 (closes critical Server Actions DoS GHSA-7m27-7ghc-44w9). Added `overrides` block forcing `lodash`/`lodash-es` to ^4.18.1 (recharts ships 4.17.23, vulnerable to GHSA-r5fr-rjxr-66jc and GHSA-f23m-r3pf-42rh; 4.18.1 is the patched release).
- **Scanner**: `aiohttp` floor lifted to >=3.13.3 in `pyproject.toml`, pinned 3.13.5 in `requirements.txt`.

### Notes
- This is a follow-up to 2.4.1, which introduced the RLS failsafe but tripped over Postgres bind-parameter and pytest-event-loop edge cases that only surfaced once the integration suite ran against a real Postgres in CI. CI is fully green on 2.4.2 (all 10 jobs).

## [2.4.1] - 2026-04-26

### Fixed
- **Auth bootstrap could not write to RLS-protected tables.** `/auth/register`, `/auth/login`, `/auth/refresh` now set `app.bypass_rls = 'on'` for the duration of their transaction. Without this, the new `tenant_isolation` policy's `WITH CHECK` clause blocked the `memberships` INSERT during registration (`app.current_org_id` is unset before the user has a session) — the request returned 500 and the integration test suite failed.
- **AuditMiddleware could not write to `audit_logs`.** The middleware uses a session distinct from the request's `get_db()` session, which meant `app.current_org_id` was unset for the audit INSERT. The middleware now issues `SET LOCAL app.current_org_id = <org_id>` on its own session before adding the row, so the policy's `WITH CHECK` accepts the write.

## [2.4.0] - 2026-04-26

### Removed
- **Legacy `nis2_checker/` package** and its entire orbit (`tests/`, `simulation_server.py`, `targets.yaml`, `config.yaml`, `config_prod.yaml`, root `requirements.txt`, root `pyproject.toml`, root `Dockerfile`, root `docker-compose.yml`, `.gitlab-ci.yml`, root `governance_checklist.md`). Active development was already in `packages/`; the legacy directory was deprecated since 2.2 and is now gone.
- Branding response headers (`X-NIS2-Platform`, `X-NIS2-Contact`) — they leaked the maintainer's email address and a stale version string on every response.

### Security — session management
- **JWT in cookies, not localStorage.** `access_token` and `refresh_token` are now set as httpOnly cookies, removing the XSS-token-exfil class of bug that the previous Zustand-in-localStorage design exposed. Tokens are still returned in the response body for SDK and CLI consumers (Bearer-auth fallback).
- **CSRF double-submit pattern.** A non-httpOnly `csrf_token` cookie is issued at login; the SPA echoes it as the `X-CSRF-Token` header on state-changing requests. New `CSRFMiddleware` validates the match. Bearer / API-key requests are exempt (no automatic credential attachment, no CSRF risk).
- **Refresh-token rotation + revocation.** Every refresh and access token now carries a unique `jti` claim. `/auth/refresh` revokes the consumed token before minting a new pair, so replay of a stolen refresh token is rejected on the second use. `/auth/logout` revokes the current refresh token. New `RevokedToken` table with indexed lookups.
- **JWT_SECRET fail-fast in production.** The API refuses to start if `JWT_SECRET` is unset, equals `change-me`, or is shorter than 32 characters. Dev mode generates an ephemeral secret with a warning so `make dev` keeps working out of the box.
- **CORS fail-fast in production.** `CORS_ORIGINS` must be set explicitly (no localhost fallback).

### Security — defence in depth
- **Postgres Row-Level Security as failsafe.** New `IdentityMiddleware` decodes the JWT once at request entry and exposes user/org id via contextvars. `get_db` issues `SET LOCAL app.current_org_id` on every transaction; FORCE-RLS policies are applied idempotently to every tenant-scoped table at lifespan startup. If a router ever forgets a `WHERE organization_id = ...` clause, RLS still returns zero rows. Alembic migrations bypass via `app.bypass_rls`.
- **Auto-applied audit log.** New `AuditMiddleware` writes one `audit_logs` row per successful state-changing request (POST/PUT/PATCH/DELETE → 2xx), capturing method, path, status, user_id, org_id, IP and user-agent. No router can forget to log an action.
- **MCP HTTP routes auth-gated.** `/api/v1/mcp/tools` and `/api/v1/mcp/call` now require `Depends(get_current_user_org)`. The stdio entry point stays free for local trusted use.
- **Security headers middleware.** Every API response carries `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security`. Caddy still sets the same headers at the edge in production (defence in depth).
- **DNS rebinding mitigation.** `target_validator` now resolves and pins the IP at validation time; `Asset.pinned_ip` persists it; the scanner connects to that pinned IP (with the original hostname as Host header) instead of re-resolving. Closes the TOCTOU window between asset creation and scan execution.

### Substantive NIS2 coverage
- **Art. 21 (a)–(j) machine-readable mapping.** `GovernanceItem.subparagraph` is now a constrained enum (validated at module load against a curated `SUBPARAGRAPHS` table). All 30 checklist items are tagged explicitly, including correcting items that previously double-tagged 21.2.f/21.2.g for cryptography content. New endpoints: `GET /governance/subparagraphs` (catalogue) and `GET /governance/by-subparagraph` (per-subparagraph completion stats). New filter on `GET /governance?subparagraph=21.2.b`.
- **ACN export marked preliminary.** Both `/acn-export/art18` and `/acn-export/bia` JSON now carries `"schema_version": "1.0-preliminary"` and a `"schema_status"` disclaimer until the official ACN *modello di categorizzazione* is published.

### Container hardening
- `packages/api/Dockerfile` and `packages/web/Dockerfile` now run as non-root users (`api`, `nextjs`, both uid 1001).
- All Docker base images now pinned by **immutable manifest digest**, not just patch tag:
  - `python:3.12.7-slim-bookworm@sha256:60d9996b6a8a3689d36db740b49f4327be3be09a21122bd02fb8895abb38b50d`
  - `node:20.18.0-alpine3.20@sha256:b1e0880c3af955867bc2f1944b49d20187beb7afa3f30173e15a97149ab7f5f1`

### Supply chain
- CI workflows (`ci.yml`, `nis2.yml`) now declare minimal `permissions:` (was permissive by default).
- New CI security gates: `pip-audit` (Python deps), `npm audit` (web deps), `gitleaks` (secret detection), `trivy fs` (filesystem vulnerability scan).

### Documentation
- README claims realigned with code: scanner check count corrected to "30+", language count corrected to 5 (was incorrectly listed as 6 with a Portuguese column that did not exist), translation key count corrected to 189, "all 10 sub-paragraphs" softened to honestly describe what the platform automates vs. what stays manual.
- SECURITY.md no longer claims controls that aren't implemented; current claims hold.

### Notes
- Versions 2.2.0 through 2.3.6 were tagged but their changelog entries were not maintained. From 2.4.0 onwards, every release will land a changelog entry. Refer to git history for incremental changes between 2.1.0 and 2.4.0.

---

## [2.1.0] - 2026-02-12

### Added
- **10x Architecture**: Fully asynchronous plugin-based scanning engine.
- **httpx Integration**: Switched to `httpx` with HTTP/2 support for faster concurrent scanning.
- **WebScannerPlugin**: Refactored web-based compliance checks (headers, P.IVA, Privacy).
- **CompliancePlugin**: Dedicated engine for vulnerability disclosure (security.txt).
- **InfrastructurePlugin**: Async SSL/TLS and DNS verification.
- **GovernanceEngine**: Initial support for automated markdown-based compliance tracking.

### Changed
- Refactored `ScannerLogic` to use parallel plugin orchestration.
- Updated `main.py` for full async execution.
- Improved compliance scoring weights.

### Fixed
- Fixed sequential bottleneck in large CIDR scans.
