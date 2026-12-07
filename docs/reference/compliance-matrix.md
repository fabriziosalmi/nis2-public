# NIS2 Compliance Matrix

The platform covers all ten sub-paragraphs (a) through (j) of NIS2 Art. 21, plus the Art. 23 incident reporting lifecycle and the Art. 21(2)(d) and 21(3) supply chain requirements.

**Legend**:
- **Implemented** — fully automated with no manual step required on the platform side
- **Partial** — automated checks cover the technically observable surface; organisational controls require human verification in the governance checklist
- **Manual** — the directive explicitly requires human judgement; automation cannot substitute

---

## Art. 21 — Risk Management Measures

| Sub-paragraph | Scope | Status | Platform implementation |
|---|---|---|---|
| (a) Risk analysis and information security policies | Methodology, periodic updates, risk register | Partial | Governance checklist + `POST /governance/sync-risk` escalates checklist items when HIGH/CRITICAL scanner findings are open; `GET /governance/risk-summary` returns risk summary by article |
| (b) Incident handling | Detection, response, containment, CSIRT notification | Implemented | Incident module with Art. 23 lifecycle; Celery Beat checks every 15 min and dispatches alerts at 24 h / 72 h / 1-month thresholds with Redis-backed deduplication |
| (c) Business continuity | BCP, DRP, backup policy, periodic testing | Implemented (manual verification) | BIA module — RTO/RPO/MTPD per process, impact scoring (financial, operational, reputational, regulatory, safety), dependency mapping, gap detection |
| (d) Supply chain security | Vendor assessment, contracts, audit rights | Implemented | Vendor Risk module with documented 100-point scoring formula (certification, data access, audit recency, geographic location, security clauses); auditor-accessible formula at `GET /vendors/score-formula`; relevant NIS supplier flag for the ACN list |
| (e) Secure acquisition and development | SDLC, vulnerability management, code review | Partial | Technical validation engine (TLS, HTTP headers, port scanning, secrets detection) + governance checklist for organisational SDLC controls |
| (f) Effectiveness assessment | Internal audits, KPIs, penetration testing | Partial | Scan comparison for trend analysis, compliance score over time; governance checklist for formal audit requirements |
| (g) Cyber hygiene and training | Awareness programmes, phishing simulation | Manual | Governance checklist — human verification required by directive design |
| (h) Cryptography and key management | Crypto policy, key lifecycle, TLS enforcement | Partial | Automated checks: TLS version, cipher suite, certificate expiry, chain trust, HSTS presence; governance checklist for key management policy |
| (i) Human resources security | Onboarding, offboarding, access reviews, screening | Manual | Governance checklist — human verification required by directive design |
| (j) Authentication and access control | MFA, RBAC, PAM, access logging | Implemented | TOTP MFA per user; role-based access (admin/auditor/viewer); per-request scoped API keys with `dual_auth_with_scope`; full audit log; RS256 JWT with JWKS endpoint; session integrity via refresh token rotation |

---

## Art. 23 — Incident Reporting (CSIRT)

| Phase | Deadline | Platform support |
|---|---|---|
| Early Warning | 24 hours from detection | `POST /incidents/{id}/early-warning` generates a CSIRT-ready JSON document; automated alert at 24 h breach and 2 h before |
| Incident Notification | 72 hours from detection | Structured notification form with EU taxonomy, IOCs, and timeline; automated alert at 72 h breach and 2 h before |
| Final Report | 1 month from detection | Aggregated impact assessment and lessons learned; automated alert at 1-month breach and 2 h before |

Alerts are dispatched through notification channels (email, webhook with HMAC-SHA256 signature, Slack). Submission to CSIRT Italia (`csirt.gov.it`) is a manual step — the platform produces the artefacts but does not push to the portal.

---

## Art. 21(2)(d) and 21(3): Supply Chain Security

| Feature | Status |
|---|---|
| Vendor inventory with criticality classification (1–4) | Implemented |
| Security scoring 0–100 with documented formula | Implemented |
| Contract field tracking (SLA, audit rights, security clauses) | Implemented |
| Geographic location and data access level | Implemented |
| Certification tracking (ISO 27001, SOC 2, CSA STAR) | Implemented |
| Audit recency as a scoring factor | Implemented |
| Relevant NIS supplier flag for the ACN list (Determinazione ACN 314287/2026, art. 18) | Implemented |
| ACN-compatible JSON export | Implemented (preliminary schema — pending official ACN template) |

---

## National Transposition — Italy (D.Lgs 138/2024)

| Reference | Coverage |
|---|---|
| D.Lgs 138/2024 | Art. 24 transposes NIS2 Art. 21 (the governance checklist cites the NIS2 sub-paragraphs); art. 23 transposes NIS2 Art. 20 |
| Determinazione ACN 379907/2025 | Baseline security measures (annex 1 for important entities, annex 2 for essential entities) and baseline significant incidents (annexes 3 and 4) |
| Determinazione ACN 127434/2026 | Deadlines for entities first listed in 2026: baseline measures by 31 July 2027, significant-incident notification from 1 January 2027 |
| Determinazione ACN 155238/2026 | Model for listing and categorising activities and services (art. 30 D.Lgs 138/2024); not covered by the platform |
| Determinazione ACN 314287/2026 | Art. 18: list of relevant NIS suppliers. Replaced Determinazione 127437/2026 from 25 October 2026 |
| ACN compliance deadlines | Real-time countdowns: CSIRT referent (Dec 2026), 24h notification obligation (Jan 2027), baseline measures (Jul 2027) |
| ACN-compatible export | `GET /acn-export/art18` (vendor inventory), `GET /acn-export/bia` (BIA) |

The ACN supplier export is preliminary. Art. 18 of Determinazione ACN 314287/2026 asks, for each relevant NIS supplier, for the name, the tax code (codice fiscale), the country of the registered office, the CPV codes and the relevance criterion used. The current supplier export carries the name and the platform's own vendor fields, but not the tax code, the CPV codes or the relevance criterion, so it is not yet a complete art. 18 listing and stays marked preliminary. The model for categorising activities and services (Determinazione ACN 155238/2026) is a separate obligation that this export does not cover.

---

## What the Platform Does Not Replace

The platform does not replace:
- A CISO or qualified security professional
- An internal audit programme or formal penetration test
- Legal review of your specific D.Lgs 138/2024 obligations and entity classification
- Direct engagement with ACN for registration and formal compliance submissions
- Board-level governance decisions and security budget allocation

The governance checklist tracks the items that require these human processes. The compliance matrix and scanner findings inform those processes but do not substitute for them.
