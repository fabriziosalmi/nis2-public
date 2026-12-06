# Italy: D.Lgs 138/2024 and ACN

This page documents the Italian national transposition module. The NIS2 Directive (EU 2022/2555) is transposed in Italy via D.Lgs 138/2024. The national authority is ACN (Agenzia per la Cybersicurezza Nazionale).

## Regulatory framework

| Reference | Description | Platform status |
|-----------|-------------|----------------|
| **D.Lgs 138/2024** | Italian NIS2 transposition | Supported |
| **Determinazione ACN 379907/2025** | Baseline security measures (annexes 1 and 2) and baseline significant incidents (annexes 3 and 4) | Supported |
| **Determinazione ACN 127434/2026** | Deadlines for entities first listed in 2026 | Supported |
| **Determinazione ACN 155238/2026** | Model for listing and categorising activities and services (art. 30 D.Lgs 138/2024) | Not covered |
| **Determinazione ACN 314287/2026** | Art. 18: list of relevant NIS suppliers (replaced Determinazione 127437/2026 from 25 October 2026) | Implemented: export with the five fields of art. 18, c. 1 |
| **ACN BIA template** | Standardized Business Impact Analysis | Internal model in place; alignment to the official ACN model pending publication |

## Art. 21 mapping (NIS2; art. 24 D.Lgs 138/2024)

The governance checklist references all 10 sub-paragraphs (a)-(j) of Art. 21 explicitly via a `subparagraph` enum. Each item carries its tag and the API exposes `/governance/by-subparagraph` for grouped reporting. Several sub-paragraphs are fundamentally non-automatable (e.g. board responsibility, training, HR security) and are tracked as *manual verification required* in the checklist.

| Art. 21 subsection | Scope | Items |
|--------------------|-------|-------|
| (a) Risk analysis policies | Risk assessment methodology, periodic updates | 2 |
| (b) Incident handling | Detection, response, CSIRT notification, lessons learned | 1 |
| (c) Business continuity | BCP, DRP, backup, periodic testing | 4 |
| (d) Supply chain security | Vendor assessment, contracts, supplier monitoring | 2 |
| (e) Secure acquisition and development | Secure SDLC, code review, vulnerability management | 3 |
| (f) Effectiveness assessment | Internal audits, security KPIs, penetration testing | 3 |
| (g) Cyber hygiene and training | Awareness, phishing simulation, team competencies | 1 |
| (h) Cryptography | Crypto policy, key management, algorithms | 3 |
| (i) Human resources security | Onboarding/offboarding, screening, privileged access | 3 |
| (j) Authentication and access control | MFA, RBAC, PAM, SSO, access logging | 2 |

## Determinazione 379907/2025 -- Baseline security measures

Determinazione ACN 379907/2025 sets the baseline security measures in annex 1 (important entities) and annex 2 (essential entities). For entities first listed in 2026, Determinazione ACN 127434/2026 sets the deadline for adopting them at **31 July 2027**.

The platform provides continuous automated verification of the following technical measures:

| Measure category | Automated checks |
|-----------------|-----------------|
| Secure service configuration | TLS version, cipher suite, HSTS, CSP, X-Frame-Options |
| Certificate management | Chain validation, OCSP, CT logs, key strength, expiry monitoring |
| DNS security | DNSSEC, SPF, DMARC, DKIM, zone transfer protection |
| Network access control | Port exposure analysis (14 critical ports), SSH hardening |
| Monitoring and detection | Secrets exposure, version disclosure, WAF/CDN detection |
| Data-in-transit protection | TLS enforcement, weak protocol probing, certificate pinning |

In both annexes, eight measures ask for approval by the management bodies: GV.RR-02, GV.PO-01, ID.RA-05, ID.RA-06, ID.RA-08, ID.IM-04, PR.AT-01 and RS.MA-01. The board decisions register (`/dashboard/board-decisions`) records each approval with its date and shows, for each of the eight, the latest decision in force.

### Operational deadlines (D.Lgs 138/2024 + Determine ACN)

Fixed dates for entities first listed in the NIS list during 2026 (D.Lgs 138/2024, art. 7, c. 3, lett. a):

| Deadline | Requirement | Source |
|----------|-------------|--------|
| **31 December 2026** | Designation of the CSIRT referent on the ACN Portal | Determinazione ACN 314287/2026, art. 7, c. 1 |
| **From 1 January 2027** | Notification of significant incidents to CSIRT Italia, with the pre-notification within 24 hours | Determinazione ACN 127434/2026, art. 1, c. 2; D.Lgs 138/2024, art. 25, c. 5, lett. a) |
| **31 July 2027** | Baseline security measures of annexes 1 and 2 of Determinazione ACN 379907/2025 | Determinazione ACN 127434/2026, art. 1, c. 1 |

Entities listed in 2025 that remain on the list keep the terms of Determinazione ACN 379907/2025, art. 3: eighteen months for the baseline measures and nine months for incident notification, counted from receipt of the listing communication. The platform does not store that date, so it does not count these terms.

Annual windows for every NIS entity:

| Window | Requirement | Source |
|--------|-------------|--------|
| **15 April to 31 May** | Annual information update, including the list of relevant NIS suppliers | Determinazione ACN 314287/2026, art. 16, c. 1 and c. 3, lett. g); art. 18 |
| **1 May to 30 June** | Listing and categorization of activities and services | Determinazione ACN 314287/2026, art. 20, c. 1 |

The platform exposes `GET /api/v1/deadlines` with the days remaining and an urgency flag for each fixed date and for the close of the next open window.

## Determinazione 314287/2026, art. 18 -- Relevant NIS suppliers

Art. 18 of Determinazione ACN 314287/2026, which replaced Determinazione 127437/2026 from 25 October 2026, asks NIS entities to list their relevant NIS suppliers during the annual information update.

### Status: Implemented

The Vendor Risk Management module is live with the following features:

- Vendor inventory with criticality classification (1-4)
- Security assessment scoring (0-100)
- Contract tracking (SLA, audit rights, security clauses)
- Geographic location and data access level
- Certification tracking (ISO 27001, SOC2, CSA STAR)
- Relevant NIS supplier flag for the ACN list (Determinazione ACN 314287/2026, art. 18)
- The art. 18 fields: tax code, country of the registered office, CPV codes, relevance criterion
- ACN-compatible JSON export: `GET /api/v1/acn-export/art18`

> **Schema status.** The export response is tagged `"schema_version": "1.1"`. Art. 18, c. 1 of Determinazione ACN 314287/2026 asks, for each relevant NIS supplier, for a) the name, b) the tax code (codice fiscale), c) the country of the registered office, d) the CPV codes of the supplies and e) the relevance criterion used. The export carries all five (`nome_fornitore`, `codice_fiscale`, `paese_sede_legale`, `codici_cpv`, `criterio_rilevanza`), lists per supplier the ones still empty in `campi_art18_mancanti`, and counts incomplete suppliers in `summary.incomplete_for_art18`. The layout is this platform's own: the list is submitted through the annual information update on the ACN Portal (art. 16 and art. 18). The model for categorising activities and services (Determinazione ACN 155238/2026) is a separate obligation that this export does not cover.
>
> - CPV codes are checked for the shape of Commission Regulation (EC) No 213/2008, Annex I, point 2: eight digits, a hyphen and the check digit (`XXXXXXXX-Y`). The regulation does not say how the check digit is computed, so its value is not checked.
> - The two relevance criteria are those defined at art. 1, c. 1, lett. nn): ICT supply (annex I, points 8 and 9, of D.Lgs 138/2024) and non-fungible supply. Art. 18, c. 1, lett. e) refers to lett. ll), which in the published text defines domain names.
> - The country is a two-letter ISO 3166-1 code.

The governance checklist also includes 2 items for Art. 21(2)(d) supply chain policy (G-13, G-14).

## Business Impact Analysis (BIA)

### Status: Implemented

The BIA module is live. Integration with ACN's official template will be added at publication.

- Business process inventory with criticality levels (1-4)
- RTO/RPO/MTPD per process
- 5-dimension impact scoring
- Asset and vendor dependency mapping
- BCP/DRP gap detection
- ACN service classification (essential/important)
- ACN-compatible JSON export: `GET /api/v1/acn-export/bia`

## Incident reporting -- Art. 23 CSIRT

The platform supports structured information collection for CSIRT Italia notifications:

| Notification phase | Deadline | Platform support |
|-------------------|---------|-----------------|
| Early Warning | Within 24 hours | "Red Button" generates payload from 3 fields + asset inventory |
| Incident Notification | Within 72 hours | Structured report with EU taxonomy, IOCs, timeline |
| Final Report | Within 1 month | Aggregated data, impact assessment, lessons learned |

The platform generates structured reports compatible with ACN's notification requirements, simplifying evidence collection within the legally mandated deadlines.

> **Note:** The platform does not interface directly with the ACN portal. It generates structured data that the notification officer can enter manually or through ACN's official channels.

## NIS2 and GDPR separation

The platform clearly distinguishes between NIS2 controls and GDPR/ePrivacy controls:

| Scope | Checks | Regulation |
|-------|--------|-----------|
| **NIS2 / D.Lgs 138/2024** | TLS, DNS security, port exposure, certificate health, incident reporting, governance checklist | Directive (EU) 2022/2555 |
| **EU Privacy / GDPR Posture** | P.IVA, privacy policy, cookie banner | GDPR, ePrivacy Directive |

The two scopes are separated in the interface and in reports to prevent regulatory confusion.

## About this module

This module is an **open-source bridge** to facilitate NIS2 compliance for Italian entities. It does not replace ACN's official portals and templates, but streamlines the collection, verification, and export of data required for regulatory compliance.

For implementation support or a commercial license: [fabrizio.salmi@gmail.com](mailto:fabrizio.salmi@gmail.com)
