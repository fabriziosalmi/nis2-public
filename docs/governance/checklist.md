# NIS2 Governance Checklist: 34 Priorities

## How to Use This Document

This checklist covers organizational and governance requirements that cannot be verified by automated scanning. The scanner checks technical controls (TLS, headers, DNS, ports). This checklist addresses the rest: policies, processes, training, and legal obligations.

Use it alongside the platform's Compliance Matrix:

1. **Assessment**: go through each item and record the current status
   (`not_started`, `in_progress`, `done`, `not_applicable`).
2. **Assignment**: assign an owner to each open item — a job role ("IT Manager",
   "Legal"), not a person's name, so it survives organisational changes.
3. **Evidence**: attach document references — policy names, version numbers,
   board minute dates — and keep the proofs themselves (PDFs, screenshots, logs)
   in a repository this document points at.
4. **Review cadence**: review the checklist monthly in a management or security
   committee meeting; quarterly at the absolute minimum.
5. **Integration**: `POST /api/v1/governance/sync-risk` escalates checklist
   items automatically when the scanner has open HIGH or CRITICAL findings in
   the corresponding Art. 21 area.
6. **Template updates**: when the platform's checklist template changes (new
   items, or new text for existing ones), the Governance page shows how many
   items are new or changed. **Apply template** (`POST
   /api/v1/governance/sync-template`, admin only) adds the new items and
   refreshes the template text by item ID. Status, owner and evidence are
   never changed.

The checklist is available in the platform under **Governance** and over the API
at `GET /api/v1/governance`.

This checklist is ordered by "Survival and Legal Compliance" logic: first, the items that save you from immediate sanctions and operational halts, then structure, and finally optimization.

## Official References

- **NIS2 Directive (EU 2022/2555)**: [Official Text (EUR-Lex)](https://eur-lex.europa.eu/eli/dir/2022/2555/oj)
- **ACN Portal (Italy)**: [Registration Login](https://portale.acn.gov.it/login)
- **ENISA Guidelines**: [Technical Implementation Guidance](https://www.enisa.europa.eu/publications/nis2-technical-implementation-guidance)
- **SANS Policy Templates**: [Information Security Policy Templates](https://www.sans.org/information-security-policy/)
- **Community Resources**: [Awesome NIS2 Directive Repo](https://github.com/CyberAlbSecOP/Awesome_NIS2_Directive)

---

## CRITICAL PRIORITY (Must-Have by Deadlines)

Without these, the company is legally exposed or technically defenseless.

- [ ] **Scoping Analysis**: Definitive confirmation if the company is an "Essential" or "Important" entity under Legislative Decree 138/2024 (or local transposition).
- [ ] **ACN Portal Registration**: Has the company registered on the National Cybersecurity Agency portal? (Primary formal obligation).
- [ ] **Governance - Board Responsibility**: Do the management bodies approve how the risk-management measures are implemented, oversee them, and answer for infringements (NIS2 Art. 20(1); D.Lgs 138/2024, art. 23, c. 1)? Is each approval recorded with its date? The board decisions register (`/dashboard/board-decisions`) keeps them.
- [ ] **Governance - Management Training**: Do the members of the management bodies follow cybersecurity training, and do they promote regular training for staff (NIS2 Art. 20(2); D.Lgs 138/2024, art. 23, c. 2)?
- [ ] **MFA (Multi-Factor Authentication)**: Is it active on all remote accesses (VPN, Cloud) and privileged accounts (Admin)?
- [ ] **Immutable/Offline Backups**: Is there a critical data copy disconnected from the network or immutable (anti-ransomware)?
- [ ] **Incident Notification Procedure (24h/72h)**: Is there a written procedure explaining who calls the CSIRT within 24h in case of a severe attack?
- [ ] **Asset Inventory**: Is there an updated list of hardware, software, and data? (You cannot protect what you don't know you have).
- [ ] **Vulnerability Management (Patching)**: Are critical security patches installed within certain timeframes (e.g., 48-72h from release)?
- [ ] **Cybersecurity Budget**: Has a specific and adequate budget been allocated for NIS2 compliance?

## HIGH PRIORITY (Core Processes)

These measures define the company's ability to manage risk.

- [ ] **Risk Assessment**: Has a formal cyber risk analysis been conducted on all critical assets?
- [ ] **Information Security Policy**: Is there an approved "master" document dictating corporate security rules?
- [ ] **Supplier Mapping (Supply Chain)**: Is there a list of critical suppliers (MSP, Software, Cloud)?
- [ ] **Supply Chain Security**: Have security requirements and incident notification clauses been included in supplier contracts?
- [ ] **Incident Response Plan (IR Plan)**: Beyond notification, is there a technical plan on how to contain and eradicate an attack?
- [ ] **Business Continuity Plan (BCP)**: Are there procedures to continue working (even manually) if IT is down?
- [ ] **Disaster Recovery Plan (DR)**: Has IT system restoration after a disaster been defined and tested?
- [ ] **Employee Training (Awareness)**: Is there a continuous anti-phishing training program for all staff?
- [ ] **Backup Testing**: Is a data restoration test performed at least every 6 months?
- [ ] **Access Control (Least Privilege)**: Do employees have only the permissions strictly necessary to work (no local Admins everywhere)?
- [ ] **Cryptographic Inventory (G-31)**: Is there an inventory of the algorithms, key sizes and curves in use across TLS endpoints, VPNs, signatures, archives and devices? The platform's TLS scan reads the key of every certificate in the chain of public endpoints; everything else is recorded by hand.
- [ ] **Long-Term Confidential Data (G-32)**: Is the data that must stay confidential for 10 years or more identified? The EU PQC Coordinated Implementation Roadmap (v1.1, 2025, sec. 4) treats such use cases as high quantum risk and recommends protecting them against quantum attacks by the end of 2030.

## MEDIUM PRIORITY (Optimization and Hygiene)

Technical and organizational measures necessary for complete compliance.

- [ ] **Network Segmentation**: Is the production network (OT) or critical departments separated from the office/guest network?
- [ ] **Onboarding/Offboarding**: Is there an automatic checklist to revoke access when an employee leaves the company?
- [ ] **Encryption**: Are sensitive data encrypted when stored (at rest) and when traveling (in transit)?
- [ ] **Cryptographic Key Management**: Are encryption keys managed securely and separated from data, with generation, storage, rotation, revocation and destruction following the cryptography policy (G-33)?
- [ ] **Logging and Monitoring**: Are system logs collected centrally and analyzed to detect anomalies?
- [ ] **Security in Development/Acquisition**: Are security requirements evaluated before buying new software or developing code?
- [ ] **Secure Communications**: Are secure systems used for emergency communications (e.g., Signal/Teams protected) if corporate email is down?
- [ ] **Internal Audits**: Are periodic checks planned to verify that procedures are respected?
- [ ] **Vulnerability Assessment/Pen Test**: Is a technical vulnerability scan performed at least annually?
- [ ] **End-to-End Encryption Usage**: (Where applicable) implementation of advanced measures for protecting confidential communications.
- [ ] **Cryptographic Agility Policy (G-33)**: Does the cryptography policy name the approved algorithms and key sizes and how each is replaced, so that a component can be swapped without redesigning the system? Where the endpoint supports it, does key exchange use a hybrid group such as X25519MLKEM768? (NIS2 Art. 21(2)(h); D.Lgs 138/2024, art. 24, c. 2, lett. h).)
- [ ] **Post-Quantum Clauses with Suppliers (G-34)**: Do contracts with relevant suppliers state the algorithms supported, the post-quantum migration timeline, and who bears its cost and liability? (NIS2 Art. 21(2)(d) and 21(3); D.Lgs 138/2024, art. 24, c. 2, lett. d) and c. 3.)
