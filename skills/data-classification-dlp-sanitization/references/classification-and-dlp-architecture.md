# Enterprise Data Classification, IRM, and DLP Architecture Reference

This reference provides implementation-level detail for designing an enterprise data classification taxonomy, configuring sensitivity labeling and Information Rights Management (IRM), and engineering multi-channel Data Loss Prevention (DLP) policies.

## 1. Classification Taxonomy & Regulatory Overlay Mapping

A four-tier enterprise taxonomy minimizes user classification friction while supporting strict regulatory handling via sublabels or metadata tags.

| Tier | Impact (FIPS 199 Equivalent) | Access Model | Handling & Storage Baseline |
| :--- | :--- | :--- | :--- |
| **Public** | None / Low | Unrestricted | Approved for public websites, press releases, and external distribution. |
| **Internal** | Low | All authenticated employees & authorized contractors | No public posting; standard TLS in transit and platform encryption at rest. |
| **Confidential** | Moderate | Need-to-know business unit / project team | Access control lists (RBAC), DLP monitoring on egress, optional IRM for external sharing. |
| **Restricted** | High | Explicitly named individuals / isolated enclave | Mandatory IRM or enclave isolation, Hard-Block DLP on unauthorized egress, strict NIST SP 800-88 Purge/Destroy. |

### Regulatory Overlays

| Framework / Data Type | Scope | Key Classification & DLP Requirements |
| :--- | :--- | :--- |
| **CUI** (32 CFR Part 2002 / NIST SP 800-171) | Controlled Unclassified Information handled by federal contractors | Banner/footer markings (`CUI` or `CUI//SP-...`), FIPS 140-2/140-3 validated cryptography in transit/at rest, media sanitization per NIST SP 800-88 (3.8.3), no unauthorized foreign/public cloud egress. |
| **PII** (NIST SP 800-122 / GDPR / CCPA) | Direct & indirect personal identifiers (SSN, national ID, DOB, financial account) | Data minimization, breach notification triggers, cross-border transfer controls, high-confidence SIT + EDM detection. |
| **PHI** (HIPAA 45 CFR Parts 160 & 164) | Individually identifiable health information held by covered entities / BAs | Encryption in transit/at rest (addressable safe harbor), minimum necessary access, Business Associate Agreement (BAA) before external sharing, audit logging. |
| **PCI-DSS v4.0** (CHD / SAD) | Primary Account Number (PAN), cardholder name, expiration, CVV/CVC (SAD) | Never store SAD post-authorization; render PAN unreadable (truncation, tokenization, strong cryptography); block unencrypted PAN transmission over email/chat/web. |

## 2. Sensitivity Labeling & Information Rights Management (IRM)

### Microsoft Purview Information Protection (MIP) Design Patterns

1. **Label Ordering (Priority)**: Order labels from least sensitive (`0: Public`) to most sensitive (`3: Restricted`). Higher-priority labels override lower-priority labels during auto-labeling and container inheritance.
2. **Scoped Sublabels**: Use sublabels only when the technical protection action differs (e.g., `Confidential / Internal-Only` vs. `Confidential / External-Approved`, or `Restricted / CUI` vs. `Restricted / PHI`). Avoid creating sublabels for every department.
3. **IRM Encryption Modes**:
   - **Assign permissions now**: Static ACLs bound to Entra ID groups or users; best for internal-only or enclave labels.
   - **Let users assign permissions**: Dynamic rights chosen at label time (Word/Excel/PowerPoint/Outlook); best for `Confidential / External-Approved`.
   - **Double Key Encryption (DKE)**: Combines a Microsoft-managed key with a customer-hosted DKE service key. Use only for the small subset of data with strict legal/sovereignty mandates, because DKE disables SharePoint search, co-authoring, and server-side eDiscovery.
4. **Super User & Recovery**: Enable the Purview Super User feature **only** via Just-in-Time (JIT) Privileged Identity Management (PIM) for eDiscovery, DLP inspection, or departing-employee file recovery. Log every elevation.

## 3. Multi-Channel Enterprise DLP Engineering

### Detection Mechanisms Compared

| Mechanism | Strengths | Weaknesses | Best Use Case |
| :--- | :--- | :--- | :--- |
| **Sensitive Information Types (SITs)** | Fast to deploy, built-in regex + checksums + proximity keywords | Higher false positives on generic numbers without strong keywords | Standard regulated IDs (SSN, PAN, IBAN, DEA, Passport) |
| **Exact Data Match (EDM)** | Near-zero false positives; matches exact salted hashes of real records | Requires scheduled data export pipeline & schema maintenance | Customer/patient/employee PII & PHI databases |
| **Document Fingerprinting** | Detects standard forms regardless of filled-in values | Brittle if form layout changes significantly | HR offer letters, patent disclosures, tax forms, medical intake forms |
| **Trainable Classifiers** | Captures unstructured IP lacking regex patterns | Requires 50+ positive and 150+ negative training samples | Source code, M&A term sheets, board decks, legal contracts |
| **Sensitivity Label Conditions** | Zero content-scanning ambiguity; instant policy enforcement | Relies on accurate user or auto-labeling | Blocking egress of `Restricted` / `CUI` labeled files |

### Channel Enforcement Architecture

- **Endpoint DLP** (Purview Endpoint DLP, Symantec DLP Agent, Forcepoint F1E): Controls USB/removable media copy, printing, clipboard copy, screen capture, upload to unallowed browsers/domains, and network share copy.
- **Email DLP** (Exchange Online, Proofpoint/Mimecast SEG, Symantec Network Prevent for Email): Inspects headers, body, and attachments; supports TLS enforcement, auto-encryption (OME/Purview Message Encryption), quarantine, or bounce.
- **Network / Web DLP** (SWG / Proxy via ICAP, Symantec Network Prevent for Web, Forcepoint Web/DLP): Inspects HTTP/HTTPS POSTs (requires TLS decryption with privacy exclusions for banking/healthcare).
- **SaaS / CASB DLP** (Defender for Cloud Apps, Netskope, Zscaler): API-based scanning of data at rest in SharePoint, OneDrive, Box, Google Drive, Slack, and Salesforce; revokes anonymous/external sharing links automatically.

### Phased Rollout & Tuning Playbook

1. **Phase 1 — Audit / Simulation (14–30 days)**:
   - Action: Log incidents only; no user pop-ups or blocks.
   - Exit Criteria: False-positive rate < 10% on high-severity rules; legitimate business processes (e.g., payroll, B2B EDI) documented and excluded via narrowly scoped exceptions (specific sender + specific destination domain/IP).
2. **Phase 2 — Soft-Block / Warn with Override (14–30 days)**:
   - Action: Display policy tip explaining *why* the action was flagged; allow user to override with a mandatory business justification.
   - Exit Criteria: Weekly review of override logs confirms no critical business outages; repeat policy violators receive targeted coaching.
3. **Phase 3 — Hard-Block (Ongoing)**:
   - Action: Block unauthorized egress for high-confidence rules (e.g., `Restricted` label or high-confidence EDM/SIT >= threshold to unmanaged USB or personal webmail).
   - Governance: Quarterly rule review, annual SIT/EDM refresh, and continuous SOC alert triage.
