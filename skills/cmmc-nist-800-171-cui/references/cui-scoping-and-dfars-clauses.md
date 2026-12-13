# CUI Enclave Scoping, DFARS Clauses, and NIST SP 800-171 Rev 3 / 800-172

## 1. CMMC Level 2 Asset Categorization (32 CFR 170.19)

Correctly scoping the CUI boundary is the single highest-leverage engineering decision in CMMC. Every asset in the organization falls into one of five categories:

| Asset Category | Definition | Assessment Impact |
| --- | --- | --- |
| **CUI Assets** | Process, store, or transmit CUI (e.g., engineering workstations, file servers, ERP/PLM, CAD repositories). | **Full scope:** Assessed against all 110 NIST SP 800-171 requirements. |
| **Security Protection Assets (SPA)** | Provide security functions or capabilities for the CUI boundary, even if they do not process/store/transmit CUI (e.g., SIEM, EDR/XDR, IAM/IdP, firewalls, PAM, vulnerability scanners, MSP/MSSP tooling). | **Full scope for relevant requirements:** Assessed against applicable NIST SP 800-171 requirements; if hosted in cloud, must meet FedRAMP Moderate / Equivalency if handling Security Protection Data (SPD). |
| **Contractor Risk Managed Assets (CRMA)** | Can, but are not intended to, process, store, or transmit CUI because of security policy, procedures, and practices (e.g., general corporate IT on a logically segmented network with documented CUI prohibition). | **Limited scope:** Documented in SSP; reviewed to verify policy/controls prevent CUI; not assessed against all 110 controls unless CUI is found. |
| **Specialized Assets** | IoT, IIoT, OT/ICS, CNC machines, test equipment, and Government Property that cannot run standard IT security agents. | **Limited scope:** Documented in SSP and network diagram; protected via network segmentation and compensating controls; not assessed against all 110 requirements for Level 2. |
| **Out-of-Scope Assets** | Physically or logically separated from CUI and SPAs; cannot process, store, or transmit CUI and provide no security protection to the enclave. | **Excluded:** Not documented in SSP (beyond boundary diagram showing separation). |

## 2. Enclave Architectures & FedRAMP Moderate Equivalency

### Common Enclave Patterns
- **VDI / DaaS Enclave (Azure Virtual Desktop in GCC High / AWS GovCloud):** Users connect from corporate endpoints over FIPS-validated TLS to a locked-down virtual desktop. Clipboard, drive redirection, and printing are disabled so CUI never leaves the cloud enclave. The corporate endpoint is scoped as Out-of-Scope (or CRMA) if no CUI or SPD touches it.
- **Dedicated On-Premises CUI VLAN / VRF:** Physical or dedicated firewall-enforced boundary (`3.13.1`, `3.13.6`) with dedicated Active Directory / IdP, SIEM, and FIPS-validated VPN.

### Cloud Service Provider (CSP) Requirements (DFARS 252.204-7012(b)(2)(ii)(D))
Any CSP storing, processing, or transmitting CUI must:
1. Hold **FedRAMP Moderate** (or High) Authorization, **OR** meet **FedRAMP Moderate Equivalency** as defined by the **DoD CIO Memo (December 21, 2023)**:
   - 100% compliance with the FedRAMP Moderate baseline (no open POA&Ms for equivalency).
   - Validated by a **FedRAMP-recognized 3PAO** via a complete **Body of Evidence (BoE)**: SSP, SAP, SAR, POA&M (showing 0 open items), and Customer Responsibility Matrix (CRM).
2. Comply with **DFARS 252.204-7012 paragraphs (c)–(g)**: cyber incident reporting, malicious software submission, media preservation, and forensic access. (This is why commercial M365 does **not** satisfy DFARS 7012, whereas **Microsoft 365 GCC High** and **AWS GovCloud (US)** do.)

## 3. DFARS Cyber Clauses

| Clause | Title | Core Obligations |
| --- | --- | --- |
| **DFARS 252.204-7012** | Safeguarding Covered Defense Information and Cyber Incident Reporting | Implement NIST SP 800-171; report cyber incidents affecting CDI/CUI to **DIBNet** within **72 hours** of discovery (requires a DoD-approved **Medium Assurance Certificate**, e.g., ECA); preserve images of all known affected systems and monitoring/packet data for at least **90 days**; submit malicious software to DoD Cyber Crime Center (DC3); flow down the clause without alteration to subcontractors handling CDI. |
| **DFARS 252.204-7019** | Notice of NIST SP 800-171 DoD Assessment Requirements | Requires a current (<= 3 years) Basic, Medium, or High NIST SP 800-171 DoD Assessment score posted in **SPRS** prior to contract award. |
| **DFARS 252.204-7020** | NIST SP 800-171 DoD Assessment Requirements | Grants DoD access to facilities, systems, and personnel to conduct Medium or High assessments; requires prime contractors to verify subcontractors have a current SPRS score before awarding subcontracts involving CUI. |
| **DFARS 252.204-7021** | Cybersecurity Maturity Model Certification Requirements | Incorporates CMMC Level (1, 2, or 3) as a condition of contract award; requires maintaining certification for the life of the contract and flowing down the appropriate CMMC level to subcontractors. |

## 4. NIST SP 800-171 Rev 2 vs. Rev 3 & NIST SP 800-172 (Level 3)

- **NIST SP 800-171 Rev 2 (Current CMMC 2.0 Baseline):** 14 families, 110 requirements, 320 assessment objectives in **NIST SP 800-171A Rev 2**. Under 32 CFR Part 170, CMMC 2.0 Level 2 assesses against **Rev 2** (unless/until updated by future rulemaking; DoD issued a class deviation for DFARS 7012 maintaining Rev 2 as the baseline).
- **NIST SP 800-171 Rev 3 (Published May 2024):** Reorganizes into **17 families** (adding Planning [PL], System and Services Acquisition [SA], and Supply Chain Risk Management [SR]), consolidates into **97 requirements**, and introduces **Organization-Defined Parameters (ODPs)** aligned with NIST SP 800-53 Rev 5. DoD published DoD-specific ODP values so contractors preparing for future Rev 3 adoption know exact thresholds (e.g., session lock timeout, password length, log retention).
- **NIST SP 800-172 (CMMC Level 3):** Adds **24 selected enhanced security requirements** (from the 35 in SP 800-172) to protect high-value CUI against Advanced Persistent Threats (APTs) — including threat-informed defense, network segmentation/isolation, dual authorization, automated threat hunting, and cryptographic/hardware-rooted trust. Assessed exclusively by **DoD DIBCAC** after achieving CMMC Level 2 Final Certification.
