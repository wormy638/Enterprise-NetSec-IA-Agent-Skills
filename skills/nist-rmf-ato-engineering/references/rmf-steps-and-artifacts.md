# NIST SP 800-37 Rev 2 Lifecycle, Authorization Packages, and Packaging Reference

## 1. Seven-Step RMF Lifecycle (NIST SP 800-37 Rev 2)

NIST SP 800-37 Rev 2 (*Risk Management Framework for Information Systems and Organizations: A System Life Cycle Approach for Security and Privacy*) organizes authorization into seven steps. **Prepare** was added in Rev 2 to align organization-level and system-level governance before system categorization begins.

| Step | Primary Goal | Key Tasks (Organization / System) | Primary Artifacts | Key Roles |
|---|---|---|---|---|
| **0. Prepare** | Establish context, priorities, risk tolerance, and continuous monitoring strategy before building or categorizing the system. | P-1 to P-7 (Org): risk management roles, strategy, org-wide assessment, tailoring guidance, common control identification, mission/business focus, ConMon strategy. P-8 to P-18 (System): mission/business focus, stakeholders, asset identification, authorization boundary, information types, lifecycle, system-level risk assessment, requirements definition, enterprise architecture, requirements allocation, system registration. | Authorization Boundary Diagram, Data Flow Diagram, System Registration (eMASS/Xacta), Common Control Inheritance Matrix, Org Risk Management Strategy | AO, CISO/SAISO, System Owner (SO), Common Control Provider (CCP), ISSM |
| **1. Categorize** | Determine the adverse impact of a loss of confidentiality (C), integrity (I), or availability (A) on organizational operations, assets, or individuals. | C-1 System Description, C-2 Security Categorization (FIPS 199 / SP 800-60 / CNSSI 1253), C-3 Security Categorization Review and Approval. | Security Categorization Package (FIPS 199 / CNSSI 1253 worksheet), Information Type Rationale, AO/CISO Categorization Approval | SO, ISSO, ISSM, AO |
| **2. Select** | Select, tailor, and document the security and privacy controls necessary to protect the system and organization. | S-1 Control Selection (SP 800-53B / CNSSI 1253 baselines), S-2 Control Tailoring (scoping, compensating controls, overlays, ODPs), S-3 Control Allocation (system-specific, hybrid, common/inherited), S-4 Documentation of Planned Control Implementations, S-5 Continuous Monitoring Strategy (System), S-6 Plan Review and Approval. | Initial System Security Plan (SSP), Control Tailoring Rationale, Overlay Mapping, System-Level ConMon Strategy | SO, ISSM, ISSO, Control Owners, AO |
| **3. Implement** | Implement the controls specified in the SSP and document how they are deployed within the system and environment. | I-1 Control Implementation (STIGs/CIS benchmarks, architecture, SOPs), I-2 Update Control Implementation Information (as-built SSP, artifacts, inherited control verification). | As-Built SSP, Hardware/Software Inventory, Network & Ports/Protocols/Services Management (PPSM) List, STIG Checklists / SCAP Scans, SOPs | System Administrators, Engineers, ISSO, ISSM |
| **4. Assess** | Determine whether controls are implemented correctly, operating as intended, and producing the desired outcome. | A-1 Assessor Selection (independence required for Moderate/High and DoD/NSS), A-2 Assessment Plan (SAP), A-3 Control Assessments (SP 800-53A: Examine, Interview, Test), A-4 Assessment Reports (SAR), A-5 Remediation Actions (initial remediation / re-test), A-6 Plan of Action and Milestones (POA&M). | Security Assessment Plan (SAP), Security Assessment Report (SAR), Raw Scan Evidence (ACAS/Nessus, SCAP, STIG Viewer `.ckl`/`.cklb`), Initial POA&M | SCA (Security Control Assessor), ISSM, ISSO |
| **5. Authorize** | Provide organizational accountability by requiring a senior official (AO) to determine if the remaining risk is acceptable. | R-1 Authorization Package Assembly, R-2 Risk Analysis and Determination, R-3 Risk Response (mitigate, accept, transfer, avoid), R-4 Authorization Decision, R-5 Authorization Reporting. | Executive Summary, Authorization Decision Document (ATO / IATT / DATO), Final SSP, SAR, POA&M, Risk Acceptance Memos (RAMs) | AO, AO Designated Representative (AODR), ISSM, SO |
| **6. Monitor** | Maintain ongoing situational awareness about the security and privacy posture of the system to support risk management decisions. | M-1 System and Environment Changes (Security Impact Analysis / SIA), M-2 Ongoing Assessments (annual/continuous control subsets), M-3 Ongoing Risk Response, M-4 Authorization Package Updates, M-5 Security and Privacy Reporting, M-6 Ongoing Authorization, M-7 System Disposal. | Security Impact Analyses (SIAs), ConMon Assessment Reports, Updated POA&Ms, Monthly/Quarterly Vulnerability Metrics, Disposal/Sanitization Records (SP 800-88) | ISSO, ISSM, SO, SCA, AO |

---

## 2. Authorization Decision Types

| Decision | Acronym | Typical Duration | Conditions & Operational Meaning |
|---|---|---|---|
| **Authorization to Operate** | **ATO** | Up to 3 years (or Ongoing Authorization under ConMon) | Residual risk is acceptable to the AO. System may process live mission/production data within the approved authorization boundary. |
| **Interim Authorization to Test** | **IATT** | 30–90 days (strictly time-boxed; non-operational) | Permits testing in an operational or enclave environment to complete assessment activities. **No live production data** unless explicitly scoped and waived by the AO. |
| **Denial of Authorization to Operate** | **DATO** | Immediate | Residual risk is unacceptable (e.g., unresolved CAT I / Critical findings without mitigation, broken boundary isolation, missing mandatory controls). System must not operate or must be disconnected/shut down. |
| **Ongoing Authorization (ConMon)** | **OA / ConMon** | Continuous (no fixed 3-year cliff, subject to agency policy) | Requires an active, mature Continuous Monitoring program (NIST SP 800-137), automated vulnerability/configuration feeds, annual control subset assessments, and periodic AO risk reviews. |
| **ATO with Conditions** | **ATO-C** | 6–12 months (or until conditions met) | Agency-specific variant where the AO grants operational authority contingent on closing specific high-priority POA&M items by hard dates. |

---

## 3. eMASS and Xacta Artifact Packaging

Both **eMASS** (Enterprise Mission Assurance Support Service — DoD) and **Xacta** (Telos — IC, DoD, Federal Civilian) serve as GRC systems of record for RMF packages. While UI workflows differ, the core evidence bundle is consistent:

### Core Package Artifacts
1. **System Security Plan (SSP)**: System identification, categorization, authorization boundary, architecture/data flows, PPSM, hardware/software baseline, control implementation statements (System-Specific, Hybrid, Inherited).
2. **Security Assessment Plan (SAP)**: Scope, assessment methodology (SP 800-53A), rules of engagement, schedule, sampling strategy, and assessor independence attestation.
3. **Security Assessment Report (SAR)**: Executive summary, control-by-control assessment results (Satisfied / Other Than Satisfied), vulnerability summary (CAT I/II/III or Critical/High/Moderate/Low), and residual risk rating.
4. **Plan of Action and Milestones (POA&M)**: Every "Other Than Satisfied" control and open vulnerability, mapped to CCI/control ID, severity, scheduled completion date (SCD), milestones, resources, and mitigating factors.
5. **Supporting Evidence**:
   - Network / Authorization Boundary Diagram (clearly showing the red/dashed accreditation boundary, external interconnections, and inherited enclaves).
   - Hardware and Software Inventory (matching scan targets).
   - Vulnerability scans (e.g., ACAS/Nessus `.nessus` / CSV) and DISA STIG checklists (`.ckl` / `.cklb`) / SCAP benchmark results.
   - Contingency Plan (CP) and Contingency Plan Test (CPT) report.
   - Incident Response Plan (IRP) and Privacy Impact Assessment (PIA) / PTA (if PII is present).
   - Interconnection Security Agreements (ISAs) and Memoranda of Understanding/Agreement (MOUs/MOAs).
   - Risk Acceptance Memos (RAMs) for any residual risks accepted by the AO.

### Packaging & Export Best Practices
- **Control-to-Evidence Traceability**: Name every artifact with a deterministic convention (`<SystemID>_<ControlID>_<ArtifactType>_<YYYYMMDD>.<ext>`) so SCA and AO reviewers can trace findings without hunting.
- **Zero-Discrepancy Rule**: Every "Other Than Satisfied" assessment procedure in the SAR must map 1:1 to either a remediated re-test record, an open POA&M item, or a signed Risk Acceptance Memo.
- **Inheritance Verification**: Confirm the Common Control Provider's (CCP) package is currently authorized (not expired) and that the inherited control status in eMASS/Xacta is actively linked.

---

## 4. Interconnection Security Agreements (ISA / MOU)

Governed by **NIST SP 800-47 Rev 1** (*Managing the Security of Information Exchanges*). Required whenever a system exchanges data directly with another system outside its authorization boundary.

- **MOU / MOA (Memorandum of Understanding / Agreement)**: Defines the business/mission purpose, roles, responsibilities, cost sharing, and high-level governance between the two organizations. Does **not** contain technical security details.
- **ISA (Interconnection Security Agreement)**: Defines the technical and security requirements of the connection:
  - System identifiers, authorization status, and FIPS 199 / CNSSI 1253 categorization of both systems (note: connecting a Low system to a High system requires boundary protection / cross-domain guard controls).
  - Interface topology, protocols, ports, encryption standards (FIPS 140-2/140-3 validated modules), and authentication mechanisms.
  - Data classification, sensitivity, and directional flow (unidirectional vs. bidirectional).
  - Incident reporting timelines, change management notification windows, and termination/disconnect procedures.
  - Signatures from both System Owners and Authorizing Officials (or designated representatives), with a review/renewal cycle (typically every 3 years or upon major change).
