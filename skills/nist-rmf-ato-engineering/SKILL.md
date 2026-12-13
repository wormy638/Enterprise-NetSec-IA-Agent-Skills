---
name: nist-rmf-ato-engineering
description: "Engineers end-to-end NIST SP 800-37 Rev 2 Risk Management Framework (RMF) and Authorization to Operate (ATO) packages, covering FIPS 199/CNSSI 1253 categorization, SSP/SAP/SAR/POA&M authoring, eMASS/Xacta packaging, ConMon, and ISA/MOU agreements. Use when categorizing federal or NSS systems, building or reviewing ATO/IATT/DATO packages, validating POA&M readiness, or preparing authorization artifacts."
category: security
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/nist-rmf-ato-engineering
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [nist-rmf, ato, fips-199, cnssi-1253, ssp, poam, emass, xacta, conmon, information-assurance]
date_added: "2026-12-13"
plugin: aas-information-assurance-high-assurance-systems
---

# NIST RMF & ATO Engineering

This skill provides structured, production-grade engineering workflows for the seven-step **NIST SP 800-37 Rev 2** Risk Management Framework (RMF) lifecycle across federal civilian (FISMA/FedRAMP) and National Security Systems (DoD/IC CNSSI 1253). It covers system security categorization, control baseline selection and tailoring, System Security Plan (SSP), Security Assessment Plan (SAP), Security Assessment Report (SAR), Plan of Action and Milestones (POA&M) management, eMASS/Xacta artifact packaging, authorization decisions (ATO, IATT, DATO, Ongoing Authorization/ConMon), and Interconnection Security Agreements (ISA/MOU).

## When to Use

- Categorizing a new or modified information system under **FIPS 199 / NIST SP 800-60** (federal civilian) or **CNSSI 1253** (NSS / DoD).
- Authoring, reviewing, or updating a **System Security Plan (SSP)**, **Security Assessment Plan (SAP)**, **Security Assessment Report (SAR)**, or **POA&M**.
- Packaging RMF evidence for **eMASS** or **Xacta** submission and verifying control-to-evidence traceability before an SCA assessment or AO review.
- Drafting **Risk Acceptance Memos (RAMs)**, **Security Impact Analyses (SIAs)**, or **Interconnection Security Agreements (ISAs / MOUs)** under NIST SP 800-47 Rev 1.
- Evaluating whether a system is ready for **ATO**, **IATT**, **DATO**, or **Ongoing Authorization (ConMon)** under NIST SP 800-137.

## When Not to Use

- **Commercial compliance frameworks only** (SOC 2, ISO 27001, PCI-DSS, HIPAA) without a federal/DoD RMF authorization requirement — use a dedicated compliance-audit skill.
- **Hands-on STIG hardening or vulnerability remediation** on specific OS/network platforms — use platform-hardening or network-security skills, then feed the resulting `.ckl`/`.nessus` evidence back into this workflow.
- **Active incident response or forensic containment** — follow incident-response procedures first, then update the RMF package and SIA during recovery.

## Operating Rules

1. **Read-Only Discovery First**: Gather the existing authorization boundary diagram, hardware/software inventory, data flows, PPSM list, and prior SSP/SAR/POA&M before drafting or modifying any authorization artifact.
2. **Never Fabricate Compliance Evidence**: Do not claim a control is "Implemented" or "Satisfied" unless verified technical or procedural evidence exists. Mark unverified controls as `Planned` or `Partially Implemented` and open a POA&M item.
3. **Preserve Separation of Duties**: The System Owner / ISSO / ISSM authors the SSP and POA&M; an independent **Security Control Assessor (SCA)** authors the SAP and SAR; only the **Authorizing Official (AO)** (or formally designated AODR) signs an ATO, IATT, DATO, or Risk Acceptance Memo.
4. **Redact Sensitive Data**: Never embed live credentials, private keys, classified data, or unredacted PII/CUI in example artifacts, scripts, or templates. Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic system identifiers.
5. **State Regulatory Regime & Assumptions Explicitly**: Always declare whether the system is **Federal Civilian (FIPS 199 / SP 800-53B)** or **NSS / DoD (CNSSI 1253 / DoDI 8510.01)**, which NIST SP 800-53 revision applies (Rev 5 default), and which overlays or agency-specific SLA policies govern remediation timelines.
6. **Maintain Auditability on POA&M Dates**: Never silently overwrite a Scheduled Completion Date (SCD). Document baseline SCDs, milestone slippage, and formal change approvals.

## Core Concepts

### 1. Seven-Step RMF Lifecycle (NIST SP 800-37 Rev 2)
- **Step 0 — Prepare**: Establish organizational risk tolerance, common control providers, authorization boundary, asset inventory, and system registration before categorization.
- **Step 1 — Categorize**: Map information types via NIST SP 800-60 Vol II and assign Confidentiality (C), Integrity (I), and Availability (A) impact levels (`Low`, `Moderate`, `High`).
- **Step 2 — Select**: Choose the NIST SP 800-53B or CNSSI 1253 baseline, apply overlays, set Organization-Defined Parameters (ODPs), allocate controls (System-Specific, Hybrid, Inherited), and establish the system ConMon strategy.
- **Step 3 — Implement**: Deploy technical, operational, and management controls; harden against DISA STIGs / CIS benchmarks; document as-built implementations in the SSP.
- **Step 4 — Assess**: Execute the SAP using NIST SP 800-53A methods (*Examine, Interview, Test*); document findings in the SAR; create POA&M items for all "Other Than Satisfied" controls.
- **Step 5 — Authorize**: Assemble the authorization package (Executive Summary, SSP, SAR, POA&M, RAMs) for AO risk determination and formal decision (**ATO**, **IATT**, **DATO**, or **Ongoing Authorization**).
- **Step 6 — Monitor**: Perform Continuous Monitoring (NIST SP 800-137), evaluate changes via **Security Impact Analyses (SIAs)**, run ongoing assessments, and track POA&M closure until system disposal (NIST SP 800-88).

See [references/rmf-steps-and-artifacts.md](references/rmf-steps-and-artifacts.md) for the complete task-by-task matrix, authorization decision types, and eMASS/Xacta packaging checklist.

### 2. FIPS 199 High-Watermark vs. CNSSI 1253 Independent Baselines
- **FIPS 199 (Federal Civilian / FedRAMP)**: Computes the maximum C, I, and A across all system information types, then applies the **high-watermark rule** — the single highest impact among C, I, and A determines the unified SP 800-53B baseline (`Low`, `Moderate`, or `High`).
- **CNSSI 1253 (NSS / DoD)**: Evaluates C, I, and A **independently** (e.g., `C-Moderate / I-High / A-Low` selects the union of C-Mod, I-High, and A-Low controls) and layers mission-specific **overlays** (Classified Information, Cross-Domain Solution, Privacy, Space).

See [references/categorization-and-poam.md](references/categorization-and-poam.md) for detailed categorization rules, tailoring guidance, and POA&M SLA benchmarks.

### 3. Interconnections (ISA / MOU)
Per **NIST SP 800-47 Rev 1**, any direct system-to-system data exchange crossing an authorization boundary requires:
- **MOU / MOA**: Business/mission purpose, organizational roles, cost/resource sharing, and governance.
- **ISA**: Technical security specification (categorization levels, ports/protocols, FIPS 140-2/140-3 encryption, authentication, incident notification windows, and disconnect authority).

### 4. Authorization Decision Types & Criteria
- **ATO (Authorization to Operate)**: Residual risk is acceptable to the AO; valid up to 3 years (or continuous under Ongoing Authorization). Permits live mission/production data processing.
- **IATT (Interim Authorization to Test)**: Strictly time-boxed (typically 30–90 days) to permit assessment testing in an operational enclave. Prohibits live production data unless explicitly waived by the AO.
- **DATO (Denial of Authorization to Operate)**: Issued when residual risk is unacceptable (e.g., unmitigated CAT I findings, broken boundary isolation, or missing mandatory controls). Requires immediate halt or disconnection.
- **Ongoing Authorization (ConMon)**: Replaces the 3-year re-authorization cliff with continuous automated monitoring (NIST SP 800-137), annual control subset assessments, and periodic AO risk reviews.

### 5. eMASS and Xacta Packaging Discipline
- **Deterministic Naming**: Use `<SystemID>_<ControlID>_<ArtifactType>_<YYYYMMDD>.<ext>` so SCA and AO reviewers can map every artifact to its control without ambiguity.
- **Zero-Discrepancy Rule**: Every "Other Than Satisfied" assessment procedure in the SAR must map 1:1 to a verified re-test, an open POA&M item, or an AO-signed Risk Acceptance Memo.
- **Inherited Control Verification**: Confirm every Common Control Provider (CCP) package is actively authorized in eMASS/Xacta and not expired before submitting for ATO.

### 6. Continuous Monitoring (ConMon) Cadence (NIST SP 800-137)

| Activity | Typical Frequency | Primary Owner |
|---|---|---|
| Vulnerability Scanning (ACAS / Nessus / Cloud CSPM) | Monthly (or continuous) | System Admin / ISSO |
| POA&M Milestone & SCD Review | Monthly | ISSO / ISSM |
| Privileged Account & Boundary ACL Review | Quarterly | ISSO / Network Admin |
| Contingency Plan Test (CP-4), IR Test (IR-3), Subset Control Assessment | Annual | System Owner / SCA |
| Security Impact Analysis (SIA) | Event-driven (prior to any significant change) | ISSM / Change Control Board |
| ISA / MOU Renewal & Formal ATO Review | Every 3 years (or Ongoing Authorization review) | System Owner / AO |

## Workflows

### Workflow 1: System Categorization & Baseline Selection (Steps 0–2)
1. **Define Authorization Boundary**: Draw the accreditation boundary diagram showing all enclaves, subnets, cloud accounts/VPCs, inherited platforms, and external interconnections.
2. **Inventory Information Types**: List every mission and management/support information type processed, stored, or transmitted; map each to its **NIST SP 800-60 Vol II** identifier.
3. **Assign & Justify C/I/A Impacts**: Start with SP 800-60 provisional values. Document any upward or downward adjustments (e.g., aggregation of PII, mission-critical real-time telemetry).
4. **Compute Baseline**:
   - Federal Civilian: Apply FIPS 199 high-watermark to select SP 800-53B `Low`, `Moderate`, or `High`.
   - NSS / DoD: Apply CNSSI 1253 independent `C/I/A` baselines and identify mandatory overlays.
5. **Allocate & Tailor Controls**: Classify every control as `Inherited`, `Hybrid`, `System-Specific`, `Compensating`, or `Not Applicable` (with technical rationale). Verify Common Control Providers hold active ATOs.
6. **Obtain Categorization Approval**: Route the categorization worksheet to the ISSM/CISO and AO for sign-off before freezing the baseline in eMASS or Xacta.

### Workflow 2: SSP Authoring & Assessment Readiness (Steps 3–4)
1. **Complete As-Built SSP**: Write concrete, verifiable implementation statements for every in-scope control (who does it, what tool/config enforces it, how often, and where evidence is stored). Avoid generic "the system complies with..." prose.
2. **Collect Technical Evidence**: Run vulnerability scans (e.g., ACAS/Nessus), SCAP compliance scans, and DISA STIG checklists (`.ckl`/`.cklb`) against 100% of hosts in the hardware inventory.
3. **Coordinate SAP with Independent SCA**: Agree on Rules of Engagement (RoE), test windows, sampling methodology, and evidence drop location.
4. **Support Assessment & Initial Remediation**: Provide read-only access and artifacts for *Examine, Interview, Test* procedures (SP 800-53A). Remediate quick-win findings during the assessment window so the SCA can re-test before finalizing the SAR.
5. **Reconcile SAR to POA&M**: Confirm every "Other Than Satisfied" control or open CAT I/II/III finding in the SAR has a matching POA&M entry (or verified remediation).

### Workflow 3: POA&M Governance, Risk Acceptance & ATO Packaging (Step 5)
1. **Validate POA&M Hygiene**: Run `scripts/rmf_readiness_validator.py` against the categorization and POA&M export to flag overdue SCDs, missing milestones, missing POCs, and unmitigated Critical/High (CAT I) blockers.
2. **Draft Risk Acceptance Memos (RAMs)**: For any Critical/High finding that cannot be closed prior to ATO, document root cause, verified compensating controls, residual risk rating, and an expiration/review date (<= 1 year) for AO signature.
3. **Assemble eMASS / Xacta Package**: Upload the final SSP, SAP, SAR, POA&M, Boundary Diagram, PPSM, HW/SW Inventory, CP/CPT, IRP, PIA/PTA, ISAs/MOUs, and RAMs with deterministic filenames.
4. **Submit Executive Summary & Decision Brief**: Present residual risk, open finding counts by severity, and recommendation (`ATO`, `IATT`, or `DATO`) to the AO.

### Workflow 4: Continuous Monitoring (ConMon) & Change Control (Step 6)
1. **Run Security Impact Analysis (SIA)** before any significant change:
   - New or modified external interconnection (requires ISA/MOU update).
   - Major OS, database, hypervisor, or application architecture upgrade.
   - Authorization boundary expansion, cloud account addition, or cryptographic boundary change.
   - Introduction of a new information type (triggers re-categorization check).
2. **Ingest Automated ConMon Feeds**: Track monthly vulnerability scans (ACAS/Nessus), SCAP configuration drift, and POA&M milestone burn-down.
3. **Execute Annual Control Assessments**: Assess a rotating subset of controls (plus all annual-frequency controls such as `CP-4` Contingency Plan Testing, `IR-3` Incident Response Testing, and `AT-2` Literacy Training) and update the SSP and POA&M.
4. **Maintain Ongoing Authorization**: Deliver periodic ConMon status briefings to the AO; trigger formal re-authorization if residual risk exceeds organizational tolerance.

### Workflow 5: Interconnection Security Agreement (ISA / MOU) Execution
1. **Verify Peer Authorization**: Confirm the peer system's authorization status, AO, and FIPS 199 / CNSSI 1253 categorization.
2. **Assess Categorization Mismatch**: If connecting a Lower-impact system to a Higher-impact system, design boundary protection controls (firewall ACLs, DMZ/proxy, or Cross-Domain Solution) to prevent downward contamination or upward exfiltration.
3. **Draft MOU/MOA and ISA**: Document mission purpose in the MOU/MOA; document endpoints, ports/protocols, FIPS 140-2/140-3 encryption, authentication, incident reporting SLAs, and disconnect authority in the ISA.
4. **Obtain Dual Signatures & Track Renewal**: Route both documents to both System Owners and AOs; register the renewal date (typically 3 years or upon major change) in ConMon.

## Configuration Examples

### Example 1: Categorization & POA&M Input Package (JSON)
Use this schema as input to `scripts/rmf_readiness_validator.py`:

```json
{
  "system_name": "Mission Telemetry Enclave (MTE-01)",
  "regime": "cnssi1253",
  "overlays": ["Classified Information Overlay", "Privacy Overlay"],
  "information_types": [
    {
      "name": "System and Network Monitoring",
      "sp800_60_id": "C.3.5.1",
      "confidentiality": "Low",
      "integrity": "Moderate",
      "availability": "Low"
    },
    {
      "name": "Mission Command & Control Telemetry",
      "sp800_60_id": "D.1.1",
      "confidentiality": "Moderate",
      "integrity": "High",
      "availability": "Moderate"
    }
  ],
  "poam_items": [
    {
      "poam_id": "POAM-2026-001",
      "control_id": "SI-2",
      "severity": "CAT I",
      "status": "Open",
      "poc": "J. Reyes (ISSO)",
      "scheduled_completion_date": "2026-11-30",
      "milestones": [
        "Test vendor patch in staging (2026-11-15)",
        "Deploy to production enclave (2026-11-28)"
      ],
      "mitigating_factors": "",
      "risk_acceptance_signed": false
    }
  ]
}
```

### Example 2: SSP Control Implementation Statement (NIST SP 800-53 Rev 5)
```yaml
control_id: AC-2
control_name: Account Management
allocation: Hybrid
inherited_from: Enterprise Identity Platform (eMASS-ID-1042, ATO valid through 2028-06-30)
implementation_status: Implemented
responsible_roles: [ISSO, System Administrator]
implementation_narrative: >
  Enterprise Active Directory (inherited) enforces account creation approval workflows,
  automated 35-day inactivity disabling (AC-2(3)), and privileged account separation.
  Within the MTE-01 boundary (198.51.100.0/24), local application roles are mapped to
  AD security groups via LDAPS (TCP/636, FIPS 140-3 validated TLS 1.3). The ISSO
  conducts quarterly privileged account recertification and stores signed review logs
  in the GRC evidence repository.
evidence_artifacts:
  - MTE01_AC-2_QuarterlyAccessReview_20261015.pdf
  - MTE01_AC-2_ADGroupPolicyExport_20261015.xml
```

### Example 3: POA&M CSV Export Schema
```csv
poam_id,control_id,severity,status,poc,scheduled_completion_date,milestones,mitigating_factors,risk_acceptance_signed
POAM-2026-001,SI-2,CAT I,Open,J. Reyes (ISSO),2026-11-30,"Test patch (2026-11-15); Deploy prod (2026-11-28)",,false
POAM-2026-002,AU-6,Moderate,In Progress,M. Chen (SOC Lead),2027-01-15,"Enable SIEM alert rule (2027-01-05)","Weekly manual SIEM review active.",false
```

### Example 4: Risk Acceptance Memo (RAM) Summary Block
```markdown
## Risk Acceptance Memo — MTE-01 / POAM-2026-004
- **Control / CCI**: CM-7 (Least Functionality) / CCI-000381
- **Original Severity**: High (CAT II escalated) | **Residual Severity**: Low
- **Root Cause**: Legacy telemetry daemon requires TCP/4096 until vendor v4.2 release.
- **Compensating Controls**: Host firewall restricts TCP/4096 to 198.51.100.10/32 -> 198.51.100.20/32;
  IDS signature monitors payload anomalies; daily SIEM alert on unauthorized source IPs.
- **Expiration / Review Date**: 2027-06-13 (6 months)
- **AO Decision**: [ ] Approved  [ ] Denied   | **AO Signature / Date**: ___________________
```

### Example 5: ISA Technical Summary Block (NIST SP 800-47 Rev 1)
```yaml
isa_id: ISA-MTE01-ENTSIEM-2026
system_a: {name: "Mission Telemetry Enclave (MTE-01)", categorization: "C-Mod/I-High/A-Mod", ato_expires: "2028-12-01"}
system_b: {name: "Enterprise SIEM Enclave (SIEM-02)", categorization: "C-Mod/I-Mod/A-Mod", ato_expires: "2028-09-15"}
direction: Unidirectional (MTE-01 -> SIEM-02)
transport: "Syslog over TLS 1.3 (TCP/6514), FIPS 140-3 validated crypto module, mTLS client certs"
endpoints: "198.51.100.25/32 -> 203.0.113.50/32"
incident_notification_sla: "1 hour for CAT I / confirmed intrusion; 24 hours for suspicious activity"
review_cycle: "Annual review; formal re-signature every 3 years or upon major change"
```

### Example 6: Security Assessment Plan (SAP) & SAR Control Mapping Block
```yaml
assessment_id: SAP-MTE01-2026-Q4
assessor_org: Independent Security Control Assessor (SCA-Team-East)
methodology: NIST SP 800-53A Rev 5 (Examine, Interview, Test)
rules_of_engagement:
  test_window: "2026-11-01 to 2026-11-14 (non-production and read-only production probes)"
  sampling_strategy: "100% of boundary firewalls and identity servers; 25% random sample of worker nodes"
  emergency_stop_contact: "ISSM / SOC On-Call"
sar_summary_excerpt:
  - control_id: AC-2
    status: Satisfied
    methods_used: [Examine, Interview, Test]
    evidence_checked: ["MTE01_AC-2_QuarterlyAccessReview_20261015.pdf"]
  - control_id: SI-2
    status: Other Than Satisfied
    severity: CAT I
    finding_summary: "Two telemetry ingestion hosts missing critical OpenSSL security patch."
    poam_reference: POAM-2026-001
```

### Example 7: Security Impact Analysis (SIA) Change Record
```yaml
sia_id: SIA-MTE01-2026-019
change_description: "Upgrade telemetry broker from v3.8 to v4.0 and add outbound syslog forwarder to SIEM-02."
boundary_impact: "New external interconnection (TCP/6514) crossing accreditation boundary."
categorization_impact: "None (existing information types unchanged)."
affected_controls: [AC-4, AU-4, CA-3, CM-3, SC-7, SC-8]
required_actions:
  - "Execute ISA-MTE01-ENTSIEM-2026 before enabling outbound TCP/6514."
  - "Update Authorization Boundary Diagram and PPSM list in eMASS."
  - "Run delta vulnerability scan and STIG check on upgraded broker hosts."
reauthorization_required: false
issm_determination: "Approve under ConMon pending ISA execution and delta scan."
```

## Verification & Troubleshooting

### Pre-Submission Package Verification Checklist
1. **Categorization Consistency**: FIPS 199 / CNSSI 1253 tuple in the SSP matches the approved Categorization Worksheet, eMASS/Xacta system record, and SAP scope.
2. **Inventory-to-Scan Parity**: Every IP/hostname in the Hardware Inventory appears in the latest vulnerability scan and STIG checklist bundle (zero unscanned "ghost" assets).
3. **SAR-to-POA&M 1:1 Mapping**: Every "Other Than Satisfied" control in the SAR maps to an open POA&M item, verified re-test, or signed RAM.
4. **Inheritance Validity**: Every inherited control references a Common Control Provider whose ATO is active (not expired).
5. **Automated Readiness Gate**: Run `scripts/rmf_readiness_validator.py` and confirm `ATO Readiness : READY FOR AO REVIEW` (or document AO-approved waivers for any remaining items).

### eMASS / Xacta Mandatory Artifact Matrix

| Artifact | RMF Step | Authoring Role | Required Before |
|---|---|---|---|
| Authorization Boundary & Data Flow Diagrams | Step 0 (Prepare) | System Owner / Architect | Categorization & SAP |
| Security Categorization Worksheet (FIPS 199 / CNSSI 1253) | Step 1 (Categorize) | ISSO / ISSM (AO approved) | Control Baseline Freeze |
| System Security Plan (SSP) + PPSM + HW/SW Inventory | Steps 2–3 (Select/Implement) | System Owner / ISSO / ISSM | SCA Assessment (Step 4) |
| Security Assessment Plan (SAP) & Rules of Engagement | Step 4 (Assess) | Independent SCA | Assessment Kickoff |
| Raw Scans (ACAS/Nessus, SCAP, STIG `.ckl`/`.cklb`) | Steps 3–4 | SysAdmin / ISSO / SCA | SAR Finalization |
| Security Assessment Report (SAR) | Step 4 (Assess) | Independent SCA | AO Package Submission |
| Plan of Action and Milestones (POA&M) | Steps 4–6 | ISSO / ISSM / System Owner | AO Package Submission |
| Contingency Plan (CP), CP Test (CPT), IRP, PIA/PTA | Steps 3–5 | System Owner / ISSO | AO Package Submission |
| Risk Acceptance Memos (RAMs) & ISAs/MOUs | Steps 3–5 | System Owner / AO | ATO / IATT Signature |

### Troubleshooting Matrix

| Symptom | Likely Cause | Check | Fix |
|---|---|---|---|
| **SCA rejects SAP/evidence bundle** | Missing control-to-evidence mapping or stale scan data (>30–90 days old) | Inspect artifact timestamps and naming against SAR control list | Re-run scans within policy window; rename artifacts with `<SystemID>_<ControlID>_<Type>_<Date>` |
| **AO issues DATO or holds ATO** | Unmitigated Critical/High (CAT I) finding or expired inherited enclave ATO | Run `rmf_readiness_validator.py`; check CCP ATO dates in eMASS/Xacta | Remediate and re-test CAT I, or submit AO-signed RAM with verified compensating controls |
| **Categorization baseline mismatch** | Applied FIPS 199 high-watermark to a DoD/NSS system instead of CNSSI 1253 | Verify FISMA NSS determination and agency policy (DoDI 8510.01) | Re-baseline using independent C/I/A selection and required CNSSI 1253 overlays |
| **POA&M flagged as non-compliant in audit** | Overdue SCDs, empty milestones, or missing POCs | Run `rmf_readiness_validator.py --input poam.csv` | Populate concrete dated milestones, assign named POCs, and log formal SCD extension approvals |
| **Interconnection blocked at boundary review** | Missing ISA/MOU or mismatched categorization levels without guard controls | Check NIST SP 800-47 Rev 1 ISA checklist and boundary diagram | Execute MOU + ISA, enforce FIPS 140-2/140-3 encryption, and add boundary/CDS controls if needed |

## Common Pitfalls

- **Treating IATT as an operational ATO**: Processing live production or mission data under an IATT violates authorization boundaries and triggers immediate security incidents.
- **Copy-paste SSP narratives**: Generic statements ("organization complies with NIST") fail SP 800-53A *Examine* procedures and cause immediate SCA findings.
- **Unbounded authorization diagrams**: Omitting management planes, CI/CD runners, cloud identity providers, or backup targets from the boundary diagram leads to surprise scope expansion during assessment.
- **Silent POA&M date slipping**: Moving SCDs forward without documented justification and ISSM/AO visibility is a common Inspector General (IG) audit finding.
- **Ignoring N/A and Tailoring Rationale**: Marking controls `Not Applicable` without technical proof results in automatic "Other Than Satisfied" determinations.
- **Expired Common Control Provider (CCP) ATOs**: Inheriting controls from an enclave whose ATO has lapsed invalidates your system's control posture until the CCP re-authorizes.
- **Missing Disposal Planning**: Failing to document media sanitization procedures (NIST SP 800-88) during Step 6 (`M-7`) leaves residual data exposure risks at decommissioning.

## Output Format

When executing an RMF/ATO engineering task, return a structured package containing:
1. **Authorization Context**: System name, regulatory regime (FIPS 199 vs. CNSSI 1253), overlays, and stated assumptions.
2. **Categorization Summary**: Information types (SP 800-60 IDs), C/I/A ratings, FIPS 199 high-watermark, and CNSSI 1253 baseline tuple.
3. **Artifact / Control Deliverables**: The requested SSP statements, SAP/SAR structure, POA&M table, RAM, SIA, or ISA/MOU sections.
4. **Readiness & Gap Assessment**: Output from `rmf_readiness_validator.py` (ATO blockers, overdue SCDs, missing milestones/POCs).
5. **Next Actions & Sign-Off Path**: Clear handoff steps for ISSM, independent SCA, and AO review.

### Executive Decision Brief Template (Step 5 Handoff)
```markdown
# Authorization Decision Brief — <System Name> (<System ID>)
- **Requested Decision**: [ ] ATO (3-year)  [ ] IATT (60-day)  [ ] Ongoing Authorization  [ ] DATO
- **Categorization**: <FIPS 199 High-Watermark or CNSSI 1253 C/I/A> | **Overlays**: <List>
- **Assessment Summary**: <N> Controls Assessed | <N> Satisfied | <N> Other Than Satisfied
- **Open POA&M Breakdown**: Critical/CAT I: <N> | High: <N> | Moderate/CAT II: <N> | Low/CAT III: <N>
- **Residual Risk Rating**: <Low / Moderate / High>
- **Active Risk Acceptance Memos**: <List RAM IDs and expiration dates, or "None">
- **ISSM Recommendation**: <Approve / Approve with Conditions / Deny>
```

## Helper Scripts

### `scripts/rmf_readiness_validator.py`
Python 3.9+ stdlib-only validator that computes FIPS 199 high-watermark and CNSSI 1253 independent C/I/A baselines, audits JSON or CSV POA&M files for overdue SCDs, missing milestones, missing POCs, and unmitigated Critical/High (CAT I) ATO blockers, and outputs a text or JSON readiness report.

Example invocations:
```powershell
# Run built-in offline demo
python scripts/rmf_readiness_validator.py --demo

# Validate a JSON package as of a specific date and emit JSON
python scripts/rmf_readiness_validator.py --input package.json --as-of 2026-12-13 --format json

# Audit a CSV POA&M export and write report to a safe local path
python scripts/rmf_readiness_validator.py --input poam_export.csv --output readiness_report.txt
```

## References

- **NIST SP 800-37 Rev 2**: *Risk Management Framework for Information Systems and Organizations: A System Life Cycle Approach for Security and Privacy*
- **FIPS PUB 199**: *Standards for Security Categorization of Federal Information and Information Systems*
- **NIST SP 800-60 Vol I & Vol II Rev 1**: *Guide for Mapping Types of Information and Information Systems to Security Categories*
- **CNSSI 1253**: *Security Categorization and Control Selection for National Security Systems*
- **NIST SP 800-53 Rev 5 & SP 800-53B**: *Security and Privacy Controls for Information Systems and Organizations* and *Control Baselines*
- **NIST SP 800-53A Rev 5**: *Assessing Security and Privacy Controls in Information Systems and Organizations*
- **NIST SP 800-137**: *Information Security Continuous Monitoring (ISCM) for Federal Information Systems and Organizations*
- **NIST SP 800-47 Rev 1**: *Managing the Security of Information Exchanges* (ISA / MOU)
- **DoDI 8510.01**: *Risk Management Framework for DoD Systems*
- Local deep-dive: [references/rmf-steps-and-artifacts.md](references/rmf-steps-and-artifacts.md)
- Local deep-dive: [references/categorization-and-poam.md](references/categorization-and-poam.md)
