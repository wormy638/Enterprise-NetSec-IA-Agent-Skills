---
name: cmmc-nist-800-171-cui
description: "Guides Defense Industrial Base (DIB) CUI enclave scoping, NIST SP 800-171 Rev 2/Rev 3 and 800-172 control implementation, DoD SPRS score calculation, DFARS 252.204-7012/7019/7020/7021 compliance, and CMMC 2.0 Level 1-3 assessment readiness. Use when scoping a CUI enclave, calculating or auditing an SPRS score, building an SSP or POA&M, verifying FedRAMP Moderate equivalency, or preparing for a C3PAO or DIBCAC assessment."
category: security
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/cmmc-nist-800-171-cui
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [cmmc, nist-800-171, cui, dfars, sprs, dib, information-assurance, compliance, poam, enclave-scoping]
date_added: "2026-12-13"
plugin: aas-information-assurance-high-assurance-systems
---

# CMMC 2.0, NIST SP 800-171, and CUI Enclave Engineering

This skill provides production-grade engineering and compliance workflows for safeguarding Controlled Unclassified Information (CUI) across the Defense Industrial Base (DIB). It covers CMMC 2.0 (Levels 1, 2, and 3), NIST SP 800-171 Rev 2 and Rev 3, NIST SP 800-171A assessment objectives, NIST SP 800-172 enhanced requirements, DFARS 252.204-7012/7019/7020/7021 obligations, DoD Assessment Methodology SPRS scoring, and CUI enclave boundary scoping.

## When to Use

- Scoping a CUI enclave boundary and classifying assets into CUI Assets, Security Protection Assets (SPA), Contractor Risk Managed Assets (CRMA), Specialized Assets, or Out-of-Scope Assets.
- Calculating, auditing, or remediating a DoD Assessment Methodology SPRS score (`110` down to `-203`) and evaluating CMMC Level 2 Conditional Certification / POA&M eligibility.
- Mapping technical controls and evidence to NIST SP 800-171 Rev 2 (110 requirements / 320 assessment objectives in SP 800-171A), planning migration to NIST SP 800-171 Rev 3 (ODPs), or implementing NIST SP 800-172 for CMMC Level 3.
- Verifying cloud service provider compliance with DFARS 252.204-7012(b)(2)(ii)(D) (FedRAMP Moderate Authorization or Equivalency, GCC High, AWS GovCloud).
- Designing or rehearsing DFARS 252.204-7012 72-hour DIBNet cyber incident reporting, 90-day forensic media preservation, and subcontractor flow-down.

## When Not to Use

- Classified National Security Information (NSI) systems governed by NISPOM / 32 CFR Part 117, ICD 503, or JSIG (CUI is unclassified).
- Federal agency ATO packages governed strictly by FISMA / NIST SP 800-53 Rev 5 RMF rather than contractor DFARS/CMMC obligations (though controls overlap, authorization workflows differ).
- Commercial-only privacy frameworks (GDPR, CCPA, SOC 2, ISO 27001) with no Federal Contract Information (FCI) or CUI in scope.

## Operating Rules

1. **Read-only discovery first:** Before recommending architectural changes or scoring controls, inventory CUI data flows, network boundaries, identity providers, and existing System Security Plans (SSPs).
2. **Never fabricate compliance evidence or SPRS scores:** Every `MET` claim must map to verifiable NIST SP 800-171A Examine, Interview, or Test artifacts. If evidence is missing, mark the requirement `NOT MET`.
3. **Treat `3.12.4` (SSP) as a hard prerequisite:** Without an active, boundary-accurate SSP, a DoD Assessment cannot be scored and a C3PAO assessment cannot proceed.
4. **State regulatory baseline explicitly:** Distinguish between **NIST SP 800-171 Rev 2** (current CMMC 2.0 Level 2 baseline under 32 CFR Part 170 and DoD DFARS 7012 class deviation) and **NIST SP 800-171 Rev 3** (97 requirements, 17 families, Organization-Defined Parameters).
5. **Redact sensitive data:** Never include real CAGE codes, contract numbers, IP addresses of production enclaves, credentials, or actual CUI in examples, logs, or reports. Use RFC 5737 documentation prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
6. **Do not provide legal advice:** Frame DFARS/CFR guidance as technical and compliance engineering; direct contract-specific legal interpretations or False Claims Act (FCA) risk questions to legal counsel.

## Core Concepts

### CMMC 2.0 Program Structure (32 CFR Part 170)

| Level | Scope | Standard | Assessment Type | Validity |
| --- | --- | --- | --- | --- |
| **Level 1** | Federal Contract Information (FCI) | FAR 52.204-21 (15 basic safeguarding requirements) | Annual self-assessment + annual affirmation in SPRS | 1 year |
| **Level 2** | Controlled Unclassified Information (CUI) | NIST SP 800-171 Rev 2 (14 families, 110 requirements, 320 SP 800-171A objectives) | Triennial **C3PAO** certification (or self-assessment for select non-prioritized contracts) + annual affirmation | 3 years |
| **Level 3** | High-value CUI (APT protection) | NIST SP 800-171 Rev 2 + **24 selected NIST SP 800-172** enhanced requirements | Triennial **DoD DIBCAC** assessment (requires L2 Final Certification first) + annual affirmation | 3 years |

### NIST SP 800-171 Rev 2 vs. Rev 3 & SP 800-171A

- **Rev 2 (14 Families, 110 Requirements):**

| Family | Code | Req. Count | Key 5-Point Controls | Primary Technical Evidence |
| --- | --- | ---: | --- | --- |
| Access Control | AC (`3.1`) | 22 | `3.1.1`, `3.1.2`, `3.1.12`, `3.1.13`, `3.1.16`–`3.1.18` | RBAC/ABAC matrices, VPN/VDI logs, MDM policies |
| Awareness & Training | AT (`3.2`) | 3 | `3.2.1`, `3.2.2` | LMS completion records, role-based admin training |
| Audit & Accountability | AU (`3.3`) | 9 | `3.3.1`, `3.3.5` | SIEM ingestion rules, NTP sync, correlation alerts |
| Configuration Management | CM (`3.4`) | 9 | `3.4.1`, `3.4.2`, `3.4.5`–`3.4.8` | CIS/STIG baselines, AppLocker/WDAC allowlists, CAB logs |
| Identification & Auth | IA (`3.5`) | 11 | `3.5.1`, `3.5.2`, `3.5.3`, `3.5.10` | IdP MFA policy (local + remote), FIPS password storage |
| Incident Response | IR (`3.6`) | 3 | `3.6.1`, `3.6.2` | IRP, DIBNet ECA cert, tabletop exercise AARs |
| Maintenance | MA (`3.7`) | 6 | `3.7.5` | Nonlocal maintenance MFA logs, tool sanitization logs |
| Media Protection | MP (`3.8`) | 9 | `3.8.3`, `3.8.7` | USB/DLP blocks, NIST SP 800-88 sanitization certificates |
| Personnel Security | PS (`3.9`) | 2 | `3.9.2` | Background check attestations, offboarding revocation logs |
| Physical Protection | PE (`3.10`) | 6 | `3.10.1`, `3.10.2` | Badge access logs, visitor escorts, server room CCTV |
| Risk Assessment | RA (`3.11`) | 3 | `3.11.2` | Authenticated vulnerability scan reports, risk register |
| Security Assessment | CA (`3.12`) | 4 | `3.12.1`, `3.12.3` (`3.12.4` SSP prereq) | SSP, POA&M, continuous monitoring dashboard |
| System & Comms Protection | SC (`3.13`) | 16 | `3.13.1`, `3.13.2`, `3.13.5`, `3.13.6`, `3.13.11`, `3.13.15` | Default-deny firewall rules, DMZ, FIPS 140-2/3 CMVP certs |
| System & Info Integrity | SI (`3.14`) | 7 | `3.14.1`, `3.14.2`, `3.14.6`, `3.14.7` | Patch SLAs, EDR/AV telemetry, IDS/IPS boundary alerts |

- **NIST SP 800-171A:** Breaks the 110 Rev 2 requirements into **320 discrete assessment objectives**. Assessors evaluate each objective using three methods: **Examine** (artifacts, configs, SSPs, logs), **Interview** (personnel), and **Test** (automated or manual technical verification). All objectives for a requirement must be `MET` for the requirement to pass.
- **Rev 3 (May 2024):** Reorganizes into **17 families** (adding Planning [PL], System and Services Acquisition [SA], and Supply Chain Risk Management [SR]), consolidates to **97 requirements**, and introduces **Organization-Defined Parameters (ODPs)** aligned with NIST SP 800-53 Rev 5. DoD published DoD-specific ODP values to standardize contractor parameters ahead of future rulemaking.
- **NIST SP 800-172 (CMMC Level 3):** Adds **24 selected enhanced requirements** (from 35 in SP 800-172) targeting Advanced Persistent Threats (APTs), organized around:
  - *Dual authorization* for critical/sensitive system operations (`3.1.2e`).
  - *Organization-controlled & isolated architectures* (`3.13.4e`, `3.13.1e`) and non-persistent/segmented execution environments.
  - *Threat-informed defense & automated threat hunting* (`3.11.1e`, `3.11.4e`, `3.14.3e`) backed by a 24/7 SOC capability (`3.6.1e`, `3.6.2e`).
  - *Cryptographic & hardware-rooted trust* (`3.5.1e`, `3.5.3e`) including bidirectional authentication and hardware-enforced root of trust.

### DoD Assessment Methodology & SPRS Scoring

- Starts at **110**; subtracts **5**, **3**, or **1** points per unmet requirement down to **-203** (total max deduction: `313` points; `3.12.4` SSP is a 0-point prerequisite).
- **Limited-exception partial deductions (`-3` instead of `-5`):** Only `3.5.3` (MFA implemented for remote/privileged access but not local non-privileged) and `3.13.11` (cryptography implemented but not FIPS 140-2/140-3 validated).
- **CMMC Level 2 POA&M rules (32 CFR 170.21):** Conditional Certification requires `>= 80%` (`88/110`) requirements met, **zero** unmet 5-point requirements, **zero** unmet non-5-point POA&M-ineligible controls (`3.1.20`, `3.1.22`, `3.10.3`, `3.10.4`, `3.10.5`, `3.12.4`), and a **180-day** closeout assessment. See [references/sprs-weights-and-poam-rules.md](references/sprs-weights-and-poam-rules.md).

### CUI Enclave Scoping & DFARS Clauses

- **Asset categories (32 CFR 170.19):** CUI Assets, Security Protection Assets (SPA), Contractor Risk Managed Assets (CRMA), Specialized Assets, and Out-of-Scope Assets.
- **Cloud & VDI enclaves:** Hosting CUI in **Microsoft 365 GCC High** or **AWS GovCloud (US)** with locked-down VDI (clipboard, drive, and printer redirection disabled) shrinks the on-premises assessment boundary. Third-party CSPs must hold **FedRAMP Moderate** Authorization or **FedRAMP Moderate Equivalency** (DoD CIO Memo, Dec 21, 2023: 100% FedRAMP Moderate compliance, 0 open POA&Ms, 3PAO-validated Body of Evidence) plus DFARS 7012(c)–(g) compliance.
- **DFARS 252.204-7012 / 7019 / 7020 / 7021:** 72-hour DIBNet reporting (requires DoD Medium Assurance Certificate / ECA), 90-day forensic media preservation, malicious software submission to DC3, mandatory flow-down, and SPRS/CMMC contract-award gating. See [references/cui-scoping-and-dfars-clauses.md](references/cui-scoping-and-dfars-clauses.md).

## Workflows

### Workflow 1: CUI Enclave Boundary Scoping

1. **Map CUI data flows:** Trace every ingress (email, portals, SFTP, physical media), processing (CAD, ERP, build servers), storage (SharePoint, file shares, backups), and egress point for CUI/CDI.
2. **Classify every asset:** Assign each host, SaaS app, network device, and security tool to one of the five 32 CFR 170.19 categories (CUI Asset, SPA, CRMA, Specialized, Out-of-Scope).
3. **Enforce technical boundary separation:** Isolate CUI Assets and SPAs using dedicated VLANs/VRFs, default-deny firewalls (`3.13.1`, `3.13.6`), or a cloud VDI enclave (GCC High / AWS GovCloud) with data-exfiltration controls.
4. **Verify CSP & MSP inheritance:** Collect Customer Responsibility Matrices (CRMs) and FedRAMP Moderate / Equivalency Body of Evidence packages for every cloud service and Managed Service Provider (MSP) acting as an SPA.
5. **Document the boundary in the SSP (`3.12.4`):** Include a logical network diagram, physical boundary diagram, asset inventory by category, and data-flow diagram.

### Workflow 2: SPRS Self-Assessment & CMMC Level 2 Gap Analysis

1. **Evaluate at the objective level:** Assess all 320 NIST SP 800-171A objectives using Examine, Interview, and Test methods. Record objective-level pass/fail and evidence pointers.
2. **Roll up to requirement status:** Mark each of the 110 requirements `met`, `not_applicable` (with justification), `not_met`, or one of the two limited-exception partial states (`partial_remote_only` for `3.5.3`, `partial_non_fips` for `3.13.11`).
3. **Run the SPRS & POA&M analyzer:** Execute `scripts/sprs_gap_analyzer.py` on the control-status JSON/CSV to compute the exact SPRS score (`110` to `-203`), family breakdown, and POA&M blockers.
4. **Prioritize remediation:**
   - **Priority 0 (Hard Blockers):** `3.12.4` (SSP), all unmet 5-point controls, and non-5-point POA&M-ineligible controls (`3.1.20`, `3.1.22`, `3.10.3`, `3.10.4`, `3.10.5`).
   - **Priority 1 (80% Threshold):** Remediate remaining gaps until at least `88/110` (`>= 80%`) are `MET`.
   - **Priority 2 (180-Day POA&M):** Assign owners, milestones, and target closeout dates (`<= 180` days) to any remaining POA&M-eligible gaps.
5. **Publish to SPRS:** Submit the Basic Assessment score, scope description, and anticipated date of full compliance (all 110 met) to SPRS under DFARS 252.204-7019.

### Workflow 3: DFARS 252.204-7012 Cyber Incident Response (72-Hour SLA)

1. **Triage & confirm CUI/CDI impact:** Determine whether the incident affects a covered contractor information system or CUI residing on it. Start the **72-hour** reporting clock upon discovery.
2. **Preserve forensic evidence (`90-day` mandate):** Capture memory and disk images of all known affected systems, plus relevant network monitoring, SIEM, and packet-capture logs. Retain for at least **90 days** from report submission.
3. **Submit DIBNet report:** Authenticate to DIBNet using a DoD-approved **Medium Assurance Certificate** (e.g., ECA) and submit the Incident Collection Format (ICF) within 72 hours, even if investigation is ongoing (submit updates as new facts emerge).
4. **Isolate and submit malicious software:** Package discovered malware per DC3 instructions and submit to DoD Cyber Crime Center (DC3) — do not send CUI embedded inside unencrypted email.
5. **Notify prime/subcontractors:** Execute contractual flow-down notifications if CUI belongs to a prime contractor or involves a subcontractor enclave.

### Workflow 4: Preparing for NIST SP 800-171 Rev 3 (ODPs) & CMMC Level 3 (800-172)

1. **Maintain Rev 2 as the active audit baseline:** Do not drop Rev 2 mappings until DoD formally updates 32 CFR Part 170 and DFARS 252.204-7012 class deviations.
2. **Map DoD ODPs into existing baselines:** Crosswalk Rev 2 controls to Rev 3 Organization-Defined Parameters (e.g., session lock inactivity timeout, password length/complexity, vulnerability remediation SLAs, log retention windows) and record chosen values in the SSP.
3. **Establish Level 2 Final Certification first:** CMMC Level 3 requires an active Level 2 **Final** Certification (all 110 requirements met, zero open POA&Ms) before scheduling a DoD DIBCAC Level 3 assessment.
4. **Engineer the 24 SP 800-172 enhancements:** Stand up 24/7 SOC/MDR with threat hunting, implement dual-authorization workflows for high-privilege changes, enforce hardware-rooted authentication (PIV/CAC or FIDO2/smartcard), and isolate high-value CUI enclaves from general enterprise networks.

### Workflow 5: Prime-to-Subcontractor DFARS Flow-Down & Verification

1. **Identify CUI sharing scope:** Determine whether the subcontractor will process, store, or transmit FCI only (CMMC Level 1) or CUI/CDI (DFARS 252.204-7012 + CMMC Level 2).
2. **Flow down clauses verbatim:** Include DFARS 252.204-7012, 252.204-7020, and 252.204-7021 without alteration in subcontracts involving CUI.
3. **Verify SPRS / CMMC status pre-award:** Under DFARS 252.204-7020, confirm the subcontractor has a current (<= 3 years) NIST SP 800-171 assessment posted in SPRS (and required CMMC certification under 7021) before flowing CUI.
4. **Enforce secure CUI transfer:** Exchange CUI exclusively over FIPS 140-2/140-3 validated channels (e.g., DoD SAFE, GCC High SharePoint with external guest controls, or FIPS-validated SFTP).
5. **Define incident notification timelines:** Contractually require subcontractors to notify the prime contractor immediately upon discovering a cyber incident affecting flowed-down CUI so the prime can coordinate DIBNet reporting within 72 hours.

## Configuration Examples

### Example 1: Control Status Input JSON (for `sprs_gap_analyzer.py`)

```json
{
  "controls": {
    "3.1.1": "met",
    "3.1.2": "met",
    "3.1.19": "not_met",
    "3.1.20": "not_met",
    "3.4.8": "not_met",
    "3.5.3": "partial_remote_only",
    "3.12.4": "met",
    "3.13.11": "partial_non_fips"
  }
}
```

### Example 2: Enclave Asset Categorization & Boundary Matrix (SSP Excerpt)

```yaml
enclave_name: "CUI-Engineering-Enclave-01"
baseline: "NIST SP 800-171 Rev 2 (CMMC 2.0 Level 2)"
subnets:
  cui_vdi_pool: "198.51.100.0/24"
  spa_management: "203.0.113.0/26"
  corporate_out_of_scope: "192.0.2.0/24"
assets:
  - name: "AVD-GCCHigh-SessionHosts"
    category: "CUI Asset"
    cloud_auth: "FedRAMP High (Microsoft Azure Government)"
    dfars_7012_c_g: true
    controls_scope: "All 110 requirements"
  - name: "Sentinel-GCCHigh-SIEM"
    category: "Security Protection Asset (SPA)"
    cloud_auth: "FedRAMP High (Microsoft Azure Government)"
    dfars_7012_c_g: true
    controls_scope: "Applicable AU, AC, CM, IA, SC, SI requirements"
  - name: "CNC-Mill-ShopFloor-04"
    category: "Specialized Asset"
    network_isolation: "Air-gapped VLAN; sneakernet via FIPS-encrypted, scanned transfer media"
    controls_scope: "Documented in SSP; excluded from standard endpoint agent requirements"
  - name: "Corp-Laptop-Standard"
    category: "Out-of-Scope"
    boundary_enforcement: "Connects only via FIPS TLS to AVD; clipboard/drive/print redirection blocked"
```

### Example 3: Windows FIPS Mode & TLS Enforcement Verification (PowerShell)

```powershell
# Verify Windows FIPS 140-2/140-3 algorithm policy (3.13.11)
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy" -Name Enabled

# Verify BitLocker encryption status on CUI endpoints (3.13.16 / 3.8.6)
Get-BitLockerVolume | Select-Object MountPoint, ProtectionStatus, EncryptionMethod, VolumeStatus

# Verify TLS 1.2+ enabled and legacy TLS 1.0/1.1 disabled
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server" -ErrorAction SilentlyContinue
```

### Example 4: CSV Control Status Input & POA&M Tracking Schema

```csv
control_id,status,owner,target_closeout_date,evidence_ref
3.1.1,met,IAM-Team,,SSP-Sec-4.1-AD-Groups
3.1.19,not_met,Endpoint-Eng,2027-03-15,POAM-001-Intune-BitLocker
3.1.20,not_met,NetSec-Team,2027-01-30,BLOCKER-External-Peer-Audit
3.4.8,not_met,Endpoint-Eng,2027-02-10,BLOCKER-WDAC-Enforcement
3.5.3,partial_remote_only,IAM-Team,2027-02-01,BLOCKER-Local-FIDO2-MFA
3.12.4,met,GRC-Lead,,SSP-v2.4-Signed
3.13.11,partial_non_fips,NetSec-Team,2027-02-15,BLOCKER-VPN-FIPS-Mode
```

### Example 5: DFARS 252.204-7012 Incident Preservation & Reporting Checklist

```yaml
dfars_7012_incident_runbook:
  sla_hours: 72
  reporting_portal: "https://dibnet.dod.mil"
  required_credential: "DoD-approved Medium Assurance Certificate (ECA)"
  media_preservation_days: 90
  mandatory_artifacts:
    - "Forensic disk and memory images of all known affected CUI/SPA hosts"
    - "Firewall, VPN, IDS/IPS, and SIEM logs covering intrusion window"
    - "Full packet captures (PCAPs) if available at enclave boundary"
    - "Isolated malicious software samples for DC3 submission"
  flow_down_verification:
    - "Confirm prime contractor notification requirement in subcontract"
    - "Verify subcontractor DFARS 7012/7019/7020/7021 compliance before sharing CUI"
```

### Example 6: Default-Deny Enclave Boundary Policy (`3.13.1` / `3.13.6`)

| Priority | Rule Name | Source | Destination | Port / Proto | Action | Justification |
| ---: | --- | --- | --- | --- | --- | --- |
| 100 | `Allow-VDI-Ingress-TLS` | `192.0.2.0/24` (Corp) | `198.51.100.0/24` (CUI VDI) | `TCP/443` (FIPS TLS) | Allow | Managed VDI gateway; clipboard/drive redirection disabled |
| 110 | `Allow-CUI-to-SPA-Syslog` | `198.51.100.0/24` (CUI) | `203.0.113.10/32` (SIEM) | `TCP/6514` (TLS) | Allow | Encrypted audit log forwarding (`3.3.1`, `3.13.8`) |
| 120 | `Allow-CUI-to-SPA-NTP` | `198.51.100.0/24` (CUI) | `203.0.113.11/32` (NTP) | `UDP/123` | Allow | Authoritative clock sync (`3.3.7`) |
| 130 | `Allow-SPA-Admin-PAM` | `203.0.113.20/32` (PAM) | `198.51.100.0/24` (CUI) | `TCP/22,3389` | Allow | MFA-enforced privileged administration (`3.5.3`, `3.1.15`) |
| 999 | `Deny-All-Default` | `Any` | `Any` | `Any` | Deny + Log | Default-deny boundary enforcement (`3.13.6`) |

## Verification & Troubleshooting

### NIST SP 800-171A Assessment Verification Checks

| Control | Method | Concrete Verification Check | Healthy State |
| --- | --- | --- | --- |
| `3.1.1` / `3.1.2` | Examine + Test | Export IdP/AD group memberships for CUI enclave; attempt unauthorized login with out-of-scope account. | Only authorized CUI users in enclave security group; unauthorized login denied and logged. |
| `3.3.1` / `3.3.5` | Examine + Test | Trigger failed logon and privilege escalation in enclave; verify SIEM ingestion and correlation alert. | Event appears in SIEM within SLA with synchronized NTP timestamp (`3.3.7`). |
| `3.5.3` | Test | Authenticate to enclave workstation (local), VPN/VDI (network), and admin console (privileged). | Phishing-resistant / FIPS-compliant MFA enforced on all three paths. |
| `3.13.11` | Examine + Test | Inspect CMVP certificate numbers for OS, VPN, TLS, and disk encryption modules; verify FIPS mode active. | Valid, active NIST CMVP FIPS 140-2/140-3 cert; FIPS mode enabled on all CUI crypto paths. |
| `3.12.4` | Examine | Cross-check SSP network diagram and asset inventory against live firewall rules and CMDB. | Zero undocumented CUI assets or shadow SaaS connections. |

### FedRAMP Moderate Equivalency Verification Checklist (DoD CIO Memo, Dec 21, 2023)

Before placing CUI or Security Protection Data (SPD) in a cloud service claiming FedRAMP Moderate Equivalency (rather than formal FedRAMP Marketplace Authorization), verify all five artifacts from the CSP:

1. **System Security Plan (SSP):** Current, scoped to the exact cloud service offering (CSO) and FedRAMP Moderate baseline.
2. **Security Assessment Plan (SAP) & Security Assessment Report (SAR):** Authored by a **FedRAMP-recognized 3PAO** demonstrating **100% compliance** with the FedRAMP Moderate baseline.
3. **Plan of Action and Milestones (POA&M):** Must show **zero open POA&Ms** at the time of equivalency determination (unlike formal FedRAMP Authorization, equivalency does not allow open POA&Ms).
4. **Customer Responsibility Matrix (CRM):** Clearly delineates inherited vs. customer-implemented controls so the contractor can document them in its own SSP.
5. **DFARS 252.204-7012(c)–(g) Contractual Commitment:** Written attestation that the CSP supports 72-hour cyber incident reporting, 90-day media preservation, and DC3 malicious software submission.

### Troubleshooting Table

| Symptom | Likely Cause | Check | Fix |
| --- | --- | --- | --- |
| SPRS score is much lower than expected despite most controls being "in progress" | Partial credit assumed for non-exception controls | Review `scripts/sprs_gap_analyzer.py` output for `-5` deductions | Only `3.5.3` and `3.13.11` allow `-3` partial deductions; complete all 800-171A objectives before marking `met`. |
| C3PAO flags Conditional Certification as ineligible despite `>= 80%` met | One or more 5-point or 32 CFR 170.21 ineligible controls (`3.1.20`, `3.1.22`, `3.10.3-5`, `3.12.4`) are unmet | Check `poam_blockers` in analyzer report | Remediate all POA&M-ineligible controls prior to C3PAO assessment. |
| Commercial SaaS tool (e.g., commercial M365, Slack, Jira) fails assessment | Lacks FedRAMP Moderate / Equivalency or DFARS 7012(c)–(g) attestation | Request CSP FedRAMP Marketplace listing or 3PAO Body of Evidence + DFARS 7012 addendum | Migrate CUI workloads to GCC High / AWS GovCloud / FedRAMP Moderate Equivalent SaaS, or remove CUI from the tool. |
| `3.13.11` fails despite AES-256 enabled | Cryptographic module is not FIPS 140-2/140-3 validated or FIPS mode is disabled | Check OS FIPS policy, VPN cipher suite, and NIST CMVP certificate status | Enable FIPS mode and replace unvalidated libraries with CMVP-validated modules. |

## Common Pitfalls

- **Treating commercial Microsoft 365 (E3/E5) as DFARS 7012 compliant:** Commercial M365 does not support DFARS 252.204-7012(c)–(g) incident reporting/forensic access or ITAR/export-controlled CUI; use M365 GCC High.
- **Ignoring Security Protection Assets (SPAs):** An out-of-scope commercial SIEM, RMM, or backup server that monitors or administers the CUI enclave becomes an in-scope SPA and pulls itself into the assessment.
- **Scoring at the requirement level instead of the 320 SP 800-171A objectives:** Missing a single sub-objective (e.g., `3.1.1[d]` or `3.3.1[e]`) fails the entire requirement during a C3PAO or DIBCAC audit.
- **Missing the 180-day POA&M closeout window:** Under 32 CFR 170.21, Conditional Certification expires automatically if POA&M items are not closed and verified within 180 days.
- **No Medium Assurance Certificate before an incident:** Waiting until a breach to procure an ECA Medium Assurance Certificate makes meeting the 72-hour DIBNet reporting SLA nearly impossible.

## Output Format

When delivering a CMMC / NIST SP 800-171 assessment or enclave design, structure the response as:

1. **Executive Summary:** Target CMMC Level, regulatory baseline (Rev 2 vs. Rev 3), current SPRS score (`110` to `-203`), and Conditional/Final Certification readiness status.
2. **Enclave Boundary & Asset Scope:** Asset table classified by 32 CFR 170.19 category (CUI, SPA, CRMA, Specialized, Out-of-Scope) and CSP FedRAMP/DFARS 7012 status.
3. **POA&M Blockers & Prioritized Remediation Plan:** Separate POA&M-ineligible blockers (must fix pre-assessment) from POA&M-eligible gaps (180-day closeout).
4. **Evidence & Verification Checklist:** Mapped to NIST SP 800-171A Examine/Interview/Test artifacts.

## Helper Scripts

### `scripts/sprs_gap_analyzer.py`

A Python 3.9+ standard-library-only SPRS score calculator and CMMC Level 2 gap analyzer. Reads JSON or CSV control-status files, applies DoD Assessment Methodology v1.2.1 weights (`5`/`3`/`1`, `3.12.4` SSP prerequisite, and limited-exception `-3` rules for `3.5.3` and `3.13.11`), flags 32 CFR 170.21 POA&M-ineligible controls, and outputs text, JSON, or Markdown reports.

```powershell
# Run built-in realistic CUI enclave demo
python skills/cmmc-nist-800-171-cui/scripts/sprs_gap_analyzer.py --demo

# Analyze a custom JSON or CSV control-status file and emit Markdown
python skills/cmmc-nist-800-171-cui/scripts/sprs_gap_analyzer.py --input enclave_status.json --format markdown --output readiness_report.md
```

## References

- **Local Deep-Dive References:**
  - [SPRS Weights & CMMC Level 2 POA&M Rules](references/sprs-weights-and-poam-rules.md)
  - [CUI Enclave Scoping, DFARS Clauses, and NIST SP 800-171 Rev 3 / 800-172](references/cui-scoping-and-dfars-clauses.md)
- **Authoritative Standards & Regulations:**
  - NIST SP 800-171 Rev 2: *Protecting Controlled Unclassified Information in Nonfederal Systems and Organizations*
  - NIST SP 800-171 Rev 3 (May 2024): *Protecting Controlled Unclassified Information in Nonfederal Systems and Organizations*
  - NIST SP 800-171A Rev 2: *Assessing Security Requirements for Controlled Unclassified Information*
  - NIST SP 800-172: *Enhanced Security Requirements for Protecting Controlled Unclassified Information*
  - 32 CFR Part 170: *Cybersecurity Maturity Model Certification (CMMC) Program Final Rule*
  - DoD Assessment Methodology v1.2.1: *NIST SP 800-171 DoD Assessment Methodology*
  - DFARS 252.204-7012, 252.204-7019, 252.204-7020, and 252.204-7021
  - DoD CIO Memorandum (December 21, 2023): *Federal Risk and Authorization Management Program Moderate Equivalency for Cloud Service Provider's Cloud Service Offerings*
