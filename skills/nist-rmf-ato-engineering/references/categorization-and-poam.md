# FIPS 199, NIST SP 800-60, CNSSI 1253 Categorization & POA&M Lifecycle Reference

## 1. Security Categorization: Federal (FIPS 199 / SP 800-60) vs. NSS (CNSSI 1253)

### FIPS 199 Impact Levels
FIPS 199 defines three security objectives—**Confidentiality (C)**, **Integrity (I)**, and **Availability (A)**—each rated at one of three potential impact levels if compromised:
- **Low**: Limited adverse effect on organizational operations, organizational assets, or individuals.
- **Moderate**: Serious adverse effect.
- **High**: Severe or catastrophic adverse effect.

Standard notation:
`SC information_system = {(confidentiality, impact), (integrity, impact), (availability, impact)}`

### The High-Watermark Rule (FIPS 199 / Federal Civilian)
For non-NSS federal systems (FISMA / FedRAMP):
1. Identify all **information types** processed, stored, or transmitted by the system using **NIST SP 800-60 Vol II** (mission-based and management/support information types).
2. Assign provisional C, I, A impact values from SP 800-60 Vol II, then adjust up or down only with documented rationale (aggregation, critical infrastructure, public safety, privacy/PII).
3. For each objective (C, I, A), take the **maximum** impact level across all information types in the system.
4. For **overall system categorization** under FIPS 199 / SP 800-53B, apply the **high-watermark**: the single highest value among C, I, and A determines the overall baseline (Low, Moderate, or High).
   - Example: `{(C, Low), (I, Moderate), (A, Low)}` -> Overall FIPS 199 Impact = **Moderate** -> Select **NIST SP 800-53B Moderate** baseline.

### CNSSI 1253 (National Security Systems — DoD / IC)
National Security Systems (NSS), as defined by FISMA (44 U.S.C. § 3552(b)(6)), follow **CNSSI 1253** rather than the single FIPS 199 high-watermark baseline:
- **Independent C-I-A Baselines**: CNSSI 1253 selects controls independently for each security objective (`C`, `I`, `A`) rather than collapsing them into one high-watermark baseline.
  - Example: A system categorized `{(C, Moderate), (I, High), (A, Low)}` receives the union of:
    - Confidentiality-Moderate controls
    - Integrity-High controls
    - Availability-Low controls
  - This avoids over-engineering Confidentiality or Availability controls when only Integrity is High, while still computing the highest impact level for executive risk visibility.
- **Overlays**: CNSSI 1253 makes heavy use of **overlays** (e.g., Classified Information Overlay, Cross-Domain Solution (CDS) Overlay, Privacy Overlay, Space Platform Overlay, Intelligence Community Overlay) to add, remove, or tailor controls and Organization-Defined Parameters (ODPs) for specific mission environments.
- **DoD RMF (DoDI 8510.01)**: Applies CNSSI 1253 categorization to DoD NSS and non-NSS alike (DoD uses CNSSI 1253 baselines/overlays across the enterprise via eMASS).

---

## 2. Control Selection, Tailoring, and Allocation (NIST SP 800-53 Rev 5 / 800-53B)

- **Common (Inherited) Controls**: Provided by an enterprise or enclave (e.g., Physical & Environmental Protection `PE` from a data center, Enterprise Incident Response `IR`, Identity Provider `IA`). Document the provider's system ID and verify their ATO is active.
- **Hybrid Controls**: Partially inherited and partially system-specific (e.g., `AC-2` Account Management where AD is enterprise-managed but application roles are system-managed). Both parts must be explicitly documented.
- **System-Specific Controls**: Implemented solely by the system boundary.
- **Compensating Controls**: Used when a baseline control cannot be implemented as written. Requires documented technical justification, equivalent or greater risk reduction, and AO approval.
- **Not Applicable (N/A)**: Must include a concrete technical rationale (e.g., `AC-18` Wireless Access is N/A because the enclave has no wireless transceivers and is physically wired inside a SCIF).

---

## 3. POA&M Lifecycle & Severity Remediation Windows

A **Plan of Action and Milestones (POA&M)** tracks every open weakness from discovery through closure.

### Standard Remediation Timelines (Common Federal / FedRAMP / DoD Benchmarks)
*(Always verify agency-specific SLA policy; these are widely adopted baselines.)*

| Severity / DoD CAT | Typical Remediation SLA | Risk Posture Impact |
|---|---|---|
| **Critical / CAT I** (High-impact exploitable weakness) | 15–30 days (immediate mitigation required) | Blocks ATO unless mitigated to acceptable residual risk or explicitly waived via AO-signed Risk Acceptance Memo. |
| **High / CAT I–II** | 30 days | Usually blocks ATO if unmitigated; requires active remediation plan and compensating controls. |
| **Moderate / CAT II** | 90 days | Acceptable in POA&M with realistic milestones and resourcing. |
| **Low / CAT III** | 180 days | Acceptable in POA&M; tracked in ConMon. |

### Mandatory POA&M Fields
1. **POA&M ID**: Unique, immutable tracking identifier (e.g., `POAM-2026-001`).
2. **Weakness Name & Description**: Clear statement of the deficiency and affected assets.
3. **Control / CCI Mapping**: NIST SP 800-53 Rev 5 control ID (e.g., `SI-2`, `CM-6`) and DoD CCI if applicable.
4. **Point of Contact (POC)**: Named individual or role accountable for remediation.
5. **Resources Required**: Funding, personnel, or procurement dependencies.
6. **Scheduled Completion Date (SCD)**: Realistic target date; **never** silently slip an SCD without an auditable change log and AO/ISSM notification.
7. **Milestones with Dates**: Concrete intermediate steps (e.g., vendor patch test, CAB approval, production rollout, verification scan) with target dates.
8. **Status**: `Open`, `In Progress`, `Delayed`, `Completed`, `Risk Accepted`, `False Positive`.
9. **Mitigating Factors / Compensating Controls**: Temporary controls reducing risk while remediation is underway.

### Risk Acceptance Memo (RAM) Requirements
When a weakness cannot be remediated within SLA (or cannot be remediated at all due to mission/legacy constraints), the System Owner submits a **Risk Acceptance Memo** to the **Authorizing Official (AO)** containing:
- Finding ID, Control ID, and original vs. residual severity.
- Root cause explaining why remediation is infeasible or delayed.
- Compensating controls currently in place and verified.
- Residual risk statement (likelihood × impact).
- Expiration / review date (risk acceptance is **never** permanent; typically max 1 year or next authorization cycle).
- Formal AO signature block.
