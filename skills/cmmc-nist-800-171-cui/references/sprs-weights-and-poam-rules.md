# DoD Assessment Methodology SPRS Scoring & CMMC Level 2 POA&M Rules

## 1. SPRS Score Formula (DoD Assessment Methodology v1.2.1)

The Supplier Performance Risk System (SPRS) score measures implementation of the 110 security requirements in **NIST SP 800-171 Rev 2** for a defined CUI system boundary (documented in a System Security Plan under requirement `3.12.4`).

- **Starting score:** `110` (every requirement met or documented as Not Applicable).
- **Deductions:** Each unmet requirement subtracts its assigned weight (`5`, `3`, or `1` point).
- **Minimum score:** `-203` (`110 - 313 = -203`).
- **SSP prerequisite (`3.12.4`):** Requirement `3.12.4` carries `0` points in the scoring table because an active System Security Plan is a mandatory prerequisite; without an SSP, a DoD Basic, Medium, or High Assessment cannot be completed.

### Weight Distribution (110 Requirements)

| Weight | Count | Max Deduction | Rationale in DoD Assessment Methodology |
| --- | ---: | ---: | --- |
| **5 points** | 42 | 210 | Highest impact on CUI confidentiality; failure can lead to direct exploitation or unauthorized disclosure. |
| **3 points** | 18 | 54 | Significant impact on CUI protection or detection/response capability. |
| **1 point** | 49 | 49 | Supporting administrative, procedural, or hygiene controls. |
| **Prerequisite (0 pt)** | 1 | 0 | `3.12.4` (SSP) — mandatory baseline document; absence blocks assessment. |
| **Total** | **110** | **313** | Score range: **+110 down to -203**. |

> **Verification note:** Always cross-check individual 3-point vs. 1-point weights against the official DoD Assessment Methodology v1.2.1 Appendix A table prior to formal SPRS submission.

## 2. Limited-Exception Partial Deductions

Only **two** requirements allow a partial deduction (`-3` instead of `-5`) under the DoD Assessment Methodology:

1. **`3.5.3` — Multifactor Authentication (MFA):**
   - `0` deduction: MFA implemented for both local and network access to privileged accounts and network access to non-privileged accounts.
   - `-3` deduction: MFA implemented for remote and privileged access, but **not** for local non-privileged access.
   - `-5` deduction: MFA not implemented.
2. **`3.13.11` — FIPS-Validated Cryptography:**
   - `0` deduction: FIPS 140-2 or FIPS 140-3 validated cryptographic modules are active and in FIPS mode wherever cryptography protects CUI.
   - `-3` deduction: Cryptography is implemented to protect CUI, but the module is **not** FIPS 140-2/140-3 validated (or not operating in FIPS mode).
   - `-5` deduction: No cryptography is used to protect CUI.

No other requirement permits partial credit. If any single assessment objective in **NIST SP 800-171A** is `NOT MET`, the entire requirement is `NOT MET` and receives the full deduction.

## 3. CMMC 2.0 Level 2 Conditional Certification & POA&M Rules (32 CFR 170.21)

Under the CMMC Program Final Rule (**32 CFR Part 170**, specifically **32 CFR 170.21**), an Organization Seeking Assessment (OSA) may achieve **Conditional Certification** with a Plan of Action and Milestones (POA&M) only if **all** of the following conditions are satisfied:

1. **Minimum 80% threshold:** At least **88 of 110** requirements (`>= 80%`) are `MET` at the time of assessment.
2. **180-day closeout window:** All POA&M items must be remediated and verified via a POA&M closeout assessment within **180 calendar days** of the Conditional Certification date. Failure to close out causes Conditional Certification to expire.
3. **No 5-point requirements on a POA&M:** Every 5-point requirement must be `MET` at initial assessment (exception: limited-exception controls only if permitted by the current rule; in practice, C3PAOs treat 5-point requirements as hard blockers).
4. **Specific non-5-point POA&M-ineligible requirements (32 CFR 170.21(a)(2)(iii)):**
   - `AC.L2-3.1.20` (External Connections — 1 pt)
   - `AC.L2-3.1.22` (Control Publicly Accessible Content — 1 pt)
   - `CA.L2-3.12.4` (System Security Plan — prerequisite)
   - `PE.L2-3.10.3` (Escort Visitors — 1 pt)
   - `PE.L2-3.10.4` (Physical Access Logs — 1 pt)
   - `PE.L2-3.10.5` (Manage Physical Access Devices — 1 pt)

## 4. Assessment Levels (DFARS 252.204-7019 / 7020 & CMMC 2.0)

| Assessment Type | Assessor | Validity | Output / Record |
| --- | --- | --- | --- |
| **Basic (Self)** | Contractor | 3 years (annual affirmation under CMMC) | SPRS score + SSP + POA&M |
| **Medium** | DoD DIBCAC | 3 years | DIBCAC review of SSP + documentation |
| **High** | DoD DIBCAC | 3 years | On-site/virtual DIBCAC technical verification |
| **CMMC Level 2 (C3PAO)** | Accredited C3PAO | 3 years (annual affirmation) | eMASS record + CMMC Certificate |
| **CMMC Level 3 (DIBCAC)** | DoD DIBCAC | 3 years (requires L2 Final first) | NIST SP 800-171 + 24 NIST SP 800-172 requirements |
