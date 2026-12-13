# STIG Deviation, Waiver & POA&M Guide

When a DISA STIG or SRG requirement cannot be implemented as written without breaking mission functionality, violating vendor support boundaries, or introducing unacceptable operational risk, the system owner must submit a formal **STIG Deviation / Waiver Justification Package** to the ISSM and Authorizing Official (AO).

## 1. Checklist Status Codes (CKL / CKLB)

| Status | CKL XML Value | CKLB JSON Value | When to Use |
| :--- | :--- | :--- | :--- |
| **Open** | `Open` | `open` | Requirement is not met. Requires remediation or an approved deviation/POA&M. |
| **Not a Finding** | `NotAFinding` | `not_a_finding` | Requirement is fully met and verified by automated scan or documented manual evidence. |
| **Not Applicable** | `Not_Applicable` | `not_applicable` | The technology, feature, or component is not installed or not used in this architecture (e.g., wireless controls on a wired-only server). Must include a brief justification. |
| **Not Reviewed** | `Not_Reviewed` | `not_reviewed` | Assessment incomplete. Assessors typically treat unresolved `Not_Reviewed` items as `Open`. |

## 2. Severity Override vs. Waiver / Risk Acceptance

- **Severity Override (Downgrade)**: Used when compensating controls reduce the effective impact/likelihood of an `Open` finding (e.g., downgrading a CAT I to CAT II or CAT II to CAT III). The finding remains `Open` in the checklist with `SEVERITY_OVERRIDE` and `SEVERITY_JUSTIFICATION` populated.
- **Operational Waiver / Risk Acceptance**: Used when the finding cannot be remediated in the near term and the AO formally accepts the residual risk for a defined period (typically 1 year, reviewed annually).
- **POA&M (Plan of Action and Milestones)**: Tracks every `Open` finding (whether slated for remediation or under temporary waiver) with an owner, milestones, resources required, and scheduled completion date.

## 3. Required Elements of a Deviation Justification Package

Every deviation request must contain six concrete elements:
1. **Finding Identification**: Vuln ID (`V-XXXXXX`), Rule ID (`SV-XXXXXXrX_rule`), STIG ID, CAT severity, and affected asset(s).
2. **Technical Root Cause**: Exact reason the control cannot be applied (e.g., vendor binary incompatible with `fapolicyd` hash validation, or legacy medical/OT device requires TLS 1.2 without FIPS-only curve).
3. **Operational / Mission Impact**: Quantified consequence of enforcing the rule (service outage, data loss, inability to authenticate).
4. **Compensating Controls**: Specific technical and administrative controls that mitigate the exposed attack vector (e.g., dedicated isolated VLAN, firewall ACL restricting source IPs to `192.0.2.0/24`, mutual TLS at reverse proxy, real-time SIEM alert on failed auth).
5. **Residual Risk Assessment**: Likelihood and impact *after* compensating controls are applied (Low / Moderate / High).
6. **POA&M & Expiration**: Target remediation date (e.g., next major vendor upgrade) or annual AO re-evaluation date.

## 4. Deviation Justification Template

```markdown
### STIG Deviation Request: <V-XXXXXX> (<STIG-ID>)

- **System / Enclave**: <System Name>
- **Asset(s) Affected**: <Hostnames or Role Group>
- **Benchmark**: <e.g., RHEL 9 STIG V2R2>
- **Original Severity**: CAT I / CAT II / CAT III
- **Requested Action**: [ ] Severity Override to CAT ___  |  [ ] Temporary Waiver / Risk Acceptance
- **POA&M ID**: POAM-YYYY-NNN

#### 1. Technical Justification
<Explain precisely why the control cannot be implemented as written. Reference vendor documentation or test results.>

#### 2. Compensating Controls
- **Network**: <e.g., Restricted to management VLAN 192.0.2.0/24 via stateful firewall>
- **Access Control**: <e.g., Hardware MFA via jump host; RBAC enforced>
- **Monitoring**: <e.g., Audit logs forwarded to SIEM with real-time alert on anomalous activity>

#### 3. Residual Risk
- **Likelihood**: Low / Moderate / High
- **Impact**: Low / Moderate / High
- **Overall Residual Risk**: Low / Moderate / High

#### 4. Remediation Path & Review Date
- **Target Remediation / Vendor Fix**: <e.g., Q4 2026 upgrade to vX.Y>
- **Expiration / Next Review Date**: <YYYY-MM-DD>
- **Approvals**: System Owner [ ] | ISSM [ ] | Authorizing Official (AO) [ ]
```
