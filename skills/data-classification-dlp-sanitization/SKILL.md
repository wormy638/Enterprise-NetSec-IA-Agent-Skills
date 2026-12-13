---
name: data-classification-dlp-sanitization
description: "Design enterprise data classification taxonomies, sensitivity labeling/IRM, multi-channel DLP policies, and NIST SP 800-88 Rev. 1 media sanitization workflows with certificate generation. Use when classifying regulated data (CUI, PII, PHI, PCI), configuring Microsoft Purview MIP/DLP or Symantec/Forcepoint DLP policies, planning phased DLP rollouts, or selecting Clear/Purge/Destroy sanitization methods and generating Certificates of Sanitization."
category: security
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/data-classification-dlp-sanitization
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [information-assurance, data-classification, dlp, microsoft-purview, irm, nist-800-88, media-sanitization, cui, pii, phi, pci-dss]
date_added: "2026-12-13"
plugin: aas-information-assurance-high-assurance-systems
---

# Data Classification, Enterprise DLP, and Media Sanitization

This skill guides information assurance engineers, security architects, and compliance leads through the full lifecycle of sensitive data protection: defining an enterprise classification taxonomy, enforcing sensitivity labels and Information Rights Management (IRM), engineering multi-channel Data Loss Prevention (DLP) policies, and executing NIST SP 800-88 Rev. 1 media sanitization with verifiable Certificates of Sanitization. Every workflow prioritizes phased, non-disruptive deployment and auditable evidence.

## When to Use

- Establishing or rationalizing an enterprise data classification policy (Public, Internal, Confidential, Restricted) and mapping regulatory overlays (CUI, PII, PHI, PCI-DSS).
- Designing Microsoft Purview Information Protection (MIP) sensitivity label hierarchies, encryption/IRM templates, visual markings, and auto-labeling rules.
- Engineering DLP policies across endpoint, network/web proxy, email, and SaaS/CASB channels (Microsoft Purview DLP, Symantec DLP, Forcepoint DLP) using Sensitive Information Types (SITs), Exact Data Match (EDM), and trainable classifiers.
- Planning a phased DLP rollout (Audit/Simulation -> Soft-Block with Override -> Hard-Block) and tuning false-positive rates.
- Determining NIST SP 800-88 Rev. 1 sanitization categories (Clear, Purge, Destroy) for HDDs, SSDs/NVMe, optical media, paper, mobile devices, or cloud/KMS-backed storage, and generating Certificates of Sanitization.

## When Not to Use

- Designing cryptographic key management hierarchies, PKI/CA infrastructure, or FIPS 140-3 HSM architectures (use a dedicated cryptography/PKI skill).
- Conducting incident response or forensic acquisition of suspected data exfiltration (preserve evidence first; do not sanitize media under legal hold or active investigation).
- Performing general SIEM/SOAR detection engineering unrelated to DLP policy authoring or data governance.

## Operating Rules

1. **Read-only discovery first**: Inventory existing data repositories, regulatory obligations, current sensitivity labels, and active DLP rules before proposing policy changes.
2. **Never deploy hard-block DLP directly to production**: Always stage new DLP rules in Audit/Simulation mode for at least 14–30 days to baseline match volumes and false-positive rates, then progress to Soft-Block (user notification + business justification override) before enabling Hard-Block.
3. **Verify legal hold before sanitization**: Never initiate Clear, Purge, or Destroy actions on any storage medium without confirming it is clear of litigation holds, eDiscovery preservation orders, and active incident response investigations.
4. **Preserve rollback and break-glass paths**: Document policy version snapshots before modifying DLP or MIP label policies, and maintain a documented break-glass/super-user recovery path for IRM-encrypted content (e.g., Purview Super User role restricted by Privileged Identity Management).
5. **Redact sensitive payloads**: Never include real PII, PHI, PANs, CUI markings from live documents, or tenant credentials in policy examples, tickets, or logs. Use synthetic test data (e.g., Luhn-valid test PANs from RFC/test ranges, fictional SSNs like `900-00-0000`).
6. **State platform and regulatory assumptions**: Explicitly note the target DLP/IRM platform (e.g., Microsoft Purview E5 Compliance, Symantec DLP 16.x, Forcepoint DLP) and applicable frameworks (NIST SP 800-88 Rev. 1, 32 CFR Part 2002, HIPAA, PCI-DSS v4.0, GDPR) before issuing final configurations.

## Core Concepts

### Enterprise Data Classification Taxonomy

A practical enterprise taxonomy uses four primary tiers so end users can classify reliably without decision fatigue, paired with regulatory/handling overlays:

| Tier | Audience & Exposure | Typical Data Examples | Regulatory / Handling Overlays |
| :--- | :--- | :--- | :--- |
| **Public** | Approved for unrestricted external release | Marketing collateral, published press releases, public web pages | None |
| **Internal** | Organization personnel & authorized contractors | Internal wikis, org charts, non-sensitive SOPs, general project plans | Standard NDA / acceptable use |
| **Confidential** | Need-to-know business units & approved partners | Financial forecasts, M&A drafts, source code, customer contracts, standard PII | PII (NIST SP 800-122 / GDPR), PCI-DSS CHD |
| **Restricted** | Strictly named individuals / high-impact enclave | Regulated health records, payment authentication data, export-controlled/CUI, crown-jewel IP, credentials | CUI (32 CFR Part 2002 / NIST SP 800-171), PHI (HIPAA), PCI-DSS SAD, ITAR/EAR |

### Sensitivity Labeling & Information Rights Management (IRM)

- **Metadata Persistence**: Sensitivity labels (e.g., Microsoft Purview Information Protection / MIP) embed persistent metadata in file headers/properties and email X-headers (`msip_labels`), allowing downstream DLP, CASB, and SIEM tools to inspect classification without re-running content regexes.
- **Protection Actions**: Labels can apply visual markings (headers, footers, watermarks) and IRM encryption (Azure Rights Management / Purview RMS) that binds usage rights (View, Edit, Print, Copy, Forward) to authenticated identities, traveling with the file even outside the perimeter.
- **Double Key Encryption (DKE)**: For highly regulated workloads (e.g., ITAR, strict EU sovereignty, certain CUI/Restricted tiers), DKE combines a Microsoft-managed key with a customer-hosted key so neither party can decrypt alone; note that DKE disables server-side search, eDiscovery indexing, and co-authoring.

### Enterprise DLP Policy Engineering

- **Detection Tiers** (from broadest to highest precision):
  1. **Sensitive Information Types (SITs)**: Regex + checksum (e.g., Luhn for PAN, Verhoeff/mod checks) + corroborative keywords within a proximity window (typically 300 characters) and confidence levels (Low/Medium/High).
  2. **Document Fingerprinting**: Structural hashes of standard forms (e.g., patent templates, W-2/tax forms, HR offer letters).
  3. **Exact Data Match (EDM)**: Salted, hashed lookup against an authoritative database export (e.g., customer/patient/employee directory) to dramatically cut false positives.
  4. **Trainable Classifiers**: ML models trained on positive/negative corpora for unstructured IP (source code, legal contracts, board decks) that lacks rigid regex patterns.
- **Enforcement Channels**:
  - **Endpoint DLP** (Microsoft Purview Endpoint DLP, Symantec DLP Endpoint Prevent, Forcepoint F1E): Governs USB/removable media copy, local printing, clipboard copy, screen capture, unapproved browser uploads, and network share egress.
  - **Email DLP** (Exchange Online, Proofpoint/Mimecast SEG, Symantec Network Prevent for Email): Inspects headers, body, and attachments; supports forced TLS, automatic IRM/OME encryption, quarantine, or rejection.
  - **Network / Web DLP** (SWG / Proxy via ICAP, Symantec Network Prevent for Web, Forcepoint Web/DLP): Inspects HTTP/HTTPS uploads and webmail POSTs (requires TLS decryption with documented privacy exclusions for banking/healthcare).
  - **SaaS / CASB DLP** (Defender for Cloud Apps, Netskope, Zscaler): API-based scanning of data at rest in SharePoint, OneDrive, Box, Google Drive, Slack, and Salesforce; revokes anonymous or unauthorized external sharing links.
- **Cross-Vendor Policy Portability**: While syntax differs across Microsoft Purview, Symantec DLP (Enforce Server compound rules: Data Identifiers + EDM + IDM), and Forcepoint DLP (Classifier + Script + Fingerprinting), the underlying engineering model is identical: combine high-precision detection with channel-specific actions and phased enforcement.

### NIST SP 800-88 Rev. 1 Media Sanitization

NIST SP 800-88 Rev. 1 defines three sanitization categories based on data confidentiality/impact level and whether the media will remain under organizational control:

- **Clear**: Applies logical techniques (standard read/write commands) to sanitize data in all user-addressable storage locations, protecting against simple non-invasive data recovery techniques. Suitable for lower-sensitivity media reused within organizational control.
- **Purge**: Applies physical or logical techniques that render Target Data recovery infeasible even using state-of-the-art laboratory techniques (e.g., ATA/NVMe Sanitize, Cryptographic Erase with verified key destruction, degaussing for magnetic media). Required for moderate/high-sensitivity reuse or external transfer.
- **Destroy**: Renders Target Data recovery infeasible using state-of-the-art laboratory techniques and results in the subsequent inability to use the media for storage of data (disintegrate, pulverize, melt, incinerate, or shred to appropriate particle size). Required for high-impact/Restricted/CUI media leaving organizational control, failed/non-functional drives, and optical/paper media.

For deep-dive matrices, see [references/classification-and-dlp-architecture.md](references/classification-and-dlp-architecture.md) and [references/nist-800-88-sanitization-matrix.md](references/nist-800-88-sanitization-matrix.md).

## Workflows

### Workflow 1: Design and Roll Out Data Classification & MIP Labels

1. **Inventory & Map Regulations**: Identify all statutory/contractual data types (CUI, PII, PHI, PCI, IP) and map each to one of the four primary tiers plus sublabels where handling differs (e.g., `Restricted / CUI`, `Restricted / PHI`, `Confidential / External-Approved`).
2. **Define Label Actions**: Assign visual markings (header/footer/watermark) and encryption/IRM templates per label. Keep `Public` and `Internal` unencrypted to avoid breaking collaboration; apply IRM encryption selectively to `Confidential` (scoped) and `Restricted` (strict).
3. **Configure Label Policies**: Publish labels to a pilot group first. Enable default labeling (`Internal`) for new documents/emails and mandatory labeling only after user training and help-desk readiness.
4. **Stage Auto-Labeling**: Run service-side auto-labeling in simulation mode against SharePoint/OneDrive/Exchange to verify match accuracy before enabling automatic application.
5. **Validate Interoperability**: Confirm that encrypted files open correctly in desktop apps, web apps, mobile clients, and external B2B partner tenants (if external sharing is permitted).

### Workflow 2: Engineer and Deploy a Multi-Channel DLP Policy

1. **Define Scope & Data Conditions**: Select target channels (Endpoint, Exchange, SharePoint/OneDrive, Teams, Proxy/CASB) and combine high-confidence SITs, EDM schemas, or sensitivity label conditions (e.g., `Sensitivity Label == Restricted` OR `High-Confidence US SSN >= 5`).
2. **Phase 1 — Audit / Simulation (Days 1–30)**: Deploy policy in Audit/Test mode (`TestWithNotifications` off). Collect incident telemetry, calculate false-positive rate per rule, and tune proximity windows, confidence thresholds, and legitimate business exclusions (e.g., HR payroll exports to approved SFTP).
3. **Phase 2 — Soft-Block / Warn with Override (Days 31–60)**: Enable policy tips and soft-block actions requiring users to provide a business justification to override. Review override justifications weekly to catch broken business workflows or policy gaps.
4. **Phase 3 — Hard-Block & Automated Remediation (Day 61+)**: Transition high-confidence rules (e.g., unencrypted PAN/PHI/CUI egress to personal webmail or unmanaged USB) to Hard-Block. Keep lower-confidence rules in Soft-Block or Alert-Only.
5. **Operationalize Triage**: Route high-severity DLP alerts to SOC/Data Protection analysts with documented SLAs and escalation paths to Legal/Privacy when confirmed exfiltration occurs.

### Workflow 3: Execute NIST SP 800-88 Rev. 1 Media Sanitization

1. **Pre-Sanitization Checks**: Confirm asset ID, serial number, media type, highest data classification ever stored on the medium, and written clearance from Legal (no active legal hold) and SecOps (no active IR investigation).
2. **Select Sanitization Category**: Apply the NIST SP 800-88 Rev. 1 decision flow (or run `scripts/sanitization_advisor.py`) based on media type, classification/impact level, and disposition (`reuse-internal`, `reuse-external`, or `disposal`).
3. **Execute Sanitization**:
   - *HDD*: Use ATA Secure Erase / Enhanced Secure Erase, NIST-compliant overwrite (for Clear), or NSA/CSS-evaluated degausser / physical shredder (for Purge/Destroy).
   - *SSD / NVMe*: Do **not** rely on single-pass logical overwrite for Purge due to wear-leveling and over-provisioning; use `nvme sanitize` / `nvme format --ses=1|2`, ATA Sanitize, or verified Cryptographic Erase, or physically destroy.
   - *Cloud / Virtual*: Destroy customer-managed keys (CMK) in KMS/HSM (Cryptographic Erase) and confirm snapshot/backup retention expiry.
4. **Verify Sanitization**: Perform full verification (for high-impact/Restricted media) or representative sampling (minimum 10% or per organizational policy for lower-impact batches) by inspecting raw sectors/blocks or confirming physical particle size.
5. **Issue Certificate of Sanitization**: Record all NIST SP 800-88 Rev. 1 Appendix G fields (media details, sanitization method, tool/version, verification method, performer & witness signatures, date) and archive in the asset management / compliance repository.

## Configuration Examples

### Example 1: Microsoft Purview DLP Policy (PowerShell — Security & Compliance)

Creates a phased DLP policy in Simulation/Audit mode (`TestWithoutNotifications`) targeting Exchange Online and SharePoint for high-confidence PCI/PII egress:

```powershell
# Connect to Microsoft Purview Security & Compliance PowerShell (read-only discovery first)
Connect-IPPSSession -UserPrincipalName admin@contoso.example

# Verify existing DLP policies before creating a new one
Get-DlpCompliancePolicy | Select-Object Name, Mode, Enabled

# Create DLP policy in Simulation (TestWithoutNotifications) mode
New-DlpCompliancePolicy `
  -Name "DLP-Restricted-PII-PCI-Egress" `
  -ExchangeLocation All `
  -SharePointLocation All `
  -OneDriveLocation All `
  -Mode TestWithoutNotifications `
  -Comment "Phase 1 Audit: Monitor high-confidence SSN and Credit Card egress"

# Add rule: trigger on >= 5 high-confidence US SSNs or Credit Card numbers shared externally
$SensitiveTypes = @(
  @{ Name = "U.S. Social Security Number (SSN)"; minCount = "5"; minConfidence = "85" },
  @{ Name = "Credit Card Number"; minCount = "5"; minConfidence = "85" }
)

New-DlpComplianceRule `
  -Name "Rule-External-PII-PCI-HighConf" `
  -Policy "DLP-Restricted-PII-PCI-Egress" `
  -ContentContainsSensitiveInformation $SensitiveTypes `
  -AccessScope NotInOrganization `
  -GenerateIncidentReport "dlp-triage@contoso.example" `
  -IncidentReportContent All `
  -ReportSeverityLevel High
```

To promote to Phase 2 (Soft-Block with user override), update the rule with `-NotifyUser SiteAdmin,LastModifier,Owner -NotifyAllowOverride WithJustification` and switch the policy `-Mode Enable` only after Phase 1 false-positive review.

### Example 2: Sensitivity Label Hierarchy Specification (YAML Policy Blueprint)

```yaml
label_taxonomy:
  - name: Public
    priority: 0
    encryption: none
    visual_marking: none
    scope: [Files, Emails]
  - name: Internal
    priority: 1
    default_label: true
    encryption: none
    visual_marking:
      footer: "Classification: Internal — Contoso"
    scope: [Files, Emails, SitesAndGroups]
  - name: Confidential
    priority: 2
    sublabels:
      - name: Confidential/Internal-Only
        encryption:
          mode: assign_now
          permissions:
            - principal: all-employees@contoso.example
              rights: [CoAuthor]
        visual_marking:
          header: "CONFIDENTIAL — INTERNAL USE ONLY"
      - name: Confidential/External-Approved
        encryption:
          mode: user_defined
        visual_marking:
          header: "CONFIDENTIAL — AUTHORIZED RECIPIENTS ONLY"
  - name: Restricted
    priority: 3
    sublabels:
      - name: Restricted/CUI
        encryption:
          mode: assign_now
          offline_access_days: 7
        visual_marking:
          header: "CUI // CONTROLLED UNCLASSIFIED INFORMATION"
          footer: "CUI // HANDLE PER 32 CFR PART 2002"
          watermark: "CUI"
      - name: Restricted/PHI-PCI
        encryption:
          mode: assign_now
          offline_access_days: 1
        visual_marking:
          header: "RESTRICTED — REGULATED DATA (PHI/PCI)"
```

### Example 3: Linux NVMe Sanitize Command (NIST SP 800-88 Rev. 1 Purge)

Verify device identity and sanitize capability before executing a destructive command on a decommissioned NVMe drive (never run on an active OS or mounted volume):

```bash
# 1. Confirm exact device, serial number, and that no partitions are mounted
lsblk -o NAME,MODEL,SERIAL,SIZE,MOUNTPOINT /dev/nvme1n1

# 2. Check supported sanitize capabilities (sanicap field)
nvme id-ctrl /dev/nvme1n1 | grep -i sanicap

# 3. Execute Crypto Erase (sanact=4) or Block Erase (sanact=2) per controller support
sudo nvme sanitize /dev/nvme1n1 --sanact=4

# 4. Monitor sanitize completion status (sstat / sprog)
sudo nvme sanitize-log /dev/nvme1n1
```

### Example 4: SATA HDD / SSD ATA Secure Erase (NIST SP 800-88 Rev. 1 Purge)

For SATA drives supporting ATA Security Erase (confirm `not frozen` and `supported: enhanced erase` before proceeding):

```bash
# 1. Inspect drive security state (must show "not frozen")
sudo hdparm -I /dev/sdb | grep -A 15 "Security:"

# 2. Set a temporary user password (required by ATA specification before erase)
sudo hdparm --user-master u --security-set-pass TempErasePass /dev/sdb

# 3. Execute Enhanced Secure Erase (or --security-erase if enhanced is unsupported)
sudo hdparm --user-master u --security-erase-enhanced TempErasePass /dev/sdb

# 4. Verify security is disabled again and sample sectors return zeroes
sudo hdparm -I /dev/sdb | grep -A 10 "Security:"
sudo dd if=/dev/sdb bs=4096 count=16 2>/dev/null | hexdump -C | head -n 10
```

### Example 5: Cloud KMS Cryptographic Erase (AWS KMS Example — Purge)

When decommissioning CMK-encrypted cloud block volumes, object buckets, or databases, Cryptographic Erase destroys the Customer-Managed Key after confirming all dependent snapshots/backups are expired or slated for deletion:

```bash
# 1. Read-only discovery: verify key aliases, state, and attached resources
aws kms describe-key --key-id alias/prod-phi-volume-cmk

# 2. Schedule key deletion with minimum policy-compliant waiting window (7-30 days)
aws kms schedule-key-deletion \
  --key-id alias/prod-phi-volume-cmk \
  --pending-window-in-days 7

# 3. Record KeyId, DeletionDate, and CloudTrail event ID in the Certificate of Sanitization
```

### Example 6: Exact Data Match (EDM) Schema Specification (Purview / Symantec Concept)

To eliminate false positives when protecting employee or patient PII, define a salted-hash EDM schema requiring a primary identifier plus at least one secondary corroborative field:

```json
{
  "schema_name": "EDM_Employee_PII_v1",
  "primary_field": {
    "name": "NationalID",
    "searchable": true,
    "case_insensitive": false,
    "ignore_delimiters": ["-", " "]
  },
  "secondary_fields": [
    { "name": "LastName", "searchable": false, "case_insensitive": true },
    { "name": "DateOfBirth", "searchable": false, "ignore_delimiters": ["/", "-"] },
    { "name": "EmployeeID", "searchable": false, "case_insensitive": true }
  ],
  "match_rule": "Primary field + at least 1 secondary field within 300 characters",
  "refresh_cadence": "Weekly automated hash upload via EDM Upload Agent"
}
```

## Verification & Troubleshooting

### Verification Commands

- **Microsoft Purview DLP**: `Get-DlpCompliancePolicy -Identity "DLP-Restricted-PII-PCI-Egress" | Format-List Name,Mode,DistributionStatus` — healthy output shows `DistributionStatus : Success`.
- **Microsoft Purview Labels**: `Get-Label | Select-Object DisplayName,Priority,Disabled` and `Get-LabelPolicy | Select-Object Name,DistributionStatus` — healthy output shows `DistributionStatus : Success`.
- **Symantec / Forcepoint DLP**: In the Enforce / Forcepoint Security Manager console, verify policy deployment status shows `Active` across all target detection servers (Endpoint, Network Prevent for Email/Web) and run a synthetic test file (containing fictional Luhn-valid test PAN or test SSN) to confirm incident capture in Audit mode.
- **NVMe Sanitization Verification**: `sudo nvme sanitize-log /dev/nvme1n1` — healthy output shows `Sanitize Status (sstat)` indicating most recent sanitize completed successfully (`0x0001`).
- **Cloud KMS Verification**: `aws kms describe-key --key-id alias/prod-phi-volume-cmk` — healthy output after deletion scheduling shows `KeyState: PendingDeletion` with the expected `DeletionDate`, and `KeyState: Deleted` once the waiting period elapses.

### Troubleshooting Decision Table

| Symptom | Likely Cause | Diagnostic Check | Fix |
| :--- | :--- | :--- | :--- |
| High DLP false-positive rate in Audit mode | SIT confidence set to Low/Medium or broad regex without corroborative keywords | Inspect matched snippets in Purview Activity Explorer / DLP incident report | Raise `minConfidence` to `85` (High), increase `minCount`, or replace SIT with EDM |
| Users cannot open IRM-encrypted file sent externally | External tenant lacks guest/B2B access or label scoped to internal-only | Check label permissions and Entra ID B2B / External Collaboration settings | Use an external-approved sublabel with user-defined permissions or add partner domain |
| Endpoint DLP not enforcing USB/browser rules | Device not onboarded to Purview/Defender for Endpoint or browser extension missing | Check Purview Device Onboarding status and Edge/Chrome Purview extension | Onboard device via Intune/GPO and deploy the required browser extension |
| `nvme sanitize` returns unsupported or invalid field | Controller does not support Crypto Erase (`sanicap` bit 2 = 0) | Run `nvme id-ctrl /dev/nvmeXn1 \| grep -i sanicap` | Fall back to Block Erase (`--sanact=2`), `nvme format --ses=1`, or physical Destroy |
| `hdparm` reports drive is `frozen` | BIOS/UEFI issues ATA Security Freeze Lock at boot | Run `sudo hdparm -I /dev/sdb \| grep -i frozen` | Suspend/resume host (S3 sleep) or hot-plug SATA power in a sanitization dock to clear freeze |
| SSD Clear/Purge verification still shows residual data | Overwrite tool missed over-provisioned/wear-leveled NAND blocks | Inspect SMART/sanitize log or perform forensic block sample | Use hardware-native NVMe/ATA Sanitize or physically shred/disintegrate |
| Cloud KMS key deletion blocked | Active AWS/Azure resource or service-linked policy still references key | Check KMS key policy and CloudTrail `Decrypt` / `GenerateDataKey` events | Decommission or re-encrypt active workloads, then re-run `schedule-key-deletion` |

## Common Pitfalls

- **Too many classification tiers**: Creating 6–8 top-level labels causes user confusion and mislabeling; stick to 4 top-level tiers and use sublabels sparingly.
- **Skipping Audit mode in DLP**: Turning on Hard-Block immediately breaks payroll, EDI, customer support, and CI/CD workflows, forcing emergency policy disablement.
- **Treating SSDs like spinning HDDs**: Multi-pass software overwrites (`shred`, DBAN) do not reliably reach over-provisioned or remapped NAND flash blocks and do not qualify as NIST SP 800-88 Rev. 1 Purge on SSDs.
- **Encrypting everything with IRM**: Applying IRM encryption to `Internal` documents breaks third-party tools, automated parsers, and Linux/macOS workflows without meaningful risk reduction.
- **Ignoring HPA/DCO on spinning HDDs**: Host Protected Areas and Device Configuration Overlays can hide residual data from OS-level overwrite tools unless cleared or purged via ATA Secure Erase / Sanitize.
- **Forgetting snapshots and replicas in Cloud Cryptographic Erase**: Deleting a primary cloud volume while unencrypted or differently-keyed snapshots/cross-region replicas remain violates NIST SP 800-88 Rev. 1 Purge.
- **Omitting Certificate of Sanitization verification**: Recording "wiped" without tool version, verification method, and witness sign-off fails SOC 2, HIPAA, PCI-DSS, and CUI/NIST 800-171 audits.

## Output Format

When delivering a data protection or sanitization engagement, provide:

1. **Classification & Regulatory Mapping**: Table mapping business data types and statutory overlays (CUI, PII, PHI, PCI) to taxonomy tiers, visual markings, and IRM controls.
2. **DLP Policy & Rollout Plan**: Concrete policy rules (channels, SITs/EDM/labels, confidence thresholds, exceptions) plus a 3-phase rollout schedule (Audit -> Soft-Block -> Hard-Block), false-positive exit criteria, and rollback steps.
3. **Pre-Sanitization & Legal Hold Checklist**: Confirmation of asset metadata, highest historical classification, legal hold clearance, and backup/snapshot inventory.
4. **Sanitization Decision & Certificate**: Recommended NIST SP 800-88 Rev. 1 category (Clear/Purge/Destroy), exact technical procedure, verification steps, and a populated Certificate of Sanitization (generated via `scripts/sanitization_advisor.py`).

## Helper Scripts

- `scripts/sanitization_advisor.py` — Stdlib-only Python 3.9+ NIST SP 800-88 Rev. 1 media sanitization decision engine and Certificate of Sanitization generator.

Example invocations:

```powershell
# Run built-in offline demo across representative media and classification scenarios
python scripts/sanitization_advisor.py --demo

# Evaluate a Restricted/CUI NVMe drive leaving organizational control and emit a JSON certificate
python scripts/sanitization_advisor.py --media nvme --classification cui --disposition disposal --asset-id ASSET-4421 --serial S4EMNX0N123456 --model "Samsung PM9A3" --custodian "J. Rivera" --verifier "A. Chen" --org "Contoso Corp" --format json
```

## References

- [references/classification-and-dlp-architecture.md](references/classification-and-dlp-architecture.md) — Enterprise classification taxonomy, regulatory overlays, MIP/IRM design, and multi-channel DLP engineering.
- [references/nist-800-88-sanitization-matrix.md](references/nist-800-88-sanitization-matrix.md) — NIST SP 800-88 Rev. 1 media sanitization decision matrix, verification requirements, and Certificate of Sanitization schema.
- NIST SP 800-88 Rev. 1: *Guidelines for Media Sanitization* (December 2014).
- NIST SP 800-171 Rev. 2 / Rev. 3: *Protecting Controlled Unclassified Information in Nonfederal Systems and Organizations* (Media Protection 3.8.3).
- 32 CFR Part 2002: *Controlled Unclassified Information (CUI)*.
- PCI Security Standards Council: *PCI-DSS v4.0* (Requirement 3 & Requirement 9.4.6 media destruction).
- Microsoft Learn: *Microsoft Purview Information Protection* and *Microsoft Purview Data Loss Prevention* documentation.
