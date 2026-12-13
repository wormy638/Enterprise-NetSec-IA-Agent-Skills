# NIST SP 800-88 Rev. 1 Media Sanitization Reference

This reference summarizes the NIST SP 800-88 Rev. 1 (*Guidelines for Media Sanitization*) decision framework, media-specific Clear/Purge/Destroy methods, verification requirements, and Certificate of Sanitization documentation standards.

## 1. Sanitization Categories

- **Clear**: Logical techniques to sanitize data in all user-addressable storage locations using standard read/write commands to the storage device. Protects against simple, non-invasive data recovery techniques.
- **Purge**: Physical or logical techniques that render Target Data recovery infeasible even using state-of-the-art laboratory techniques. May leave the media reusable (e.g., ATA/NVMe Sanitize, Cryptographic Erase with verified key destruction) or non-reusable (e.g., degaussing magnetic HDDs, which destroys servo tracks).
- **Destroy**: Renders Target Data recovery infeasible using state-of-the-art laboratory techniques and results in the subsequent inability to use the media for storage of data (disintegrate, pulverize, melt, incinerate, or shred).

## 2. Decision Flow (NIST SP 800-88 Rev. 1, Section 4)

1. **Categorize Data**: Determine the highest security categorization (FIPS 199 Low / Moderate / High, or enterprise tier Public / Internal / Confidential / Restricted / CUI / PHI / PCI) ever stored on the medium.
2. **Check Legal Hold / Preservation**: Confirm no active litigation hold, regulatory preservation, or forensic investigation applies.
3. **Determine Disposition**:
   - **Reuse within organizational control**:
     - Low / Internal -> **Clear**
     - Moderate / Confidential -> **Clear** (or **Purge** if moving to a lower-trust enclave)
     - High / Restricted / CUI / PHI / PCI -> **Purge** (or **Destroy** if Purge is unsupported/unverifiable)
   - **Leave organizational control (reuse external, RMA, lease return, donation)**:
     - Low / Internal -> **Clear** or **Purge** (Purge recommended for flash/SSD)
     - Moderate / Confidential -> **Purge**
     - High / Restricted / CUI / PHI / PCI -> **Destroy** (or verified **Purge** only when explicitly permitted by policy/contract and verified 100%)
   - **Disposal / End-of-life / Non-functional media**:
     - Any non-functional drive that cannot execute firmware sanitize commands -> **Destroy**.

## 3. Media-Specific Sanitization Matrix

| Media Type | Clear Method | Purge Method | Destroy Method | Key Caveats |
| :--- | :--- | :--- | :--- | :--- |
| **Magnetic HDD (SATA/SAS)** | Overwrite all user-addressable sectors with fixed/random pattern (1 pass minimum per 800-88 Rev. 1) + verify | ATA Secure Erase / Enhanced Secure Erase, ATA Sanitize Overwrite/Crypto Scramble, Cryptographic Erase (SED), or NSA/CSS-evaluated Degausser | Shred, disintegrate, pulverize, incinerate, or melt | Check for HPA/DCO hidden areas; degaussing renders HDDs inoperable |
| **SATA SSD** | Overwrite user-addressable sectors (not reliable for hidden NAND blocks) | ATA Sanitize (Block Erase or Crypto Scramble), ATA Secure Erase (Enhanced), or Cryptographic Erase (TCG Opal SED) | Shred (<= 2 mm particle size recommended for flash), disintegrate, incinerate | Software overwrite tools (`shred`, DBAN) do **not** achieve Purge due to wear-leveling and over-provisioning |
| **NVMe SSD** | Logical write to namespace (insufficient for Purge) | `nvme sanitize` (Block Erase / Crypto Erase) or `nvme format --ses=1\|2` (User Data Erase / Cryptographic Erase) | Shred (<= 2 mm particle size), disintegrate, incinerate | Confirm controller `sanicap` support and check `nvme sanitize-log` for completion |
| **USB Flash / SD Card** | Logical overwrite (Clear only; low assurance) | Hardware-encrypted USB: verified Cryptographic Erase; standard USB/SD: **Purge generally not supported** -> escalate to **Destroy** | Physical shred/disintegrate/pulverize/incinerate | Consumer USB/SD controllers rarely support NIST-compliant Purge commands |
| **Optical (CD/DVD/BD)** | Not applicable (read-only / WORM) | Not applicable | Cross-cut shred, pulverize, incinerate, or surface-layer destruction (per NSA/CSS EPL for high sensitivity) | Rewritable optical (CD-RW/DVD-RW) still defaults to **Destroy** for Confidential+ |
| **Paper / Microform** | Not applicable | Not applicable | Cross-cut shred (DIN 66399 P-4/P-5; NSA/CSS EPL <= 1 mm x 5 mm for classified/high-sensitivity), pulping, or incineration | Maintain locked shred bins and chain-of-custody for third-party shredding |
| **Magnetic Tape (LTO)** | Overwrite entire tape (slow; Clear only) | Degauss with NSA/CSS-evaluated degausser rated for tape coercivity (note: LTO servo tracks are destroyed) or Cryptographic Erase (LTO-4+ AES-256 key destruction) | Incinerate, shred, pulverize | Verify degausser coercivity rating matches tape media type (e.g., Barium Ferrite) |
| **Mobile Devices (iOS/Android)** | Factory reset (user-initiated) | Factory reset with verified full-disk/file-based encryption key destruction (Cryptographic Erase) + MDM remote wipe confirmation | Physical shred/disintegrate/incinerate | Verify encryption was active prior to data storage; remove SIM and microSD separately |
| **Cloud / Virtual Storage (EBS, Azure Disk, S3, KMS)** | Delete objects/volumes (relies on provider zeroing before reallocation) | **Cryptographic Erase**: destroy Customer-Managed Keys (CMK) in KMS/HSM + verify deletion of all snapshots, replicas, and backups | Not applicable (shared physical hardware; rely on Cryptographic Erase + provider SOC 2/FedRAMP physical destruction) | Confirm KMS key deletion waiting period has elapsed and no unencrypted snapshots remain |

## 4. Verification Requirements

- **Full Verification**: Inspect 100% of sanitized media (required for High-impact / Restricted / CUI media, or when using a new sanitization tool/process).
  - *Logical (Clear/Purge)*: Read back raw sectors/blocks across beginning, middle, end, and random offsets (or inspect controller `sanitize-log` / `SMART` status) to confirm zero residual Target Data.
  - *Physical (Destroy)*: Visually inspect output particle size against policy threshold and record destruction batch/weight.
- **Representative Sampling**: For large batches of Low/Moderate media, NIST SP 800-88 Rev. 1 allows random sampling (commonly 10% of the batch, minimum 1 unit) using full verification on each sampled unit. If any sampled unit fails, revert to 100% verification and investigate the sanitization tool.

## 5. Certificate of Sanitization (Appendix G Minimum Fields)

Every sanitization event should produce a signed record containing:
1. **Certificate ID & Date/Time** (UTC ISO-8601).
2. **Asset & Media Metadata**: Manufacturer, model, serial number, asset tag, media type, capacity.
3. **Data Categorization**: Highest classification / impact level and regulatory overlays (e.g., CUI, PHI, PCI).
4. **Sanitization Details**: Category (Clear / Purge / Destroy), exact method/command, tool name and version, number of passes (if overwrite), key ID destroyed (if Cryptographic Erase).
5. **Verification Details**: Verification method (Full / Representative Sample), result (Pass / Fail), verifier name, title, and timestamp.
6. **Chain of Custody & Sign-Off**: Performer name/signature, independent witness name/signature (required for High/Restricted/Destroy), and final disposition (internal reuse, transfer, certified recycler).
