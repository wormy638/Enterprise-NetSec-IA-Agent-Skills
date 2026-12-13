# Enterprise Offline PKI Ceremonies, HSM/PKCS#11 Operations & PIV/CAC AAL3 Reference

This reference covers high-assurance enterprise PKI hierarchy design, offline Root CA key ceremony execution, HSM/PKCS#11 operational patterns, and PIV/CAC smartcard authentication under NIST SP 800-63-4 AAL3.

---

## 1. Two-Tier vs. Three-Tier Offline Root PKI Architecture

| Tier Model | Hierarchy | Best Fit | Trade-offs |
| :--- | :--- | :--- | :--- |
| **Two-Tier** | Offline Root CA -> Online Issuing (Subordinate) CAs | Most enterprises, federal agencies, and cloud-hybrid orgs. | Simpler certificate chain validation, fewer CRL/AIA hops, lower operational overhead. |
| **Three-Tier** | Offline Root CA -> Offline Policy CA -> Online Issuing CAs | Multi-agency, multi-jurisdiction, or distinct assurance-level environments (e.g., separate Hardware-Token Policy CA vs. Device Policy CA). | Enables cryptographic isolation of Certificate Policies (OIDs) and Name Constraints per Policy CA, at the cost of extra offline ceremonies. |

### Offline Root CA Security Controls

- **Air-Gapped Hardware**: Dedicated physical server or hardened laptop with Wi-Fi/Bluetooth/NICs physically removed or disabled in BIOS/UEFI, booted from verified read-only media or hardened OS with full-disk encryption.
- **Dual-Control & Split-Knowledge (M-of-N)**:
  - Never allow a single individual to activate the Root CA HSM or recover key backups.
  - Typical quorum: **3-of-5** or **2-of-3** Security Officers / Crypto Officers holding separate PED keys, smartcards, or Shamir's Secret Sharing (SSS) shares.
  - Separate roles: **Ceremony Administrator** (reads script, does not touch keyboard), **System Operator** (executes commands), **Crypto Officers / Key Custodians** (present M-of-N shares), and **Internal/External Auditor** (witnesses, signs log, verifies hashes).
- **Tamper-Evident Storage**:
  - Store HSM backup tokens, PED keys, and smartcards in serialized, tamper-evident bags inside a UL-rated safe or bank vault.
  - Record bag serial numbers on the signed ceremony log; inspect seals for tampering before opening at the next ceremony.
- **CRL & OCSP Publication**:
  - Offline Root CA publishes a long-lived CRL (e.g., 6–12 months validity, refreshed every 3–6 months during scheduled ceremonies) to HTTP CDP endpoints (never HTTPS-only for CDP/AIA to avoid circular TLS validation loops).
  - Online Issuing CAs publish short-lived Base CRLs (1–7 days), Delta CRLs (4–24 hours), and real-time **OCSP** responders (RFC 6960) with OCSP stapling on TLS servers.

---

## 2. Offline Root CA Key Ceremony Checklist

1. **Pre-Ceremony Preparation**:
   - Distribute numbered, step-by-step **Key Ceremony Script** to all participants at least 5 business days prior.
   - Verify hardware inventory, tamper-evident bag serial numbers, camera/video recording (if required by CP/CPS), and synchronized UTC clock source.
   - Pre-stage clean, hash-verified OS/CA/HSM software media.
2. **Execution**:
   - Verify participant identities against the attendance sheet; record entry/exit times.
   - Break tamper-evident seals on HSM and PED/smartcard bags; record old serial numbers.
   - Initialize HSM partition in FIPS 140-3 Approved Mode; create M-of-N quorum credentials.
   - Generate Root CA key pair *inside* the HSM (`CKA_EXTRACTABLE=FALSE`, `CKA_SENSITIVE=TRUE`, `CKA_TOKEN=TRUE`).
   - Generate self-signed Root CA certificate (e.g., 20-year validity, RSA-4096 or ECDSA P-384, SHA-384, `BasicConstraints: CA=TRUE`, `KeyUsage: keyCertSign, cRLSign`).
   - Generate initial Root CRL and sign Subordinate CA CSR(s) with appropriate `PathLenConstraint` and `NameConstraints`.
   - Export public artifacts (Root cert, Root CRL, signed Sub-CA certs) via write-once media or wiped transfer USB; verify SHA-384 digests.
   - Perform encrypted HSM key backup/cloning to M-of-N backup tokens.
3. **Post-Ceremony Closeout**:
   - Power down air-gapped CA host; place HSM and backup tokens into new serialized tamper-evident bags; record new serial numbers.
   - All witnesses and auditor sign and date the ceremony transcript, SHA-384 artifact hashes, and seal log.
   - Archive signed ceremony package in immutable compliance storage.

---

## 3. HSM & PKCS#11 Operations

### Platform Comparison

| Platform | FIPS Level | Key Management CLI / API | Primary Use Case |
| :--- | :--- | :--- | :--- |
| **AWS CloudHSM** | FIPS 140-3 Level 3 (hsm2m.medium) | `cloudhsm-cli`, PKCS#11, JCE, CNG/KSP | Cloud-native TLS offload, PKI Issuing CA keys, KMS Custom Key Stores. |
| **Thales Luna Network HSM** | FIPS 140-3 Level 3 | `lunacm`, `cmu`, PKCS#11, JCA/JCE | Enterprise on-prem/hybrid Root & Issuing CAs, code signing (including LMS/XMSS), payment/banking. |
| **SoftHSM2** | **Not FIPS Validated** (software emulator) | `softhsm2-util`, `pkcs11-tool` (OpenSC) | Local lab testing, CI/CD PKCS#11 integration validation, ceremony dry runs. |

### Key Wrapping & Escrow Principles

- **Never export plaintext private keys** (`CKA_EXTRACTABLE=FALSE` for CA signing keys).
- When key transport or escrow is required (e.g., migrating an application key or escrowing an encryption key):
  - Use **AES Key Wrap with Padding** (`CKM_AES_KEY_WRAP_PAD` / RFC 5649, SP 800-38F) or **RSA-OAEP** (`CKM_RSA_PKCS_OAEP` with SHA-256/SHA-384) inside the HSM boundary.
  - Wrap under a dedicated Key Encryption Key (KEK) with `CKA_WRAP=TRUE` / `CKA_UNWRAP=TRUE` and never reuse a signing key as a KEK.
  - For CA keys, use the HSM vendor's authenticated backup/cloning protocol (e.g., Thales Luna Backup HSM with PED M-of-N domain cloning, or AWS CloudHSM cluster-level encrypted backups).

---

## 4. PIV/CAC Smartcard Authentication (NIST SP 800-63-4 AAL3)

NIST SP 800-63B-4 (Authentication and Lifecycle Management) defines **Authenticator Assurance Level 3 (AAL3)** as requiring hardware-based cryptographic authenticators that are **verifier-impersonation resistant** (phishing-resistant) and **non-exportable**.

### PIV/CAC Certificate Slots (NIST SP 800-73-4)

| Slot | Key ID | Purpose | PIN Policy |
| :--- | :--- | :--- | :--- |
| **9A** | PIV Authentication | Mutual TLS (mTLS), OS/VPN logon, web SSO. | PIN required once per session. |
| **9C** | Digital Signature | Document/email/code signing (non-repudiation). | PIN required **always** (every signature). |
| **9D** | Key Management | S/MIME email decryption, file encryption. | PIN required once per session. |
| **9E** | Card Authentication | Physical access / passwordless device auth. | No PIN required (do **not** use for AAL3 logical access). |

### Mandatory Certificate Path Validation & Revocation (RFC 5280)

When authenticating a PIV/CAC certificate at a reverse proxy, VPN gateway, or IdP:
1. **Trust Anchor Pinning**: Pin only the specific Federal/Enterprise Root or Intermediate CA certificates authorized for PIV/CAC issuance (e.g., Federal Common Policy CA G2 / DoD Root CA). Never trust the entire OS default root store for client mTLS.
2. **EKU & Policy OID Enforcement**: Verify Extended Key Usage includes `id-kp-clientAuth` (`1.3.6.1.5.5.7.3.2`) or `id-kp-smartcardlogon` (`1.3.6.1.4.1.311.20.2.2`), and enforce required Certificate Policy OIDs (e.g., `2.16.840.1.101.3.2.1.3.13` for `id-fpki-common-authentication`).
3. **Revocation Checking**:
   - Check **OCSP** first (with short cache TTL, e.g., <= 15 minutes), falling back to **CRL** if OCSP is unreachable.
   - Configure **fail-closed** (`hard-fail`) for AAL3 privileged access: if revocation status cannot be determined, deny authentication.
4. **Identity Mapping**: Map the certificate to the user directory via immutable attributes — `SubjectAltName: otherName` (UPN / FASC-N / PIV-I UUID) — rather than mutable `CN` or `email` fields.
