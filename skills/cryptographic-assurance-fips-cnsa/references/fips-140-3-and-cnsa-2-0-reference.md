# FIPS 140-3 & NSA CNSA 2.0 Technical Reference

This reference provides detailed technical specifications for FIPS 140-3 Cryptographic Module Validation Program (CMVP) boundaries, operating system FIPS mode verification, and NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) post-quantum transition requirements.

---

## 1. FIPS 140-3 Security Levels and Module Boundaries

FIPS 140-3 adopts **ISO/IEC 19790:2012** (Security requirements for cryptographic modules) and **ISO/IEC 24759:2017** (Test requirements), supplemented by NIST SP 800-140 series Implementation Guidance (IG).

### Security Levels (1–4)

| Level | Physical Security | Authentication | OS / Operational Environment | Typical Module Form Factor |
| :--- | :--- | :--- | :--- | :--- |
| **Level 1** | Production-grade components; no physical tamper mechanisms required. | Role-based or identity-based optional. | General-purpose OS (unmodified RHEL, Ubuntu, Windows). | Software cryptographic libraries (OpenSSL FIPS provider, BoringCrypto, Windows CNG `bcryptprimitives.dll`). |
| **Level 2** | Tamper-evident coatings, seals, or pick-resistant locks on removable covers. | Role-based authentication required (minimum). | Evaluated OS (Common Criteria EAL2+ or equivalent protection profile) if software/hybrid. | Smartcards (PIV/CAC), basic PCIe HSMs, network appliance crypto modules. |
| **Level 3** | Tamper-detection and tamper-response circuitry that zeroizes Critical Security Parameters (CSPs) when physical access is attempted. | Identity-based authentication required; physical or logical separation of plaintext CSP ports. | Evaluated OS or dedicated single-user embedded firmware. | Enterprise network/PCIe HSMs (Thales Luna, Entrust nShield, AWS CloudHSM cluster HSMs). |
| **Level 4** | Complete physical tamper envelope around the module; environmental failure protection (EFP) / testing (EFT) against voltage and temperature attacks. | Identity-based authentication; full active zeroization on environmental or physical excursion. | Dedicated hardened hardware environment. | Specialized defense/aerospace HSMs and IBM Crypto Express (zSeries) cards. |

### Cryptographic Module Boundary & Approved Mode

1. **Cryptographic Boundary**: An explicitly defined contiguous perimeter (hardware enclosure, software binary set, or firmware image) that establishes the physical and/or logical bounds of the cryptographic module. Every algorithm, key generation routine, RNG/DRBG, and CSP inside the boundary is tested during CMVP validation.
2. **Approved Mode of Operation**: A module is only FIPS 140-3 compliant when executing *exclusively* Approved Security Functions (e.g., AES-GCM, SHA-256/384/512, HMAC, ECDSA/EdDSA per FIPS 186-5, RSA >= 2048-bit, SP 800-90A DRBG, ML-KEM/ML-DSA per FIPS 203/204) and configured per its **Non-Proprietary Security Policy** (posted on the NIST CMVP website).
3. **Non-Approved / Legacy Mode**: Invoking unapproved algorithms (e.g., MD5 for signatures, RC4, 3DES for encryption after sunset, ChaCha20-Poly1305, Blowfish) or running an unvalidated build/patch level outside the Security Policy's allowed OS/CPU operational environment immediately exits Approved Mode.
4. **Module Validation Status**:
   - **Active**: Validated and listed on CMVP Active Modules list.
   - **Historical**: Moved to Historical List (e.g., FIPS 140-2 certificates transitioned to historical after September 21, 2026, or algorithms sunsetted). Historical modules cannot be used for new federal acquisitions.
   - **MIP / IUT**: Modules in Process (MIP) or Implementation Under Test (IUT) are *not* yet validated; using them requires explicit Authorizing Official (AO) risk acceptance.

---

## 2. Operating System FIPS Mode Verification

Enabling OS FIPS mode restricts default system cryptographic libraries and kernel crypto APIs to FIPS-approved algorithms and self-tests. Always verify the exact CMVP certificate number against the installed package version.

### RHEL 9 / Rocky Linux 9 / AlmaLinux 9

- **Enable**: `fips-mode-setup --enable` (requires reboot; updates kernel command line with `fips=1`, regenerates initramfs, sets `update-crypto-policies --set FIPS`).
- **Verify**:
  - `fips-mode-setup --check` -> `FIPS mode is enabled.`
  - `cat /proc/sys/crypto/fips_enabled` -> `1`
  - `update-crypto-policies --show` -> `FIPS` (or `FIPS:OSPP` / `FIPS:AD-SUPPORT`)
  - `openssl list -providers` -> must show `fips` provider as `status: active`.

### Ubuntu 22.04 LTS / 24.04 LTS (Ubuntu Pro)

- **Enable**: Requires Ubuntu Pro subscription (`pro attach <token>`), then `pro enable fips-updates` (or `pro enable fips` for strict unpatched CMVP-frozen builds) followed by reboot.
- **Verify**:
  - `pro status` -> `fips-updates` (or `fips`) shows `enabled`.
  - `cat /proc/sys/crypto/fips_enabled` -> `1`
  - `uname -r` -> includes `-fips` kernel flavor.
  - `openssl list -providers` -> `fips` provider active.

### Windows Server 2022 / Windows 11

- **Enable**: Group Policy `Computer Configuration -> Windows Settings -> Security Settings -> Local Policies -> Security Options -> System cryptography: Use FIPS compliant algorithms for encryption, hashing, and signing` = **Enabled**.
- **Registry Key**: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy\Enabled` = `1` (REG_DWORD).
- **Verify (PowerShell)**:
  - `Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' -Name Enabled`
  - Note: Windows FIPS mode enforces compliance for Windows CNG/CryptoAPI and .NET `System.Security.Cryptography`, but third-party runtimes (OpenSSL, Go, Python, Java) bundled with applications do **not** automatically inherit Windows FIPS policy unless explicitly built with a FIPS-validated provider.

---

## 3. NSA CNSA 2.0 Algorithm Suite & Transition Roadmap

NSA's **Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)** (published September 2022; updated with NIST PQC final standards in 2024) specifies quantum-resistant algorithms for National Security Systems (NSS) and serves as the high-assurance benchmark for enterprise post-quantum readiness.

### CNSA 2.0 Approved Algorithms

| Function | Algorithm | NIST Standard | Parameters / Security Level |
| :--- | :--- | :--- | :--- |
| **Symmetric Encryption** | AES | FIPS 197 | **AES-256** only (128-bit and 192-bit are not CNSA 2.0 compliant). |
| **Hashing** | SHA-2 | FIPS 180-4 | **SHA-384** or **SHA-512** (SHA-256 is insufficient for CNSA 2.0). |
| **Key Establishment (KEM)** | **ML-KEM-1024** (formerly Kyber-1024) | FIPS 203 | Category 5 (highest NIST PQC security category). |
| **Digital Signatures (General)** | **ML-DSA-87** (formerly Dilithium5) | FIPS 204 | Category 5. |
| **Firmware & Software Signing** | **LMS** or **XMSS** | NIST SP 800-208 | Stateful hash-based signatures (SHA-256/192 or SHA-256/256 parameter sets; requires strict state management in HSM). |

> **Note on Hybrid Modes**: During transition (2025–2030), IETF and NIST allow hybrid key exchange (e.g., X25519MLKEM768 or SecP384r1MLKEM1024 in TLS 1.3) for interoperability, while NSS endpoints must support pure CNSA 2.0 (ML-KEM-1024 / ML-DSA-87) by the exclusivity deadlines.

### CNSA 2.0 Transition Timeline Milestones

| System Category | Support & Prefer CNSA 2.0 | Exclusively Use CNSA 2.0 |
| :--- | :--- | :--- |
| **Software & Firmware Signing** | Begin immediately; prefer by **2025** | **2030** (all new/updated firmware & software) |
| **Web Browsers, Servers & Cloud Services** | Support & prefer by **2025** | **2033** |
| **Traditional Networking Equipment** (VPNs, routers, firewalls) | Support & prefer by **2026** | **2030** |
| **Operating Systems** | Support & prefer by **2027** | **2033** |
| **Niche / Legacy Equipment** (custom ASICs, constrained embedded) | Support & prefer by **2030** | **2033** |
| **All NSS Systems (Full Transition)** | — | **2035** (end of classical RSA/ECDH/ECDSA for NSS) |

### Key Migration Risks to Track

1. **Harvest Now, Decrypt Later (HNDL)**: Long-lived confidentiality data encrypted with classical RSA/ECDH key exchange is vulnerable to future cryptanalytically relevant quantum computers (CRQCs). Prioritize ML-KEM-1024 for TLS, IPsec/IKEv2, and data-at-rest key wrapping first.
2. **Stateful Hash-Based Signature (LMS/XMSS) State Reuse**: Reusing a one-time signature (OTS) index in LMS or XMSS catastrophically compromises the private key. Never clone, snapshot, or restore an HSM partition holding an LMS/XMSS private key without vendor-enforced monotonic counter protection.
3. **Certificate & Handshake Size Growth**: ML-DSA-87 public keys (2,592 bytes) and signatures (4,627 bytes) are orders of magnitude larger than ECDSA P-384. Validate MTU, TLS record fragmentation, IKEv2 fragmentation (RFC 7383), and legacy middlebox/WAF parsers before enabling PQC in production.
