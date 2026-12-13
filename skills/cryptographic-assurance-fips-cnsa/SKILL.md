---
name: cryptographic-assurance-fips-cnsa
description: "Guides FIPS 140-3 CMVP validation boundaries, NSA CNSA 2.0 post-quantum transition planning, enterprise offline Root PKI key ceremonies, HSM/PKCS#11 operations, and PIV/CAC AAL3 authentication. Use when auditing cryptographic compliance, enabling OS FIPS mode, planning PQC migration, designing offline PKI ceremonies, operating CloudHSM/Luna/SoftHSM2, or configuring PIV/CAC mTLS."
category: security
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/cryptographic-assurance-fips-cnsa
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [cryptography, fips-140-3, cnsa-2-0, post-quantum, pki, hsm, pkcs11, piv-cac, nist-800-63, information-assurance]
date_added: "2026-12-13"
plugin: aas-information-assurance-high-assurance-systems
---

# Cryptographic Assurance: FIPS 140-3, CNSA 2.0, PKI & HSM Operations

This skill provides production-grade engineering procedures for high-assurance cryptographic systems: verifying FIPS 140-3 CMVP module boundaries and OS FIPS modes, executing NSA CNSA 2.0 post-quantum transitions, running offline Root PKI key ceremonies, operating FIPS-validated HSMs via PKCS#11, and enforcing NIST SP 800-63-4 AAL3 PIV/CAC smartcard authentication. Every workflow prioritizes read-only discovery, strict cryptographic boundary integrity, and auditable change control.

## When to Use

- Auditing TLS endpoints, PKI hierarchies, or OS/application cryptographic libraries for FIPS 140-3 compliance and NSA CNSA 2.0 post-quantum readiness.
- Enabling and verifying OS-level FIPS mode on RHEL 9, Ubuntu 22.04/24.04 LTS (Ubuntu Pro), or Windows Server 2022 / Windows 11.
- Planning or executing an NSA CNSA 2.0 migration to ML-KEM-1024, ML-DSA-87, LMS/XMSS firmware/software signing, AES-256, and SHA-384/512.
- Designing or running an enterprise two-tier or three-tier offline Root CA key ceremony with M-of-N dual control, tamper-evident storage, and CRL/OCSP infrastructure.
- Configuring HSM partitions, PKCS#11 key generation, or key wrapping/escrow on AWS CloudHSM, Thales Luna Network HSM, or SoftHSM2 (lab).
- Implementing PIV/CAC smartcard mTLS authentication meeting NIST SP 800-63-4 AAL3 with strict RFC 5280 path validation and fail-closed OCSP/CRL revocation.

## When Not to Use

- General application-level OAuth2/OIDC or passwordless consumer WebAuthn flows without FIPS 140-3 or PIV/CAC requirements (use an identity/access engineering skill).
- Low-level custom cryptographic primitive implementation or protocol design (never roll custom crypto; use CMVP-validated modules).
- Pure network firewall or routing policy changes unrelated to cryptographic suites or IPsec/TLS compliance (use a network engineering skill).

## Operating Rules

1. **Read-Only Discovery First**: Always inspect current OS FIPS status, CMVP certificate numbers, cipher suites, certificate chains, and HSM partition policies before proposing changes.
2. **Respect the Cryptographic Boundary**: Never modify binaries, shared libraries, or kernel packages inside a validated FIPS 140-3 module boundary without confirming the resulting version remains on the NIST CMVP Active List.
3. **Maintenance Windows & Rollback**: Enabling OS FIPS mode or tightening TLS/PKI policies can break legacy clients (SSH, LDAP, Kerberos, older TLS 1.2 ciphers). Require pre-checks, a documented rollback plan, and a maintenance window before enforcing changes.
4. **Never Export Plaintext CA Keys**: Enforce `CKA_EXTRACTABLE=FALSE` and `CKA_SENSITIVE=TRUE` on HSM-resident Root and Issuing CA signing keys. Use vendor-authenticated M-of-N backup/cloning or AES Key Wrap (`CKM_AES_KEY_WRAP_PAD`) for transportable keys.
5. **Protect Stateful Hash-Based Signature State**: Never clone, snapshot, or restore an HSM partition holding LMS or XMSS private keys without vendor-enforced monotonic counter protection; state reuse catastrophically compromises the key.
6. **Redact Secrets**: Never log or paste HSM Crypto Officer (CO) PINs, PED secrets, KEKs, or private key material in scripts, tickets, or outputs.
7. **State Platform & Version Assumptions**: Explicitly identify OS release, OpenSSL/CNG version, HSM firmware, and CMVP certificate status (Active vs. MIP/IUT vs. Historical).

## Core Concepts

### FIPS 140-3 CMVP Validation Boundaries
- **Security Levels 1–4**:
  - **Level 1**: Production-grade software/hardware with no physical tamper mechanisms (e.g., OpenSSL FIPS provider, BoringCrypto, Windows CNG `bcryptprimitives.dll`).
  - **Level 2**: Adds tamper-evident coatings/seals and role-based authentication (e.g., PIV/CAC smartcards, basic PCIe HSMs).
  - **Level 3**: Adds active tamper-detection and zeroization of Critical Security Parameters (CSPs) plus identity-based authentication and physical/logical CSP port separation (e.g., AWS CloudHSM `hsm2m.medium`, Thales Luna Network HSM).
  - **Level 4**: Adds a complete physical tamper envelope and Environmental Failure Protection/Testing (EFP/EFT) against voltage and temperature excursions.
- **Approved vs. Non-Approved Mode**: A validated module is only compliant when running *exclusively* Approved Security Functions per its **Non-Proprietary Security Policy** (posted on NIST CMVP). Calling MD5, SHA-1 (for signatures), RC4, 3DES, or ChaCha20-Poly1305 exits Approved Mode.
- **Module Lifecycle Status**: Only **Active** CMVP certificates satisfy new federal acquisitions. **Historical** modules (e.g., sunsetted FIPS 140-2 validations) and **MIP/IUT** (Modules in Process / Implementation Under Test) require explicit Authorizing Official (AO) risk acceptance.
- **Third-Party Runtime Caveat**: Enabling OS FIPS mode (RHEL, Ubuntu, Windows) does **not** automatically make bundled static runtimes (Go, Rust, Python, Java with custom providers) FIPS-compliant unless they are explicitly linked to a validated FIPS provider.

### NSA CNSA 2.0 Post-Quantum Suite & Milestones
- **Approved Algorithm Suite**:
  - **Symmetric**: AES-256 (FIPS 197) only; AES-128 and AES-192 do not meet CNSA 2.0.
  - **Hashing**: SHA-384 or SHA-512 (FIPS 180-4); SHA-256 is insufficient for CNSA 2.0.
  - **Key Establishment**: **ML-KEM-1024** (FIPS 203, Category 5). During transition, hybrid key exchange (e.g., `SecP384r1MLKEM1024`) is used for interoperability.
  - **General Digital Signatures**: **ML-DSA-87** (FIPS 204, Category 5).
  - **Firmware & Software Signing**: **LMS** or **XMSS** (NIST SP 800-208) stateful hash-based signatures.
- **Transition Timeline Milestones**:
  - **2025**: Support & prefer CNSA 2.0 for software/firmware signing, web browsers/servers, and cloud services.
  - **2026**: Support & prefer CNSA 2.0 for traditional networking equipment (routers, firewalls, VPNs).
  - **2027**: Support & prefer CNSA 2.0 for operating systems.
  - **2030**: Exclusively use CNSA 2.0 for software/firmware signing and traditional networking equipment; support & prefer for niche/legacy equipment.
  - **2033**: Exclusively use CNSA 2.0 for web/cloud, operating systems, and niche/legacy equipment.
  - **2035**: Full transition to CNSA 2.0 across all National Security Systems (NSS).

### Enterprise Offline Root PKI & HSM/PKCS#11
- **Two-Tier vs. Three-Tier**: Two-tier (Offline Root CA -> Online Issuing CAs) suits most enterprises; three-tier (adding an Offline Policy CA) isolates distinct assurance policies or organizational boundaries.
- **Dual Control & Split Knowledge (M-of-N)**: Root CA activation and HSM backup recovery require M-of-N custodians (e.g., 3-of-5) with separated roles:
  - **Ceremony Administrator**: Reads the numbered ceremony script aloud; does not touch the keyboard.
  - **System Operator**: Executes commands strictly as directed by the script.
  - **Crypto Officers / Key Custodians**: Hold individual M-of-N smartcards, PED keys, or Shamir shares in serialized tamper-evident bags.
  - **Auditor / Witness**: Verifies participant IDs, inspects tamper-evident seal numbers, records SHA-384 artifact digests, and signs the ceremony transcript.
- **PIV/CAC AAL3 (NIST SP 800-63-4 & SP 800-73-4)**:
  - **Slot 9A (PIV Authentication)**: Used for mTLS, VPN, and OS/SSO logon (PIN once per session); required for AAL3 logical access.
  - **Slot 9C (Digital Signature)**: Non-repudiation signing (PIN required for every signature).
  - **Slot 9D (Key Management)**: S/MIME and file decryption (PIN once per session).
  - **Slot 9E (Card Authentication)**: Physical access only (no PIN); **never** permit for AAL3 logical authentication.
  - Enforce pinned trust anchors, EKU (`id-kp-clientAuth` / `id-kp-smartcardlogon`), Certificate Policy OIDs, immutable `SAN:otherName` mapping, and fail-closed OCSP/CRL revocation.

See [fips-140-3-and-cnsa-2-0-reference.md](references/fips-140-3-and-cnsa-2-0-reference.md) and [pki-key-ceremony-and-hsm-operations.md](references/pki-key-ceremony-and-hsm-operations.md) for complete reference tables.

## Workflows

### Workflow 1: OS FIPS 140-3 Readiness & Enablement
1. **Inventory**: Record OS release, kernel version, OpenSSL/CNG version, and all application runtimes (Java, Python, Go, Node.js).
2. **Cross-Check CMVP**: Verify the target OS FIPS package versions against the NIST CMVP Active Modules list and review the module's Security Policy.
3. **Pre-Check Compatibility**: Test SSH host/user keys (ensure no RSA < 2048 or Ed25519 if disallowed by local policy), TLS endpoints, and Kerberos/AD trusts in staging.
4. **Enable FIPS Mode**: Apply OS-native FIPS configuration (see Configuration Examples) during a maintenance window and reboot.
5. **Verify**: Confirm kernel `fips_enabled=1` (Linux) or registry `Enabled=1` (Windows), verify active FIPS provider in OpenSSL, and run a negative test (e.g., `openssl md5` must fail in Approved Mode).

### Workflow 2: NSA CNSA 2.0 Inventory & Migration Planning
1. **Discover Cryptographic Assets**: Collect a JSON or CSV inventory of TLS endpoints, VPN gateways, PKI CAs/certificates, firmware signers, and HSMs.
2. **Run Readiness Audit**: Execute `scripts/crypto_readiness_auditor.py` against the inventory to identify non-FIPS algorithms, weak key sizes, and CNSA 2.0 milestone gaps.
3. **Prioritize HNDL Exposure**: Upgrade high-value confidentiality channels (TLS 1.3, IPsec/IKEv2) to AES-256-GCM, SHA-384, and hybrid/pure ML-KEM-1024 first.
4. **Modernize Firmware/Software Signing**: Provision HSM-backed LMS or XMSS (SP 800-208) signing pipelines with strict monotonic state tracking ahead of the 2030 exclusivity deadline.
5. **Validate Packet & Cert Sizing**: Test ML-DSA-87 certificate chains and ML-KEM-1024 handshakes against WAFs, load balancers, and MTU limits before production cutover.

### Workflow 3: Offline Root CA Key Ceremony Execution
1. **Distribute Ceremony Script**: Circulate the numbered, deterministic ceremony script and verify participant roles (Admin, Operator, M-of-N Custodians, Auditor) 5+ business days prior.
2. **Inspect Seals & Environment**: Verify air-gap (no NICs/wireless), UTC time sync, and intact tamper-evident bag serial numbers; record old serials in the ceremony log.
3. **Initialize HSM & Generate Root Key**: Boot air-gapped CA, authenticate M-of-N quorum in FIPS 140-3 Approved Mode, generate Root key (`CKA_EXTRACTABLE=FALSE`), and sign the self-signed Root CA cert + initial Root CRL.
4. **Sign Subordinate CA CSRs**: Verify CSR SHA-384 hashes, sign Issuing/Policy CA certificates with `PathLenConstraint` and `NameConstraints`, and export only public artifacts.
5. **Backup & Seal**: Clone/backup Root key to M-of-N backup tokens, power down host, place HSM and tokens in new serialized tamper-evident bags, record new serials, and collect witness/auditor signatures.

### Workflow 4: PIV/CAC AAL3 mTLS Deployment
1. **Pin Trust Anchors**: Build a dedicated CA bundle containing only authorized Federal/Enterprise PIV/CAC Root and Issuing CA certificates.
2. **Configure TLS & Client Auth**: Require TLS 1.3 (or FIPS TLS 1.2) with AES-256-GCM / SHA-384 and mandatory client certificate verification (`ssl_verify_client on`).
3. **Enforce Revocation & Identity Mapping**: Enable OCSP + CRL checking with fail-closed behavior for privileged AAL3 access; map identity via `SAN:otherName` (UPN/FASC-N) rather than `CN`.
4. **Test Negative Cases**: Verify that revoked certificates, expired certificates, Slot 9E cards, and certificates from untrusted CAs are rejected.

### Workflow 5: HSM Key Wrapping & Escrow (PKCS#11)
1. **Provision Dedicated KEK**: Generate a non-extractable AES-256 Key Encryption Key (`CKA_WRAP=TRUE`, `CKA_UNWRAP=TRUE`, `CKA_EXTRACTABLE=FALSE`) inside the HSM partition; never reuse a signing key as a KEK.
2. **Enforce Policy on Target Keys**: Mark Root/Issuing CA signing keys `CKA_EXTRACTABLE=FALSE` (use vendor M-of-N HSM cloning for backup). Only mark application/encryption keys `CKA_EXTRACTABLE=TRUE` when key escrow or cross-HSM transport is explicitly required by policy.
3. **Wrap Inside HSM Boundary**: Perform key wrapping using `CKM_AES_KEY_WRAP_PAD` (RFC 5649 / NIST SP 800-38F) or `CKM_RSA_PKCS_OAEP` (SHA-256/SHA-384) so plaintext key material never leaves the cryptographic boundary.
4. **Record & Seal**: Hash the wrapped key blob with SHA-384, store it in immutable backup storage separate from the KEK, and log the wrap event in the HSM audit trail.

## Configuration Examples

### 1. OS FIPS Mode Enablement & Verification

**RHEL 9 / Rocky Linux 9:**
```bash
# Enable FIPS mode (requires reboot)
sudo fips-mode-setup --enable
sudo reboot

# Post-reboot verification
fips-mode-setup --check
cat /proc/sys/crypto/fips_enabled
update-crypto-policies --show
openssl list -providers
```

**Ubuntu 22.04 / 24.04 LTS (Ubuntu Pro):**
```bash
# Enable FIPS-updates (requires active Ubuntu Pro token and reboot)
sudo pro enable fips-updates
sudo reboot

# Post-reboot verification
pro status
cat /proc/sys/crypto/fips_enabled
uname -r
openssl list -providers
```

**Windows Server 2022 / Windows 11 (PowerShell):**
```powershell
# Verify Windows FIPS policy registry setting (1 = Enabled)
Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' -Name Enabled

# Enable via Registry (prefer Group Policy in AD-joined environments)
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' -Name Enabled -Value 1 -Type DWord

# Inspect active TLS cipher suites (verify AES-256-GCM / SHA-384 priority)
Get-TlsCipherSuite | Select-Object Name, Cipher, Hash, KeyLength | Format-Table -AutoSize
```

### 2. OpenSSL 3.x FIPS Provider Configuration (`openssl.cnf`)
```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect

[provider_sect]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

.include /etc/ssl/fipsmodule.cnf

[algorithm_sect]
default_properties = fips=yes
```

### 3. Offline Root CA Certificate Profile (`openssl-root.cnf` Excerpt)
```ini
[ v3_root_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:true
keyUsage               = critical, digitalSignature, cRLSign, keyCertSign

[ v3_subordinate_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:true, pathlen:0
keyUsage               = critical, digitalSignature, cRLSign, keyCertSign
crlDistributionPoints  = URI:http://pki.example.mil/crl/root-ca.crl
authorityInfoAccess    = caIssuers;URI:http://pki.example.mil/aia/root-ca.crt
```

### 4. HSM / PKCS#11 Lab & Operations

**SoftHSM2 Lab Initialization, Key Generation & Key Wrapping (Non-FIPS Lab Only):**
```bash
# Initialize a new SoftHSM2 token in slot 0
softhsm2-util --init-token --slot 0 --label "lab-root-ca" --so-pin <SO_PIN> --pin <USER_PIN>

# Generate a non-extractable ECDSA P-384 signing key via OpenSC pkcs11-tool
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
  --login --pin <USER_PIN> \
  --keypairgen --key-type EC:secp384r1 \
  --label "lab-root-ca-key" --id 01 \
  --usage-sign --sensitive --extractable=no

# Generate an AES-256 Key Encryption Key (KEK) for key wrapping/escrow workflows
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
  --login --pin <USER_PIN> \
  --keygen --key-type AES:32 \
  --label "lab-escrow-kek" --id 02 \
  --usage-wrap --usage-unwrap --sensitive --extractable=no

# List objects on token
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin <USER_PIN> --list-objects
```

**AWS CloudHSM (`cloudhsm-cli` v5):**
```bash
# Start interactive session and log in as Crypto User (CU)
/opt/cloudhsm/bin/cloudhsm-cli interactive
# aws-cloudhsm> login --username <cu_user> --role crypto-user
# aws-cloudhsm> key generate-asymmetric-pair ec --curve secp384r1 --public-label root-pub --private-label root-priv --private-attributes extractable=false
# aws-cloudhsm> key list --filter attr.label=root-priv
```

**Thales Luna Network HSM (`lunacm`):**
```text
# Verify FIPS mode and partition status inside lunacm
lunacm:> hsm showinfo
lunacm:> partition showinfo
lunacm:> role login -name Crypto Officer
lunacm:> partition showpolicies
```

### 5. NGINX PIV/CAC AAL3 mTLS Configuration Snippet
```nginx
server {
    listen 443 ssl;
    server_name secure.example.mil;

    ssl_protocols TLSv1.3;
    ssl_ciphers TLS_AES_256_GCM_SHA384;
    ssl_prefer_server_ciphers on;

    ssl_certificate     /etc/pki/tls/certs/server-p384.crt;
    ssl_certificate_key /etc/pki/tls/private/server-p384.key;

    # Pin ONLY authorized PIV/CAC trust anchors
    ssl_client_certificate /etc/pki/tls/certs/piv-trust-anchors.pem;
    ssl_verify_client on;
    ssl_verify_depth 4;

    # Enable OCSP validation (NGINX Plus / OpenSSL OCSP) and CRL fallback
    ssl_crl /etc/pki/tls/crl/piv-combined.crl;
    ssl_ocsp on;

    location / {
        proxy_set_header X-SSL-Client-S-DN $ssl_client_s_dn;
        proxy_set_header X-SSL-Client-Verify $ssl_client_verify;
        proxy_pass https://backend_aal3;
    }
}
```

## Verification & Troubleshooting

### Verification Commands
- **Linux FIPS Negative Test**: `openssl dgst -md5 /etc/hostname` -> must fail with `unsupported` or `disabled for FIPS` in Approved Mode.
- **TLS Cipher & Protocol Check**: `openssl s_client -connect host:443 -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384` -> verify `Protocol : TLSv1.3`, `Cipher : TLS_AES_256_GCM_SHA384`, and `Verify return code: 0 (ok)`.
- **Certificate Chain & CRL/OCSP Check**: `openssl verify -CAfile piv-trust-anchors.pem -crl_check_all -CRLfile piv-combined.crl client.pem` -> healthy output ends with `client.pem: OK`.
- **OCSP Responder Probe**: `openssl ocsp -issuer issuing-ca.crt -cert client.pem -url http://ocsp.example.mil -VAfile ocsp-signer.crt` -> healthy output shows `client.pem: good`.
- **Windows Certificate Chain & Revocation Check**: `certutil -verify -urlfetch client.cer` -> confirm all CDP/AIA URLs return `Verified` and revocation status is `Not Revoked`.

### Rollback Primitives (Maintenance Window Recovery)
- **RHEL 9**: `sudo fips-mode-setup --disable` followed by `sudo reboot` (reverts kernel `fips=1` and restores `DEFAULT` crypto policy).
- **Ubuntu Pro**: `sudo pro disable fips-updates` followed by `sudo reboot` (reverts to standard kernel).
- **Windows**: Set `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy\Enabled` to `0` (or revert GPO) and restart affected services.

### Troubleshooting Decision Table

| Symptom | Likely Cause | Check | Fix |
| :--- | :--- | :--- | :--- |
| `openssl list -providers` does not show `fips` active | `openssl.cnf` missing FIPS provider section or OS FIPS not enabled | `cat /proc/sys/crypto/fips_enabled`; inspect `/etc/ssl/openssl.cnf` | Enable OS FIPS mode and activate `[fips_sect]` in `openssl.cnf`. |
| Application still negotiates ChaCha20 or SHA-1 on FIPS OS | Bundled static crypto library (Go/Python/Java) ignores OS FIPS | `ldd <binary>` or inspect runtime crypto provider | Rebuild with FIPS-validated provider (e.g., BoringCrypto/OpenSSL FIPS, BCFIPS). |
| PIV/CAC mTLS fails with `certificate verify failed` | Missing intermediate CA in pinned bundle or expired CRL | `openssl verify -verbose -CAfile ...` | Update pinned CA bundle and automate CRL refresh before `nextUpdate`. |
| TLS 1.3 PQC handshake stalls or times out | Middlebox/WAF drops fragmented ClientHello (> 1500B MTU) | Packet capture (`tcpdump`) on ClientHello | Enable TCP segmentation/PMTUD on WAF/load balancer or upgrade middlebox firmware. |
| PKCS#11 `CKR_KEY_UNEXTRACTABLE` during backup | Attempting raw export of non-extractable CA key | Check `CKA_EXTRACTABLE` attribute | Use vendor M-of-N HSM cloning/backup protocol instead of raw key export. |

## Common Pitfalls

- **Confusing FIPS 140-2 Historical with Active**: FIPS 140-2 certificates moved to the Historical List cannot be used for new federal acquisitions; always verify CMVP Active FIPS 140-3 status.
- **Using HTTPS-Only CDP/AIA URLs**: Publishing CRL Distribution Points (CDP) or Authority Information Access (AIA) exclusively over HTTPS creates circular TLS validation failures. Always serve CDP/AIA over plain HTTP (integrity is guaranteed by the CA's signature).
- **Allowing PIV Slot 9E for Logical AAL3**: Slot 9E (Card Authentication) requires no PIN and does not satisfy AAL3 multi-factor requirements; enforce Slot 9A (PIV Authentication) via EKU/Policy OIDs.
- **Cloning LMS/XMSS HSM Partitions**: Backing up or restoring a stateful hash-based signing key without monotonic counter enforcement causes OTS index reuse and total key compromise.
- **Trusting the Default OS Root Store for Client mTLS**: Leaving the default 100+ public CAs trusted for client authentication allows any publicly issued certificate to pass chain validation.

## Output Format

When completing an assessment or implementation plan, return:
1. **Executive Assurance Summary**: FIPS 140-3 compliance posture, CNSA 2.0 readiness score, and top critical blockers.
2. **Asset-Level Findings Table**: Severity, asset ID, category (`FIPS_140_3`, `KEY_STRENGTH`, `CNSA_2_0`, `TLS_HYGIENE`), finding, and concrete remediation.
3. **Configuration / Ceremony Artifacts**: Platform-specific commands, PKCS#11/HSM procedures, or PKI ceremony checklist tailored to the target environment.
4. **Pre-Check, Verification & Rollback Plan**: Exact commands to validate healthy state and safely revert if legacy clients break.

## Helper Scripts

### `scripts/crypto_readiness_auditor.py`
Audits a JSON or CSV inventory of TLS endpoints, PKI certificates, firmware signers, and cryptographic modules for FIPS 140-3 compliance and NSA CNSA 2.0 readiness. Uses Python 3.9+ stdlib only.

**Run built-in demo:**
```bash
python3 scripts/crypto_readiness_auditor.py --demo
```

**Audit a JSON or CSV inventory and write a Markdown report:**
```bash
python3 scripts/crypto_readiness_auditor.py --input inventory.json --format markdown --output audit_report.md
```

**Expected inventory fields** (JSON list or CSV columns): `id`, `type` (`tls_endpoint`, `networking`, `firmware_signing`, `software_signing`, `pki_cert`, `crypto_module`, `os`), `algorithm`, `key_bits`, `hash`, `tls_version`, `pqc_algorithm`, `fips_mode`, `cmvp_status`.

**Sample JSON inventory record:**
```json
[
  {
    "id": "edge-gw-01.example.mil",
    "type": "tls_endpoint",
    "tls_version": "TLS1.3",
    "algorithm": "AES-256-GCM",
    "hash": "SHA-384",
    "pqc_algorithm": "SecP384r1MLKEM1024",
    "fips_mode": true,
    "cmvp_status": "active"
  }
]
```

## References

- NIST FIPS 140-3: *Security Requirements for Cryptographic Modules* (and NIST SP 800-140 series Implementation Guidance)
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 197 (AES), FIPS 180-4 (SHA-2), and NIST SP 800-208 (LMS/XMSS)
- NSA Cybersecurity Advisory: *Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) and Quantum Computing FAQ*
- NIST SP 800-63-4 / SP 800-63B-4: *Digital Identity Guidelines — Authentication and Lifecycle Management*
- NIST SP 800-73-4: *Interfaces for Personal Identity Verification (PIV)* and RFC 5280 / RFC 6960 (X.509 PKI & OCSP)
- Local reference: [FIPS 140-3 & CNSA 2.0 Technical Reference](references/fips-140-3-and-cnsa-2-0-reference.md)
- Local reference: [Enterprise Offline PKI Ceremonies, HSM/PKCS#11 & PIV/CAC AAL3 Reference](references/pki-key-ceremony-and-hsm-operations.md)
