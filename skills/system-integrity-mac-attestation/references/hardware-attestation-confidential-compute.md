# Hardware Root of Trust, TPM 2.0, Keylime & Confidential Computing Deep Dive

## 1. UEFI Secure Boot Key Hierarchy

UEFI Secure Boot enforces signature verification on every EFI executable loaded during pre-OS boot:

| Variable | Role | Managed By |
|---|---|---|
| **PK** (Platform Key) | Root of trust for Secure Boot; authorizes updates to KEK | OEM or enterprise owner |
| **KEK** (Key Exchange Key) | Authorizes updates to `db` and `dbx` | OEM / OS vendor (e.g., Microsoft KEK) |
| **db** (Allowed Signatures) | Certificates and SHA-256 hashes permitted to execute | UEFI firmware (updated via KEK) |
| **dbx** (Forbidden Signatures) | Revoked certificates and vulnerable binary hashes (e.g., BootHole) | UEFI firmware (updated via KEK / `fwupd`) |
| **MOK** (Machine Owner Key) | Secondary trust store managed by `shim` for custom kernels/DKMS modules | Local admin via `mokutil` + physical/console MokManager |

### Operational Commands
```bash
mokutil --sb-state              # Confirm SecureBoot enabled
mokutil --list-enrolled         # List enrolled MOK certificates
mokutil --import custom_mok.der # Stage a MOK (requires reboot & console confirmation)
mokutil --delete custom_mok.der # Stage MOK removal
```

## 2. TPM 2.0 Measured Boot & `tpm2-tools`

During measured boot, firmware and bootloaders hash each component before executing it and extend the digest into a TPM 2.0 PCR (`PCR_new = SHA256(PCR_old || measurement)`). Because extend is one-way, a compromised OS cannot forge a clean PCR state without resetting the TPM.

### TCG PC Client Profile PCR Map (SHA-256 Bank)
| PCR | Measured Component | Typical Drift Triggers |
|---|---|---|
| **0** | SRTM/CRTM, UEFI firmware code | BIOS/UEFI firmware update |
| **1** | Host platform configuration (SMBIOS, UEFI settings) | BIOS config change, hardware swap |
| **2** | Option ROMs / UEFI drivers | NIC/GPU/HBA firmware update |
| **3** | Option ROM configuration | Peripheral config change |
| **4** | Boot manager code (shim, GRUB, kernel stub) | OS bootloader or kernel update |
| **5** | GPT partition table & boot configuration | Disk partition or boot entry change |
| **6** | Host platform manufacturer specific | Vendor-specific events |
| **7** | Secure Boot policy (enabled state, PK/KEK/db/dbx, verifying cert) | `db`/`dbx` update, Secure Boot toggle |
| **10** | Linux IMA runtime measurement aggregate | Every measured file execution/read |
| **14** | Shim MOK list, MOKX, MokSBState | Enrolling or deleting a MOK |

### Common `tpm2-tools` Commands
```bash
# Read SHA-256 PCRs
tpm2_pcrread sha256:0,1,2,3,4,5,6,7,10,14

# Inspect the binary UEFI event log (requires tpm2-tools / tpm2_eventlog)
tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements

# Generate a signed quote over PCRs 0, 4, 7 with a verifier nonce
tpm2_quote -c ak.ctx -l sha256:0,4,7 -q <hex_nonce> -m quote.msg -s quote.sig -o pcrs.bin
```

## 3. Keylime Remote Attestation

Keylime separates attestation into four components:
1. **Keylime Agent**: Runs on the attested node, talks to `/dev/tpmrm0`, registers EK/AK with the Registrar, and serves `TPM2_Quote` + IMA log to the Verifier.
2. **Keylime Registrar**: Stores node EK certificates and verifies AK binding (`TPM2_MakeCredential` / `TPM2_ActivateCredential`).
3. **Keylime Verifier**: Periodically polls agents with fresh nonces, validates PCR quotes against the TPM policy, replays the IMA measurement log against the runtime policy allowlist, and triggers revocation webhooks on failure.
4. **Keylime Tenant**: CLI/API used by operators to enroll nodes (`keylime_tenant -c add`), update policies, and query status.

## 4. Confidential Computing Attestation & Threat Models

### Threat Model Summary
| Technology | In-TCB | Out-of-TCB (Untrusted) | Attestation Format & Root of Trust |
|---|---|---|---|
| **AMD SEV-SNP** | AMD CPU, ASP (AMD Secure Processor), Guest kernel/app | Host OS, Hypervisor (KVM/QEMU), BMC, physical DRAM | Binary Attestation Report signed by VCEK -> ASK -> AMD Root Key (ARK) |
| **Intel TDX** | Intel CPU, TDX Module, SEAM, Guest kernel/app | Host OS, VMM/Hypervisor, physical DRAM | TD Quote (ECDSA-P256) verified via Intel DCAP PCK Cert Chain -> Intel Root CA |
| **AWS Nitro Enclaves** | Nitro Hypervisor, Nitro Security Chip, Enclave EIF | Parent EC2 instance OS/root user, local network | COSE Sign1 CBOR document signed by AWS Nitro Attestation PKI (PCR0/1/2) |

### Critical Verification Checks (All TEEs)
1. **Freshness**: Verify the verifier-generated `nonce` is embedded in `report_data` (SEV-SNP/TDX) or `nonce` (Nitro).
2. **Signature Chain**: Validate leaf certificate up to the pinned vendor Root CA and check CRL/TCB collateral.
3. **Debug Disabled**: Reject any report where `policy.debug == 1` (SEV-SNP) or `td_attributes.debug == 1` (TDX), or where Nitro PCRs are all-zero (debug mode).
4. **TCB & Measurement Match**: Verify `reported_tcb` / DCAP TCB status meets minimum security patch levels, and confirm launch digest (`measurement`, `mr_td`, or Nitro `PCR0`/`PCR1`/`PCR2`) matches reproducible build artifacts before releasing secrets.
