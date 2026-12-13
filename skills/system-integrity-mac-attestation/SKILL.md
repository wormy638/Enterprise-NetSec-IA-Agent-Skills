---
name: system-integrity-mac-attestation
description: "Engineers Mandatory Access Control (SELinux, AppArmor), File Integrity Monitoring (AIDE, Wazuh, IMA/EVM), hardware root of trust (UEFI Secure Boot, TPM 2.0, Keylime), and Confidential Computing attestation (AMD SEV-SNP, Intel TDX, AWS Nitro Enclaves). Use when authoring or troubleshooting SELinux/AppArmor policies, triaging AVC denials, deploying FIM or IMA/EVM, configuring measured boot or Keylime remote attestation, or verifying TEE attestation."
category: security
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/system-integrity-mac-attestation
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [selinux, apparmor, mac, fim, ima-evm, tpm2, secure-boot, keylime, confidential-computing, attestation]
date_added: "2026-12-13"
plugin: aas-information-assurance-high-assurance-systems
---

# System Integrity, Mandatory Access Control & Hardware Attestation

This skill covers end-to-end Linux system integrity engineering: kernel-enforced Mandatory Access Control (SELinux and AppArmor), File Integrity Monitoring (AIDE, Wazuh/OSSEC, and kernel IMA/EVM), hardware-backed measured boot and remote attestation (UEFI Secure Boot, TPM 2.0, Keylime), and Confidential Computing attestation (AMD SEV-SNP, Intel TDX, AWS Nitro Enclaves). It emphasizes least-privilege policy authoring, safe transition from permissive/complain modes to enforcing, and cryptographic verification of platform and workload state.

## When to Use

- Triaging SELinux AVC denials (`audit.log`) and deciding between file relabeling, port labeling, booleans, or minimal custom `.te` modules.
- Authoring, profiling, and enforcing AppArmor profiles for Linux daemons using the complain-to-enforce workflow.
- Designing and tuning File Integrity Monitoring (AIDE, Wazuh `syscheck`) or kernel-level Integrity Measurement Architecture (IMA/EVM).
- Implementing UEFI Secure Boot key management (PK/KEK/db/dbx, MOK), TPM 2.0 measured boot (PCR 0–7, 14), or Keylime remote attestation.
- Evaluating threat models and verifying cryptographic attestation reports for AMD SEV-SNP, Intel TDX, or AWS Nitro Enclaves.

## When Not to Use

- General network firewalling, VPNs, or router/switch hardening (use a network security or infrastructure skill).
- Application-level SAST/DAST, dependency scanning, or container image CVE triage without kernel MAC or attestation requirements.
- Cryptographic PKI/CA lifecycle management unrelated to Secure Boot, IMA/EVM, TPM EK/AK, or TEE attestation chains.

## Operating Rules

1. **Read-only discovery first**: Inspect current enforcement state (`getenforce`, `sestatus`, `aa-status`, `mokutil --sb-state`, `tpm2_pcrread`) before modifying policies, bootloaders, or NVRAM.
2. **Never disable MAC globally to fix a denial**: Do not set `SELINUX=disabled` or `setenforce 0` in production as a permanent fix. Use per-domain permissive mode (`semanage permissive -a <domain>`) or AppArmor complain mode (`aa-complain`) during troubleshooting.
3. **Never blindly pipe `audit2allow`**: Always check whether an AVC denial is caused by a mislabeled file, a non-standard port, or an existing boolean before generating a custom `.te` module.
4. **Stage boot and integrity changes with a rollback path**: Changes to UEFI Secure Boot keys, kernel parameters (`ima_appraise=enforce`), or SELinux targeted/MLS policies can render a host unbootable. Test on a staging host or snapshot, retain console/BMC recovery access, and use a maintenance window.
5. **Redact sensitive identifiers**: Mask hostnames, serial numbers, endorsement key (EK) certificates, and private signing keys in shared reports and tickets.
6. **State platform and kernel assumptions**: Explicitly note distribution (RHEL/Rocky/Fedora vs. Debian/Ubuntu), kernel version, TPM 2.0 firmware/PCR bank (SHA-256), and cloud provider when giving commands or PCR expectations.

## Core Concepts

### Mandatory Access Control (MAC)

- **SELinux**: Label-based MAC enforced via LSM hooks. Every process (subject) and resource (object) carries a security context `user:role:type:level` (e.g., `system_u:system_r:httpd_t:s0`). Type Enforcement (TE) governs most confinement; Multi-Category Security (MCS, e.g., `s0:c123,c456`) isolates containers and VMs (sVirt); Multi-Level Security (MLS) enforces Bell-LaPadula confidentiality clearances (`s0`–`s15`).
- **AppArmor**: Path-based MAC (default on Ubuntu/Debian/SUSE). Profiles bind to executable paths (or named profiles) and grant explicit file, capability, network, and mount permissions. Simpler to author than SELinux TE, but does not label filesystem objects on disk (hard links or bind mounts require careful path/abstraction rules).

### File Integrity Monitoring (FIM) & Kernel Integrity

- **AIDE**: Periodic userspace integrity checker that compares filesystem metadata and cryptographic hashes (SHA-256/SHA-512) against a signed or offline baseline database.
- **Wazuh / OSSEC (`syscheck`)**: Agent-based FIM supporting scheduled scans, real-time `inotify` monitoring, and `whodata` (Linux auditd integration) to attribute file changes to a specific user and process.
- **Linux IMA/EVM**: Kernel-level integrity subsystem. **IMA Measurement** hashes files on read/exec, logs them in `/sys/kernel/security/ima/ascii_runtime_measurements`, and extends TPM PCR 10. **IMA Appraisal** enforces local integrity using `security.ima` extended attributes (hashes or digital signatures). **EVM** protects extended attributes (`security.selinux`, `security.ima`, `security.capability`) against offline tampering using an HMAC or digital signature in `security.evm`.

### Hardware Root of Trust & Remote Attestation

- **UEFI Secure Boot**: Verifies cryptographic signatures on UEFI binaries (shim, GRUB, kernel) before execution. Key hierarchy:
  - **PK** (Platform Key): Root of trust owned by hardware vendor or enterprise; signs updates to KEK.
  - **KEK** (Key Exchange Key): Authorizes updates to `db` and `dbx`.
  - **db** (Signature Database): Allowed certificates and binary hashes.
  - **dbx** (Forbidden Signatures Database): Revoked certificates and vulnerable binary hashes.
  - **MOK** (Machine Owner Key): Managed by `shim` and `mokutil` to trust custom kernels or out-of-tree kernel modules without modifying firmware `db`.
- **TPM 2.0 & Measured Boot**: Discrete or firmware TPM (fTPM) records cryptographic measurements into Platform Configuration Registers (PCRs) via `PCR_new = Hash(PCR_old || measurement)`. Under the TCG PC Client Profile (SHA-256 bank):
  - **PCR 0–1**: SRTM/CRTM, UEFI firmware code, and host platform configuration.
  - **PCR 2–3**: Option ROMs / UEFI drivers and their configuration.
  - **PCR 4–5**: Boot manager code (shim/GRUB) and GPT/boot configuration.
  - **PCR 7**: Secure Boot policy state (enabled/disabled, PK/KEK/db/dbx, authority used to verify boot components).
  - **PCR 10**: Linux IMA runtime measurement aggregate.
  - **PCR 14**: Shim MOK list, MOKX (revocations), and MokSBState.
- **Keylime**: CNCF remote attestation framework using TPM 2.0. The **Agent** runs on the target node, registers its Endorsement Key (EK) and Attestation Key (AK) with the **Registrar**, and answers periodic nonce challenges from the **Verifier** using `TPM2_Quote` over selected PCRs plus the IMA measurement log. The **Tenant** CLI provisions policies and allowlists.

### Confidential Computing

Confidential Computing protects data-in-use inside hardware-isolated Trusted Execution Environments (TEEs) with memory encryption and cryptographic attestation, removing the host OS/hypervisor from the Trusted Computing Base (TCB):

- **AMD SEV-SNP**: Encrypts VM memory with per-VM keys and adds Reverse Map Table (RMP) integrity protection against hypervisor memory remapping/replay. Produces a signed Attestation Report chained to AMD's Versioned Chip Endorsement Key (VCEK) and AMD Root Key (ARK/ASK).
- **Intel TDX**: Isolates Trust Domains (TDs) using a CPU-enforced TDX Module and Multi-Key Total Memory Encryption (MKTME). Attestation produces a TD Quote verified via Intel SGX/TDX Data Center Attestation Primitives (DCAP) and PCK certificates.
- **AWS Nitro Enclaves**: Isolated, hardened VMs with no persistent storage, interactive access, or external networking (communicates only over local `vsock`). The Nitro Hypervisor provides a COSE Sign1 attestation document signed by the AWS Nitro Attestation PKI containing PCR0 (enclave image), PCR1 (kernel/boot), PCR2 (application), and optional user data/nonce/public key; integrates directly with AWS KMS key policies (`kms:RecipientAttestation:ImageSha384`).

For deep architectural references, see [mac-policy-engineering.md](references/mac-policy-engineering.md) and [hardware-attestation-confidential-compute.md](references/hardware-attestation-confidential-compute.md).

## Workflows

### 1. SELinux AVC Triage & Least-Privilege Policy Authoring

1. Confirm current SELinux mode and policy type:
   ```bash
   sestatus
   ```
2. Extract recent AVC denials for the affected service or time window:
   ```bash
   ausearch -m avc,user_avc -ts recent
   ```
3. Classify each denial in strict priority order (or run `scripts/mac_integrity_triage.py`):
   - **Check file labels first**: If `tcontext` is `default_t`, `tmp_t`, `user_home_t`, `var_t`, or `unlabeled_t`, define a persistent fcontext rule with `semanage fcontext -a -t <expected_type> '<regex>'` and apply it with `restorecon -Rv <path>`.
   - **Check port labels second**: If `tclass` is `tcp_socket`/`udp_socket` and `name_bind`/`name_connect` targets `unreserved_port_t` or the wrong port type, label the port with `semanage port -a -t <port_type> -p tcp <port>`.
   - **Check existing booleans third**: Inspect relevant booleans (`semanage boolean -l | grep <domain>`) and enable the narrowest boolean persistently (`setsebool -P <boolean> on`).
   - **Author a custom `.te` module last**: Only when no standard label or boolean fits. Write a minimal `.te` file granting only the exact `scontext`, `tcontext`, `tclass`, and permissions required.
4. Compile, package, and install the custom module:
   ```bash
   checkmodule -M -m -o custom_app.mod custom_app.te
   semodule_package -o custom_app.pp -m custom_app.mod
   semodule -i custom_app.pp
   ```
5. Re-test the workload in enforcing mode and confirm zero new AVCs in `ausearch -m avc -ts recent`.

### 2. AppArmor Profile Authoring (Complain-to-Enforce)

1. Verify AppArmor is active and inspect loaded profiles:
   ```bash
   aa-status
   ```
2. Generate an initial profile in complain mode for the target binary:
   ```bash
   aa-genprof /usr/local/bin/my-daemon
   ```
   Alternatively, place an existing profile into complain mode: `aa-complain /etc/apparmor.d/usr.local.bin.my-daemon`.
3. Exercise all legitimate code paths of the daemon (startup, config reload, normal requests, graceful shutdown, log rotation).
4. Review logged `ALLOWED` events and refine the profile interactively:
   ```bash
   aa-logprof
   ```
   Replace overly broad wildcards (`/** rwk`) with least-privilege paths and standard `#include <abstractions/...>` rules.
5. Switch the profile to enforcing mode and reload:
   ```bash
   aa-enforce /etc/apparmor.d/usr.local.bin.my-daemon
   apparmor_parser -r /etc/apparmor.d/usr.local.bin.my-daemon
   ```
6. Monitor `dmesg` / `journalctl -k | grep apparmor="DENIED"` under production-like load.

### 3. File Integrity Monitoring (AIDE, Wazuh, IMA/EVM)

1. **AIDE baseline**: Configure `/etc/aide.conf` to monitor `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/etc`, and `/boot` while excluding volatile paths (`/var/log`, `/proc`, `/sys`, `/tmp`). Initialize and store the baseline database off-host or on read-only media:
   ```bash
   aide --init
   mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
   aide --check
   ```
2. **Wazuh `syscheck`**: Enable `<directories check_all="yes" realtime="yes" whodata="yes">/etc,/usr/bin,/usr/sbin</directories>` in `/var/ossec/etc/ossec.conf`, ensuring `auditd` is running for `whodata` attribution.
3. **IMA Measurement (staged)**: Boot with `ima_policy=tcb` (or load a custom policy to `/sys/kernel/security/ima/policy`), verify entries in `/sys/kernel/security/ima/ascii_runtime_measurements`, and confirm TPM PCR 10 extends. Do not enable `ima_appraise=enforce` until all required binaries and libraries are signed with `evmctl ima_sign` and tested in `ima_appraise=log` mode.

### 4. UEFI Secure Boot, TPM 2.0 Measured Boot & Keylime Attestation

1. Verify Secure Boot state and enrolled MOKs:
   ```bash
   mokutil --sb-state
   mokutil --list-enrolled
   ```
2. Capture a golden TPM 2.0 SHA-256 PCR baseline (PCR 0–7, 14) on a known-good host:
   ```bash
   tpm2_pcrread sha256:0,1,2,3,4,5,6,7,14
   ```
3. Deploy Keylime:
   - Start `keylime_registrar` and `keylime_verifier` on the attestation control plane (isolated network, mTLS enabled).
   - Start `keylime_agent` on the target node (with access to `/dev/tpmrm0`).
   - Provision the node via `keylime_tenant -c add -t <agent_ip> -u <agent_uuid> --tpm_policy '{"0":["<sha256>"],"7":["<sha256>"],"14":["<sha256>"]}' --runtime-policy <ima_policy.json>`.
4. Verify attestation state transitions to `Get Quote` (passing) and test revocation by triggering a controlled drift (e.g., an unallowed script execution under IMA) on a staging node.

### 5. Confidential Computing Attestation Verification

1. **Generate a fresh nonce** on the relying party (verifier) to prevent replay attacks.
2. **Request an attestation report** from inside the TEE with the nonce bound into `report_data` (SEV-SNP/TDX) or `nonce` (Nitro Enclaves).
3. **Verify the cryptographic signature chain** against vendor root CAs (AMD ARK -> ASK -> VCEK; Intel Root CA -> PCK -> Quote; AWS Nitro Root CA -> intermediate -> COSE Sign1 leaf).
4. **Validate measurement claims**:
   - **SEV-SNP**: Check `measurement` (launch digest), `policy` (ensure `debug` bit is 0, `migrate_ma` as expected), and `reported_tcb` against minimum TCB version.
   - **Intel TDX**: Check `mr_td` (initial TD measurement), `rtmr[0..3]`, `td_attributes` (ensure `DEBUG` bit is 0), and collateral TCB status (`UpToDate`).
   - **AWS Nitro Enclaves**: Check `pcrs[0]`, `pcrs[1]`, `pcrs[2]` against reproducible EIF build hashes, verify `nonce`, and bind secrets via KMS `Recipient` attestation.
5. **Release secrets only after all checks pass** (e.g., via KBS/Trustee, Keylime, or AWS KMS attestation policy).

## Configuration Examples

### SELinux Custom `.te` Module & Persistent Relabeling

```te
# custom_metrics_exporter.te
module custom_metrics_exporter 1.0;

require {
    type init_t;
    type httpd_t;
    type var_lib_t;
    class file { getattr open read };
    class dir { getattr open read search };
}

# Least-privilege read-only access to a dedicated exporter directory
# Prefer labeling /var/lib/my_exporter with a dedicated type rather than allowing broad var_lib_t
allow httpd_t var_lib_t:dir { getattr open read search };
allow httpd_t var_lib_t:file { getattr open read };
```

```bash
# Preferred approach when a standard type exists (avoids custom .te entirely):
semanage fcontext -a -t httpd_sys_content_t '/srv/my_exporter(/.*)?'
restorecon -Rv /srv/my_exporter
semanage port -a -t http_port_t -p tcp 8443
```

### AppArmor Profile (`/etc/apparmor.d/usr.local.bin.my-daemon`)

```text
#include <tunables/global>

profile my-daemon /usr/local/bin/my-daemon flags=(enforce) {
  #include <abstractions/base>
  #include <abstractions/nameservice>

  capability net_bind_service,
  network inet stream,
  network inet6 stream,

  /usr/local/bin/my-daemon mr,
  /etc/my-daemon/** r,
  /var/lib/my-daemon/** rw,
  /var/log/my-daemon/*.log w,
  /run/my-daemon.pid rw,

  deny /etc/shadow r,
  deny /root/** rwx,
}
```

### AIDE Minimal Rule Set (`/etc/aide.conf` excerpt)

```text
database_in=file:/var/lib/aide/aide.db.gz
database_out=file:/var/lib/aide/aide.db.new.gz
gzip_dbout=yes

FIPSR = p+i+n+u+g+s+m+c+acl+selinux+xattrs+sha256

/boot/      FIPSR
/etc/       FIPSR
/usr/bin/   FIPSR
/usr/sbin/  FIPSR
!/etc/mtab
!/var/log/
```

### Linux IMA Custom Policy (`/etc/ima/ima-policy` excerpt)

```text
# Measure all executed binaries and kernel modules; skip pseudo-filesystems
dont_measure fsmagic=0x9fa0
dont_measure fsmagic=0x62656572
dont_measure fsmagic=0x64626720
dont_measure fsmagic=0x01021994
measure func=BPRM_CHECK mask=MAY_EXEC
measure func=MODULE_CHECK
measure func=FIRMWARE_CHECK
```

### Wazuh / OSSEC `syscheck` FIM Block (`/var/ossec/etc/ossec.conf` excerpt)

```xml
<syscheck>
  <disabled>no</disabled>
  <frequency>43200</frequency>
  <scan_on_start>yes</scan_on_start>

  <!-- Real-time + auditd whodata attribution on critical system paths -->
  <directories check_all="yes" realtime="yes" whodata="yes">/etc,/usr/bin,/usr/sbin,/boot</directories>
  <directories check_all="yes" realtime="yes">/etc/apparmor.d,/etc/selinux</directories>

  <!-- Exclude volatile files to avoid alert fatigue -->
  <ignore>/etc/mtab</ignore>
  <ignore>/etc/adjtime</ignore>
  <ignore type="sregex">\.swp$|\.tmp$</ignore>
</syscheck>
```

### SELinux MCS / MLS Category Assignment

```bash
# Inspect SELinux user-to-Linux-login mappings and MLS/MCS ranges
semanage login -l
semanage user -l

# Assign a dedicated MCS category range to a confined service directory
chcat -- +c102,c514 /srv/tenant_a_data
ls -Zd /srv/tenant_a_data
```

### Keylime TPM Policy & Tenant Enrollment

```json
{
  "0": ["a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00"],
  "4": ["111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000"],
  "7": ["9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa"],
  "14": ["0000000000000000000000000000000000000000000000000000000000000000"]
}
```

```bash
# Enroll a node with the Keylime Verifier using a golden TPM policy and IMA runtime policy
keylime_tenant -c add \
  -t 192.0.2.15 \
  -u d432fbb3-d2f1-4a97-9ef7-75bd81c00000 \
  --tpm_policy /etc/keylime/policies/node01-tpm-policy.json \
  --runtime-policy /etc/keylime/policies/node01-ima-policy.json
```

### AWS Nitro Enclaves KMS Attestation Policy Condition

```json
{
  "Sid": "AllowDecryptOnlyFromAttestedEnclave",
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::123456789012:role/enclave-parent-role"
  },
  "Action": "kms:Decrypt",
  "Resource": "*",
  "Condition": {
    "StringEqualsIgnoreCase": {
      "kms:RecipientAttestation:ImageSha384": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  }
}
```

### IMA/EVM Staged Rollout & Rollback Commands

```bash
# 1. Stage in log-only mode first (GRUB kernel command line)
#    ima_policy=tcb ima_appraise=log

# 2. Sign binaries with the IMA signing key before enforcing
evmctl ima_sign --key /etc/keys/privkey_ima.pem /usr/local/bin/my-daemon
getfattr -m . -d -e hex /usr/local/bin/my-daemon

# 3. Rollback if ima_appraise=enforce blocks boot:
#    Edit GRUB entry at boot console and set ima_appraise=off
```

### TPM 2.0 Measured Boot Inspection & Quote Generation

```bash
# Read SHA-256 PCRs 0-7 and 14 for golden baseline capture
tpm2_pcrread sha256:0,1,2,3,4,5,6,7,14

# Inspect the binary UEFI BIOS event log to explain PCR 0-7 extensions
tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements

# Generate a signed TPM 2.0 quote bound to a verifier nonce (hex)
tpm2_quote -c ak.ctx -l sha256:0,4,7,14 -q 9f86d081884c7d659a2feaa0c55ad015 \
  -m quote.msg -s quote.sig -o pcrs.bin
```

### Confidential Computing Attestation Checklist (SEV-SNP / TDX / Nitro)

- **Freshness**: Verifier generates a cryptographically random nonce per session and confirms it appears in `report_data` (SEV-SNP/TDX) or `nonce` (Nitro Enclaves).
- **Root of Trust**: Pin vendor root CAs (AMD ARK, Intel SGX/TDX Root CA, AWS Nitro Attestation Root CA) and validate certificate chains and revocation/TCB collateral.
- **Debug Mode Off**: Enforce `policy.debug == 0` (SEV-SNP), `td_attributes.debug == 0` (TDX), or non-zero `PCR0` / `Flags != DEBUG_MODE` (Nitro).
- **Reproducible Measurements**: Compare launch digest (`measurement`, `mr_td`, or Nitro `PCR0`/`PCR1`/`PCR2`) against CI-signed build manifests before releasing secrets.

## Verification & Troubleshooting

### Operational Verification Commands

| Domain | Command | Healthy Output Indicator |
|---|---|---|
| SELinux | `sestatus` | `SELinux status: enabled`, `Current mode: enforcing`, `Loaded policy name: targeted` (or `mls`) |
| SELinux | `semanage permissive -l` | Empty list in steady-state production (no lingering permissive domains) |
| AppArmor | `aa-status` | Target daemons listed under `profiles are in enforce mode` and `processes have profiles defined` |
| AIDE | `aide --check` | Exit code `0`, `AIDE found NO differences between database and filesystem` |
| IMA | `head -n 5 /sys/kernel/security/ima/ascii_runtime_measurements` | Line 1 shows `boot_aggregate` with non-zero SHA-256 digest and PCR `10` |
| Secure Boot | `mokutil --sb-state` | `SecureBoot enabled` |
| TPM 2.0 | `tpm2_pcrread sha256:0,4,7,14` | Non-zero, non-`0xFF...` SHA-256 digests matching golden baseline |
| Keylime | `keylime_tenant -c status -u <uuid>` | `operational_state: Get Quote` and `attestation_count` incrementing |
| AMD SEV-SNP | `snpguest report report.bin request.bin && snpguest verify attestation ./certs report.bin` | VCEK chain valid, `policy.debug == 0`, `measurement` matches golden launch digest |
| Intel TDX | DCAP quote verification (`dcap_quote_verify` / Trustee KBS) | ECDSA-P256 quote valid, `td_attributes.debug == 0`, `mr_td` and `rtmr` match expected build |
| AWS Nitro Enclaves | `nitro-cli describe-enclaves` | `State: RUNNING`, `Flags: NONE` (not `DEBUG_MODE`), `Measurements.PCR0` matches signed EIF |

### Rollback Primitives

- **SELinux custom module**: `semodule -r <module_name>` removes the module cleanly; `semanage fcontext -d '<regex>' && restorecon -Rv <path>` reverts file contexts; `semanage permissive -a <domain>` temporarily isolates a single daemon without disabling global enforcement.
- **AppArmor profile**: `aa-complain /etc/apparmor.d/<profile>` reverts a single profile to complain mode; `aa-disable /etc/apparmor.d/<profile>` unloads it if emergency bypass is required.
- **UEFI Secure Boot / MOK**: Keep a previously signed kernel in GRUB (`grubby --info=ALL`); remove a bad MOK with `mokutil --delete <cert.der>`.
- **IMA/EVM**: Pass `ima_appraise=off` at the GRUB boot prompt if an unsigned binary prevents userspace initialization.

### Symptom -> Cause -> Check -> Fix

| Symptom | Likely Cause | Check | Fix |
|---|---|---|---|
| Service fails with `Permission denied` despite `0644` DAC permissions | SELinux AVC denial or AppArmor `DENIED` | `ausearch -m avc -ts recent` or `journalctl -k \| grep apparmor` | Relabel with `semanage fcontext` + `restorecon`, toggle boolean, or refine AppArmor profile |
| Web server cannot bind port `8443` on RHEL | Port `8443` not labeled `http_port_t` | `semanage port -l \| grep http_port_t` | `semanage port -a -t http_port_t -p tcp 8443` |
| TPM PCR 7 changed after OS update | Firmware `db`/`dbx` update or Secure Boot state toggled | `mokutil --sb-state`; compare event log (`tpm2_eventlog`) | Validate authorized update, then update Keylime/verifier golden PCR 7 baseline |
| TPM PCR 4 changed after kernel/shim patch | Expected bootloader/kernel update | Check package update history & event log for PCR 4 | Roll golden PCR 4 baseline via change-controlled attestation policy update |
| TPM PCR 14 changed | MOK enrolled or deleted | `mokutil --list-enrolled` | Confirm authorized MOK change; revoke unauthorized MOK via `mokutil --delete` |
| Keylime fails IMA verification | Unlisted binary/script executed or package updated without allowlist refresh | Inspect Keylime verifier logs for failing path/digest | Update Keylime runtime policy allowlist from trusted build artifacts |
| SEV-SNP / TDX attestation rejected by KMS/KBS | Debug mode enabled or outdated CPU microcode/TCB | Inspect `policy.debug` / `td_attributes.debug` and `reported_tcb` | Disable debug bit in launch config; update host firmware/microcode to compliant TCB |

## Common Pitfalls

- **Blindly running `audit2allow -a -M fix`**: Grants overly broad permissions (often to `default_t` or `unconfined_t`), masking a simple relabeling issue and weakening confinement.
- **Using `chcon` instead of `semanage fcontext` + `restorecon`**: `chcon` labels are lost on the next filesystem relabel or `restorecon` run.
- **Enabling `ima_appraise=enforce` without signed system files**: Causes immediate kernel panic or inability to execute `/sbin/init` if `security.ima` xattrs are missing.
- **Leaving AIDE database on the monitored host without signing or off-host verification**: An attacker with root can regenerate `aide.db.gz` to hide tampering.
- **Pinning PCR 4/7 without a patch-management workflow**: Legitimate shim/GRUB/dbx updates change PCR 4 and PCR 7; without automated golden-value updates, remote attestation will lock out patched hosts.
- **Confusing encryption with attestation in Confidential Computing**: Launching an SEV-SNP or TDX VM without cryptographically verifying the attestation report (and checking `debug == 0`) leaves the workload vulnerable to a malicious hypervisor spoofing an unencrypted or debug-enabled guest.

## Output Format

When delivering a MAC, FIM, or attestation engineering solution, provide:

1. **Scope & Platform Assumptions**: OS/kernel version, MAC framework, TPM/TEE hardware, and threat model boundary.
2. **Policy / Configuration Artifacts**: Complete, syntactically valid `.te` module, AppArmor profile, AIDE/IMA policy, or Keylime/attestation policy JSON.
3. **Pre-Checks**: Read-only commands to capture current state and golden baselines.
4. **Deployment & Verification Steps**: Staged rollout (permissive/complain -> enforcing) with exact verification commands and expected healthy outputs.
5. **Rollback Plan**: Concrete commands to revert policy modules, profiles, or boot parameters if an outage occurs.

## Helper Scripts

This skill includes `scripts/mac_integrity_triage.py` (Python 3.9+, stdlib only), which parses SELinux `audit.log` AVC denials into prioritized, least-privilege remediation recommendations (relabel, port label, boolean, or minimal `.te` scaffold) and diffs TPM 2.0 PCR baselines with TCG PC Client PCR annotations.

```bash
# Run offline demonstration with built-in sample AVC denials and PCR drift
python scripts/mac_integrity_triage.py --demo

# Triage a local SELinux audit.log file and emit JSON
python scripts/mac_integrity_triage.py avc --log /path/to/audit.log --json

# Diff a golden TPM 2.0 PCR baseline against observed PCRs
python scripts/mac_integrity_triage.py pcr --baseline golden_pcrs.json --observed current_pcrs.json
```

## References

- [MAC Policy Engineering Deep Dive](references/mac-policy-engineering.md)
- [Hardware Attestation & Confidential Computing Deep Dive](references/hardware-attestation-confidential-compute.md)
- SELinux Project Documentation & Reference Policy (`selinuxproject.org`)
- Ubuntu / AppArmor Core Policy Reference (`gitlab.com/apparmor/apparmor`)
- Linux Kernel Documentation: Integrity Measurement Architecture (IMA) & EVM (`Documentation/security/IMA-templates.rst`)
- TCG PC Client Platform Firmware Profile Specification (PCR 0–7, 14 definitions)
- Keylime Documentation (`keylime-docs.readthedocs.io`)
- AMD SEV-SNP ABI Specification; Intel TDX Module & DCAP Attestation Specification; AWS Nitro Enclaves Attestation Documentation
