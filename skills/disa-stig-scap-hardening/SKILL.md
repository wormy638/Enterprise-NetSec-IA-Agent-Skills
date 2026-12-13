---
name: disa-stig-scap-hardening
description: "Assess, remediate, and document DISA STIG and SRG compliance using SCAP, OpenSCAP, Evaluate-STIG, SCC, Ansible Lockdown, and PowerShell DSC across Linux, Windows, Kubernetes, PostgreSQL, NGINX, and Cisco IOS-XE. Use when performing STIG/SCAP scans, triaging CKL/CKLB checklists, automating hardening playbooks, or preparing formal STIG deviation and POA&M packages."
category: security
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/disa-stig-scap-hardening
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [disa-stig, scap, xccdf, oval, openscap, hardening, rmf, compliance, ansible-lockdown, powershell-dsc]
date_added: "2026-12-13"
plugin: aas-information-assurance-high-assurance-systems
---

# DISA STIG & SCAP Hardening

This skill provides production procedures for assessing, remediating, and documenting Defense Information Systems Agency (DISA) Security Technical Implementation Guides (STIGs) and Security Requirements Guides (SRGs) using the Security Content Automation Protocol (SCAP). It covers automated scanning with OpenSCAP (`oscap`), Evaluate-STIG, and DISA SCAP Compliance Checker (SCC), checklist triage in STIG Viewer (CKL/CKLB), automated remediation via Ansible Lockdown and PowerShell DSC, and formal deviation/waiver packaging across RHEL 8/9, Ubuntu 22.04/24.04, Windows Server 2022, Kubernetes, PostgreSQL, NGINX, and Cisco IOS-XE.

## When to Use

- Running baseline or continuous-monitoring SCAP/STIG assessments on Linux, Windows, database, web server, container, or network assets.
- Parsing XCCDF results, CKL (XML), or CKLB (JSON) checklists to triage CAT I/II/III findings and build POA&M remediation queues.
- Automating STIG hardening with Ansible Lockdown, DoD STIG Ansible roles, or PowerShell Desired State Configuration (DSC).
- Drafting formal STIG deviation, severity-override, or waiver justification packages with compensating controls and residual risk analysis for an Authorizing Official (AO) or ISSM.

## When Not to Use

- Performing general vulnerability scanning for unpatched CVEs without STIG/SRG configuration compliance scope (use a vulnerability management workflow).
- Designing initial network topologies or routing protocols from scratch (use enterprise network architecture skills before applying IOS-XE STIG hardening).
- Writing custom NIST RMF System Security Plans (SSPs) or full ATO packages outside of STIG/SRG technical evidence and POA&M inputs.

## Operating Rules

1. **Read-Only Discovery First**: Always execute a read-only SCAP/STIG assessment and export a baseline report (ARF/XCCDF XML and CKL/CKLB) before modifying any system configuration.
2. **Backup, Snapshot, and Rollback Plan**: Never apply automated STIG remediation (Ansible Lockdown, `oscap --remediate`, PowerShell DSC, or IOS-XE config changes) to production without a verified VM snapshot/backup, an approved maintenance window, and a tested rollback procedure (e.g., `configure replace` or `archive` rollback on IOS-XE, GPO backup on Windows, LVM/ZFS snapshot on Linux).
3. **Lockout Prevention**: Before enforcing SSH, PAM/faillock, SELinux, fapolicyd, Windows GPO, or Cisco AAA/VTY controls, verify out-of-band console access (iLO/iDRAC/serial console) and keep an active privileged session open until post-change authentication is verified.
4. **No Silent Suppression of CAT I Findings**: Never mark a CAT I finding `NotAFinding` or `Not_Applicable` without technical evidence. Any unmitigated CAT I finding is an ATO blocker and requires a formal AO-approved deviation/waiver and POA&M entry.
5. **Redact Sensitive Data**: Strip credentials, private keys, hostnames, and production IP addresses from shared checklists, waiver narratives, and reports. Use RFC 5737 documentation prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in examples.
6. **State Platform and STIG Version Assumptions**: Explicitly record the OS/software version, STIG Version and Release (e.g., RHEL 9 STIG V2R2), and SCAP benchmark version in every assessment and remediation artifact.

## Core Concepts

### DISA STIG vs. SRG

- **SRG (Security Requirements Guide)**: Technology-class baseline requirements (e.g., Web Server SRG, Database SRG, Container Platform SRG) used when no product-specific STIG exists or as the parent standard for STIGs.
- **STIG (Security Technical Implementation Guide)**: Product-specific implementation rules derived from SRGs (e.g., RHEL 9 STIG, Windows Server 2022 STIG, Cisco IOS-XE Router NDM STIG).

### Severity Taxonomy (CAT I / CAT II / CAT III)

| Category | Severity | Impact | Operational / RMF Consequence |
| :--- | :--- | :--- | :--- |
| **CAT I** | High | Direct loss of confidentiality, integrity, or availability; remote/local root compromise. | Typically an immediate ATO blocker; remediate within 15-30 days or obtain AO waiver with compensating controls. |
| **CAT II** | Medium | Potential to lead to loss of C/I/A; weakens defense-in-depth or auditability. | Track in POA&M; standard remediation window 30-90 days per organizational policy. |
| **CAT III** | Low | Degrades security posture or administrative hygiene; low direct exploitability. | Track in POA&M; remediate within 90-180 days or document risk acceptance. |

### SCAP Architecture & Standards

SCAP (NIST SP 800-126) bundles machine-readable specifications into a **Source DataStream (SDS)** XML file:
- **XCCDF**: Extensible Configuration Checklist Description Format — defines profiles, rules, severities, and test results.
- **OVAL**: Open Vulnerability and Assessment Language — defines low-level system checks (files, registry keys, sysctls, packages).
- **CPE**: Common Platform Enumeration — identifies target OS/application applicability.
- **CCE / CVE / CVSS**: Standardized configuration identifiers, vulnerability IDs, and scoring.

### Scanning & Checklist Tooling

- **OpenSCAP (`oscap`)**: Primary Linux SCAP 1.2/1.3 scanner using `scap-security-guide` (SSG) DataStreams on RHEL 8/9 and Ubuntu 22.04/24.04.
- **DISA SCC (SCAP Compliance Checker)**: Cross-platform DISA-maintained scanner (Windows, Linux, macOS) producing XCCDF, OVAL, and CKL outputs.
- **Evaluate-STIG**: PowerShell-based automated STIG assessment framework for Windows Server, SQL Server, IIS, and network/application checks that extend beyond OVAL.
- **STIG Viewer (v2 `.ckl` XML / v3 `.cklb` JSON)**: Authoritative checklist format for combining automated SCAP results with manual review findings (`Open`, `NotAFinding`, `Not_Applicable`, `Not_Reviewed`).

### Automated Remediation & Deviation Packages

- **Ansible Lockdown / DoD STIG Ansible Roles**: Idempotent, tag-driven playbooks for RHEL 8/9, Ubuntu 22.04/24.04, PostgreSQL, and NGINX. Always control disruptive rules via `vars` overrides (e.g., disabling automated reboot or preserving management SSH users).
- **PowerShell DSC (PowerShellSTIG / `PowerSTIG`)**: Declarative Windows Server 2022 STIG enforcement with organizational settings XML for site-specific values (banners, audit sizes, NTP/DNS servers).
- **Deviation / Waiver Packages**: Formal risk documentation when a STIG rule cannot be met due to mission or vendor constraints. Must include: Rule/Vuln ID, CAT severity, technical justification, compensating controls, residual risk assessment, and POA&M milestone dates. See [references/deviation-waiver-guide.md](references/deviation-waiver-guide.md).

## Workflows

### 1. Read-Only SCAP / STIG Baseline Assessment

1. Confirm target OS/application version and download the matching DISA STIG/SCAP benchmark (or verify `scap-security-guide` package version on Linux).
2. Run a read-only scan (`oscap`, SCC, or Evaluate-STIG) and save machine-readable results (XCCDF XML / ARF / CKL / CKLB) plus an HTML report.
3. Never run `--remediate` during initial discovery.
4. Inspect `error` or `notchecked` rules to verify the scanner had sufficient privileges (root/Administrator) and matching CPE applicability.

### 2. Checklist Triage & Manual Review (CKL / CKLB)

1. Import SCAP XCCDF results into STIG Viewer (v3 `.cklb` preferred; v2 `.ckl` for legacy eMASS workflows).
2. Filter all `Not_Reviewed` items — SCAP automates roughly 50-75% of OS STIG checks and a smaller fraction of application/network checks.
3. Perform manual verification (command output, config inspection, policy review) and record concise, timestamped evidence in `Finding Details`.
4. Run `scripts/stig_analyzer.py` on the exported CKL/CKLB/XCCDF file to compute CAT I/II/III counts, compliance score, and a prioritized remediation queue.

### 3. Automated Remediation (Ansible Lockdown & PowerShell DSC)

1. Review every CAT I and high-impact CAT II task in the role/module before execution; identify rules that affect authentication, crypto (FIPS), firewall, or service availability.
2. Create an environment-specific variable/exception file (e.g., `group_vars/stig_overrides.yml` or PowerSTIG `OrgSettings.xml`).
3. Take a pre-change snapshot/backup and run in check/dry-run mode first (`ansible-playbook --check --diff` or `Test-DscConfiguration -Detailed`).
4. Apply remediation in a staging environment first, validate application health, then schedule the production maintenance window.
5. Re-run the read-only SCAP/STIG scan to confirm finding closure and capture post-remediation evidence.

### 4. Formal Deviation / Waiver & POA&M Packaging

1. For any `Open` finding that breaks mission functionality or is unsupported by vendor architecture, verify whether a **Not Applicable** condition legitimately applies before requesting a waiver.
2. Document the exact operational impact, compensating controls (e.g., network segmentation, WAF, SIEM alerting, hardware MFA), and residual risk level.
3. Create a POA&M entry with a target completion date or annual review cadence and submit to the ISSM/AO for signature.

## Configuration Examples

### RHEL 8 / RHEL 9 — Read-Only OpenSCAP Assessment

```bash
# Install OpenSCAP and SCAP Security Guide (RHEL 8/9)
sudo dnf install -y openscap-scanner scap-security-guide

# List available STIG profiles in the DataStream (RHEL 9 example)
oscap info /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml

# Run read-only DISA STIG scan and export XCCDF results + HTML report
sudo oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_stig \
  --results /var/tmp/rhel9-stig-results.xml \
  --results-arf /var/tmp/rhel9-stig-arf.xml \
  --report /var/tmp/rhel9-stig-report.html \
  /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml
```

### Ubuntu 22.04 / 24.04 — Read-Only OpenSCAP Assessment

```bash
# Install OpenSCAP on Ubuntu 22.04/24.04
sudo apt-get update && sudo apt-get install -y libopenscap8 ssg-base ssg-debderived

# Run read-only STIG profile against Ubuntu 22.04 DataStream
# (For Ubuntu 24.04, use the Canonical USG/DISA STIG DataStream when installed)
sudo oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_stig \
  --results /var/tmp/ubuntu2204-stig-results.xml \
  --report /var/tmp/ubuntu2204-stig-report.html \
  /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml
```

### Linux Automated Remediation — Ansible Lockdown Playbook

```yaml
# playbook-rhel9-stig.yml
- name: Apply RHEL 9 DISA STIG baseline with controlled overrides
  hosts: rhel9_staging
  become: true
  vars:
    rhel9stig_cat1_patch: true
    rhel9stig_cat2_patch: true
    rhel9stig_cat3_patch: false          # Phase in CAT III after validation
    rhel9stig_system_is_container: false
    rhel9stig_skip_reboot: true          # Control reboots via maintenance window
    rhel9stig_ssh_allow_groups: "wheel ops-admins"
  roles:
    - role: ansible-lockdown.rhel9_stig
```

```bash
# Dry-run first with diff output before applying changes
ansible-playbook -i inventory.ini playbook-rhel9-stig.yml --check --diff --tags "CAT1,CAT2"
```

### Windows Server 2022 — Evaluate-STIG & PowerSTIG (PowerShell DSC)

```powershell
# 1. Read-only assessment using Evaluate-STIG (run from elevated PowerShell)
.\Evaluate-STIG.ps1 -ScanType Classified -Output CKLB -OutputPath C:\STIG-Reports\WS2022

# 2. Declarative remediation using PowerSTIG DSC configuration
Configuration WS2022_STIG_Baseline {
    Import-DscResource -ModuleName PowerSTIG

    Node localhost {
        WindowsServer BaseLine {
            OsVersion   = '2022'
            OsRole      = 'MS'
            StigVersion = '1.7'
            OrgSettings = 'C:\STIG-Config\WS2022-OrgSettings.xml'
            SkipRule    = @('V-254239')  # Documented in AO waiver package
        }
    }
}

# Compile MOF and test compliance before applying
WS2022_STIG_Baseline -OutputPath C:\STIG-Config\MOF
Test-DscConfiguration -Path C:\STIG-Config\MOF -Detailed
# Apply only during approved maintenance window:
# Start-DscConfiguration -Path C:\STIG-Config\MOF -Wait -Verbose -Force
```

### Kubernetes — API Server & Pod Security STIG Controls

```yaml
# Excerpt for kube-apiserver static pod manifest (/etc/kubernetes/manifests/kube-apiserver.yaml)
# Aligns with Kubernetes STIG (anonymous-auth disabled, audit logging, strong TLS, admission control)
spec:
  containers:
    - name: kube-apiserver
      command:
        - kube-apiserver
        - --anonymous-auth=false
        - --authorization-mode=Node,RBAC
        - --enable-admission-plugins=NodeRestriction,PodSecurity
        - --tls-min-version=VersionTLS12
        - --tls-cipher-suites=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        - --audit-log-path=/var/log/kubernetes/audit/audit.log
        - --audit-log-maxage=30
        - --audit-log-maxbackup=10
        - --audit-log-maxsize=100
        - --profiling=false
```

### PostgreSQL — STIG Hardening (`postgresql.conf` & `pg_hba.conf`)

```ini
# postgresql.conf — PostgreSQL STIG / Database SRG core controls
ssl = on
ssl_min_protocol_version = 'TLSv1.2'
ssl_cert_file = '/etc/pki/tls/certs/postgres.crt'
ssl_key_file = '/etc/pki/tls/private/postgres.key'
ssl_ca_file = '/etc/pki/tls/certs/dod-root-ca.pem'
password_encryption = scram-sha-256
shared_preload_libraries = 'pgaudit'
pgaudit.log = 'ddl, role, read, write'
log_connections = on
log_disconnections = on
log_line_prefix = '%m [%p] %q%u@%d/%a %h '
```

```text
# pg_hba.conf — Enforce TLS and scram-sha-256 (no trust or md5)
hostssl all all 192.0.2.0/24 scram-sha-256
hostssl all all 198.51.100.0/24 cert clientcert=verify-full
```

### NGINX — Web Server SRG / STIG Hardening

```nginx
# /etc/nginx/conf.d/stig-hardening.conf
server_tokens off;

ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers on;
ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256';
ssl_session_tickets off;

# Security headers & connection limits
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "SAMEORIGIN" always;

client_body_timeout 10s;
client_header_timeout 10s;
keepalive_timeout 15s;
```

### Cisco IOS-XE — Network Device Management (NDM) STIG Hardening

```text
! Archive rollback config before applying STIG changes
archive
 path flash:stig-backup
 write-memory

! AAA, SSHv2-only, FIPS-aligned crypto, and syslog (RFC 5737 IPs)
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
aaa accounting exec default start-stop group tacacs+

ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 3
ip ssh server algorithm encryption aes256-ctr aes192-ctr aes128-ctr
ip ssh server algorithm mac hmac-sha2-512 hmac-sha2-256

no ip http server
no ip http secure-server
no service pad
service timestamps log datetime msec localtime show-timezone

logging buffered 65536 informational
logging host 192.0.2.10 transport tcp port 6514
ntp server 198.51.100.5 prefer

line vty 0 4
 transport input ssh
 exec-timeout 10 0
 access-class MGMT-SSH-IN in
```

## Verification & Troubleshooting

### Platform Verification Commands

- **RHEL 8/9 & Ubuntu**:
  - `fips-mode-setup --check` (RHEL) — healthy output: `FIPS mode is enabled.`
  - `getenforce` (RHEL) — healthy output: `Enforcing`
  - `sshd -T | grep -E 'permitrootlogin|ciphers|macs'` — verify root login disabled and approved ciphers active.
- **Windows Server 2022**:
  - `Get-DscConfigurationStatus` — healthy output: `Status : Success`
  - `auditpol /get /category:*` — verify required Success/Failure audit subcategories are enabled.
- **Kubernetes**:
  - `kubectl get --raw /healthz` and inspect `/etc/kubernetes/manifests/kube-apiserver.yaml` flags.
- **PostgreSQL**:
  - `psql -c "SHOW ssl; SHOW password_encryption; SHOW shared_preload_libraries;"` — verify `on`, `scram-sha-256`, and `pgaudit`.
- **NGINX**:
  - `nginx -t` — healthy output: `syntax is ok` and `test is successful`.
- **Cisco IOS-XE**:
  - `show ip ssh`, `show running-config | section line vty`, `show logging` — verify SSHv2, approved ciphers, and active syslog delivery.

### Troubleshooting Matrix

| Symptom | Likely Cause | Check | Fix |
| :--- | :--- | :--- | :--- |
| `oscap` reports `notapplicable` for all rules | Wrong DataStream for OS version or missing CPE match | `oscap info <ds.xml>` and `/etc/os-release` | Use the matching OS DataStream (e.g., `ssg-rhel9-ds.xml` on RHEL 9). |
| SSH lockout after Linux STIG remediation | `AllowGroups`/`AllowUsers` or `pam_faillock` misconfigured | Access via out-of-band console; inspect `/etc/ssh/sshd_config` and `/var/log/secure` | Add admin group to `AllowGroups`, run `faillock --user <user> --reset`, reload `sshd`. |
| Application fails after enabling FIPS mode | Legacy MD5/SHA-1/RC4 or non-FIPS TLS cipher in use | Check app logs and `update-crypto-policies --show` | Upgrade app TLS/crypto config; if vendor-blocked, document formal deviation package. |
| PowerSTIG `Start-DscConfiguration` fails | Missing `OrgSettings.xml` value or conflicting domain GPO | `Get-DscConfigurationStatus -All` and `gpresult /h report.html` | Populate required `OrgSettings.xml` entries and align GPO precedence. |
| Cisco IOS-XE VTY rejects SSH client | Client lacks `aes256-ctr` / `hmac-sha2-256` or ACL mismatch | `show ip ssh` and `show access-lists MGMT-SSH-IN` | Update SSH client algorithms or permit management subnet in `MGMT-SSH-IN`. |

## Common Pitfalls

- **Running `oscap --remediate` blindly in production**: Auto-remediation scripts can enforce FIPS, disable services, or lock out accounts without considering application dependencies. Always use version-controlled Ansible/DSC playbooks with explicit overrides.
- **Confusing `Not_Reviewed` with `NotAFinding`**: Leaving manual STIG checks as `Not_Reviewed` causes assessors to treat them as `Open` findings during an audit.
- **Ignoring STIG release drift**: DISA updates STIGs quarterly. Applying an outdated checklist or SCAP DataStream creates false positives and missed new CAT I rules.
- **Weak deviation justifications**: Writing "breaks application" without technical root cause, compensating controls, and residual risk analysis will be rejected by the ISSM/AO.

## Output Format

When delivering a STIG/SCAP assessment or remediation package, provide:
1. **Scope & Baseline Summary**: Target platforms, OS/app versions, STIG/SRG version and release, and scanner versions.
2. **Compliance Metrics Table**: CAT I / II / III counts broken down by `Open`, `NotAFinding`, `Not_Applicable`, and `Not_Reviewed`, plus overall compliance percentage and ATO readiness status.
3. **Prioritized Remediation Plan**: Ordered by CAT I first, then CAT II, then CAT III, grouped by automation method (Ansible/DSC/manual).
4. **Configuration & Playbook Changes**: Exact diff/config snippets with pre-checks, verification commands, and rollback steps.
5. **Deviation & POA&M Package**: Formal justification entries for any findings that cannot be remediated immediately.

## Helper Scripts

`scripts/stig_analyzer.py` is a Python 3.9+ standard-library tool that parses STIG Viewer `.ckl` (XML), STIG Viewer 3 `.cklb` (JSON), SCAP XCCDF results (`.xml`), or generic JSON findings, computes CAT I/II/III status metrics, flags ATO blockers, and outputs a prioritized remediation and POA&M summary in Markdown or JSON.

```bash
# Run built-in multi-platform demo (offline)
python3 scripts/stig_analyzer.py --demo

# Analyze a STIG Viewer CKL/CKLB or SCAP XCCDF results file and write Markdown report
python3 scripts/stig_analyzer.py --input rhel9-checklist.cklb --format markdown --output stig-summary.md

# Export machine-readable JSON metrics for CI/CD or eMASS POA&M pipelines
python3 scripts/stig_analyzer.py --input rhel9-stig-results.xml --format json
```

## References

- DISA Cyber Exchange — STIGs and SRGs Library (`https://public.cyber.mil/stigs/`)
- NIST SP 800-126 Rev. 3 — *The Technical Specification for the Security Content Automation Protocol (SCAP)*
- NIST SP 800-53 Rev. 5 — *Security and Privacy Controls for Information Systems and Organizations*
- OpenSCAP User Manual & ComplianceAsCode (`scap-security-guide`)
- [Platform STIG & Remediation Matrix](references/platform-stig-matrix.md)
- [STIG Deviation, Waiver & POA&M Guide](references/deviation-waiver-guide.md)
