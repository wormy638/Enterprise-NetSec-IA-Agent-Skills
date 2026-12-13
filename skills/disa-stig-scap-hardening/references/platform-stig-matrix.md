# Platform STIG & Remediation Matrix

This reference maps the seven core platforms covered by `disa-stig-scap-hardening` to their applicable DISA STIG/SRG benchmarks, primary automated scanners, remediation frameworks, high-impact controls, and operational gotchas.

## 1. Summary Matrix

| Platform | DISA Benchmark | Primary Automated Scanner(s) | Primary Remediation Tooling | High-Risk Operational Gotchas |
| :--- | :--- | :--- | :--- | :--- |
| **RHEL 8 / 9** | RHEL 8 STIG / RHEL 9 STIG | OpenSCAP (`oscap`), DISA SCC | Ansible Lockdown (`rhel8_stig`, `rhel9_stig`), DoD STIG Ansible | FIPS mode, `fapolicyd` blocking unsigned binaries, `pam_faillock` lockouts, SELinux enforcing. |
| **Ubuntu 22.04 / 24.04** | Ubuntu 22.04 LTS STIG / Ubuntu 24.04 LTS STIG | OpenSCAP (`oscap`), Canonical USG, DISA SCC | Canonical USG (`usg fix`), Ansible Lockdown (`ubuntu2204_stig`) | AppArmor profile denials, FIPS kernel requirement (Ubuntu Pro), `aide` initialization time. |
| **Windows Server 2022** | Windows Server 2022 STIG | Evaluate-STIG, DISA SCC | PowerShell DSC (`PowerSTIG`), Active Directory GPO | WinRM/Kerberos auth breaks if NTLM/LDAP signing enforced prematurely; SMBv1/TLS 1.0 legacy apps. |
| **Kubernetes** | Kubernetes STIG (and Container Platform SRG) | Manual + kube-bench / custom scripts / SCC | IaC (Ansible, kubeadm config, Helm/OPA Gatekeeper, Kyverno) | Disabling `--anonymous-auth` breaks unauthenticated health probes; `PodSecurity` restricted profile breaks privileged pods. |
| **PostgreSQL** | PostgreSQL STIG / Database SRG | Manual + SQL audit scripts / Evaluate-STIG | Ansible, `postgresql.conf` / `pg_hba.conf` templates | `scram-sha-256` breaks legacy MD5 clients; `pgaudit` verbose logging can fill disk if unrotated. |
| **NGINX** | Web Server SRG / NGINX STIG (when applicable) | Manual + config linters / SCC | Ansible, NGINX config management | Disabling TLS 1.0/1.1 and weak ciphers breaks legacy clients; strict CSP/HSTS headers can break inline scripts. |
| **Cisco IOS-XE** | Cisco IOS-XE Router/Switch NDM, L2S, RTR STIGs | DISA SCC (offline config), Nipper, manual CLI | Ansible (`cisco.ios`), Nornir, golden config templates | AAA misconfiguration locks out VTY/console; removing `ip http server` disables WebUI/RESTCONF if not scoped. |

## 2. Platform-Specific Hardening Notes

### RHEL 8 / RHEL 9
- **FIPS 140-2/140-3**: Enable with `fips-mode-setup --enable` and reboot. Verify with `fips-mode-setup --check` and `update-crypto-policies --show` (should return `FIPS`).
- **Auditd**: STIG requires immutable rules (`-e 2`), disk-full action (`halt` or `single` unless waived to `syslog`/`rotate` for high-availability systems), and remote log forwarding via `rsyslog` over TLS.
- **File Integrity & Application Allowlisting**: `aide` and `fapolicyd` are frequent CAT II findings. Always run `fapolicyd` in permissive mode first to build trust rules for custom application binaries.

### Ubuntu 22.04 / 24.04 LTS
- **Ubuntu Security Guide (USG)**: On Ubuntu Pro systems, `usg audit disa_stig` and `usg generate-fix disa_stig` provide Canonical-supported SCAP/STIG alignment.
- **PAM & SSH**: Verify `/etc/ssh/sshd_config.d/` drop-in files; cloud-init images often include `50-cloud-init.conf` which can override `PasswordAuthentication` or `PermitRootLogin`.

### Windows Server 2022
- **PowerSTIG**: Use `OrgSettings.xml` to supply environment-specific values (DoD consent banner, WSUS/NTP servers, event log sizes) rather than editing module internals.
- **GPO Precedence**: Local DSC settings will be overwritten by Domain GPOs on the next `gpupdate`. Align Domain GPO baselines with PowerSTIG or manage domain-joined servers primarily via GPO + Evaluate-STIG verification.
- **Credential Guard & HVCI**: CAT II controls that require UEFI Secure Boot and virtualization-based security (VBS); verify hypervisor compatibility before enabling on VMs.

### Kubernetes
- **Control Plane**: Enforce `--anonymous-auth=false`, `--authorization-mode=Node,RBAC`, `--profiling=false`, and encryption at rest (`--encryption-provider-config`) on `kube-apiserver`.
- **etcd**: Require mutual TLS (`--client-cert-auth=true`, `--peer-client-cert-auth=true`) and restrict `/var/lib/etcd` permissions to `0700`.
- **Workload Isolation**: Apply Kubernetes `PodSecurity` admission (`restricted` or `baseline` with documented exceptions) and default-deny `NetworkPolicy` per namespace.

### PostgreSQL
- **Authentication**: Replace all `trust` and `md5` entries in `pg_hba.conf` with `scram-sha-256` or `cert` (`clientcert=verify-full`) over `hostssl`.
- **Auditing**: Load `pgaudit` in `shared_preload_libraries` and configure `pgaudit.log` to capture DDL, role changes, and sensitive object access. Forward logs to a centralized SIEM.

### NGINX
- **TLS & FIPS**: Restrict `ssl_protocols` to `TLSv1.2 TLSv1.3` and use FIPS-approved ECDHE AES-GCM cipher suites. Disable `ssl_session_tickets`.
- **Information Disclosure**: Set `server_tokens off;`, disable unused HTTP methods (`TRACE`, `TRACK`), and ensure error pages do not expose backend versions or stack traces.

### Cisco IOS-XE
- **Management Plane (NDM STIG)**: Enforce `aaa new-model` with TACACS+/RADIUS and local fallback, `ip ssh version 2`, `transport input ssh` on all VTY lines, and an inbound `access-class` ACL restricting SSH to management jump hosts.
- **Rollback Safety**: Always configure `archive` with `path flash:stig-backup` and use `configure terminal revert timer 10` during remote hardening so accidental lockouts auto-revert.
