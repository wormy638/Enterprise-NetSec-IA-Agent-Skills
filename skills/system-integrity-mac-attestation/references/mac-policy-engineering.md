# MAC Policy Engineering & File Integrity Monitoring Deep Dive

## 1. SELinux Architecture & Policy Authoring

### Security Context Anatomy
Every subject (process) and object (file, socket, port, IPC) has a four-field label:

```text
user:role:type:level
system_u:system_r:httpd_t:s0
system_u:object_r:httpd_sys_content_t:s0:c102,c514
```

- **Type Enforcement (TE)**: Primary confinement mechanism. Rules have the form `allow <source_type> <target_type>:<class> { <permissions> };`.
- **Multi-Category Security (MCS)**: Uses sensitivity `s0` with category pairs (`c0`–`c1023`). Container runtimes (Podman/CRI-O/Docker) and libvirt (`sVirt`) assign unique category pairs (e.g., `s0:c123,c456`) so two processes running in the same `container_t` or `svirt_t` type cannot read each other's files.
- **Multi-Level Security (MLS)**: Enforces Bell-LaPadula ("no read up, no write down") across sensitivities `s0`–`s15` and categories. Requires the `selinux-policy-mls` package and careful labeling of multi-level daemons.

### Safe AVC Triage Hierarchy
When `ausearch -m avc,user_avc -ts recent` reports a denial, resolve it in this order:

1. **File/Directory Relabeling**:
   - Indicator: `tcontext` is `default_t`, `user_home_t`, `tmp_t`, `var_t`, `unlabeled_t`, or `admin_home_t`.
   - Fix:
     ```bash
     semanage fcontext -a -t <expected_type> '/opt/myapp/data(/.*)?'
     restorecon -Rv /opt/myapp/data
     ```
2. **Network Port Labeling**:
   - Indicator: `tclass=tcp_socket` or `udp_socket`, permission `name_bind` or `name_connect`, `tcontext=unreserved_port_t` or `reserved_port_t`.
   - Fix:
     ```bash
     semanage port -a -t http_port_t -p tcp 8443
     ```
3. **Policy Booleans**:
   - Indicator: Well-known optional daemon behavior (e.g., web server making outbound HTTP calls, reading home directories, or connecting to a database).
   - Fix:
     ```bash
     semanage boolean -l | grep httpd
     setsebool -P httpd_can_network_connect on
     ```
4. **Minimal Custom `.te` Module**:
   - Only when no standard label or boolean applies.
   - Avoid `audit2allow -a -M fix` without inspecting the generated `.te` file. Always strip unrelated AVCs and avoid granting access to broad types like `default_t` or `var_lib_t` when a dedicated custom type is safer.
   - Build & load:
     ```bash
     checkmodule -M -m -o myapp.mod myapp.te
     semodule_package -o myapp.pp -m myapp.mod
     semodule -i myapp.pp
     ```
   - Inspect or remove later:
     ```bash
     semodule -l | grep myapp
     semodule -r myapp
     ```

### Per-Domain Permissive Mode
To troubleshoot a single confined daemon without weakening the rest of the host:
```bash
semanage permissive -a httpd_t
# ... collect AVCs, apply fixes ...
semanage permissive -d httpd_t
```

## 2. AppArmor Profile Authoring

### Profile Modes & Core Commands
- `aa-status`: Lists loaded profiles in `enforce` vs `complain` mode and unconfined processes with open network sockets.
- `aa-genprof <binary>`: Creates a baseline profile in complain mode and interactively builds rules from audit logs.
- `aa-logprof`: Iteratively updates existing profiles from `/var/log/audit/audit.log` or `/var/log/syslog`.
- `aa-complain <profile>` / `aa-enforce <profile>`: Toggles individual profile enforcement.
- `apparmor_parser -r <profile>`: Compiles and reloads a modified profile into the kernel.

### File Permission & Execution Modifiers
| Permission | Meaning |
|---|---|
| `r` / `w` / `a` | Read / Write / Append |
| `m` | Memory-map executable (`PROT_EXEC`) |
| `k` / `l` | File locking / Hard link creation |
| `ix` | Inherit current profile on `execve` |
| `Px` | Transition to a discrete profile for the child binary (scrubs environment) |
| `Ux` | Execute unconfined (avoid for untrusted or network-facing helpers) |

### Complain-to-Enforce Checklist
1. Start in `flags=(complain)` on staging.
2. Exercise all daemon lifecycles: startup, SIGHUP/reload, error handling, log rotation, and shutdown.
3. Run `aa-logprof` and prefer `#include <abstractions/base>`, `#include <abstractions/nameservice>`, and `#include <abstractions/ssl_certs>` over hand-enumerating `/lib/**`.
4. Add explicit `deny` rules for sensitive paths (`/etc/shadow`, `/root/**`, `/proc/*/mem`).
5. Switch to `aa-enforce` and monitor `journalctl -k | grep 'apparmor="DENIED"'`.

## 3. File Integrity Monitoring (AIDE, Wazuh, IMA/EVM)

### AIDE Best Practices
- Use strong digests (`sha256` or `sha512`) and include `acl+selinux+xattrs` on SELinux hosts.
- Store the golden `aide.db.gz` off-host or sign it with a detached GPG signature verified before every `aide --check`.
- Integrate `aide --update` into your change-management/patching pipeline so planned package upgrades do not generate alert fatigue.

### Wazuh / OSSEC (`syscheck`)
- Use `realtime="yes"` (`inotify`) for immediate detection on `/etc`, `/usr/bin`, `/usr/sbin`.
- Use `whodata="yes"` (requires Linux `auditd`) to capture `audit.user`, `audit.process.name`, and `audit.effective_user` for every modification.
- Tune `<ignore>` rules for high-churn files (`/etc/mtab`, `/etc/adjtime`, package manager lock files).

### Linux IMA & EVM
- **IMA Measurement**: Kernel hashes files matching policy rules (e.g., `BPRM_CHECK`, `MODULE_CHECK`, `FIRMWARE_CHECK`), appends to `/sys/kernel/security/ima/ascii_runtime_measurements`, and extends TPM PCR 10.
- **IMA Appraisal**: Verifies `security.ima` xattr before allowing execution/read.
  - Rollout order: `ima_appraise=log` -> sign binaries (`evmctl ima_sign`) -> verify zero appraisal failures -> `ima_appraise=enforce`.
- **EVM**: Protects `security.ima`, `security.selinux`, `security.SMACK64`, and `security.capability` against offline tampering by computing an HMAC (keyed from a TPM-sealed trusted key) or digital signature stored in `security.evm`.
