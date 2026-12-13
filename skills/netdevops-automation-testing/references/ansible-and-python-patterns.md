# Ansible & Python NetDevOps Patterns

Deep-dive reference for production Ansible network automation and Python tooling (Netmiko, Scrapli, NAPALM, Nornir).

## 1. Ansible Network Connection Plugins

| Connection Plugin | Transport / API | Best Fit Platforms | Key Strengths & Caveats |
| --- | --- | --- | --- |
| `ansible.netcommon.network_cli` | Persistent SSH PTY | Cisco IOS/IOS-XE, NX-OS, Arista EOS, Juniper Junos (fallback) | Universal; requires `ansible_network_os` (e.g., `cisco.ios.ios`). Sensitive to custom banners/prompts and slow on large config pushes. |
| `ansible.netcommon.netconf` | NETCONF over SSH (port 830) | Juniper Junos, Cisco IOS-XE (`netconf-yang`), IOS-XR | Native transactional candidate datastore, `commit confirmed`, structured XML diffs. Requires `ncclient` on controller. |
| `ansible.netcommon.httpapi` | HTTPS JSON-RPC / REST | Arista EOS (eAPI), Cisco NX-OS (NX-API), FortiOS, PAN-OS | Fast structured JSON responses; avoids CLI screen-scraping. Must validate TLS certs in production (`ansible_httpapi_validate_certs: true`). |

### Resource Module `state` Matrix

Modern Ansible network collections (`cisco.ios`, `arista.eos`, `junipernetworks.junos`, `cisco.nxos`) implement uniform resource modules (`*_l3_interfaces`, `*_bgp_global`, `*_bgp_address_family`, `*_vlans`, `*_ospfv2`, `*_acls`) with seven standard states:

- `merged` (default): Adds or updates only the specified attributes; leaves unspecified config untouched. Safest for brownfield networks.
- `replaced`: Replaces all attributes of the targeted resource instance (e.g., one interface or one VLAN) while leaving other instances alone.
- `overridden`: Replaces **every** instance of that resource on the device with what is in `config`. High blast radius; always run `--check --diff` first.
- `deleted`: Removes the specified resource attributes (or all instances if `config` is omitted).
- `gathered`: Read-only; collects current device state into structured Ansible facts (`gathered` key).
- `rendered`: Offline; renders structured YAML into vendor CLI commands without contacting a device (ideal for CI rendering stages).
- `parsed`: Offline; parses a raw config text file into structured YAML (ideal for brownfield onboarding and compliance testing).

### Idempotency & Check/Diff Behavior

- Always prefer resource modules over raw `*_config` (`ios_config`, `eos_config`, `nxos_config`) when a resource module exists. Raw `*_config` uses line/parent matching (`match: line|strict|exact|none`) which can report false `changed` on reordered ACLs or implicit defaults.
- `ansible-playbook ... --check --diff` simulates changes against live state. Note:
  - `junipernetworks.junos` over NETCONF produces accurate candidate-vs-running diffs.
  - `cisco.ios` and `cisco.nxos` resource modules compute commands offline against gathered state in check mode; if a task depends on a resource created by an earlier task in the same play, check mode may fail or show incomplete diffs.
- Never put `save_when: always` on every `ios_config` task; it writes NVRAM repeatedly and slows plays. Save once at the end of a verified change via a handler or final `save_when: modified` task.

## 2. Python NetDevOps Stack Selection

| Library | Primary Role | Strengths | Limitations |
| --- | --- | --- | --- |
| **Netmiko** | Multi-vendor SSH CLI automation | Broadest vendor/device-type coverage (`cisco_ios`, `cisco_nxos`, `arista_eos`, `juniper_junos`, etc.), TextFSM/Genie integration (`use_textfsm=True`), SCP file transfer. | Synchronous (Paramiko-based); slower at high concurrency without thread pools. |
| **Scrapli** | High-speed sync & async SSH/Telnet + NETCONF (`scrapli_netconf`) | Fast transport (`system` OpenSSH, `ssh2`, `paramiko`, `asyncssh`), deterministic prompt handling, clean `send_configs` & `send_interactive`. | Smaller built-in platform list than Netmiko (covers major enterprise NOSes well; community platforms via `scrapli-community`). |
| **NAPALM** | Vendor-agnostic getters + atomic config operations | Normalized getters (`get_facts`, `get_bgp_neighbors`, `get_interfaces_ip`, `get_lldp_neighbors`), `load_replace_candidate()`, `load_merge_candidate()`, `compare_config()`, `commit_config()`, `rollback()`. | Core drivers limited to `ios`, `iosxr`, `nxos`, `nxos_ssh`, `eos`, `junos`; getters expose lowest-common-denominator fields. |
| **Nornir** | Pure-Python automation framework & inventory engine | Fast `ThreadedRunner` concurrency, Python-native filtering (`F(role="leaf") & F(site="dc1")`), integrates with `nornir-netmiko`, `nornir-scrapli`, `nornir-napalm`, `nornir-jinja2`. | Requires Python engineering discipline (no built-in declarative DSL like Ansible). |

### NAPALM Atomic Config Lifecycle

```python
from napalm import get_network_driver

driver = get_network_driver("eos")  # or "ios", "nxos", "junos"
with driver(hostname="192.0.2.11", username="netops", password=secret) as dev:
    dev.load_replace_candidate(filename="rendered/leaf1.cfg")
    diff = dev.compare_config()
    if diff:
        print(diff)
        # Only commit after diff review / automated gate approval:
        dev.commit_config()
    else:
        dev.discard_config()
```

Platform prerequisites for `load_replace_candidate()` / `rollback()`:
- **Cisco IOS / IOS-XE**: Requires `archive` (`path flash:archive` or `bootflash:archive`) and `scp` enabled so NAPALM can execute `configure replace flash:... force`.
- **Arista EOS**: Uses `configure session` over eAPI (HTTPS); native atomic commit and rollback.
- **Cisco NX-OS**: Uses checkpoint/rollback (`checkpoint` / `rollback running-config checkpoint`).
- **Juniper Junos**: Uses NETCONF candidate datastore (`commit_config(revert_in=5)` supported via PyEZ/NAPALM `revert_in` parameter on Junos).

### Nornir Concurrency & Connection Hygiene

- Size `runner.options.num_workers` conservatively (20–50 for SSH/NETCONF; higher only if TACACS+/RADIUS and controller file descriptors allow it).
- Always close connections cleanly (`nr.close_connections()` or `with InitNornir(...) as nr:`).
- Separate read-only collection tasks from mutating tasks so pre-checks fail fast before any device receives configuration.
- Store credentials in environment variables or a secrets manager (Vault, AWS Secrets Manager, Azure Key Vault) and inject via `defaults.yaml` or a custom Nornir inventory transform function—never commit plaintext passwords in `hosts.yaml`.
