---
name: netdevops-automation-testing
description: "Design, automate, and test multi-vendor network changes using Ansible, Python (Netmiko, Scrapli, NAPALM, Nornir), pyATS/Genie, ANTA, Batfish, and Containerlab in CI/CD pipelines. Use when building network playbooks, Python automation scripts, offline config verification, digital-twin labs, compliance checks, or gated network deployment pipelines."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/netdevops-automation-testing
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, netdevops, ansible, nornir, napalm, pyats, anta, batfish, containerlab, ci-cd]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# NetDevOps Automation & Testing

This skill provides production workflows, configuration patterns, and validation gates for automating multi-vendor enterprise and hybrid networks. It covers declarative Ansible resource modules, concurrent Python tooling (Netmiko, Scrapli, NAPALM, Nornir), operational state testing (pyATS/Genie, ANTA), offline formal verification (Batfish), containerized digital-twin labs (Containerlab), and gated CI/CD deployment pipelines. Every workflow prioritizes read-only discovery, idempotent configuration, pre/post state verification, and automated rollback safety.

## When to Use

- Building or refactoring Ansible network playbooks (`cisco.ios`, `arista.eos`, `junipernetworks.junos`, `cisco.nxos`) using `network_cli`, `netconf`, or `httpapi` connections.
- Writing concurrent Python network automation with Nornir, NAPALM (`get_*`, `load_replace_candidate`, `compare_config`), Scrapli, or Netmiko.
- Implementing automated pre/post operational state validation with pyATS/Genie (`learn`/`diff`) or Arista ANTA test catalogs.
- Validating routing, ACLs, BGP session compatibility, and reachability offline with Batfish (including differential snapshots in CI).
- Standing up containerized multi-vendor topologies in Containerlab (Arista cEOS, Nokia SR Linux, FRR) to test changes before production.
- Designing a gated NetDevOps CI/CD pipeline (`lint -> render -> batfish -> lab -> deploy` with manual approval) or running offline config compliance checks.

## When Not to Use

- Designing underlay/overlay routing architectures (BGP/OSPF/IS-IS/EVPN-VXLAN policy design) — use the dedicated routing or data-center fabric skill first, then bring the target design here to automate and test it.
- Authoring firewall security policy semantics or cloud VPC/Transit Gateway architecture from scratch — use the enterprise firewall or hybrid cloud networking skill, then use this skill for automated policy testing (Batfish `testFilters`) and CI/CD delivery.
- Performing one-off manual console recovery or physical hardware/optics troubleshooting where no management plane is reachable.

## Operating Rules

1. **Read-only discovery first**: Gather running state (`state: gathered`, NAPALM getters, `pyats learn`, or `anta nrfu`) before proposing or applying any mutating task.
2. **Never push directly to production**: Every production change requires (a) offline lint/compliance + Batfish verification, (b) a live dry-run diff (`--check --diff` or NAPALM `dry_run=True`), (c) pre-change state capture, (d) an explicit rollback plan, and (e) an approved maintenance window.
3. **Prefer atomic, timed-rollback primitives**:
   - **Juniper Junos**: `commit confirmed <minutes>` (via NETCONF `junos_config` `confirm: 5` or NAPALM `revert_in`).
   - **Cisco IOS-XE**: `configure replace flash:<backup> force` or `configure terminal revert timer <minutes>` (requires `archive` configured on the device).
   - **Cisco NX-OS**: `checkpoint <name>` followed by `rollback running-config checkpoint <name>`.
   - **Arista EOS**: `configure session <name>` with `commit timer <hh:mm:ss>` or `abort` (eAPI/NAPALM uses sessions natively).
4. **Redact secrets everywhere**: Never hardcode passwords, SNMP communities, BGP MD5 keys, API tokens, or private keys in playbooks, inventories, testbeds, or Git. Reference environment variables (`%ENV{...}`, `lookup('env', ...)`) or Ansible Vault / external secrets managers.
5. **State platform, OS, and collection versions explicitly**: Resource module schemas, Genie parsers, ANTA test names, and Containerlab image tags vary across versions. Declare target OS versions and collection versions in every deliverable.

## Core Concepts

### 1. Ansible Network Automation

Ansible connects to network devices via three primary `ansible.netcommon` connection plugins:
- **`network_cli`**: Persistent SSH CLI session; broadest platform support (IOS-XE, NX-OS, EOS, Junos fallback).
- **`netconf`**: NETCONF over SSH (TCP/830); native candidate datastore, XML diffs, and `commit confirmed` (primary for Junos; supported on IOS-XE with `netconf-yang` and IOS-XR).
- **`httpapi`**: HTTPS REST/JSON-RPC (Arista eAPI, Cisco NX-API); avoids CLI screen-scraping and runs significantly faster than SSH PTY.

| Platform | Preferred Connection | Collection & `ansible_network_os` | Native Rollback Primitive |
| --- | --- | --- | --- |
| **Cisco IOS-XE** | `network_cli` (or `netconf`) | `cisco.ios.ios` | `configure replace` / `configure terminal revert timer` |
| **Cisco NX-OS** | `network_cli` or `httpapi` | `cisco.nxos.nxos` | `checkpoint` / `rollback running-config checkpoint` |
| **Cisco IOS-XR** | `netconf` (or `network_cli`) | `cisco.iosxr.iosxr` | `commit confirmed <seconds>` / `rollback configuration` |
| **Arista EOS** | `httpapi` (eAPI HTTPS) | `arista.eos.eos` | `configure session` + `commit timer` / `abort` |
| **Juniper Junos** | `netconf` | `junipernetworks.junos.junos` | `commit confirmed <minutes>` / `rollback <n>` |

Modern vendor collections (`cisco.ios`, `arista.eos`, `junipernetworks.junos`, `cisco.nxos`) provide **resource modules** supporting seven states: `merged`, `replaced`, `overridden`, `deleted`, `gathered`, `rendered`, and `parsed`. Prefer resource modules over raw `*_config` modules for deterministic idempotency and structured diffs. See [references/ansible-and-python-patterns.md](references/ansible-and-python-patterns.md).

### 2. Python NetDevOps Stack

| Library | Transport | Concurrency | Structured Parsing | Atomic Diff / Rollback |
| --- | --- | --- | --- | --- |
| **Netmiko** | SSH (Paramiko) | Sync (pair with Nornir/threads) | TextFSM, Genie, TTP | No (CLI send/expect) |
| **Scrapli** | OpenSSH / ssh2 / AsyncSSH / NETCONF | Sync & Async (`AsyncScrapli`) | TextFSM, Genie, TTP | Via `scrapli_cfg` / NETCONF |
| **NAPALM** | Vendor API / SSH / NETCONF | Sync (pair with Nornir) | Normalized `get_*` dicts | `compare_config()`, `commit_config()`, `rollback()` |
| **Nornir** | Delegates to plugins | `ThreadedRunner` (configurable workers) | Via plugin tasks | Via `nornir-napalm` / `nornir-scrapli` |

- **Netmiko**: Multi-vendor SSH CLI automation with broad platform coverage (`cisco_ios`, `cisco_nxos`, `arista_eos`, `juniper_junos`, `linux`) and TextFSM/Genie structured parsing (`use_textfsm=True`).
- **Scrapli**: High-performance sync/async SSH and NETCONF (`scrapli_netconf`) client with strict prompt/timeout handling and OpenSSH/asyncssh transport support.
- **NAPALM**: Vendor-agnostic read getters (`get_facts`, `get_bgp_neighbors`, `get_interfaces_ip`, `get_lldp_neighbors`) plus transactional config workflows (`load_replace_candidate`, `load_merge_candidate`, `compare_config`, `commit_config`, `rollback`).
- **Nornir**: Pure-Python inventory and concurrency framework (`ThreadedRunner`) that dispatches Netmiko, Scrapli, NAPALM, or Jinja2 tasks across filtered host subsets (`F(role="leaf")`).

### 3. Operational State Validation (pyATS/Genie & ANTA)

- **pyATS / Genie**: Captures normalized operational models across Cisco, Arista, and Juniper (`pyats learn bgp ospf interface routing`) and computes semantic before/after diffs (`pyats diff pre post --exclude ...`) to catch unintended route loss or neighbor flaps.
- **ANTA (Arista Network Test Automation)**: Async eAPI-based test runner for Arista EOS driven by declarative YAML catalogs (`anta.tests.system`, `anta.tests.interfaces`, `anta.tests.routing.bgp`, `anta.tests.configuration`).

### 4. Batfish Offline Verification

Batfish parses static multi-vendor configuration snapshots into a control-plane and data-plane model without live devices. In CI, `pybatfish` + `pytest` verifies:
- Parse health and reference integrity (`fileParseStatus`, `undefinedReferences`).
- BGP session compatibility (`bgpSessionCompatibility`) and simulated session establishment (`bgpSessionStatus`).
- ACL/firewall policy behavior (`testFilters`, `searchFilters`).
- Symbolic reachability (`reachability`) and change-impact regressions (`differentialReachability` against a `reference_snapshot`).

### 5. Containerlab Digital-Twin Labs

Containerlab deploys multi-vendor virtual topologies from a single `.clab.yml` file using Docker containers (`ceos` for Arista cEOS, `nokia_srlinux` for Nokia SR Linux, `linux` running `quay.io/frrouting/frr` for FRR, plus `vrnetlab` VM wrappers when IOS-XE/Junos VMs are required). It manages container networking, point-to-point veth links, management addressing, and startup-config mounts. See [references/validation-batfish-containerlab.md](references/validation-batfish-containerlab.md).

### 6. Gated NetDevOps CI/CD Pipeline

Every network change flows through six ordered stages:
`1. lint` (`yamllint`, `ansible-lint`, `ruff`, secret scan) -> `2. render & compliance` (Jinja2/Ansible `rendered` + `config_compliance.py`) -> `3. batfish` (offline routing/ACL/differential pytest) -> `4. lab` (Containerlab deploy + ANTA/pyATS tests + teardown) -> `5. dry-run & approval` (`--check --diff` against production + human approval gate) -> `6. deploy & post-check` (rollback-protected apply + automated state verification). See [references/ci-pipeline-and-compliance.md](references/ci-pipeline-and-compliance.md).

## Workflows

### Workflow 1: Safe Ansible Network Change

1. **Lint and syntax-check** the playbook and inventory:
   `yamllint examples/ansible_bgp_ospf.yml` and `ansible-playbook --syntax-check -i inventory.yml examples/ansible_bgp_ospf.yml`.
2. **Gather baseline state** (read-only) using resource modules with `state: gathered` or a backup play.
3. **Run check mode with diff**:
   `ansible-playbook -i inventory.yml examples/ansible_bgp_ospf.yml --check --diff`.
   Inspect every generated command; abort if unexpected `no` statements or `overridden` deletions appear.
4. **Apply in maintenance window** with rollback timers active (e.g., Junos `confirm: 5`, IOS-XE `archive` backup, EOS config session).
5. **Run post-change verification** (Workflow 3) and confirm pending commits (e.g., Junos `confirm_commit: true`).

### Workflow 2: Python Inventory Automation with Nornir + NAPALM

1. Define Nornir `config.yaml` (`ThreadedRunner`, `num_workers: 20`) and inventory files (`hosts.yaml`, `groups.yaml`, `defaults.yaml`) with credentials injected via environment variables.
2. Run a **read-only pre-check** using `napalm_get` (`facts`, `bgp_neighbors`, `interfaces_ip`) to confirm all target devices are healthy before mutation.
3. Render candidate configs from Jinja2 templates with `StrictUndefined` enabled so missing variables fail immediately.
4. Execute `napalm_configure(..., dry_run=True)` and inspect `result.diff` per host.
5. In the approved change window, commit with `dry_run=False` (using `replace=True` only when full-config ownership and device archive/rollback prerequisites are verified), then re-run getters and invoke `rollback()` on failure. See [examples/nornir_napalm_validate.py](examples/nornir_napalm_validate.py).

### Workflow 3: Pre/Post State Validation (pyATS/Genie & ANTA)

1. Before any change, capture operational state:
   - Multi-vendor (IOS-XE, NX-OS, EOS, Junos): `pyats learn bgp ospf interface routing --testbed-file testbed.yaml --output snapshots/pre`.
   - Arista EOS fleets: `anta nrfu -u "$EOS_USER" -p "$EOS_PASS" -i inventory.yml -c examples/anta_eos_catalog.yml json --output pre-anta.json`.
2. Apply the change.
3. Re-capture post-change state to `snapshots/post` (or `post-anta.json`).
4. Diff snapshots excluding volatile counters:
   `pyats diff snapshots/pre snapshots/post --output snapshots/diff --exclude ".*uptime.*" ".*in_pkts.*" ".*out_pkts.*" ".*last_change.*"`.
5. Investigate any unexpected removed prefix, down BGP neighbor, or failed ANTA test; roll back if outside approved change scope.

### Workflow 4: Batfish Offline Verification in CI

1. Start the Batfish service (`docker run -d --name batfish -p 9997:9997 -p 9996:9996 batfish/allinone`).
2. Assemble `snapshots/candidate/configs/` (rendered PR configs) and `snapshots/baseline/configs/` (current `main` branch configs).
3. Run `pytest -v examples/test_batfish_ci.py` to check `fileParseStatus`, `bgpSessionCompatibility`, `testFilters`, `reachability`, and `differentialReachability`.
4. Block PR merge on any incompatible BGP session, ACL policy violation, or unintended reachability regression.

### Workflow 5: Digital-Twin Lab Testing with Containerlab

1. Verify local container images (`ceos:4.32.0F`, `ghcr.io/nokia/srlinux:24.3.1`, `quay.io/frrouting/frr:10.0.1`) and place rendered startup configs under `configs/`.
2. Deploy topology: `sudo containerlab deploy -t examples/clab_evpn_lab.clab.yml`.
3. Inspect container management IPs: `sudo containerlab inspect -t examples/clab_evpn_lab.clab.yml`.
4. Run Ansible/Nornir playbooks and ANTA/pyATS validation suites against the lab management subnet (`192.0.2.0/24`).
5. Always tear down after tests (including CI `always` step): `sudo containerlab destroy -t examples/clab_evpn_lab.clab.yml --cleanup`.

### Workflow 6: End-to-End CI/CD Pipeline

1. **Pull Request opens**: CI runs `lint` -> `render & config_compliance.py` -> `batfish pytest` -> `containerlab deploy + anta/pyats + destroy`.
2. **PR review**: Network engineer reviews Git diff, compliance report, Batfish differential summary, and lab test output.
3. **Merge to `main`**: Pipeline runs production `--check --diff` and pauses at a protected environment approval gate.
4. **Maintenance window approval**: Approver releases the `deploy-prod` job, which captures pre-checks, applies changes with rollback timers, runs post-checks, and archives evidence artifacts.

## Configuration Examples

All examples use RFC 5737 documentation IPv4 prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and private ASNs (`65100–65200`). Full runnable files live under `examples/`.

### Device Prerequisites for Safe Automation & Rollback

#### Cisco IOS-XE (Archive + NETCONF/SSHv2 + SCP for NAPALM `configure replace`)

```ios
ip ssh version 2
ip scp server enable
no ip http server
!
archive
 path bootflash:archive/config-backup
 maximum 14
 write-memory
!
netconf-yang
```

#### Arista EOS (HTTPS eAPI for Ansible `httpapi`, NAPALM, and ANTA)

```eos
management api http-commands
   protocol https
   no protocol http
   no shutdown
!
router bgp 65101
   router-id 192.0.2.11
   neighbor 198.51.100.1 remote-as 65100
   neighbor 198.51.100.1 description EBGP-TO-CORE1
```

#### Cisco NX-OS (SSH + NX-API HTTPS + Checkpoint Rollback Prerequisite)

```nxos
feature nxapi
feature bgp
feature ospf
nxapi https port 443
no nxapi http
```

#### Cisco IOS-XR (NETCONF + Timed Commit Confirmed in Seconds)

```iosxr
ssh server v2
ssh server netconf vrf default
netconf-yang agent
 ssh
!
! Note: IOS-XR commit confirmed takes SECONDS (300 = 5 min), whereas Junos takes MINUTES.
! Example operational commit sequence:
!   commit confirmed 300
!   commit
```

#### Juniper Junos (NETCONF over SSH + Commit Confirmed in Minutes)

```junos
set system services ssh protocol-version v2
set system services netconf ssh
set system archival configuration transfer-on-commit
set routing-options autonomous-system 65200
set routing-options router-id 192.0.2.31
```

#### FRR (Containerlab `configs/wan-edge1/frr.conf`)

```frr
frr defaults traditional
hostname wan-edge1
!
interface eth1
 ip address 203.0.113.2/30
!
router bgp 65250
 bgp router-id 192.0.2.20
 neighbor 203.0.113.1 remote-as 65100
 !
 address-family ipv4 unicast
  network 192.0.2.20/32
 exit-address-family
```

### Python Read-Only Discovery & Nornir Inventory Snippets

#### Netmiko Structured Parsing (`use_textfsm=True`)

```python
import os
from netmiko import ConnectHandler

device = {
    "device_type": "cisco_ios",
    "host": "192.0.2.1",
    "username": os.environ["NETOPS_USER"],
    "password": os.environ["NETOPS_PASS"],
}
with ConnectHandler(**device) as conn:
    bgp_summary = conn.send_command("show ip bgp summary", use_textfsm=True)
    print(bgp_summary)
```

#### Scrapli Fast CLI + Genie Parsing

```python
import os
from scrapli.driver.core import EOSDriver

conn_params = {
    "host": "192.0.2.11",
    "auth_username": os.environ["NETOPS_USER"],
    "auth_password": os.environ["NETOPS_PASS"],
    "auth_strict_key": True,
}
with EOSDriver(**conn_params) as conn:
    resp = conn.send_command("show ip bgp summary")
    parsed = resp.genie_parse_output()
    print(parsed)
```

#### Nornir `config.yaml` and `hosts.yaml` (Bounded Concurrency)

```yaml
# config.yaml
inventory:
  plugin: SimpleInventory
  options:
    host_file: inventory/hosts.yaml
    group_file: inventory/groups.yaml
    defaults_file: inventory/defaults.yaml
runner:
  plugin: threaded
  options:
    num_workers: 20
```

```yaml
# inventory/hosts.yaml (passwords injected at runtime from env/Vault)
leaf1:
  hostname: 192.0.2.11
  platform: eos
  data:
    role: leaf
    site: dc1
    asn: 65101
core-rtr1:
  hostname: 192.0.2.1
  platform: ios
  data:
    role: core
    site: dc1
    asn: 65100
```

### Companion Example Files

- **Multi-vendor Ansible playbook** (`network_cli`, `httpapi`, `netconf`, resource modules, Junos `commit confirmed`): [examples/ansible_bgp_ospf.yml](examples/ansible_bgp_ospf.yml)
- **Nornir + NAPALM concurrent validator & dry-run diff script**: [examples/nornir_napalm_validate.py](examples/nornir_napalm_validate.py)
- **Containerlab topology** (Arista cEOS + Nokia SR Linux + FRR): [examples/clab_evpn_lab.clab.yml](examples/clab_evpn_lab.clab.yml)
- **Arista ANTA catalog** (system, config drift, interfaces, routing, BGP): [examples/anta_eos_catalog.yml](examples/anta_eos_catalog.yml)
- **Batfish CI pytest suite** (BGP compatibility, ACL `testFilters`, reachability, `differentialReachability`): [examples/test_batfish_ci.py](examples/test_batfish_ci.py)

## Verification & Troubleshooting

### Operational Verification Commands

| Platform / Tool | Exact Verification Command | Healthy Output Indicator |
| --- | --- | --- |
| **Cisco IOS-XE** | `show archive` / `show archive config differences` | Archive path active; zero unexpected lines in running vs startup diff |
| **Cisco NX-OS** | `show checkpoint summary` / `show bgp ipv4 unicast summary` | Pre-change checkpoint present; `State/PfxRcd` shows integer prefix counts |
| **Cisco IOS-XR** | `show configuration commit list` / `show bgp summary` | Confirmed commit ID present; no active trial rollback timer |
| **Arista EOS** | `show management api http-commands` / `show bgp summary` | `HTTPS server: running`, `HTTP server: shutdown`; peers `Estab` |
| **Juniper Junos** | `show system commit` / `show configuration \| compare rollback 1` | Confirmed commit logged (no pending auto-rollback); expected diff only |
| **Ansible** | `ansible-playbook -i inv.yml play.yml --check --diff` | `failed=0`, `unreachable=0`; second run shows `changed=0` (idempotent) |
| **pyATS/Genie** | `pyats diff snapshots/pre snapshots/post --exclude ".*uptime.*"` | Empty diff or only explicitly approved routing/interface changes |
| **ANTA** | `anta nrfu -u "$U" -p "$P" -i inv.yml -c catalog.yml table` | `0` failed, `0` error tests across all targeted EOS nodes |
| **Containerlab** | `sudo containerlab inspect -t clab_evpn_lab.clab.yml` | All nodes `running` with assigned IPv4 addresses on `clab-hybrid-mgmt` |

### Troubleshooting Decision Table

| Symptom | Likely Cause | Check | Fix |
| --- | --- | --- | --- |
| Ansible `network_cli` timeout or prompt mismatch | Custom banner, pagination not disabled, or wrong `ansible_network_os` | Re-run with `-vvv`; inspect `ansible_network_os` and `persistent_command_timeout` | Set exact FQCN (`cisco.ios.ios`), increase `ansible_command_timeout: 60`, verify user privilege level 15 |
| Ansible playbook reports `changed` on every run | Raw `*_config` line-order mismatch or implicit default syntax | Run with `--diff` twice in a row | Switch to vendor resource module (`state: merged`/`replaced`) or normalize config syntax to match device rendering |
| NAPALM `load_replace_candidate()` fails on IOS-XE | `archive` or `ip scp server enable` not configured on device | `show archive` and `show running-config \| include scp` | Enable `archive` path and `ip scp server enable` before using replace mode |
| Junos NETCONF connection refused | NETCONF over SSH disabled or `ncclient` missing on controller | `show configuration system services netconf` / `python -c "import ncclient"` | Configure `set system services netconf ssh` and install `ncclient` on Ansible/Python host |
| Batfish `bgpSessionCompatibility()` shows `UNKNOWN_REMOTE` | External eBGP peer config not included in snapshot | Inspect `bf.q.bgpSessionCompatibility().answer().frame()` | Add `batfish/bgp_external_announcements.json` or stub peer config to snapshot |
| Batfish `fileParseStatus()` shows `PARTIALLY_UNRECOGNIZED` | Unsupported vendor knob or non-standard config header | Inspect `bf.q.parseWarning().answer().frame()` | Verify supported syntax; add explicit Batfish layer1/runtime metadata if needed |
| Containerlab `deploy` fails on `ceos` | Local cEOS image not imported or wrong tag | `docker images \| grep ceos` | Run `docker import cEOS-lab-*.tar ceos:4.32.0F` and match `image:` in `.clab.yml` |
| `pyats diff` noisy with false positives | Dynamic uptime, packet counters, or timestamps included | Inspect diff output keys | Pass `--exclude ".*uptime.*" ".*in_pkts.*" ".*out_pkts.*" ".*last_change.*"` |

## Common Pitfalls

- **Using `state: overridden` in brownfield Ansible plays**: `overridden` deletes every existing instance of that resource not listed in `config` (e.g., wiping all other VLANs or interfaces). Default to `merged` or scoped `replaced`.
- **Trusting `--check` blindly on interdependent tasks**: On CLI-based modules, check mode cannot see objects that an earlier task in the same play would have created, causing false failures or partial diffs.
- **Skipping TLS verification in production `httpapi`/eAPI**: Setting `ansible_httpapi_validate_certs: false` disables certificate verification and exposes management credentials to MITM attacks.
- **Treating Batfish pass as a hardware guarantee**: Batfish validates control/data-plane logic from static configs; it cannot detect TCAM exhaustion, transceiver failures, or NOS software bugs. Pair it with Containerlab and staged rollouts.
- **Leaving orphaned Containerlab topologies on CI runners**: Failing to run `containerlab destroy --cleanup` in an `always` hook leaks Docker bridges and veth pairs, breaking subsequent pipeline runs.
- **Unbounded Nornir concurrency**: Setting `num_workers: 200` against devices behind a rate-limited TACACS+ server causes authentication storms and false task failures.

## Output Format

When delivering a NetDevOps automation or testing solution, return:
1. **Automation Design Summary**: Target platforms/OS versions, connection transports (`network_cli`/`netconf`/`httpapi`), concurrency limits, and CI gate sequence.
2. **Artifacts**: Syntactically valid playbook, Nornir/Python script, Containerlab topology, ANTA/pyATS test suite, or Batfish pytest module with secrets externalized.
3. **Pre-Check & Compliance Commands**: Exact read-only commands (`--check --diff`, `config_compliance.py`, `pyats learn`, `anta nrfu`, `pytest`).
4. **Post-Change Verification Criteria**: Specific pass/fail assertions (BGP peer count, zero diff regressions, zero failed ANTA tests).
5. **Rollback Block**: Exact per-vendor rollback procedure and timer settings (`commit confirmed`, `configure replace`, `checkpoint` rollback, or `configure session` abort).

## Helper Scripts

### `scripts/config_compliance.py`

A Python 3.9+ stdlib-only offline configuration compliance checker that evaluates JSON regex rule packs (`must_match`, `must_not_match`, and indented `block_start`/`block_exclude` scopes) against one or more device configs. Exits `0` on pass, `1` on compliance failure (`critical`/`high`/`medium`, or any failure with `--strict`), and `2` on usage/schema errors.

```bash
# Run built-in multi-vendor demo (IOS-XE, Arista EOS, Juniper Junos)
python scripts/config_compliance.py --demo

# Evaluate a custom JSON rule pack against a directory of rendered configs (JSON output for CI)
python scripts/config_compliance.py --rules rules/baseline.json --config rendered/ --format json --strict

# Filter rules to a specific vendor (rules with vendor="any" always execute)
python scripts/config_compliance.py --rules rules/baseline.json --config core-rtr1.cfg --vendor ios
```

## References

### Local Deep-Dive References & Examples
- [references/ansible-and-python-patterns.md](references/ansible-and-python-patterns.md) — Ansible connection plugins, resource module state matrix, idempotency, and Python (Netmiko/Scrapli/NAPALM/Nornir) patterns.
- [references/validation-batfish-containerlab.md](references/validation-batfish-containerlab.md) — pyATS/Genie `learn`/`diff`, ANTA catalogs, Batfish snapshot layout & CI questions, and Containerlab lifecycle.
- [references/ci-pipeline-and-compliance.md](references/ci-pipeline-and-compliance.md) — 6-stage CI/CD pipeline design, GitHub Actions skeleton, and JSON compliance rule pack schema.
- [examples/ansible_bgp_ospf.yml](examples/ansible_bgp_ospf.yml) — Multi-vendor Ansible resource module playbook.
- [examples/nornir_napalm_validate.py](examples/nornir_napalm_validate.py) — Nornir + NAPALM concurrent getter & dry-run diff script.
- [examples/clab_evpn_lab.clab.yml](examples/clab_evpn_lab.clab.yml) — Containerlab cEOS + SR Linux + FRR topology.
- [examples/anta_eos_catalog.yml](examples/anta_eos_catalog.yml) — Arista ANTA YAML test catalog.
- [examples/test_batfish_ci.py](examples/test_batfish_ci.py) — Batfish offline verification pytest suite.

### Standards & Official Documentation
- RFC 6241 — *Network Configuration Protocol (NETCONF)*
- RFC 5737 — *IPv4 Address Blocks Reserved for Documentation* & RFC 3849 — *IPv6 Address Prefix Reserved for Documentation*
- Ansible Network Collections Documentation (`ansible.netcommon`, `cisco.ios`, `cisco.nxos`, `arista.eos`, `junipernetworks.junos`)
- Nornir, NAPALM, Netmiko, and Scrapli Official Documentation
- Cisco pyATS & Genie Documentation (`pyats learn` / `pyats diff`)
- Arista ANTA (Arista Network Test Automation) Documentation
- Batfish & Pybatfish Documentation (`bgpSessionCompatibility`, `testFilters`, `reachability`, `differentialReachability`)
- Containerlab Documentation (`ceos`, `nokia_srlinux`, Linux/FRR kinds)
