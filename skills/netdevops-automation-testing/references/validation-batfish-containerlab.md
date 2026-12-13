# State Validation, Batfish Offline Verification & Containerlab

Deep-dive reference for operational state testing (pyATS/Genie, ANTA), offline control/data-plane verification (Batfish), and containerized digital-twin labs (Containerlab).

## 1. pyATS & Genie (`learn` and `diff`)

Cisco pyATS/Genie parses CLI operational output across Cisco IOS/IOS-XE, NX-OS, IOS-XR, Arista EOS, and Juniper Junos into normalized Python models (`Ops` objects) and JSON snapshots.

### Standard Pre/Post Snapshot Workflow

```bash
# 1. Capture pre-change operational state for selected features
pyats learn bgp ospf interface routing platform \
  --testbed-file testbed.yaml \
  --output snapshots/pre

# 2. Execute change (Ansible / Nornir)

# 3. Capture post-change operational state
pyats learn bgp ospf interface routing platform \
  --testbed-file testbed.yaml \
  --output snapshots/post

# 4. Compute semantic diff (ignoring dynamic counters/uptime via --exclude)
pyats diff snapshots/pre snapshots/post \
  --output snapshots/diff \
  --exclude ".*uptime.*" ".*in_pkts.*" ".*out_pkts.*" ".*last_change.*"
```

### Minimal `testbed.yaml` Pattern (Credentials via Env Vars)

```yaml
testbed:
  name: enterprise-prod-readonly
  credentials:
    default:
      username: "%ENV{NETOPS_USER}"
      password: "%ENV{NETOPS_PASS}"

devices:
  core-rtr1:
    os: iosxe
    type: router
    connections:
      cli:
        protocol: ssh
        ip: 192.0.2.1
```

Key tips:
- Use `genie.utils.dq.Dq` in Python pyATS AEtest scripts to assert nested keys cleanly without brittle dictionary indexing.
- Pin `pyats` and `genie` versions in `requirements.txt` because parser schemas occasionally evolve across major releases.

## 2. ANTA (Arista Network Test Automation)

ANTA is an async Python framework purpose-built for Arista EOS (over eAPI) that replaces ad-hoc `show` checks with declarative YAML test catalogs.

### ANTA Inventory (`inventory.yml`)

```yaml
anta_inventory:
  hosts:
    - host: 192.0.2.10
      name: spine1
      tags: ["spine", "dc1"]
    - host: 192.0.2.11
      name: leaf1
      tags: ["leaf", "dc1"]
```

### Running ANTA in CI / Change Windows

```bash
# Run full catalog and output rich table
anta nrfu -u "$EOS_USER" -p "$EOS_PASS" -i inventory.yml -c examples/anta_eos_catalog.yml table

# Filter by device tag and export JSON for CI artifact archiving
anta nrfu -u "$EOS_USER" -p "$EOS_PASS" -i inventory.yml -c examples/anta_eos_catalog.yml \
  --tags leaf json --output artifacts/anta-leaf-report.json
```

Notes:
- ANTA requires eAPI (`management api http-commands` with `protocol https` and `no shutdown`) on EOS devices.
- Treat `VerifyRunningConfigDiffs` as a drift detector (fails if `running-config` differs from `startup-config`).

## 3. Batfish Offline Verification

Batfish builds a vendor-independent control-plane and data-plane model directly from static device configuration files—no live hardware or virtual routers required.

### Snapshot Directory Layout

```text
snapshots/candidate/
├── configs/
│   ├── core-rtr1.cfg
│   ├── edge1.cfg
│   └── leaf1.cfg
└── batfish/                      # optional metadata
    ├── layer1_topology.json      # explicit L1 links if L3 subnet inference is insufficient
    ├── runtime_data.json         # interface up/down overrides
    └── bgp_external_announcements.json  # simulated ISP/cloud BGP routes
```

### High-Value Batfish Questions for CI

| Question | Purpose | Typical Assertion |
| --- | --- | --- |
| `bf.q.fileParseStatus()` | Verify Batfish parsed every config cleanly | No `FAILED` status; review `PARTIALLY_UNRECOGNIZED` |
| `bf.q.undefinedReferences()` | Detect ACLs, route-maps, or prefix-lists referenced but not defined | DataFrame is empty |
| `bf.q.unusedStructures()` | Detect stale/orphaned ACLs or route-maps | Warn or fail on newly introduced unused structures |
| `bf.q.bgpSessionCompatibility()` | Validate BGP local/remote IP, ASN, and update-source compatibility | All sessions `UNIQUE_MATCH` |
| `bf.q.bgpSessionStatus()` | Validate simulated BGP sessions reach `ESTABLISHED` | All expected peers `ESTABLISHED` |
| `bf.q.testFilters()` / `bf.q.searchFilters()` | Prove ACL/firewall permits required flows and blocks prohibited flows | `Action == "PERMIT"` or `"DENY"` as specified |
| `bf.q.reachability()` | Symbolic reachability across all packet headers (not just one ping) | `actions="FAILURE"` returns empty DataFrame |
| `bf.q.differentialReachability()` | Compare `candidate` vs `reference_snapshot` for any flow whose disposition changed | Zero unintended regressions (`ACCEPTED -> DROPPED/NO_ROUTE`) |

Caveats:
- Batfish models control plane and forwarding logic, not ASIC TCAM exhaustion, hardware bugs, or optical transceivers. Always pair Batfish with lab or staged post-change validation.
- External eBGP peers not present in `configs/` must be modeled via `batfish/bgp_external_announcements.json` or stub peer configs; otherwise Batfish reports `UNKNOWN_REMOTE`.

## 4. Containerlab Digital-Twin Topologies

Containerlab orchestrates containerized network operating systems (Arista cEOS, Nokia SR Linux, FRR, SONiC, and VM-wrapped images via `vrnetlab` for Cisco/Juniper) using a single YAML topology file.

### Core Lifecycle Commands

```bash
# Deploy topology (creates Docker network, veth pairs, mounts startup configs)
sudo containerlab deploy -t examples/clab_evpn_lab.clab.yml

# Inspect running nodes, management IPs, and container states
sudo containerlab inspect -t examples/clab_evpn_lab.clab.yml

# Save running configs from lab nodes back to startup-config files
sudo containerlab save -t examples/clab_evpn_lab.clab.yml

# Tear down lab and remove generated artifacts/configs
sudo containerlab destroy -t examples/clab_evpn_lab.clab.yml --cleanup
```

### Platform Notes for Containerlab

- **Arista cEOS (`kind: ceos`)**: Download `cEOS-lab-*.tar.xz` from Arista (requires portal account) and `docker import` it locally. Containerlab automatically sets `CEOS=1`, `EOS_PLATFORM=ceoslab`, and maps `eth1..N` to `Ethernet1..N`.
- **Nokia SR Linux (`kind: nokia_srlinux`)**: Publicly pullable from `ghcr.io/nokia/srlinux`; supports `e1-1`, `e1-2` interface naming and gNMI/JSON-RPC out of the box.
- **FRR (`kind: linux`)**: Use `quay.io/frrouting/frr:<tag>` and bind-mount `/etc/frr/daemons` (enabling `bgpd=yes`, `ospfd=yes`, etc.) and `/etc/frr/frr.conf`.
- **CI Ephemeral Runners**: Run Containerlab on a dedicated self-hosted Linux runner with Docker and nested virtualization (if using `vrnetlab` VM nodes); always run `destroy --cleanup` in a `finally` / `always` step to prevent leaked veth interfaces and bridge subnets.
