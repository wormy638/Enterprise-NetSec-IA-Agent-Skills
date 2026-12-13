---
name: multivendor-nos-operations
description: "Operate, translate, and safely change multi-vendor network operating systems (Cisco IOS-XE, NX-OS, IOS-XR, Juniper Junos, Arista EOS, plus Nokia SR OS and FRR) using native commit/rollback idioms, show-output interpretation, and structured MOPs. Use when translating CLI across NOS platforms, building change MOPs with pre/post checks and atomic rollback plans, interpreting multi-vendor show outputs, or diffing pre/post operational state during maintenance windows."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/multivendor-nos-operations
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, multivendor, ios-xe, nx-os, ios-xr, junos, arista-eos, nokia-sros, frr, mop, rollback]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# Multi-Vendor NOS Operations

Production enterprise and service-provider networks rarely run a single Network Operating System (NOS). This skill provides accurate, side-by-side operational procedures, configuration commit/rollback idioms, show-output interpretation, and Method of Procedure (MOP) templates across Cisco IOS-XE, Cisco NX-OS, Cisco IOS-XR, Juniper Junos, and Arista EOS, with brief operational notes for Nokia SR OS (MD-CLI) and FRRouting (FRR). It focuses on change safety, atomic rollback mechanics, and deterministic pre/post state verification during maintenance windows.

## When to Use

- Translating operational (`show`) or configuration tasks between Cisco IOS-XE, NX-OS, IOS-XR, Juniper Junos, Arista EOS, Nokia SR OS, or FRR.
- Authoring a change MOP with platform-appropriate pre-checks, atomic commit/rollback controls (`commit confirmed`, `configure session`, `configure replace`, `checkpoint`/`rollback`), post-checks, and abort criteria.
- Interpreting multi-vendor `show` output to establish baseline health or diagnose state regressions after a maintenance change.
- Diffing pre-change and post-change operational snapshots (interface states, BGP peer counts/prefixes, route table counts) using `scripts/nos_snapshot_diff.py`.
- Auditing whether a proposed change sequence safely handles reachability loss and configuration persistence on a specific NOS.

## When Not to Use

- Designing routing protocol architectures from scratch (e.g., BGP route-reflector topology, OSPF area hierarchy, EVPN/VXLAN fabric overlays) — use a dedicated routing or fabric design skill, then return here for NOS-specific change execution and MOP packaging.
- Authoring next-generation firewall security policies, NAT rules, or VPN tunnels (PAN-OS, FortiOS, ASA/FTD) — use a dedicated firewall or security-policy skill.
- Writing large-scale Ansible, Nornir, Terraform, or gNMI automation pipelines — use a network automation/IaC skill (though the commit primitives and verification commands here remain applicable).
- Performing packet-capture forensics or deep L4–L7 application troubleshooting.

## Operating Rules

1. **Read-only discovery first.** Never generate or apply configuration changes before identifying the exact NOS family, software train/release, hardware platform, HA/redundancy topology (vPC, MLAG, StackWise, dual-RP/RE), and out-of-band (OOB) management access path.
2. **No production push without pre-checks, rollback, and a window.** Every production change requires: (a) captured pre-change baseline outputs, (b) a verified rollback plan tested against the NOS's actual rollback primitive, (c) explicit abort criteria, and (d) an approved maintenance window.
3. **Prefer atomic, timed rollback primitives.** Use `commit confirmed` (Junos, IOS-XR, SR OS), `configure session` with `commit timer` (Arista EOS), or `configure terminal revert timer` / `configure replace` (IOS-XE) whenever modifying reachability-sensitive config (routing, interfaces, ACLs, management, VRF). On platforms without a native CLI auto-revert timer (NX-OS, FRR), create a named `checkpoint` (NX-OS) or versioned backup (FRR) and verify OOB console access before touching management or transit paths.
4. **Never conflate commit units or persistence semantics.** Junos `commit confirmed 5` is **5 minutes**; IOS-XR `commit confirmed 300` is **300 seconds**; EOS `commit timer 00:05:00` is **HH:MM:SS**. IOS-XR and Junos persist on `commit`; IOS-XE, NX-OS, EOS, and FRR require `write memory` / `copy running-config startup-config`; Nokia SR OS requires `admin save` after `commit` (unless auto-save is configured).
5. **Redact all secrets.** Never include real passwords, TACACS/RADIUS shared secrets, SNMP community strings, BGP MD5 keys, or private IP/ASN details from live environments. Use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), and RFC 5398/6996 documentation/private ASNs (`64496–64511`, `64512–65534`) in examples.
6. **State platform and version assumptions explicitly.** Command syntax varies by hardware and train (e.g., `bootflash:` vs `flash:` on IOS-XE; classic CLI vs MD-CLI on Nokia SR OS; `show ip bgp summary` vs `show bgp ipv4 unicast summary`). Flag any platform-dependent behavior rather than guessing.

## Core Concepts

### Configuration Commit & Datastore Models

NOS platforms fall into two operational paradigms: **two-stage candidate commit** (edits occur in a candidate datastore and activate atomically on `commit`) and **immediate-apply running config** (each CLI line takes effect immediately unless wrapped in a session or replacement workflow).

| Platform | Datastore Model | Lock / Isolation | Timed Auto-Rollback | Manual Rollback Primitive | Persist to Startup |
|---|---|---|---|---|---|
| **Cisco IOS-XE** | Immediate apply | None (CLI); NETCONF lock | `configure terminal revert timer <min>` (requires `archive`) | `configure replace <url> force` | `write memory` |
| **Cisco NX-OS** | Immediate apply (or `configure session` where supported) | Session lock (`configure session`) | None native in CLI (use OOB or `scheduler`/EEM) | `rollback running-config checkpoint <name> atomic` | `copy running-config startup-config` |
| **Cisco IOS-XR** | Two-stage candidate | `configure exclusive` | `commit confirmed <sec>` (or `minutes <min>`) | `rollback configuration last <N>` / `to <id>` | Automatic on `commit` |
| **Juniper Junos** | Two-stage candidate | `configure exclusive` / `configure private` | `commit confirmed <min>` (default 10 min) | `rollback <N>` + `commit` | Automatic on `commit` |
| **Arista EOS** | Immediate apply OR `configure session` | Session-scoped candidate | `commit timer HH:MM:SS` (inside session) | `configure replace <url>` or `rollback` (EOS 4.24+ config sessions) | `write memory` |
| **Nokia SR OS (MD-CLI)** | Two-stage candidate | `edit-config exclusive` / `private` | `commit confirmed timeout <sec>` | `rollback <id>` (requires rollback config) | `admin save` |
| **FRR (`vtysh`)** | Immediate apply | None native | None native (external `frr-reload.py` + timer) | Restore `/etc/frr/frr.conf` + `frr-reload.py` | `write memory` |

For detailed mechanics, edge cases, and failure behaviors of each commit model, see [references/commit-rollback-idioms.md](references/commit-rollback-idioms.md).

### Operational State Equivalence

When validating changes across heterogeneous devices, normalize verification around five invariants rather than vendor-specific syntax:

1. **System & HA health:** Uptime, control-plane CPU/memory, active/standby RP/RE sync, vPC/MLAG peer-link and keepalive state.
2. **Interface & L1/L2 state:** Admin/protocol status (`up/up`), error counters (CRC, input errors, drops), optic DOM levels where applicable.
3. **Control-plane adjacencies:** BGP neighbor state (`Established`) and `PfxRcd` counts per AFI/SAFI; IGP (OSPF/IS-IS) neighbor state (`Full`/`Up`).
4. **RIB/FIB scale:** Total and per-protocol route counts (`show ip route summary` / `show route summary`), verifying no unexpected prefix drop or route leak.
5. **Recent logs & alarms:** Critical/error syslog entries or chassis alarms generated during the change window.

For full side-by-side command translations and output field mappings, see [references/cli-translation-matrix.md](references/cli-translation-matrix.md) and [references/show-output-parsing-guide.md](references/show-output-parsing-guide.md).

### Maintenance-Window Discipline

Reliable multi-vendor operations depend as much on execution discipline as on CLI syntax:

- **Canary-first sequencing:** On redundant pairs (vPC, MLAG, HSRP/VRRP, dual-homed PE/CE), always drain or shift traffic off Node A first, execute and verify on Node A, restore traffic, wait for soak verification (typically 5–15 minutes), and only then touch Node B.
- **50% timebox rule:** Never start a new disruptive step once 50% of the approved maintenance window has elapsed. Reserve the final 30–50% of the window for verification, soak testing, and full rollback + re-verification if needed.
- **Explicit Go/No-Go gates:** Before touching production, confirm: (1) OOB console login tested, (2) zero active critical alarms or unexpected link flaps, (3) backups/checkpoints saved off-box and on-box, (4) monitoring/NOC notified of window start.
- **Pre-defined abort triggers:** Decide quantitatively before the window what forces an immediate rollback (e.g., any unplanned interface `down/down`, any established BGP peer dropping to `Idle`/`Active`, >5% prefix loss, packet loss on canary probes, or inability to diagnose an anomaly within 10 minutes).
- **Single source of truth for captures:** Run identical `show` commands before and after the change (same VRF, same AFI/SAFI, same terminal length `0`) so automated diffing is noise-free.

## Workflows

### Workflow 1: Translating a Change Across Multi-Vendor NOS Platforms

1. **Identify source and target platforms** including OS version and CLI mode (e.g., IOS-XE 17.9 on Catalyst 9500 -> Junos 23.4R2 on MX204; SR OS MD-CLI vs classic).
2. **Decompose the intent** into atomic building blocks: interface/L3 addressing, routing policy/prefix-list, neighbor/protocol stanza, and operational verification.
3. **Map platform semantic differences**, not just syntax:
   - Default BGP policy: IOS-XR and Junos have different default eBGP import/export behaviors (IOS-XR requires explicit RPL `route-policy` on eBGP peers; Junos exports active BGP routes to eBGP by default unless policy restricts it; EOS/IOS-XE/NX-OS permit by default unless `ebgp-requires-policy` is enforced — note FRR defaults to `bgp ebgp-requires-policy` since FRR 7.4+).
   - Interface naming and encapsulation: `GigabitEthernet0/0/1`, `Ethernet1/1`, `GigabitEthernet0/0/0/1`, `xe-0/0/1`, `Ethernet1`, `1/1/c1/1`, `eth1`.
   - Subinterface tagging: `encapsulation dot1Q <vlan>` (IOS-XE/NX-OS/EOS) vs `encapsulation dot1q <vlan>` (IOS-XR) vs `vlan-tagging` + `unit <n> vlan-id <vlan>` (Junos).
4. **Select the native commit/rollback wrapper** for each target platform before emitting config blocks.
5. **Pair every translated config block with its matching verification and rollback commands.**

### Workflow 2: Authoring and Executing a Maintenance-Window MOP

1. **Scope & Pre-Window Readiness (T-24h to T-1h):**
   - Confirm change ticket, maintenance window start/end, escalation contacts, and OOB console/terminal-server reachability for every in-scope device.
   - Verify free flash/storage space for backups and checkpoints (`dir`, `show system storage`).
   - Confirm `archive` is enabled on IOS-XE devices if using `configure terminal revert timer` or `configure replace`.
   - Define quantitative **Go/No-Go** and **Abort/Rollback** triggers (e.g., >5% drop in BGP `PfxRcd`, any unintended interface down, loss of management reachability, or >50% of window elapsed without convergence).
2. **Pre-Change Baseline Capture (T+0m):**
   - Capture read-only baseline outputs into `pre_<device>.txt` (interfaces, BGP summary, route summary, HA/vPC/MLAG, logs).
   - Take an explicit pre-change config snapshot/checkpoint (`copy running-config bootflash:pre-chg.cfg`, `checkpoint pre-chg`, or note current commit ID).
3. **Staged Implementation with Timed Rollback:**
   - Apply configuration using the platform's atomic/timed commit mechanism (5–10 minute confirmation timer for reachability-sensitive changes).
   - Inspect diffs before committing (`show | compare`, `show configuration`, `show session-config diffs`).
4. **Post-Change Verification & Snapshot Diff:**
   - Capture `post_<device>.txt` using the exact same commands as the pre-check.
   - Run `scripts/nos_snapshot_diff.py --vendor <vendor> --pre pre_<device>.txt --post post_<device>.txt` to flag interface regressions, BGP session drops, prefix-count deltas, and route-table deltas.
   - Verify data-plane forwarding (ping/traceroute with source/VRF) and application/monitoring health.
5. **Confirm, Persist, and Close:**
   - Confirm the timed commit (`commit`, `configure confirm`, or session `commit`) **only after** post-checks pass.
   - Persist running config to startup where required (`write memory`, `copy running-config startup-config`, `admin save`).
   - Archive pre/post outputs and diff report to the change ticket.
6. **Abort / Rollback Path (if any abort trigger fires):**
   - Execute the platform's atomic rollback immediately (or allow the timed rollback to expire if management access is lost).
   - Re-capture post-rollback state and verify return to pre-change baseline before closing or escalating.

### Workflow 3: Post-Change Regression Triage

1. Run `nos_snapshot_diff.py` on pre/post captures to isolate **what changed** (interface state, BGP peer state, received prefix delta, route count delta).
2. Classify the regression:
   - **Link/L2 regression:** Interface moved `up/up` -> `down/down` or `err-disabled`. Check transceivers, speed/duplex, LACP/vPC/MLAG consistency, and MTU.
   - **Control-plane regression:** BGP peer moved `Established` -> `Active`/`Idle`/`Connect` or `PfxRcd` dropped sharply. Check TCP 179 reachability, ASN/MD5 mismatch, route-policy/prefix-list/route-map typos, or max-prefix thresholds.
   - **RIB/FIB regression:** Adjacencies are up but route count dropped. Check import/export policy, VRF route-targets, next-hop reachability, or administrative distance.
3. Decide within the MOP timebox: **fix forward** (only if root cause is trivial, isolated, and verifiable within remaining window) vs **roll back** (default when root cause is unclear or blast radius is expanding).

## Configuration Examples

All examples configure a point-to-point transit link (`198.51.100.0/30`, local `.1`, peer `.2`) and an eBGP peering from local ASN `64500` to peer ASN `64501`, wrapped in each platform's safe commit/rollback idiom.

### Cisco IOS-XE (Archive + Timed Revert + Configure Replace)

```cisco
! 1. Verify/enable archive once (use flash: on Catalyst 9000, bootflash: on ISR/ASR/C8000V)
configure terminal
archive
 path bootflash:archive-config
 maximum 14
 write-memory
end
copy running-config bootflash:pre-chg-20261212.cfg

! 2. Enter config mode with a 10-minute automatic revert timer
configure terminal revert timer 10
interface GigabitEthernet0/0/1
 description TRANSIT-PEER-64501
 ip address 198.51.100.1 255.255.255.252
 no shutdown
!
router bgp 64500
 bgp log-neighbor-changes
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 description PEER-64501
 !
 address-family ipv4 unicast
  neighbor 198.51.100.2 activate
  neighbor 198.51.100.2 maximum-prefix 5000 80
 exit-address-family
end

! 3. Inspect diff, verify, then confirm and save
show archive config differences bootflash:pre-chg-20261212.cfg system:running-config
configure confirm
write memory

! Rollback (if timer not yet expired): configure revert now
! Rollback (after confirm): configure replace bootflash:pre-chg-20261212.cfg force
```

### Cisco NX-OS (Checkpoint + Atomic Rollback)

```cisco
! 1. Create named checkpoint before changes
checkpoint pre-chg-20261212 description "Pre transit peer 64501"
show checkpoint summary

! 2. Apply configuration (ensure 'feature bgp' is enabled first)
configure terminal
interface Ethernet1/1
 description TRANSIT-PEER-64501
 no switchport
 ip address 198.51.100.1/30
 no shutdown
!
router bgp 64500
 log-neighbor-changes
 neighbor 198.51.100.2
  remote-as 64501
  description PEER-64501
  address-family ipv4 unicast
   maximum-prefix 5000 80
end

! 3. Review diff against checkpoint, verify, then save
show diff rollback-patch checkpoint pre-chg-20261212 running-config
copy running-config startup-config

! Rollback (atomic): rollback running-config checkpoint pre-chg-20261212 atomic
```

### Cisco IOS-XR (Two-Stage Commit Confirmed in Seconds)

```cisco
! 1. Enter exclusive config mode
configure exclusive
interface GigabitEthernet0/0/0/1
 description TRANSIT-PEER-64501
 ipv4 address 198.51.100.1 255.255.255.252
 no shutdown
!
route-policy PASS-ALL
 pass
end-policy
!
router bgp 64500
 address-family ipv4 unicast
 !
 neighbor 198.51.100.2
  remote-as 64501
  description PEER-64501
  address-family ipv4 unicast
   route-policy PASS-ALL in
   route-policy PASS-ALL out
   maximum-prefix 5000 80
  !
 !
!

! 2. Inspect staged changes, then commit with 300-second (5-minute) auto-rollback
show configuration
commit confirmed 300 label pre-chg-64501 comment "Add transit peer 64501"

! 3. Verify operational state, then confirm (persists automatically)
commit
end

! Rollback (after confirm): rollback configuration last 1
```

*Note: IOS-XR requires an explicit `route-policy` on eBGP neighbors; replace `PASS-ALL` with production prefix/AS-path filters before deployment.*

### Juniper Junos (Two-Stage Commit Confirmed in Minutes)

```junos
# 1. Enter exclusive config mode
configure exclusive
set interfaces xe-0/0/1 description "TRANSIT-PEER-64501"
set interfaces xe-0/0/1 unit 0 family inet address 198.51.100.1/30
set routing-options autonomous-system 64500
set protocols bgp group EBGP-TRANSIT type external
set protocols bgp group EBGP-TRANSIT peer-as 64501
set protocols bgp group EBGP-TRANSIT neighbor 198.51.100.2 description "PEER-64501"
set protocols bgp group EBGP-TRANSIT neighbor 198.51.100.2 family inet unicast prefix-limit maximum 5000
set protocols bgp group EBGP-TRANSIT neighbor 198.51.100.2 family inet unicast prefix-limit teardown 80

# 2. Diff, validate, and commit with 5-minute auto-rollback
show | compare
commit check
commit confirmed 5 comment "Add transit peer 64501"

# 3. Verify operational state, then confirm (persists automatically)
commit
exit

# Rollback (after confirm): configure exclusive -> rollback 1 -> show | compare -> commit
```

### Arista EOS (Configure Session + Commit Timer)

```cisco
! 1. Backup running-config and open a named config session
copy running-config flash:pre-chg-20261212.cfg
configure session chg-64501
interface Ethernet1
 description TRANSIT-PEER-64501
 no switchport
 ip address 198.51.100.1/30
 no shutdown
!
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 description PEER-64501
 neighbor 198.51.100.2 maximum-routes 5000 warning-limit 80 percent
 !
 address-family ipv4
  neighbor 198.51.100.2 activate

! 2. Inspect session diff and commit with a 5-minute timer (HH:MM:SS)
show session-config diffs
commit timer 00:05:00

! 3. Verify operational state, confirm session, and save
configure session chg-64501 commit
write memory

! Rollback (before confirm): configure session chg-64501 abort (or let timer expire)
! Rollback (after confirm): configure replace flash:pre-chg-20261212.cfg
```

### Nokia SR OS (MD-CLI — Exclusive Candidate + Confirmed Timeout)

```text
# 1. Enter exclusive candidate mode and configure port, interface, and eBGP
edit-config exclusive
/configure port 1/1/c1/1 admin-state enable
/configure port 1/1/c1/1 ethernet mode network
/configure router "Base" autonomous-system 64500
/configure router "Base" interface "TRANSIT-PEER-64501" port 1/1/c1/1
/configure router "Base" interface "TRANSIT-PEER-64501" ipv4 primary address 198.51.100.1 prefix-length 30
/configure router "Base" bgp group "EBGP-TRANSIT" peer-as 64501
/configure router "Base" bgp neighbor 198.51.100.2 group "EBGP-TRANSIT" description "PEER-64501"

# 2. Diff, validate, and commit with 300-second timeout
compare
validate
commit confirmed timeout 300

# 3. Verify operational state, confirm, and save to startup config
commit
quit-config
admin save

# Rollback (after confirm, if rollback checkpoints are configured): /admin rollback revert latest-rb
```

### FRRouting / FRR (`vtysh` + `frr-reload.py` Rollback)

```bash
# 1. Back up integrated config before changes (Linux shell)
sudo cp /etc/frr/frr.conf /etc/frr/frr.conf.pre-chg-20261212
```

```cisco
! 2. Apply changes in vtysh (note: FRR 7.4+ enforces 'bgp ebgp-requires-policy' by default)
configure terminal
interface eth1
 description TRANSIT-PEER-64501
 ip address 198.51.100.1/30
!
route-map PASS-ALL permit 10
!
router bgp 64500
 bgp log-neighbor-changes
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 description PEER-64501
 !
 address-family ipv4 unicast
  neighbor 198.51.100.2 route-map PASS-ALL in
  neighbor 198.51.100.2 route-map PASS-ALL out
  neighbor 198.51.100.2 maximum-prefix 5000 80
 exit-address-family
end
write memory
```

```bash
# 3. Rollback via frr-reload.py using the saved backup
sudo /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf.pre-chg-20261212
```

## Verification & Troubleshooting

### Core Show Commands by Platform

| Check | Cisco IOS-XE | Cisco NX-OS | Cisco IOS-XR | Juniper Junos | Arista EOS |
|---|---|---|---|---|---|
| **OS & Uptime** | `show version` | `show version` | `show version` | `show version` | `show version` |
| **Interface Summary** | `show ip interface brief` | `show interface brief` | `show ipv4 interface brief` | `show interfaces terse` | `show ip interface brief` |
| **BGP Summary** | `show bgp ipv4 unicast summary` | `show bgp ipv4 unicast summary` | `show bgp ipv4 unicast summary` | `show bgp summary` | `show ip bgp summary` |
| **Route Counts** | `show ip route summary` | `show ip route summary` | `show route summary` | `show route summary` | `show ip route summary` |
| **Recent Logs** | `show logging \| last 50` | `show logging last 50` | `show logging last 50` | `show log messages \| last 50` | `show logging last 50` |
| **Config History** | `show archive` | `show checkpoint summary` | `show configuration commit list` | `show system commit` | `show configuration sessions` |
| **Disable Paging** | `terminal length 0` | `terminal length 0` | `terminal length 0` | `set cli screen-length 0` | `terminal length 0` |
| **VRF Ping** | `ping vrf <VRF> <IP> source <SRC>` | `ping <IP> vrf <VRF> source <SRC>` | `ping vrf <VRF> <IP> source <SRC>` | `ping routing-instance <VRF> <IP> source <SRC>` | `ping vrf <VRF> <IP> source <SRC>` |
| **Section Config** | `show running-config section <str>` | `show running-config section <str>` | `show running-config <stanza>` | `show configuration <stanza> \| display set` | `show running-config section <str>` |
| **HA / Redundancy** | `show redundancy` | `show vpc brief` / `show redundancy status` | `show redundancy summary` | `show chassis routing-engine` | `show mlag` / `show redundancy states` |

### Healthy Output Baseline

- **Interfaces:** Every in-scope interface is `up/up` (or `connected` in `show interfaces status`); zero incrementing CRC, input errors, or output drops across two samples 30 seconds apart.
- **BGP Summary:** Target peers show a **numeric** value in `State/PfxRcd` (IOS-XE/NX-OS/IOS-XR/EOS) or `Active/Received/Accepted/Damped` (Junos) rather than a text state (`Idle`, `Active`, `Connect`, `OpenSent`). Uptime is non-zero and stable.
- **Route Summary:** Total RIB routes and per-protocol counts (`bgp`, `ospf`, `static`, `connected`) match pre-change expectations within planned delta.

### Symptom -> Cause -> Check -> Fix

| Symptom | Likely Cause | Check Command(s) | Fix / Action |
|---|---|---|---|
| `configure terminal revert timer` rejected on IOS-XE | `archive` path not configured | `show archive` | Configure `archive` + `path bootflash:...`, retry |
| IOS-XR `commit confirmed` reverted unexpectedly after 5 seconds | Operator passed `5` thinking minutes (XR defaults to **seconds**) | `show configuration commit list` | Re-apply with `commit confirmed 300` (seconds) or `commit confirmed minutes 5` |
| eBGP peer `Established` but `PfxRcd = 0` on IOS-XR or FRR | Missing explicit eBGP import/export policy | `show bgp neighbors <ip>` / `show bgp ipv4 unicast neighbors <ip> received-routes` | Attach valid `route-policy` (IOS-XR) or `route-map` (FRR) to neighbor |
| NX-OS `rollback ... atomic` fails with verification error | Feature/dependency ordering conflict during atomic rollback | `show rollback log verify` | Inspect conflicting lines; use `rollback running-config checkpoint <name> best-effort` only if impact is understood, then verify diff |
| EOS `configure session` disappears or reverts | Session timer expired before second `commit` | `show configuration sessions` / `show logging last 50` | Re-open session, re-apply, verify, and run `configure session <name> commit` before timer expires |
| Config lost after reload on IOS-XE, NX-OS, EOS, SR OS, or FRR | Running config committed/applied but not saved to startup | `show startup-config` vs `show running-config` | Run `write memory` / `copy running-config startup-config` / `admin save` as final MOP step |

## Common Pitfalls

- **Unit mismatch on timed commits:** Typing `commit confirmed 5` on IOS-XR gives a 5-second rollback window instead of 5 minutes (Junos). Always check units before pressing Enter.
- **Forgetting the confirmation step:** Leaving a `commit confirmed` or `commit timer` unconfirmed causes a silent rollback minutes later after the engineer declares success and logs off.
- **Assuming `commit` saves startup config on Nokia SR OS:** On SR OS MD-CLI, `commit` updates the running datastore only; without `admin save`, a reboot reverts to the previously saved startup config.
- **Using `configure replace` on IOS-XE without `archive` or testing diff:** `configure replace` can flap interfaces or drop SSH if the target file omits dynamic/license lines or has ordering quirks. Always run `show archive config differences` first.
- **Taking pre/post captures with inconsistent commands or VRF scope:** Comparing `show ip bgp summary` (global VRF) against `show bgp all summary` breaks automated diffs and hides VRF-specific regressions. Lock exact capture commands in the MOP.
- **Ignoring HA peer synchronization:** On NX-OS vPC, EOS MLAG, or dual-RP/RE routers, committing on one node without checking peer sync (`show vpc brief`, `show mlag`, `show redundancy`) can cause split-brain or asymmetric blackholing.

## Output Format

When producing a multi-vendor operational change plan or MOP, return these sections in order:

1. **Change Summary & Assumptions:** Scope, target platforms/versions, HA topology, OOB access verification, and maintenance window.
2. **Pre-Change Checks & Baseline Capture:** Exact read-only `show` commands per platform and backup/checkpoint command.
3. **Implementation Plan (Per Device):** Ordered, syntactically valid CLI blocks wrapped in the platform's atomic/timed commit mechanism.
4. **Post-Change Verification & Diff Criteria:** Exact post-check commands, `nos_snapshot_diff.py` invocation, and quantitative pass/fail thresholds.
5. **Confirm & Persist Commands:** Explicit confirmation of timed commits and startup-config save commands.
6. **Atomic Rollback Plan & Abort Triggers:** Trigger conditions and exact rollback commands (both pre-confirm and post-confirm).

### Minimal MOP Skeleton

```markdown
# MOP: <Change Title> (<Ticket ID>)
- Window: YYYY-MM-DD HH:MM–HH:MM UTC | Abort Deadline: HH:MM UTC
- Devices: <hostname (NOS / version / HA role / OOB console)>
- Abort Triggers: Any unplanned link down, BGP peer drop, >5% PfxRcd loss, or OOB/SSH loss.

## 1. Pre-Checks & Backup (Read-Only)
- Disable paging; capture interfaces, BGP summary, route summary, HA state, logs -> `pre_<host>.txt`
- Save pre-change checkpoint / backup file.

## 2. Implementation (Canary Node First)
- Apply config inside timed commit/revert wrapper (5–10 min).
- Inspect diff before commit (`show | compare`, `show configuration`, `show session-config diffs`).

## 3. Post-Checks & Snapshot Diff
- Capture identical outputs -> `post_<host>.txt`
- Run `python scripts/nos_snapshot_diff.py --vendor <v> --pre pre_<host>.txt --post post_<host>.txt`
- Run VRF/source data-plane pings and confirm application health.

## 4. Confirm & Persist
- Confirm timed commit (`commit` / `configure confirm` / `configure session <name> commit`).
- Persist startup config where required (`write memory` / `copy running-config startup-config` / `admin save`).

## 5. Rollback
- Pre-confirm: allow timer expiry or abort (`configure revert now`, `configure session <name> abort`).
- Post-confirm: `rollback configuration last 1` / `rollback 1` + `commit` / `configure replace` / `rollback running-config checkpoint <name> atomic`.
```

## Helper Scripts

`scripts/nos_snapshot_diff.py` parses pre-change and post-change `show` output captures (interface status, BGP summary, and route-table summary) for Cisco IOS-XE, NX-OS, IOS-XR, Juniper Junos, and Arista EOS, highlights operational regressions, and exits non-zero (`2`) if regressions are detected so it can gate MOP verification.

```powershell
# Run built-in demo across included IOS-XE, Junos, and EOS sample captures
python scripts/nos_snapshot_diff.py --demo

# Compare real pre/post captures for a specific vendor (also supports --json)
python scripts/nos_snapshot_diff.py --vendor iosxe --pre pre_r1.txt --post post_r1.txt --prefix-drop-pct 5.0
```

## References

- [references/cli-translation-matrix.md](references/cli-translation-matrix.md) — Side-by-side CLI translation tables across IOS-XE, NX-OS, IOS-XR, Junos, EOS, Nokia SR OS, and FRR.
- [references/commit-rollback-idioms.md](references/commit-rollback-idioms.md) — Deep dive on datastore models, timed commit/rollback mechanics, and a reusable maintenance-window MOP template.
- [references/show-output-parsing-guide.md](references/show-output-parsing-guide.md) — Field-by-field interpretation of multi-vendor interface, BGP, route summary, and HA `show` outputs.
- RFC 5737 — *IPv4 Address Blocks Reserved for Documentation* (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- RFC 3849 — *IPv6 Address Prefix Reserved for Documentation* (`2001:db8::/32`).
- RFC 5398 & RFC 6996 — *Autonomous System (AS) Number Reservation for Documentation and Private Use*.
- Vendor Documentation: Cisco IOS-XE *Configuration Fundamentals Configuration Guide* (Configuration Replace and Configuration Rollback), Cisco NX-OS *System Management Configuration Guide* (Configuring Rollback), Cisco IOS-XR *System Management Configuration Guide* (Managing Configuration History), Juniper Junos *CLI User Guide* (Committing and Rolling Back Configurations), Arista EOS *User Manual* (Configuration Sessions), Nokia SR OS *MD-CLI User Guide*, FRRouting *FRR User Guide* (`frr-reload.py`).
