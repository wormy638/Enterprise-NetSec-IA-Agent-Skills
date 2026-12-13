---
name: datacenter-evpn-vxlan-fabric
description: "Designs, configures, verifies, and troubleshoots production spine-leaf data center fabrics using BGP EVPN control plane and VXLAN data plane across Cisco NX-OS, Arista EOS, Juniper Junos (QFX), and SONiC/FRR. Use when planning Clos oversubscription and ASN/IP/VNI addressing, deploying L2VNI/L3VNI symmetric IRB and distributed anycast gateways, configuring MLAG/vPC or EVPN-MH ESI multihoming, interconnecting multi-pod/multi-site fabrics, tuning DC QoS/RoCEv2 or multicast/TRM, or debugging EVPN route types 1-5."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/datacenter-evpn-vxlan-fabric
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, datacenter, evpn, vxlan, bgp, spine-leaf, clos, mlag, vpc, qos, multicast]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# Data Center EVPN-VXLAN Fabric Engineering

Design, build, validate, and troubleshoot multi-vendor spine-leaf Clos data center fabrics using MP-BGP EVPN (`AFI=25/SAFI=70`) over VXLAN (UDP/4789). This skill covers underlay routing (eBGP, OSPF, IS-IS), symmetric IRB with distributed anycast gateways, host multihoming (MLAG/vPC and EVPN-MH ESI), multi-pod/multi-site DCI, data center QoS (including lossless RoCEv2 awareness), and underlay/overlay multicast (PIM-SM/SSM, IGMP snooping, TRM). Configurations and verification workflows target Cisco NX-OS (Nexus 9000), Arista EOS, Juniper Junos (QFX), and SONiC/FRR.

## When to Use

- Designing a greenfield or expanded 2-tier spine-leaf Clos fabric (oversubscription math, ASN allocation, Loopback/P2P IP plan, L2VNI/L3VNI mapping).
- Deploying or modifying BGP EVPN overlays, symmetric IRB tenant VRFs, distributed anycast gateways, and ARP/ND suppression.
- Choosing or configuring server multihoming via Cisco vPC, Arista MLAG, or standards-based EVPN Multihoming (ESI-LAG).
- Planning Multi-Pod vs Multi-Site Border Gateway (BGW) fabric interconnection.
- Configuring data center QoS (DSCP trust, inner-to-outer VXLAN DSCP copy, WRED/ECN and PFC guardrails for RoCEv2) or fabric multicast (underlay PIM, IGMP snooping, TRM).
- Troubleshooting missing Type 2/3/5 EVPN routes, silent hosts, MAC flapping, MTU black-holing, or asymmetric routing across VTEPs.

## When Not to Use

- Internet edge / WAN eBGP peering, RPKI, or ISP transit traffic engineering (use a dedicated WAN/BGP peering workflow).
- Campus wired/wireless access switching, 802.1X/NAC, or Spanning Tree edge modernization.
- Public cloud VPC/VNet transit gateways, Direct Connect/ExpressRoute, or SD-WAN overlays.
- Next-generation firewall security policy authoring (only the Border Leaf L3 handoff to firewalls belongs here).

## Operating Rules

1. **Read-Only Discovery First**: Before proposing any config change on an existing fabric, collect current underlay neighbor state, BGP EVPN summary, NVE/VXLAN peer state, VRF/VNI allocations, TCAM utilization (NX-OS), and interface MTU settings.
2. **Change Safety & Maintenance Windows**: Never push fabric-wide underlay, BGP, MTU, or TCAM changes to production outside an approved maintenance window. Always supply a pre-check checklist, explicit change steps, post-change verification commands, and a device-specific rollback block.
3. **Platform Rollback Primitives**:
   - **Cisco NX-OS**: Create a checkpoint before changes (`checkpoint pre-evpn-change`) and roll back with `rollback running-config checkpoint pre-evpn-change`.
   - **Arista EOS**: Use `configure session <name>`, `show session-config diffs`, `commit timer 00:05:00` (auto-reverts unless confirmed with `configure session <name> commit`), or `configure replace <checkpoint>`.
   - **Juniper Junos**: Always commit risky underlay/EVPN changes with `commit confirmed 5` and confirm with `commit` only after verifying management and BGP/EVPN reachability.
   - **SONiC / FRR**: Snapshot `/etc/sonic/config_db.json` and `/etc/frr/frr.conf` before edits; reload via `config reload` only during a window (prefer incremental `vtysh` / `config` CLI changes with saved backups).
4. **Redact Secrets**: Never output real BGP MD5 keys, SNMP strings, TACACS/RADIUS secrets, or customer-identifiable public IPs. Use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), and private ASNs (`64512–65534` / `64496–64511`) in examples.
5. **State Platform & Version Assumptions**: Explicitly call out NOS version dependencies (e.g., NX-OS TCAM carving + reload for `suppress-arp`; EOS `service routing protocols model multi-agent`; Junos QFX `mac-vrf` vs default `switch-options` syntax; FRR/SONiC `config_db.json` vs `frr.conf` split).

## Core Concepts

### 1. Spine-Leaf Clos Design & Underlay Routing

- **Oversubscription Math**:
  - `Per-Leaf Downlink BW = Downlink Ports * Downlink Speed` (e.g., `48 * 25G = 1200 Gbps`).
  - `Per-Leaf Uplink BW = Spine Count * Uplink Speed` (e.g., `4 * 100G = 400 Gbps`).
  - `Oversubscription Ratio = Downlink BW / Uplink BW` (`1200 / 400 = 3:1`, typical enterprise target; `1:1` non-blocking for AI/HPC/storage).
- **ASN Schemes**:
  - **RFC 7938 eBGP (Shared Spine ASN, Unique Leaf ASNs)**: All spines share one ASN (e.g., `65000`); each leaf (or MLAG/vPC leaf pair) gets a unique private ASN (`65101`, `65102`, ...; use 4-byte private ASNs `4200000000+` if > 1,000 leaves). Prevents spine-to-spine path hunting while keeping leaf BGP config simple.
  - **iBGP Overlay over IGP Underlay**: Single fabric ASN (`65000`); spines act as BGP Route Reflectors (`route-reflector-client` for leaves); OSPF or IS-IS advertises `/32` Loopback0 and Loopback1 VTEP reachability.
- **Underlay Protocol Trade-Offs**:
  - **eBGP Underlay**: Single protocol for underlay and overlay; strict per-link failure isolation; natural multi-vendor interop; requires `next-hop-unchanged` on spines for EVPN and explicit Route-Targets (do not rely on `<local-ASN>:<VNI>` auto-RT).
  - **OSPF / IS-IS Underlay**: Fast IGP convergence; trivial Loopback/VTEP advertisement; native support for unnumbered P2P links and PIM-SM/BiDir multicast underlay; spines act as standard iBGP EVPN Route Reflectors (next-hop preserved automatically).

### 2. BGP EVPN Control Plane & IRB

See [references/evpn-route-types-and-irb.md](references/evpn-route-types-and-irb.md) for NLRI fields, extended communities, and a full symmetric IRB packet walk.

- **Route Types 1–5**:
  - **Type 1 (Ethernet A-D)**: EVPN-MH split-horizon ESI label, active-active aliasing (ECMP), and fast mass MAC withdrawal.
  - **Type 2 (MAC/IP)**: Host MAC and MAC+IP bindings; carries `Label1=L2VNI`, optional `Label2=L3VNI`, Router MAC, and MAC Mobility sequence number.
  - **Type 3 (IMET)**: Auto-discovers remote VTEPs per L2VNI to build Ingress Replication (HER) flood lists.
  - **Type 4 (Ethernet Segment)**: Peer discovery and Designated Forwarder (DF) election for EVPN-MH ESI bundles.
  - **Type 5 (IP Prefix)**: Advertises IP subnets and external routes (Border Leaf default/external prefixes and connected SVI subnets for silent hosts) using the tenant L3VNI.
- **RD / RT Auto-Derivation**: Always use deterministic, vendor-neutral explicit RTs (e.g., `65000:<VNI>`) in eBGP unique-leaf-ASN fabrics so leaves with different ASNs import each other's routes cleanly.
- **Symmetric IRB vs Asymmetric IRB**: Standardize on **Symmetric IRB** (1 L3VNI per tenant VRF; ingress routes into L3VNI, egress routes out of L3VNI). Leaves only host VLANs/L2VNIs with local attachments. Avoid Asymmetric IRB except in tiny, static fabrics.
- **Distributed Anycast Gateway & ARP Suppression**: Every leaf in VLAN `X` uses the same SVI IP and virtual gateway MAC (`00:00:5e:00:01:01`). ARP/ND suppression answers ARP locally from remote Type 2 MAC+IP entries and floods only on cache miss (silent hosts).

### 3. VXLAN Data Plane

- **MTU Overhead**: IPv4 VXLAN adds **50 bytes** (14B outer Eth + 20B outer IPv4 + 8B UDP + 8B VXLAN); IPv6 VXLAN adds **70 bytes** (+4B if outer 802.1Q tagged). Set all underlay spine-leaf interfaces to **9216 bytes** (or 9214 on EOS) so both 1500B standard and 9000B jumbo tenant frames traverse without fragmentation (VTEPs do not fragment VXLAN packets).
- **BUM Replication**:
  - **Ingress Replication (IR / HER)**: Unicast copies from ingress VTEP to each remote VTEP discovered via EVPN Type 3. Zero multicast complexity; preferred for most enterprise fabrics (< 64–128 VTEPs).
  - **Underlay Multicast**: Maps each L2VNI to an underlay multicast group (PIM-SM Anycast-RP or PIM BiDir on spines). Preferred for large fabrics or heavy broadcast/multicast workloads.

### 4. Multihoming, Multi-Pod/Multi-Site, QoS & Multicast

See [references/multihoming-multisite-qos-multicast.md](references/multihoming-multisite-qos-multicast.md) for deep-dive tables and design guardrails.

- **Multihoming**: Use **vPC (NX-OS)** or **MLAG (EOS)** with a shared Anycast VTEP VIP when staying within a single vendor's mature 2-leaf pair model. Use **EVPN-MH (ESI-LAG)** to eliminate peer-links, support 3–4-way active-active homing, or standardize across Junos QFX / EOS / SONiC.
- **Multi-Pod vs Multi-Site**: Multi-Pod stretches one EVPN control plane across pods (shared failure domain); **Multi-Site** isolates each site behind Border Gateways (BGWs) that terminate/re-encapsulate VXLAN with a Site-External Anycast VIP and filter stretched L2VNIs. Prefer L3-only (Type 5) DCI whenever L2 stretch is not strictly required.
- **QoS & RoCEv2 Awareness**: Trust DSCP at leaf server ports and copy inner DSCP to outer VXLAN IP header (Uniform mode). Protect control plane (CS6/CS7) with CoPP and strict priority. For lossless **RoCEv2**, configure DCQCN (WRED with ECN marking on the lossless TC before buffers fill, PFC on priority 3 end-to-end, and mandatory **PFC Watchdog** to prevent pause storms).
- **Multicast**: Distinguish underlay multicast (BUM transport) from overlay tenant multicast. Use **IGMP/MLD snooping** (with EVPN Type 6/7/8 where supported) for L2 multicast efficiency, and **TRM (Tenant Routed Multicast)** with an underlay Default-MDT per L3VNI for routed tenant multicast (prefer SSM `232.0.0.0/8` when apps support IGMPv3).

| QoS / Traffic Class | Typical DSCP | Queue / Scheduling | VXLAN & Fabric Guardrails |
|---|---|---|---|
| **Network Control** | CS6 (48), CS7 (56) | Strict Priority / Guaranteed | Protect with CoPP; includes BGP, BFD, OSPF, PIM, RoCEv2 CNPs |
| **Low-Latency / Real-Time** | EF (46) | Strict Priority (policed 10–20%) | Copy inner DSCP to outer IP header (Uniform mode) |
| **Lossless RoCEv2 / Storage** | AF31 (26) / CS3 (24) | Weighted BW + WRED/ECN + PFC (TC 3) | Enable ECN before buffer fill + mandatory **PFC Watchdog** on all hops |
| **Mission-Critical / App** | AF21 (18), AF41 (34) | Weighted BW (30–40%) + WRED | Trust DSCP at leaf ingress; avoid CoS-only trust on routed uplinks |
| **Best Effort / Scavenger** | DF (0), CS1 (8) | Remaining BW / WRED | Default queue for general east-west workload traffic |

## Workflows

### Workflow 1: Greenfield Spine-Leaf Fabric Design & Plan Generation

1. Gather requirements: spine count, server leaf count, border leaf count, uplink/downlink speeds, target oversubscription ratio, underlay protocol (`ebgp` vs `ospf`/`isis`), multihoming model (`mlag-vpc` vs `evpn-mh`), BUM mode (`ingress-replication` vs `multicast`), and tenant VRF/VLAN list.
2. Run `scripts/fabric_plan_generator.py` to generate deterministic ASN, Loopback0, Loopback1/Anycast VIP, P2P `/31`, and L2VNI/L3VNI + Route-Target allocations, and verify oversubscription ratio and pool sizing.
3. Validate hardware prerequisites per platform (e.g., NX-OS TCAM carving for ARP suppression, EOS `multi-agent` routing model, switch buffer depth if RoCEv2/PFC is requested).
4. Generate baseline underlay configs first; bring up all spine-leaf P2P links, verify MTU `9216` end-to-end with DF-bit jumbo pings, and confirm Loopback0/Loopback1 reachability before enabling the EVPN overlay.

### Workflow 2: Deploy a New Tenant VRF, L3VNI, L2VNI & Distributed Anycast Gateway

1. Confirm the L3VNI, transit VLAN (NX-OS), L2VNI, VLAN ID, SVI subnet, and Route-Targets (`65000:<VNI>`) are unused across the fabric.
2. Snapshot/checkpoint each target leaf before editing.
3. Configure the tenant VRF and L3VNI mapping on all leaves hosting the tenant (including Border Leaves).
4. Configure the VLAN-to-L2VNI mapping, EVPN RD/RT, NVE/VXLAN member entry (with Ingress Replication or `mcast-group` + ARP suppression), and Anycast Gateway SVI on the specific leaves with local host attachments.
5. Verify Type 3 IMET routes (if IR), Type 2 MAC/IP routes, and Type 5 prefix routes in the BGP EVPN table; test intra-VLAN (L2VNI) and inter-VLAN (L3VNI) reachability.

### Workflow 3: Onboard a Dual-Homed Host (vPC/MLAG or EVPN-MH)

1. Confirm whether the leaf pair uses **MLAG/vPC** (shared Anycast VTEP VIP, peer-link active) or **EVPN-MH** (no peer-link, unique 10-byte ESI per host LAG).
2. For **MLAG/vPC**: Verify peer-link health, `peer-gateway`, `ip arp synchronize`, identical secondary Anycast VTEP IP advertised from both peers, and matching VLAN/VNI bindings on both leaves before bringing up the LACP port-channel.
3. For **EVPN-MH**: Assign a globally unique 10-byte ESI identically on all leaves facing the host, configure LACP active with matching system-ID, and verify Type 1 (Per-ES + Per-EVI) and Type 4 (ES + DF election) routes before handing off to the server team.

### Workflow 4: Troubleshoot EVPN-VXLAN Reachability

1. **Layer 1 / Underlay**: Verify P2P link status, BFD/BGP/IGP adjacency, ECMP paths to remote VTEP Loopback1, and **jumbo MTU** (`ping <remote-vtep> df-bit packet-size 8972 source loopback1`).
2. **Control Plane (EVPN)**: Verify `l2vpn evpn` session is Established, Route-Targets match on import/export, and the expected Type 2 (MAC/IP), Type 3 (IMET), or Type 5 (IP Prefix) route is present and marked `best` (`*>`).
3. **Data Plane (NVE/VXLAN)**: Verify VNI is `Up`, remote VTEP is in the peer list / flood list, MAC is programmed in hardware pointing to the remote VTEP, and tenant VRF FIB entry points to the L3VNI and remote Router MAC.

## Configuration Examples

Full spine+leaf templates for all four platforms (including OSPF underlay alternative) are in [references/vendor-config-reference.md](references/vendor-config-reference.md). Below are concise, production-valid leaf overlay + symmetric IRB excerpts (Leaf-1: ASN `65101`, Lo0 `192.0.2.11/32`, Lo1 VTEP `192.0.2.65/32`, Spine-1: ASN `65000`, Lo0 `192.0.2.1/32`, VRF `PROD` L3VNI `50001`, VLAN `10` L2VNI `10010`, Anycast GW `203.0.113.1/25`).

### Cisco NX-OS (Nexus 9000, NX-OS 9.3+ / 10.x)

```text
nv overlay evpn
feature bgp
feature interface-vlan
feature vn-segment-vlan-based
feature nv overlay
fabric forwarding anycast-gateway-mac 0000.5e00.0101

vlan 501
  vn-segment 50001
vlan 10
  vn-segment 10010

vrf context PROD
  vni 50001
  rd auto
  address-family ipv4 unicast
    route-target both 65000:50001
    route-target both 65000:50001 evpn

interface Vlan501
  no shutdown
  vrf member PROD
  ip forward

interface Vlan10
  no shutdown
  vrf member PROD
  ip address 203.0.113.1/25
  fabric forwarding mode anycast-gateway

interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
  member vni 50001 associate-vrf
  member vni 10010
    ingress-replication protocol bgp
    suppress-arp

evpn
  vni 10010 l2
    rd auto
    route-target import 65000:10010
    route-target export 65000:10010

router bgp 65101
  router-id 192.0.2.11
  neighbor 192.0.2.1
    remote-as 65000
    update-source loopback0
    ebgp-multihop 3
    address-family l2vpn evpn
      send-community extended
  vrf PROD
    address-family ipv4 unicast
      advertise l2vpn evpn
```

#### Spine-1 eBGP EVPN Critical Knobs (NX-OS vs EOS)

In eBGP-overlay fabrics, spines are **not** VTEPs and **must** preserve the leaf VTEP next-hop and retain all Route-Targets:

```text
! Cisco NX-OS Spine-1 (ASN 65000)
route-map NH-UNCHANGED permit 10
  set ip next-hop unchanged
router bgp 65000
  address-family l2vpn evpn
    retain route-target all
  neighbor 192.0.2.11
    remote-as 65101
    update-source loopback0
    ebgp-multihop 3
    address-family l2vpn evpn
      send-community extended
      route-map NH-UNCHANGED out
```

```text
! Arista EOS Spine-1 (ASN 65000)
router bgp 65000
   neighbor LEAF-EVPN peer group
   neighbor LEAF-EVPN next-hop-unchanged
   neighbor LEAF-EVPN update-source Loopback0
   neighbor LEAF-EVPN ebgp-multihop 3
   neighbor LEAF-EVPN send-community extended
   address-family evpn
      neighbor LEAF-EVPN activate
```

### Arista EOS (4.26+)

```text
service routing protocols model multi-agent
ip routing
ip virtual-router mac-address 00:00:5e:00:01:01

vrf instance PROD
ip routing vrf PROD
vlan 10

interface Vlan10
   vrf PROD
   ip address virtual 203.0.113.1/25

interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vlan 10 vni 10010
   vxlan vrf PROD vni 50001

router bgp 65101
   router-id 192.0.2.11
   no bgp default ipv4-unicast
   neighbor 192.0.2.1 remote-as 65000
   neighbor 192.0.2.1 update-source Loopback0
   neighbor 192.0.2.1 ebgp-multihop 3
   neighbor 192.0.2.1 send-community extended
   vlan 10
      rd 192.0.2.11:10010
      route-target both 65000:10010
      redistribute learned
   address-family evpn
      neighbor 192.0.2.1 activate
   vrf PROD
      rd 192.0.2.11:50001
      route-target import evpn 65000:50001
      route-target export evpn 65000:50001
      redistribute connected
```

### Juniper Junos (QFX5120 / QFX5130, Junos 21.4+)

```text
set interfaces irb unit 10 mac 00:00:5e:00:01:01
set interfaces irb unit 10 family inet address 203.0.113.1/25
set switch-options vtep-source-interface lo0.0
set switch-options route-distinguisher 192.0.2.11:1
set switch-options vrf-target target:65000:1
set protocols evpn encapsulation vxlan
set protocols evpn extended-vni-list [ 10010 ]
set protocols evpn default-gateway do-not-advertise
set protocols evpn vni-options vni 10010 vrf-target target:65000:10010
set vlans VLAN10 vlan-id 10
set vlans VLAN10 l3-interface irb.10
set vlans VLAN10 vxlan vni 10010
set routing-instances PROD instance-type vrf
set routing-instances PROD interface irb.10
set routing-instances PROD route-distinguisher 192.0.2.11:50001
set routing-instances PROD vrf-target target:65000:50001
set routing-instances PROD protocols evpn ip-prefix-routes advertise direct-nexthop
set routing-instances PROD protocols evpn ip-prefix-routes encapsulation vxlan
set routing-instances PROD protocols evpn ip-prefix-routes vni 50001
```

### SONiC / FRR (`frr.conf`, FRR 8.x / 9.x)

```text
vrf PROD
 vni 50001
exit-vrf
!
router bgp 65101
 bgp router-id 192.0.2.11
 no bgp default ipv4-unicast
 neighbor 192.0.2.1 remote-as 65000
 neighbor 192.0.2.1 ebgp-multihop 3
 neighbor 192.0.2.1 update-source lo
 address-family l2vpn evpn
  neighbor 192.0.2.1 activate
  advertise-all-vni
  advertise-svi-ip
  vni 10010
   rd 192.0.2.11:10010
   route-target import 65000:10010
   route-target export 65000:10010
  exit-vni
 exit-address-family
!
router bgp 65101 vrf PROD
 address-family l2vpn evpn
  advertise ipv4 unicast
  rd 192.0.2.11:50001
  route-target import 65000:50001
  route-target export 65000:50001
 exit-address-family
```

## Verification & Troubleshooting

### Vendor Operational Commands

| Check | Cisco NX-OS | Arista EOS | Juniper Junos (QFX) | SONiC / FRR (`vtysh`) |
|---|---|---|---|---|
| **EVPN BGP Peers** | `show bgp l2vpn evpn summary` | `show bgp evpn summary` | `show bgp summary` | `show bgp l2vpn evpn summary` |
| **EVPN Route Table** | `show bgp l2vpn evpn [route-type 2\|3\|5]` | `show bgp evpn route-type mac-ip\|imet\|ip-prefix` | `show route table bgp.evpn.0` | `show bgp l2vpn evpn route type 2\|3\|5` |
| **VTEP / NVE Peers** | `show nve peers` / `show nve vni` | `show vxlan vtep` / `show vxlan vni` | `show ethernet-switching vxlan-tunnel-end-point remote` | `show evpn vni` / `show evpn rmac vni all` |
| **L2 MAC / ARP Cache** | `show l2route evpn mac all` / `show ip arp suppression-cache detail` | `show mac address-table` / `show vxlan address-table` | `show evpn database` / `show ethernet-switching table` | `show evpn mac vni 10010` / `show evpn arp-cache vni 10010` |
| **Tenant VRF Routes** | `show ip route vrf PROD` | `show ip route vrf PROD` | `show route table PROD.inet.0` | `show ip route vrf PROD` |
| **Multihoming (vPC/MLAG/ESI)** | `show vpc` / `show nve vni` | `show mlag` / `show bgp evpn route-type ethernet-segment` | `show evpn instance extensive` (DF election) | `show evpn es` / `show evpn es-evi` |

**Healthy Baseline Indicators**:
- All spine EVPN sessions `Established` with non-zero `PfxRcd`; next-hop of remote Type 2/3/5 routes is the remote leaf's **Loopback1 VTEP IP** (not the spine's IP).
- `show nve vni` / `show vxlan vni` shows `Up` for all L2VNIs and L3VNIs; remote VTEPs appear in the peer list.
- Jumbo DF-bit ping between Loopback1 VTEP IPs succeeds at `8972` bytes (9000B IP packet + 50B VXLAN overhead < 9216B underlay MTU).

### Troubleshooting Matrix

| Symptom | Likely Cause | Check | Fix |
|---|---|---|---|
| **EVPN routes visible on Spine, missing on remote Leaf** | Route-Target mismatch (e.g., auto-RT using unique leaf ASNs) or Spine not retaining RTs | Compare `route-target` import/export on both leaves; check `retain route-target all` on NX-OS spine | Configure explicit common RT (`65000:<VNI>`) on all leaves and `retain route-target all` on eBGP spines |
| **EVPN routes learned, but traffic black-holes to Spine** | Spine overwrote BGP next-hop to its own Loopback0 in eBGP EVPN | Inspect `Next Hop` in `show bgp l2vpn evpn` on leaf | Add `set ip next-hop unchanged` route-map (NX-OS) or `next-hop-unchanged` (EOS) / `no-nexthop-change` (Junos) on spines |
| **Small pings work, large transfers / TLS handshakes stall** | Underlay MTU still `1500` (50B VXLAN overhead causes silent drops) | `ping <remote-vtep> packet-size 1550 df-bit source lo1` | Set `mtu 9216` (or `9214` EOS) on all spine-leaf P2P links and SVI/VTEP interfaces |
| **Silent host unreachable across L3VNI until it pings out** | Only `/32` Type 2 routes advertised; no Type 5 subnet route or ARP miss not flooded | Check `show ip route vrf PROD` for the `/24` or `/25` connected subnet | Advertise connected SVI subnets via EVPN Type 5 (`advertise l2vpn evpn` / `redistribute connected` under VRF) |
| **MAC flapping / duplicate-MAC freeze in logs** | Mismatched ESI on EVPN-MH leaves, or missing vPC/MLAG peer-link / LACP fallback | `show l2route evpn mac-ip all` (check `Seq` number incrementing); verify ESI/vPC state | Align 10-byte ESI across multi-homed leaves; verify LACP is bundled (not individual) on host ports |
| **NX-OS rejects `suppress-arp` command** | `arp-ether` TCAM region not carved | `show hardware access-list tcam region \| i arp-ether` | Carve `hardware access-list tcam region arp-ether 256 double-wide`, save config, and reload in maintenance window |
| **BUM traffic fails across L2VNI (unicast works)** | Missing Type 3 IMET route (IR mode) or underlay PIM/RP broken (multicast mode) | Check Type 3 routes or `show ip mroute` / `show ip pim rp` in underlay | Ensure `ingress-replication protocol bgp` on all leaves or fix underlay PIM-SM Anycast-RP / group mapping |

## Common Pitfalls

- **Relying on `route-target both auto` with eBGP unique leaf ASNs**: Auto-RT embeds the local ASN on NX-OS and FRR, silently preventing route import between leaves in different ASNs.
- **Forgetting `next-hop-unchanged` on eBGP spines**: Spines rewrite the EVPN next-hop to themselves, breaking VXLAN tunnel resolution since spines are not VTEPs.
- **Reusing Loopback0 as the vPC/MLAG Anycast VTEP**: Keep Loopback0 strictly unique per switch (for BGP/IGP Router-ID and management) and put the VTEP / secondary Anycast VIP on Loopback1.
- **Enabling PFC without ECN and PFC Watchdog**: Running lossless RoCEv2 with PFC alone causes fabric-wide pause deadlocks if a single server NIC hangs.
- **Stretching L2VNIs unnecessarily across Multi-Site DCI**: Stretched L2 domains amplify ARP/BUM blast radius; restrict DCI to L3 Type 5 routing except for explicit workload-mobility VLANs.
- **Omitting `service routing protocols model multi-agent` on Arista EOS**: EVPN address-family commands fail or remain inactive under the legacy `ribd` routing model.

## Output Format

When delivering an EVPN-VXLAN fabric design, change plan, or troubleshooting report, hand back:
1. **Design / Root-Cause Summary**: Topology parameters, oversubscription ratio, underlay/overlay model, multihoming choice, and platform/version assumptions.
2. **Addressing & VNI Plan**: Node ASN/Loopback table, P2P `/31` table, and L2VNI/L3VNI + Route-Target table (generated via `scripts/fabric_plan_generator.py` when planning).
3. **Pre-Check List**: Exact read-only commands to capture baseline state before changes.
4. **Device Configurations**: Complete, syntactically valid snippets per role (Spine, Leaf, Border Leaf) with secrets redacted.
5. **Post-Change Verification List**: Exact `show` commands and expected healthy indicators.
6. **Rollback Block**: Platform-native rollback command (`checkpoint`/`rollback`, `configure session`, `commit confirmed`, or config restore).

## Helper Scripts

Use [scripts/fabric_plan_generator.py](scripts/fabric_plan_generator.py) (Python 3.9+, stdlib only) to generate deterministic spine-leaf ASN, Loopback0/Loopback1/Anycast VIP, P2P `/31`, VNI/RT plans, and oversubscription calculations.

```powershell
# Run the built-in 2-spine, 4-leaf, 2-border-leaf RFC 5737 demo
python scripts/fabric_plan_generator.py --demo

# Generate a custom 4-spine, 8-leaf EVPN-MH fabric with multicast BUM as JSON
python scripts/fabric_plan_generator.py --spines 4 --leaves 8 --border-leaves 2 `
  --underlay ebgp --asn-scheme shared-spine --multihoming evpn-mh `
  --bum-mode multicast --mcast-pool 239.1.1.0/24 `
  --vrfs PROD,CORP --vlans 10:PROD:APP,20:PROD:DB,30:CORP:MGMT --format json

# Export fabric_plan.json + nodes.csv, p2p_links.csv, vnis.csv to a folder
python scripts/fabric_plan_generator.py --demo --out-dir ./fabric-output
```

## References

- **RFC 7348**: Virtual eXtensible Local Area Network (VXLAN)
- **RFC 7432**: BGP MPLS-Based Ethernet VPN (EVPN)
- **RFC 7938**: Use of BGP for Routing in Large-Scale Data Centers
- **RFC 8365**: A Network Virtualization Overlay Solution Using Ethernet VPN (EVPN)
- **RFC 9135**: Integrated Routing and Bridging in Ethernet VPN (EVPN)
- **RFC 9136**: IP Prefix Advertisement in Ethernet VPN (EVPN)
- **RFC 9251**: Internet Group Management Protocol (IGMP) and Multicast Listener Discovery (MLD) Proxies for EVPN
- Cisco Nexus 9000 Series NX-OS VXLAN Configuration Guide
- Arista EOS EVPN-VXLAN Design and Deployment Guide
- Juniper Networks EVPN-VXLAN Data Center Fabric Architecture Guide
- Local deep dives:
  - [references/evpn-route-types-and-irb.md](references/evpn-route-types-and-irb.md) — EVPN Route Types 1–5, RD/RT auto-derivation, Symmetric vs Asymmetric IRB packet walk, Anycast GW & ARP suppression
  - [references/multihoming-multisite-qos-multicast.md](references/multihoming-multisite-qos-multicast.md) — MLAG/vPC vs EVPN-MH ESI, Multi-Pod vs Multi-Site BGW, DC QoS & RoCEv2, Underlay/Overlay Multicast & TRM
  - [references/vendor-config-reference.md](references/vendor-config-reference.md) — Full Spine + Leaf configurations for Cisco NX-OS, Arista EOS, Juniper Junos QFX, SONiC/FRR, and OSPF underlay
