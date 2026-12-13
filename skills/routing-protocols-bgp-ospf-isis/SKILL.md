---
name: routing-protocols-bgp-ospf-isis
description: "Design, configure, and troubleshoot production eBGP/iBGP, OSPFv2/v3, IS-IS, BFD, community-based route policies, and RIB-to-FIB forwarding across Cisco IOS-XE, IOS-XR, NX-OS, Juniper Junos, and Arista EOS. Use when engineering BGP/IGP routing, building intra-AS community traffic-control policies, tuning BFD convergence, or diagnosing RIB-vs-FIB discrepancies."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/routing-protocols-bgp-ospf-isis
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, bgp, ospf, is-is, bfd, routing-policy, rib-fib, cef, junos, ios-xr, ios-xe, arista-eos]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# Routing Protocols: BGP, OSPF, IS-IS, BFD & RIB/FIB Troubleshooting

This skill provides production engineering workflows, multi-vendor configurations, and forwarding-plane diagnostics for Layer-3 routing protocols across Cisco IOS-XE, IOS-XR, NX-OS, Juniper Junos, and Arista EOS. It covers eBGP/iBGP scaling and community-driven route policy, OSPFv2/v3 and IS-IS IGP design, BFD fast failure detection, and RIB-to-FIB/CEF hardware verification.

---

## When to Use

- Designing or modifying eBGP/iBGP architectures (route reflectors, confederations, best-path tuning, Local-Pref/MED/AS-path prepending, standard/extended/large communities, max-prefix, graceful restart, add-path).
- Building an intra-AS community taxonomy and multi-vendor route policies (IOS-XE route-maps, IOS-XR RPL, Junos policy-statements, EOS/NX-OS route-maps).
- Engineering or migrating OSPFv2/v3 (multi-area, stub/totally-stub/NSSA, LSA filtering, summarization, authentication) or IS-IS (L1/L2, wide metrics, multi-topology IPv6, overload bit).
- Tuning BFD single-hop or multihop timers and registering routing protocol clients.
- Troubleshooting routing anomalies, asymmetric paths, ECMP imbalance, uRPF drops, or RIB-vs-FIB/TCAM desynchronization.

## When Not to Use

- **Layer-2 switching, STP, VLANs, MLAG, or EVPN-VXLAN overlay fabric design:** Use a campus/DC switching or EVPN-VXLAN skill (this skill covers only the L3 underlay IGP/BGP).
- **IPsec/GRE tunnel encryption, firewall policy, or SD-WAN overlays:** Use a firewall/VPN or SD-WAN skill.
- **Cloud-native VPC route tables, AWS Transit Gateway, or Azure Virtual WAN:** Use a cloud/hybrid networking skill (except for the BGP peering edge parameters).
- **MPLS LDP/RSVP-TE/SR-MPLS label switching or L3VPN VRF orchestration:** This skill covers the underlying IGP/BGP primitives but does not replace a dedicated MPLS/Segment Routing skill.

---

## Operating Rules

1. **Read-only discovery first:** Before drafting any configuration change, gather current neighbor state, route counts, RIB/FIB entries, interface MTUs, and platform/OS versions using read-only `show` commands.
2. **Change safety and maintenance windows:** Never push routing changes directly to production without (a) captured pre-checks, (b) an approved maintenance window, (c) a peer-reviewed rollback plan, and (d) explicit blast-radius containment (e.g., `GRACEFUL_SHUTDOWN` community `65535:0` or IS-IS overload bit before draining traffic).
3. **Use native atomic rollback primitives:**
   - **Junos:** `commit confirmed 5` (auto-reverts in 5 minutes unless confirmed with `commit`).
   - **IOS-XR:** `commit confirmed 300` (seconds) and `rollback configuration last 1`.
   - **IOS-XE:** `archive` + `configure terminal revert timer 5` or `configure replace flash:pre-change.cfg force`.
   - **NX-OS:** `checkpoint pre-change` + `rollback running-config checkpoint pre-change`.
   - **Arista EOS:** `configure session <name>` + `commit timer 00:05:00`.
4. **Redact secrets:** Never emit live BGP MD5/TCP-AO keys, OSPF/IS-IS authentication keys, or SNMP strings. Use placeholders such as `<REDACTED_BGP_KEY>`.
5. **State platform and version assumptions explicitly:** Default behaviors differ sharply by NOS (e.g., IOS-XR enforces RFC 8212 default-deny on eBGP peers without inbound/outbound RPL; Junos assigns preference `170` to both eBGP and iBGP; Cisco assigns AD `20` to eBGP and `200` to iBGP). Always state target NOS and software train.

---

## Core Concepts

### eBGP / iBGP Architecture & Best-Path
- **Route Reflectors (RFC 4456):** Relax iBGP split-horizon while preventing loops via `ORIGINATOR_ID` and `CLUSTER_LIST`. Prefer unique `cluster-id` per RR in redundant pairs so RRs exchange backup paths. Keep out-of-band RRs out of the data plane (do not alter `NEXT_HOP` on reflected routes); solve RR path-hiding with **Add-Path (RFC 7911)** or **Optimal Route Reflection (RFC 9107)**.
- **Confederations (RFC 5065):** Subdivide an AS into private member-ASes; confederation-eBGP preserves `LOCAL_PREF`, `MED`, and `NEXT_HOP`, and `AS_CONFED_*` segments count as length `0` in best-path. Prefer RRs for new designs.
- **Best-Path Order (Cisco/EOS):** Eligibility (`NEXT_HOP` reachable, no AS/RR loop, RPKI valid/not-found) -> **Weight** (highest, Cisco/EOS local) -> **LOCAL_PREF** (highest) -> **Locally Originated** -> **AIGP** (lowest, if used) -> **AS_PATH Length** (shortest) -> **ORIGIN** (`i < e < ?`) -> **MED** (lowest, same neighbor AS unless `always-compare-med`; always enable `deterministic-med`) -> **eBGP > iBGP** -> **IGP Metric to Next-Hop** (lowest; ECMP candidates tie here) -> **Oldest eBGP** -> **Lowest Router-ID / Originator-ID** -> **Shortest Cluster-List** -> **Lowest Neighbor IP**. Junos omits Weight and Local-Originated.
- **Guardrails & Convergence:** Always set `maximum-prefix` (1.5x-2x expected count, 80% warning, auto-restart timer). Use **Graceful Restart (RFC 4724)** carefully alongside BFD (verify C-bit/stale-path interaction on target NOS). Enable **Add-Path** (`send` on RR, `receive` on clients) for iBGP ECMP and BGP PIC Edge.
- **Communities:** Use **Standard (RFC 1997)** for 2-byte ASNs, **Extended (RFC 4360)** for RT/SoO/Link-BW, and **Large (RFC 8092)** for 4-byte ASNs. Honor well-known `GRACEFUL_SHUTDOWN` (`65535:0`, RFC 8326) and `BLACKHOLE` (`65535:666`, RFC 7999).

### Intra-AS Community Traffic-Control Scheme (ASN `64500`)
Separate **ingress classification** (where a route entered) from **egress action** (where it may be advertised and how it is modified). Always **scrub** internal tags (`64500:1xxx`, `64500:2xxx`) on eBGP ingress and strip all `64500:*` tags on eBGP egress.

| Community (Standard / Large) | Role | Ingress / Egress Behavior |
|---|---|---|
| `64500:1000` / `4200000100:1:0` | Origin: Internal | Advertise to all peers (Customer, Peer, Transit) |
| `64500:1100` / `4200000100:1:100` | Origin: Customer | Ingress `LP=200`; advertise to Peer & Transit |
| `64500:1200` / `4200000100:1:200` | Origin: Peer/IXP | Ingress `LP=150`; advertise to Customers only (valley-free) |
| `64500:1300` / `4200000100:1:300` | Origin: Transit | Ingress `LP=100`; advertise to Customers only (valley-free) |
| `64500:2101` / `4200000100:2:101` | POP: US-East | Informational location tag stamped on ingress |
| `64500:5000` / `4200000100:5:0` | Action: No-Transit | Suppress advertisement on Transit egress |
| `64500:5001` / `4200000100:5:1` | Action: Prepend 1x | Prepend `64500` once on Transit egress |
| `64500:5002` / `4200000100:5:2` | Action: Prepend 2x | Prepend `64500` twice on Transit egress |
| `65535:0` | Well-known GSHUT | Ingress sets `LP=0` for hitless maintenance drain |

Full taxonomy and complete multi-vendor policy blocks are in [bgp-policy-and-community-design.md](references/bgp-policy-and-community-design.md).

### OSPFv2/v3, IS-IS, and BFD
- **OSPFv2/v3:** Keep Area 0 contiguous; set uniform `reference-bandwidth` (e.g., 1 Tbps) across all routers; use `point-to-point` on routed Ethernet links to avoid DR/BDR overhead; summarize at ABRs (`area range`) and ASBRs (`summary-address`). Use **Totally Stubby** or **Totally NSSA** areas for branch/edge areas; remember only the highest Router-ID ABR translates NSSA Type-7 (with P-bit) to Type-5. Authenticate OSPFv2 with HMAC-SHA-256 (RFC 5709) and OSPFv3 with RFC 4552/7166.
- **IS-IS:** Default to **flat Level-2-only** (`is-type level-2-only`) unless strict hierarchical partitioning is required. Enforce **wide metrics (RFC 5305)** (`metric-style wide` / `wide-metrics-only`) everywhere, **Multi-Topology (RFC 5120)** for IPv6 (`MT-ID 2`), `point-to-point` on Ethernet transit links, and `set-overload-bit on-startup wait-for-bgp` to prevent post-reboot blackholing.
- **BFD (RFC 5880/5881/5883):** Hardware-offloaded P2P links support `50ms x 3` (150ms); CPU-punted links should stay at `300ms x 3` (900ms); multihop BFD (UDP 4784) should use `500ms-1000ms x 3-5` and must detect **slower** than IGP reconvergence when protecting iBGP over IGP. Routing protocols must explicitly register as BFD clients.

Deep-dive LSA matrices, NET addressing, and vendor BFD tables are in [igp-ospf-isis-and-bfd.md](references/igp-ospf-isis-and-bfd.md).

### RIB vs. FIB Forwarding Pipeline
- Control-plane **RIB** selects routes by Longest Prefix Match, then Admin Distance / Route Preference.
- Software **FIB / CEF** recursively resolves indirect next-hops (e.g., BGP loopback via IGP) and binds L2 adjacencies. Hierarchical FIB (BGP PIC Core) updates a single next-hop object on IGP failover.
- **Hardware FIB (ASIC LPM/TCAM)** forwards packets. TCAM exhaustion, IPC desync, unresolved `glean` adjacencies, ECMP polarization/table limits, or **strict uRPF** on asymmetric links cause silent packet loss even when `show ip route` looks healthy.

Full RIB-to-hardware verification matrices are in [rib-fib-and-forwarding-troubleshooting.md](references/rib-fib-and-forwarding-troubleshooting.md).

---

## Workflows

### 1. Establishing or Modifying an eBGP/iBGP Peering with Policy Guardrails
1. **Pre-check:** Record current BGP summary, peer prefix counts, memory/TCAM utilization, and baseline RIB/FIB for affected prefixes.
2. **Design policy first:** Define explicit inbound and outbound prefix-lists, bogon filters, prefix-length bounds (`/8`..`/24` IPv4, `/12`..`/48` IPv6), community scrub/tag rules, `maximum-prefix`, and TCP-AO/MD5 authentication.
3. **Stage peer in shutdown (or with `GRACEFUL_SHUTDOWN`):** Apply policies **before** bringing the session `no shutdown` (mandatory on IOS-XE/NX-OS/EOS where default eBGP policy may permit routes; IOS-XR enforces RFC 8212 default-deny).
4. **Enable and verify:** Unshut peer with `commit confirmed` / `configure session`, verify `Established` state, `Adj-RIB-In` (received-routes), `Loc-RIB` (accepted routes), and `Adj-RIB-Out` (advertised-routes) match intent.
5. **Confirm FIB programming:** Verify learned prefixes appear in software FIB and hardware FIB with valid egress adjacencies.

### 2. Deploying Community-Based Intra-AS Traffic Control
1. **Publish the community registry:** Lock down `ASN:1xxx` (origin), `ASN:2xxx` (POP), `ASN:4xxx` (LP), `ASN:5xxx` (egress action), and `65535:0` (GSHUT) across all border and RR routers.
2. **Enable community propagation on all iBGP sessions:** Verify `send-community both` (or `standard` + `extended` + `large`) is enabled on every edge-to-RR and RR-to-edge session (IOS-XE does **not** send communities by default!).
3. **Roll out ingress scrub + tagging first:** Deploy ingress policies on edge routers and confirm tags appear on RRs (`show bgp community 64500:1300`).
4. **Roll out egress matching + stripping:** Switch egress policies to match `64500:1000` + `64500:1100` (valley-free) and action tags, stripping internal `64500:*` tags on export.

### 3. Designing or Migrating OSPF / IS-IS Underlay with BFD
1. **Standardize IGP parameters:** Align OSPF reference-bandwidth / area types / MTU / SHA-256 keys, or IS-IS `level-2-only` / `metric-style wide` / `multi-topology` / `point-to-point` / `overload-bit on-startup wait-for-bgp`.
2. **Verify Layer-2 MTU end-to-end:** Run DF-bit ping (`ping <peer> size 1500 df-bit` or jumbo MTU) before enabling OSPF (ExStart/Exchange hangs on MTU mismatch) or IS-IS (padded hellos drop adjacencies).
3. **Bring up IGP without BFD first:** Confirm `Full` (OSPF) or `Up` (IS-IS) adjacencies and clean SPF convergence.
4. **Enable BFD incrementally:** Start with conservative timers (`300ms x 3`), verify `Up` state in `show bfd neighbors`, then tighten only on confirmed hardware-offloaded links.

### 4. Diagnosing RIB-vs-FIB and Forwarding-Plane Discrepancies
1. **Isolate control plane:** Inspect protocol table (`show bgp <pfx>` / `show ip ospf database`) and RIB (`show ip route <pfx>`). Check for `rib-failure`, unreachable next-hop, or unexpected AD/preference winner.
2. **Inspect software FIB / CEF:** Run `show ip cef <pfx> detail` (IOS-XE), `show cef <pfx> detail` (IOS-XR), `show forwarding ipv4 route <pfx>` (NX-OS), or `show route forwarding-table destination <pfx>` (Junos). Check for `glean`, `drop`, `Null0`, or missing ECMP paths.
3. **Inspect hardware FIB & TCAM:** Check ASIC route entry and hardware LPM/TCAM utilization counters.
4. **Check uRPF & ECMP hash:** Verify interface uRPF drop counters (`show ip interface` / `show cef interface`) and run `exact-route` / `routing hash` for the affected 5-tuple.
5. **Diff bulk dumps offline:** Export normalized RIB and FIB tables and run `scripts/rib_fib_diff.py` to surface every missing, stale, or degraded prefix.

---

## Configuration Examples

All examples use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), and RFC 5398 documentation ASNs (`64500`, `64510`).

### Cisco IOS-XE (eBGP + Community Policy + Max-Prefix + BFD + OSPFv2 NSSA)
```ios
ip bgp-community new-format
!
interface GigabitEthernet0/0/1
 description Transit-AS64510
 ip address 198.51.100.1 255.255.255.252
 bfd interval 100 min_rx 100 multiplier 3
 no ip redirects
!
interface GigabitEthernet0/0/2
 description Core-OSPF-P2P
 ip address 198.51.100.5 255.255.255.252
 ip ospf network point-to-point
 ip ospf authentication key-chain KC-OSPF-SHA256
 bfd interval 100 min_rx 100 multiplier 3
!
router ospf 100
 router-id 192.0.2.1
 auto-cost reference-bandwidth 1000000
 passive-interface default
 no passive-interface GigabitEthernet0/0/2
 area 10 nssa no-summary
 area 10 range 192.0.2.0 255.255.255.0
 bfd all-interfaces
 network 192.0.2.1 0.0.0.0 area 0
 network 198.51.100.4 0.0.0.3 area 0
!
router bgp 64500
 bgp router-id 192.0.2.1
 bgp log-neighbor-changes
 bgp deterministic-med
 bgp graceful-restart
 neighbor 198.51.100.2 remote-as 64510
 neighbor 198.51.100.2 password <REDACTED_BGP_KEY>
 neighbor 198.51.100.2 fall-over bfd
 neighbor 192.0.2.100 remote-as 64500
 neighbor 192.0.2.100 update-source Loopback0
 !
 address-family ipv4 unicast
  neighbor 198.51.100.2 activate
  neighbor 198.51.100.2 maximum-prefix 50000 80 restart 15
  neighbor 198.51.100.2 route-map RM-TRANSIT-IN in
  neighbor 198.51.100.2 route-map RM-TRANSIT-OUT out
  neighbor 192.0.2.100 activate
  neighbor 192.0.2.100 send-community both
  neighbor 192.0.2.100 next-hop-self
  maximum-paths ibgp 4
 exit-address-family
```
*(See [bgp-policy-and-community-design.md](references/bgp-policy-and-community-design.md) for the referenced `RM-TRANSIT-IN` and `RM-TRANSIT-OUT` route-map blocks.)*

### Cisco IOS-XR (BGP Route Reflector + Add-Path + BFD + IS-IS L2 Wide/MT)
```iosxr
router isis CORE
 is-type level-2-only
 net 49.0001.1920.0002.0001.00
 set-overload-bit on-startup wait-for-bgp
 address-family ipv4 unicast
  metric-style wide
 !
 address-family ipv6 unicast
  metric-style wide
 !
 interface Loopback0
  passive
  address-family ipv4 unicast
  address-family ipv6 unicast
 !
 interface GigabitEthernet0/0/0/0
  point-to-point
  bfd minimum-interval 50
  bfd multiplier 3
  bfd fast-detect ipv4
  address-family ipv4 unicast
  address-family ipv6 unicast
!
router bgp 64500
 bgp router-id 192.0.2.100
 bgp graceful-restart
 address-family ipv4 unicast
  additional-paths receive
  additional-paths send
  additional-paths selection route-policy RPL-ADDPATH-ALL
 !
 neighbor-group NG-RR-CLIENTS
  remote-as 64500
  update-source Loopback0
  address-family ipv4 unicast
   route-reflector-client
  !
 !
 neighbor 192.0.2.1
  use neighbor-group NG-RR-CLIENTS
 !
 neighbor 198.51.100.2
  remote-as 64510
  bfd fast-detect
  bfd minimum-interval 100
  bfd multiplier 3
  address-family ipv4 unicast
   route-policy RPL-TRANSIT-IN(64500:2101) in
   route-policy RPL-TRANSIT-OUT out
   maximum-prefix 50000 80 restart 15
```

### Juniper Junos (BGP + IS-IS L2 Wide-Metrics + BFD)
```junos
protocols {
    isis {
        level 1 disable;
        level 2 wide-metrics-only;
        overload timeout 300;
        topologies ipv6-unicast;
        interface lo0.0 {
            passive;
        }
        interface xe-0/0/0.0 {
            point-to-point;
            family inet {
                bfd-liveness-detection {
                    minimum-interval 100;
                    multiplier 3;
                }
            }
        }
    }
    bgp {
        graceful-restart;
        group EBGP-TRANSIT {
            type external;
            import POL-TRANSIT-IN;
            export POL-TRANSIT-OUT;
            bfd-liveness-detection {
                minimum-interval 100;
                multiplier 3;
            }
            neighbor 198.51.100.2 {
                peer-as 64510;
                authentication-key "<REDACTED_BGP_KEY>";
                family inet {
                    unicast {
                        prefix-limit {
                            maximum 50000;
                            teardown 80 idle-timeout 15;
                        }
                    }
                }
            }
        }
    }
}
```

### Arista EOS (eBGP + BFD + Max-Routes + ECMP)
```eos
interface Ethernet1
   no switchport
   ip address 198.51.100.1/30
   bfd interval 100 min-rx 100 multiplier 3
!
router bgp 64500
   router-id 192.0.2.1
   no bgp default ipv4-unicast
   bgp bestpath d-path
   maximum-paths 4 ecmp 4
   neighbor 198.51.100.2 remote-as 64510
   neighbor 198.51.100.2 bfd
   neighbor 198.51.100.2 maximum-routes 50000 warning-limit 80 percent
   neighbor 198.51.100.2 send-community standard extended large
   !
   address-family ipv4
      neighbor 198.51.100.2 activate
      neighbor 198.51.100.2 route-map RM-TRANSIT-IN in
      neighbor 198.51.100.2 route-map RM-TRANSIT-OUT out
```
*(Note: On Arista EOS, `no bgp default ipv4-unicast` is recommended so address-families are activated explicitly. Omit `bgp bestpath d-path` unless running EVPN D-PATH.)*

### Cisco NX-OS (eBGP + BFD + Max-Prefix + OSPFv3 IPv6)
```nxos
feature bgp
feature bfd
feature ospfv3
!
interface Ethernet1/1
  no switchport
  ip address 198.51.100.1/30
  ipv6 address 2001:db8:ffff::1/126
  ipv6 router ospfv3 CORE area 0.0.0.0
  ospfv3 network point-to-point
  ospfv3 bfd
  bfd interval 100 min_rx 100 multiplier 3
  no shutdown
!
router ospfv3 CORE
  router-id 192.0.2.1
  address-family ipv6 unicast
    auto-cost reference-bandwidth 1000 Gbps
!
router bgp 64500
  router-id 192.0.2.1
  bestpath med missing-as-worst
  graceful-restart
  neighbor 198.51.100.2
    remote-as 64510
    bfd
    password <REDACTED_BGP_KEY>
    address-family ipv4 unicast
      send-community both
      route-map RM-TRANSIT-IN in
      route-map RM-TRANSIT-OUT out
      maximum-prefix 50000 80 restart 15
```

---

## Verification & Troubleshooting

### Exact Verification Commands by Platform

| Check | Cisco IOS-XE | Cisco IOS-XR | Cisco NX-OS | Juniper Junos | Arista EOS |
|---|---|---|---|---|---|
| **BGP Summary** | `show bgp ipv4 unicast summary` | `show bgp ipv4 unicast summary` | `show bgp ipv4 unicast summary` | `show bgp summary` | `show ip bgp summary` |
| **BGP Prefix Detail** | `show bgp ipv4 unicast <pfx>` | `show bgp ipv4 unicast <pfx>` | `show bgp ipv4 unicast <pfx>` | `show route protocol bgp <pfx> extensive` | `show ip bgp <pfx>` |
| **OSPF Neighbors** | `show ip ospf neighbor` | `show ospf neighbor` | `show ip ospf neighbors` | `show ospf neighbor` | `show ip ospf neighbor` |
| **IS-IS Adjacencies** | `show isis neighbors` | `show isis neighbors` | `show isis adjacency` | `show isis adjacency` | `show isis neighbors` |
| **BFD Sessions** | `show bfd neighbors details` | `show bfd session` | `show bfd neighbors details` | `show bfd session extensive` | `show bfd peers detail` |
| **RIB Entry** | `show ip route <pfx>` | `show route <pfx> detail` | `show ip route <pfx>` | `show route <pfx> detail` | `show ip route <pfx> detail` |
| **Software FIB / CEF** | `show ip cef <pfx> detail` | `show cef <pfx> detail` | `show forwarding ipv4 route <pfx>` | `show route forwarding-table destination <pfx>` | `show ip route <pfx> detail` |
| **Hardware FIB / TCAM** | `show platform software fed switch active ip route <pfx>` (Cat9k) | `show cef <pfx> hardware egress detail location <node>` | `show hardware internal forwarding lpm-routing-table` | `show route summary` + PFE check | `show platform fap ip route <pfx>` (DNX) |

**Healthy baseline indicators:**
- BGP peers in `Established` state (numeric `State/PfxRcd` > 0, no flapping uptime, `max-prefix` below 80%).
- OSPF neighbors in `FULL/-` (on P2P links) or `FULL/DR`; IS-IS adjacencies `Up` at Level-2 with `OL` bit `0` in steady state.
- BFD sessions `Up` with negotiated Tx/Rx matching policy and zero unexpected state transitions.
- RIB next-hop matches software FIB and hardware FIB with resolved L2 rewrite (not `glean`/`drop`) and expected ECMP path count.

### Symptom -> Cause -> Check -> Fix

| Symptom | Likely Cause | Check Command | Fix |
|---|---|---|---|
| BGP `Established` but 0 prefixes sent/received | IOS-XR RFC 8212 missing RPL; or inbound prefix-list/route-map deny; or AF not activated | `show bgp neighbor <ip> received-routes` / `advertised-routes` | Apply explicit inbound/outbound policy and activate AF |
| BGP route shows `r>` (`rib-failure`) | Lower-AD route (static/OSPF/IS-IS) already in RIB | `show bgp ipv4 unicast rib-failure` / `show ip route <pfx>` | Remove conflicting static/IGP route or align AD/preference |
| iBGP route present in BGP table, not best (`inaccessible`) | Next-hop is eBGP link IP not in IGP, or missing `next-hop-self` | `show bgp ipv4 unicast <pfx>` + `show ip route <nh>` | Configure `next-hop-self` on edge iBGP peers toward RRs |
| OSPF stuck in `EXSTART`/`EXCHANGE` | Interface MTU mismatch (or unicast blocked) | `show ip ospf interface <if>` + `ping <ip> size 1500 df-bit` | Fix L2/L3 MTU end-to-end (avoid `mtu-ignore` workaround) |
| IS-IS adjacency `Up` but IPv4/IPv6 routes missing | Narrow vs. wide metric mismatch, or single-topology IPv6 gap | `show isis database detail` / `show isis topology` | Standardize `metric-style wide` and `multi-topology` everywhere |
| Periodic BGP/IGP flaps under load | CPU-punted BFD timers too aggressive (`50ms` in software) | `show bfd neighbors details` (check local/remote diagnostic) | Relax software BFD to `300ms x 3` or verify HW offload |
| Prefix in `show ip route`, packets blackholed | Hardware TCAM full, FIB `glean`/unresolved, or stale linecard FIB | `show ip cef <pfx> detail` + hardware FIB / TCAM utilization | Summarize/filter prefixes to fit TCAM; resolve ARP/ND; clear stale FIB |
| Asymmetric traffic silently dropped on edge | Strict uRPF enabled on multi-homed interface | `show ip interface <if>` / `show cef interface <if>` (RPF drops) | Switch to loose uRPF (without `allow-default`) or feasible-path |

---

## Common Pitfalls

- **Forgetting `send-community` on Cisco IOS-XE iBGP sessions:** IOS-XE strips standard and extended communities by default unless `send-community both` is configured—silently breaking community-based egress policies.
- **IOS-XR eBGP implicit deny (RFC 8212):** An eBGP neighbor on IOS-XR without both `route-policy ... in` and `route-policy ... out` will neither accept nor advertise any prefixes.
- **Cross-vendor AD mismatch (Cisco vs. Junos):** eBGP (`20`) beats OSPF (`110`) on Cisco/EOS, whereas OSPF (`10`) beats eBGP (`170`) on Junos—causing unexpected loops or asymmetry when prefixes overlap.
- **Forgetting `bgp deterministic-med`:** Without it on IOS-XE/NX-OS, MED evaluation depends on route arrival order, producing non-deterministic path selection after flaps.
- **Leaving IS-IS overload bit set after maintenance:** Forgetting to remove manual `set-overload-bit` / `overload` permanently diverts transit traffic off a core router.
- **Multihop BFD faster than IGP convergence:** Running 150ms multihop BFD on iBGP loopbacks tears down iBGP during a 300ms IGP link failover instead of letting IGP reroute seamlessly.
- **Comparing RIB alone during an outage:** Always check software FIB (`show ip cef` / `show route forwarding-table`) and hardware TCAM counters; a healthy RIB can mask a full ASIC LPM table.

---

## Output Format

When producing a routing design, change package, or troubleshooting report, deliver:
1. **Design / Root-Cause Summary:** Concise technical summary of the topology, policy logic, or fault isolation.
2. **Assumptions & Platform Scope:** Exact NOS, software versions, ASN/prefix plan, and default-behavior notes.
3. **Pre-Check Commands:** Read-only commands to capture baseline neighbor, RIB, FIB, and TCAM state.
4. **Per-Device Configuration:** Syntactically valid, copy-paste-ready config blocks per device with redacted secrets.
5. **Verification Commands & Expected Healthy State:** Post-change checks for control plane and forwarding plane.
6. **Rollback Procedure:** Exact native rollback command (`commit confirmed`, `configure replace`, `checkpoint`, `configure session`) plus traffic-drain steps (`GRACEFUL_SHUTDOWN` / IS-IS overload bit).

---

## Helper Scripts

Both scripts require Python 3.9+ (standard library only) and include `--demo` modes for offline verification:

- **RIB-vs-FIB Diff (`scripts/rib_fib_diff.py`):** Compares normalized RIB and FIB dumps (CSV, text, or JSON; IPv4 & IPv6) and flags missing FIB entries, stale FIB entries, next-hop mismatches, ECMP degradation, blackhole/drop mismatches, and unresolved `glean` adjacencies.
  ```bash
  python scripts/rib_fib_diff.py --demo
  python scripts/rib_fib_diff.py --rib rib.csv --fib fib.csv --ignore-connected --format json
  ```
- **BGP Best-Path Explainer (`scripts/bgp_bestpath_explainer.py`):** Evaluates candidate BGP paths from JSON across Cisco, Junos, or RFC 4271 profiles, printing eligibility rejections, step-by-step eliminations, the winning path, and ECMP multipath candidates.
  ```bash
  python scripts/bgp_bestpath_explainer.py --demo
  python scripts/bgp_bestpath_explainer.py --input candidates.json --vendor junos --always-compare-med --multipath-max 2
  ```

---

## References

### Local Deep-Dive Guides
- [BGP Policy, Architecture, and Community-Based Traffic Control](references/bgp-policy-and-community-design.md)
- [IGP Design (OSPFv2/v3, IS-IS) and BFD Engineering](references/igp-ospf-isis-and-bfd.md)
- [RIB vs. FIB Architecture and Forwarding-Plane Troubleshooting](references/rib-fib-and-forwarding-troubleshooting.md)

### Standards & Vendor Documentation
- **BGP:** RFC 4271 (BGP-4), RFC 4456 (Route Reflection), RFC 5065 (Confederations), RFC 1997 / 4360 / 8092 (Standard/Extended/Large Communities), RFC 4724 (Graceful Restart), RFC 7911 (Add-Path), RFC 7999 (BLACKHOLE), RFC 8212 (Default eBGP Policy), RFC 8326 (Graceful Shutdown).
- **IGP & BFD:** RFC 2328 (OSPFv2), RFC 3101 (OSPF NSSA), RFC 5340 / 5838 (OSPFv3), RFC 5709 (OSPFv2 HMAC-SHA), ISO/IEC 10589 & RFC 5305 (IS-IS Wide Metrics), RFC 5120 (IS-IS Multi-Topology), RFC 3277 (IS-IS Overload Bit), RFC 5880 / 5881 / 5883 (BFD & Multihop BFD), RFC 3704 (uRPF).
- **Vendor Guides:** Cisco IOS-XE IP Routing Configuration Guide; Cisco IOS-XR Routing Configuration Guide (RPL, BGP, IS-IS, CEF); Juniper Junos Routing Protocols & Routing Policy User Guides; Arista EOS BGP/IS-IS/BFD Configuration Manual.
