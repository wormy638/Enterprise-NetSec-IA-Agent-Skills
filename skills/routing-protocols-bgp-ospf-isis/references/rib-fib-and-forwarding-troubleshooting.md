# RIB vs. FIB Architecture and Forwarding-Plane Troubleshooting

A route present in BGP or OSPF does not guarantee packets will be forwarded correctly. Packets follow the **hardware FIB** programmed into the ASIC/NPU—not the control-plane RIB. This reference details how routes move from protocol tables to hardware TCAM/LPM tables and how to diagnose discrepancies across Cisco IOS-XE, IOS-XR, NX-OS, Juniper Junos, and Arista EOS.

---

## 1. Control Plane vs. Data Plane Pipeline

```
Protocol RIBs (BGP Loc-RIB, OSPF LSDB->RIB, IS-IS RIB, Static)
       │  (Selected by Longest Prefix Match, then Admin Distance / Route Preference)
       ▼
Global / VRF RIB (Routing Information Base — Control Plane)
       │  (Recursive next-hop resolution + ECMP flattening + adjacency binding)
       ▼
Software FIB / CEF (Forwarding Information Base — RP / Route Engine)
       │  (IPC / Netlink / PD-FIB download to linecards / NPU / ASIC)
       ▼
Hardware FIB (LPM Table / TCAM / Adjacency & Next-Hop ECMP Groups — Data Plane)
```

**Key diagnostic principle:** Always inspect **all three layers** (Protocol table -> RIB -> Software FIB -> Hardware FIB) when traffic is blackholed or taking an unexpected path despite the routing table looking "normal."

---

## 2. Administrative Distance / Route Preference Comparison

When two protocols advertise the **exact same prefix and mask length**, the router installs the route with the **lowest** Administrative Distance (Cisco/EOS) or Route Preference (Junos) into the RIB. (Longest Prefix Match always wins before AD/Preference is consulted.)

| Route Source | Cisco IOS-XE / NX-OS | Cisco IOS-XR | Juniper Junos | Arista EOS |
|---|---|---|---|---|
| Directly Connected | 0 | 0 | 0 (`Direct`) | 0 |
| Static | 1 | 1 | 5 (`Static`) | 1 |
| eBGP | 20 | 20 | 170 (`BGP`) | 20 |
| OSPF (Internal) | 110 | 110 | 10 (`OSPF`) | 110 |
| OSPF (External) | 110 | 110 | 150 (`OSPF AS Ext`) | 110 |
| IS-IS (L1 Internal) | 115 | 115 | 15 | 115 |
| IS-IS (L2 Internal) | 115 | 115 | 18 | 115 |
| IS-IS (L1/L2 External) | 115 | 115 | 160 / 165 | 115 |
| iBGP | 200 | 200 | 170 (`BGP`) | 200 |

**Critical cross-vendor trap:** Junos assigns **170** to *both* eBGP and iBGP (differentiating them inside BGP best-path, not via RIB preference) and gives OSPF Internal (`10`) and IS-IS Internal (`15`/`18`) **better** preference than eBGP (`170`). On Cisco/EOS, eBGP (`20`) beats OSPF (`110`) and IS-IS (`115`). Mixed Cisco/Junos backbones that redistribute or overlap prefixes between IGP and eBGP can suffer asymmetric routing or routing loops if preference/AD is not aligned.

---

## 3. Recursive Next-Hop Resolution and Hierarchical FIB

- An iBGP route for `203.0.113.0/24` typically carries a `NEXT_HOP` equal to the egress router's loopback (`192.0.2.10`).
- The router must **recursively resolve** `192.0.2.10` via the IGP (OSPF/IS-IS) to find the directly connected next-hop IP and egress interface (`198.51.100.2` via `Ethernet1/1`), plus the Layer-2 MAC adjacency from ARP/ND.
- **Hierarchical FIB (BGP PIC Core):** Modern IOS-XE, IOS-XR, NX-OS, Junos, and EOS store BGP prefixes pointing to an indirect **next-hop object** (e.g., `192.0.2.10`), which in turn points to the IGP egress adjacency. If a core link fails and IGP updates `192.0.2.10` to a new interface, **all 1,000,000 BGP prefixes converge in O(1) time** by updating a single pointer rather than rewriting every prefix in hardware.
- **Common recursive failures:**
  - **RIB-failure (`r>` in `show bgp`):** BGP selected a best path, but the RIB already has a lower-AD route (e.g., static or OSPF) for the same prefix.
  - **Inaccessible next-hop:** The BGP next-hop is missing from the IGP RIB, or resolves through a `Null0`/discard route, or resolves only through a default route when recursive resolution via default is disabled.
  - **Glean adjacency:** FIB points to a directly connected subnet, but the host ARP/ND entry is unresolved; packets are punted to CPU to trigger ARP/ND (rate-limited, causing initial packet loss or DoS vulnerability).

---

## 4. CEF / FIB / Hardware TCAM Programming

### Why RIB and Hardware FIB Diverge
1. **TCAM / LPM Exhaustion:** Full Internet tables (~950k+ IPv4 + ~220k+ IPv6 prefixes) exceed the hardware LPM/TCAM capacity of campus switches and small DC ToRs (which may hold 16k-128k routes). When full, the RIB still displays all routes, but hardware FIB installation fails—dropping traffic or punting to CPU.
2. **Linecard / NPU IPC Desync:** Rare software defects leave a stale next-hop or missing prefix on one linecard/ASIC while the Route Processor RIB and software FIB are correct.
3. **Unresolved Adjacency / Incomplete Rewrite:** Next-hop IP is reachable in RIB, but L2 rewrite (MAC/VLAN/MPLS label) failed to program in hardware.
4. **ECMP Table Exhaustion:** ASICs have finite ECMP group/member tables; exceeding them causes paths to collapse to a single next-hop or fail programming.

### Vendor Command Matrix: RIB vs. Software FIB vs. Hardware FIB

| Platform | RIB Command | Software FIB / CEF Command | Hardware / ASIC FIB Command |
|---|---|---|---|
| **Cisco IOS-XE** | `show ip route <pfx>`<br>`show ipv6 route <pfx>` | `show ip cef <pfx> detail`<br>`show ip cef exact-route <src> <dst>` | `show platform software fed switch active ip route <pfx>` (Catalyst 9k)<br>`show platform hardware qfp active feature cef-mpls prefix ip <pfx>` (ASR1k/C8k) |
| **Cisco IOS-XR** | `show route <pfx> detail` | `show cef <pfx> detail`<br>`show cef exact-route <src> <dst>` | `show cef <pfx> hardware egress detail location <node>` |
| **Cisco NX-OS** | `show ip route <pfx>` | `show forwarding ipv4 route <pfx> detail` | `show forwarding ipv4 route <pfx> module <slot>`<br>`show hardware internal forwarding lpm-routing-table` (platform-dependent) |
| **Juniper Junos** | `show route <pfx> extensive` | `show route forwarding-table destination <pfx> extensive` | PFE shell (diagnostic, vendor-guided): `request pfe execute target fpc0 command "show route ip prefix <pfx>"` |
| **Arista EOS** | `show ip route <pfx> detail` | `show ip route <pfx> detail` (kernel/FIB sync) | `show platform fap ip route <pfx>` (Jericho/StrataDNX) or `show platform trident l3 routes` (Trident/Tomahawk) |

*Note:* Hardware-level `show platform ...` commands vary by exact silicon family (QFP, UADP/FED, Jericho/DNX, Broadcom Trident/Tomahawk, Juniper Trio/Express). Always confirm the exact subcommand with `?` on the target hardware.

---

## 5. ECMP Hashing and Polarization

- **Per-flow hashing:** Routers hash packet headers (typically L3 src/dst IP + L4 src/dst port + protocol) to select an ECMP bucket so packets of the same TCP/UDP flow stay in order.
- **ECMP Polarization:** If every router in a multi-stage network (e.g., Leaf -> Spine -> Core) uses the exact same hash algorithm and seed, flows that hash to link 1 at hop 1 also hash to link 1 at hop 2, leaving parallel links underutilized.
  - **Fix:** Enable per-box unique hash seeds (Cisco CEF `ip cef load-sharing algorithm include-ports source destination` with universal ID; Junos `forwarding-options hash-key`; EOS `load-balance policies`).
- **Testing exact ECMP path selection:**
  - IOS-XE / IOS-XR: `show ip cef exact-route <src-ip> <dst-ip>` / `show cef exact-route <src-ip> <dst-ip>`
  - NX-OS: `show routing hash <src-ip> <dst-ip> ip-proto <proto> <src-port> <dst-port>`
  - EOS: `show load-balance destination <dst-ip> source <src-ip> ...`

---

## 6. uRPF (Unicast Reverse Path Forwarding — RFC 3704)

uRPF validates the **source IP** of an incoming packet against the FIB before forwarding:

| Mode | Check Performed | Safe Deployment Scope | Failure Risk |
|---|---|---|---|
| **Strict** | Source IP must exist in FIB **and** best path egress interface must equal packet's ingress interface. | Single-homed customer edge links only. | **Drops valid traffic** whenever asymmetric routing occurs (multi-homed peers, IXPs, dual-ISP edges). |
| **Loose** | Source IP must exist *anywhere* in FIB (any non-drop interface). | Multi-homed edges, peering/transit borders. | Ineffective if a `0.0.0.0/0` default route exists unless `allow-default` is **not** set. |
| **Feasible-Path Strict** | Source IP must match *any* feasible/alternate path in FIB/RIB pointing out the ingress interface (not just the single best path). | Multi-homed customer edges with symmetric prefixes. | Requires platform support (e.g., Junos `feasible-paths`; IOS-XR `allow-self-ping` / feasible). |

**uRPF + Source-Based RTBH:** In loose mode, if a source IP resolves to a `Null0` / `discard` adjacency in the FIB (injected via RTBH community `64500:666`), uRPF drops packets sourced from that IP at line rate.

**Verification commands:**
- IOS-XE: `show ip interface <if> | include verify` and `show ip traffic | include RPF`
- IOS-XR: `show cef interface <if>` (check `RPF` flags and drop counters)
- Junos: `show interfaces <if> extensive | match rpf`
- EOS: `show ip interface <if>` (verify `uRPF` status and drop counter)
