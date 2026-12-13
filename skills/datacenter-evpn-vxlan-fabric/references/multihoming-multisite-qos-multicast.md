# Multihoming, Multi-Pod/Multi-Site, QoS, and Multicast in EVPN-VXLAN

This reference covers host multihoming models, fabric interconnection architectures, data center QoS (including lossless RoCEv2 awareness), and multicast in EVPN-VXLAN fabrics.

---

## 1. Host Multihoming: MLAG/vPC vs EVPN-MH (ESI Active-Active)

Servers and appliances require dual-homed LACP port-channels to survive a ToR/leaf failure. Two models dominate production fabrics:

| Attribute | MLAG / Cisco vPC (Anycast VTEP) | EVPN Multihoming (RFC 7432 / ESI-LAG) |
|---|---|---|
| **Peer-Link Required?** | Yes (dedicated inter-switch peer-link + keepalive) | **No** (control plane synchronized via BGP EVPN Type 1 & Type 4 over the spines) |
| **Max Redundancy Group** | 2 leaves (pair only) | 2, 3, or 4+ leaves (N-way active-active) |
| **VTEP Addressing** | Shared secondary **Anycast VTEP IP** on Loopback1 for vPC/MLAG pair | Each leaf uses its own unique VTEP IP; remote leaves ECMP using EVPN Type 1 Aliasing |
| **BUM Split-Horizon** | Hardware peer-link loop prevention + vPC rules | EVPN Type 4 **Designated Forwarder (DF)** election + Type 1 ESI Label split-horizon |
| **Failover Behavior** | Fast local convergence; peer-link failure triggers dual-active detection | Mass MAC withdrawal via Type 1 Per-ES A-D route withdrawal |
| **Vendor Maturity** | Universal on NX-OS (vPC), EOS (MLAG); mature for L2+L3+multicast | Native on Junos (QFX), EOS (EVPN-MH), FRR/SONiC, NX-OS 10.x (ESI-MH has platform/feature caveats vs vPC) |
| **Orphan Port Caveat** | Supported, but traffic to orphan ports can traverse peer-link if asymmetric | No peer-link exists; single-homed hosts use `ESI = 0` and forward directly |

### Critical Operational Gotchas
- **NX-OS vPC + VXLAN**: Must configure `ip address <primary>/32` and `ip address <anycast-vip>/32 secondary` on the NVE source loopback (`loopback1`), plus `peer-gateway` and `ip arp synchronize` under `vpc domain`. Both vPC peers **must** advertise the `/32` secondary VIP into the underlay IGP/BGP with equal cost.
- **Arista MLAG + VXLAN**: Both MLAG peers share the identical `Loopback1` IP (primary, not secondary) as the `vxlan source-interface`. The MLAG peer-link carries VXLAN-destined traffic only during uplink failure (via `mlag` virtual VTEP / underlay backup path).
- **EVPN-MH (ESI)**: Every multi-homed LACP bundle must have a globally unique 10-byte **ESI** (e.g., Type 0 manual `00:11:22:33:44:55:66:77:88:99` or Type 3 auto-derived from LACP System-ID + Admin Key) configured identically on all leaves attached to that host. Mismatched ESIs cause duplicate BUM frames and MAC flapping!

---

## 2. Multi-Pod vs Multi-Site Fabric Interconnection

| Model | Control Plane Boundary | Data Plane Boundary | Failure Domain | Use Case |
|---|---|---|---|---|
| **Multi-Pod** | Single stretched EVPN control plane (shared RR/Super-Spines or full-mesh across pods) | Direct VTEP-to-VTEP VXLAN tunnels end-to-end across Inter-Pod Network (IPN) | **Shared** BUM and EVPN control plane across pods | Single metro campus / adjacent data halls with high-bandwidth, low-latency dark fiber |
| **Multi-Site** | **Independent** EVPN control plane per site; **Border Gateways (BGWs)** terminate local EVPN and peer eBGP EVPN over DCI | **Stitching / Re-encapsulation** at BGWs (site-local VTEP -> BGW Anycast VIP -> remote BGW Anycast VIP -> remote VTEP) | **Isolated** per site (BUM storms, ARP floods, and IGP/underlay flaps stay local) | Geo-distributed data centers, DR sites, or strict blast-radius isolation |

### Multi-Site Design Essentials (e.g., NX-OS EVPN Multi-Site, EOS EVPN Gateway)
- **BGW Anycast VIP**: Multiple BGWs per site share a **Site-External Anycast VIP** (`multisite border-gateway interface loopback100` on NX-OS) so remote sites see a single ECMP next-hop per site.
- **BUM Control**: Only one BGW per site (elected via Designated Forwarder / BGW DF election) forwards flooded BUM frames across the DCI to prevent duplicate replication.
- **Route-Target & Next-Hop Rewrite**: BGWs rewrite the BGP EVPN next-hop to their Site-External VIP and re-originate routes with the site's Route-Targets, optionally filtering L2VNIs so only explicitly stretched VLANs cross the DCI (prefer L3-only Type 5 DCI whenever possible).

---

## 3. Data Center QoS & Lossless RoCEv2 Awareness

### Standard Enterprise Fabric QoS (Lossy IP/Ethernet)
1. **Trust Boundary**: Trust DSCP (not CoS, since routed VXLAN links strip inner 802.1Q tags) at the server-facing leaf ingress port, or classify/remark untrusted server traffic on ingress.
2. **Inner-to-Outer DSCP Copy (Uniform Mode)**: On VXLAN encapsulation, copy the inner IP DSCP to the outer IP header DSCP so underlay spines can queue and prioritize encapsulated traffic without inspecting inner headers.
   - **NX-OS**: Enabled by default in Uniform mode on Nexus 9000 (configurable via `qos` policy / `set dscp` or `pipe` mode if outer marking must stay fixed).
   - **EOS**: Default copies inner DSCP to outer DSCP (`vxlan qos dscp ...` or default map).
   - **Junos**: Requires explicit `vxlan-encap` rewrite/classifier or `uniform` QoS profile on QFX platforms.
3. **Baseline Queue Allocation (4–8 Queues)**:
   - **Control Plane / Network Control** (DSCP CS6/CS7 — BGP, BFD, OSPF, LACP): Strict Priority or guaranteed bandwidth queue; protect with CoPP (Control Plane Policing).
   - **Real-Time / Low-Latency** (DSCP EF): Strict Priority with policer (cap at 10–20% link bandwidth to prevent queue starvation).
   - **Mission-Critical / Storage / Replication** (DSCP AF31/AF41/CS4): Weighted bandwidth (e.g., 30–40%) with WRED/ECN.
   - **Best-Effort / Default** (DSCP 0) & **Scavenger** (DSCP CS1): Remaining bandwidth.

### Lossless Fabric Awareness (RoCEv2 / AI-ML / NVMe-oF)
RDMA over Converged Ethernet v2 (RoCEv2) runs over UDP/IP (port 4791) and suffers severe throughput collapse on even 0.1% packet loss. Supporting RoCEv2 on an EVPN-VXLAN fabric requires end-to-end **DCQCN** (Data Center Quantized Congestion Notification):
- **DSCP-to-Traffic-Class Mapping**: Typically map DSCP `26` (AF31) or `24` (CS3) to a dedicated lossless queue (e.g., TC 3) and CNP (Congestion Notification Packets) to DSCP `48` (CS6) on a strict-priority queue.
- **ECN (Explicit Congestion Notification)**: Configure WRED with ECN marking (`ecn` enabled, low `min-threshold` and `max-threshold` tuned to switch buffer size) on the lossless queue so switches mark packets *before* buffers fill, signaling the receiver to send CNPs and throttle the sender.
- **PFC (Priority Flow Control, IEEE 802.1Qbb)**: Last-resort pause mechanism on the lossless CoS/TC (usually priority 3). Requires:
  - Identical PFC priority enabled on NIC, leaf access port, and spine-leaf uplinks.
  - **PFC Watchdog** enabled on every switch (`priority-flow-control watch-dog-interval`) to detect and drop traffic from a stuck/deadlocked NIC sending continuous PAUSE frames (preventing fabric-wide head-of-line blocking / pause storms).
  - Adequate ingress headroom buffers (requires deep-buffer or RoCE-validated silicon; do **not** enable PFC casually on small-buffer switches without a buffer calculation).

---

## 4. Multicast in EVPN-VXLAN

Multicast appears in two distinct layers of an EVPN-VXLAN fabric:

### A. Underlay Multicast (For Overlay BUM Transport)
- Alternative to Ingress Replication (Head-End Replication).
- Each L2VNI (or group of L2VNIs) is mapped to an underlay multicast group (e.g., `239.1.1.10`).
- **Underlay Protocol**: **PIM-SM** (with Anycast-RP on spines using MSDP or PIM Anycast-RP RFC 4610) or **PIM BiDir** (avoids `(S,G)` state explosion; widely used on Cisco NX-OS fabrics, though not supported on all merchant silicon / vendors).
- **When to choose**: Choose **Ingress Replication** for small-to-medium fabrics (< 64–128 VTEPs, low BUM rates) to avoid PIM state and RP operations. Choose **Underlay Multicast** for large fabrics or heavy broadcast/multicast workloads (market data, IPTV, large L2 clusters) to avoid ingress leaf replication fan-out bottlenecks.

### B. Overlay / Tenant Multicast (IGMP Snooping & TRM)
- **L2 Tenant Multicast (IGMP/MLD Snooping + EVPN Type 6/7/8)**:
  - Without EVPN multicast routes, tenant multicast floods to all VTEPs in the L2VNI.
  - **RFC 9251** defines **EVPN Type 6** (Selective Multicast Ethernet Tag — SMET) for optimized L2 multicast forwarding only to VTEPs with active IGMP/MLD receivers, and **Type 7/8** (Join/Leave Synch) for syncing IGMP state across EVPN-MH / multi-homed peers.
- **L3 Tenant Multicast (Tenant Routed Multicast — TRM)**:
  - Routes multicast across VLANs within a tenant VRF without needing a centralized external router.
  - **How it works**: Tenant VRF runs PIM-SM/SSM on SVIs; an **underlay Default-MDT multicast group** is assigned to the tenant **L3VNI** (so underlay PIM is required for TRM on NX-OS/EOS).
  - **RP Placement**: Typically **External RP** (behind Border Leaves), **Anycast RP on Border Leaves**, or **Distributed Anycast RP on all Leaves** (NX-OS `ip pim rp-address` on loopback in tenant VRF with BGP MVPN SAFI 5 / RFC 6514 or EVPN Type 6 signaling).
  - **SSM (Source-Specific Multicast, `232.0.0.0/8`)**: Eliminates the RP entirely when applications support IGMPv3/MLDv2 `(S,G)` joins—prefer SSM whenever the application stack supports it.
