# Enterprise SD-WAN Vendor Architectures, Routing Integration, and Migration

This reference provides a technical comparison of major enterprise SD-WAN control/data planes, DC/Hub routing integration patterns, MPLS coexistence/migration workflows, and high-availability (HA) designs.

## 1. Vendor Control-Plane and Data-Plane Architecture Matrix

| Capability | Cisco Catalyst SD-WAN (Viptela) | Fortinet Secure SD-WAN | Palo Alto Prisma SD-WAN (CloudGenix) | HPE Aruba EdgeConnect (Silver Peak) | VMware VeloCloud (Arista/Broadcom) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Management Plane** | Catalyst SD-WAN Manager (vManage) | FortiManager (or local FortiGate GUI/CLI) | Strata Cloud Manager / Prisma SD-WAN Portal | Aruba Orchestrator | VeloCloud Orchestrator (VCO) |
| **Control Plane** | Catalyst SD-WAN Controller (vSmart) running OMP over DTLS/TLS | BGP (iBGP/eBGP) over IPsec/ADVPN overlays | Cloud-hosted Controller; control channel over TLS | Orchestrator-assisted route/tunnel exchange + BGP/OSPF | Cloud-hosted Controllers + SD-WAN Gateways (VCMP) |
| **Orchestration / Auth** | Catalyst SD-WAN Validator (vBond) | FortiGate PKI / PSK + FortiManager | Cloud-managed certificate onboarding | Orchestrator certificate/key distribution | VCO activation keys + certificates |
| **Data-Plane Overlay** | IPsec (default) or GRE between TLOCs | IPsec (IKEv2) + ADVPN dynamic spoke-to-spoke | Secure Fabric Links (SFL) over IPsec | IPsec tunnels grouped into Business Intent Overlays (BIO) | VCMP (VeloCloud Multipath Protocol) over UDP 2426 |
| **Path Probing & SLA** | BFD inside IPsec tunnels (loss, latency, jitter) | Performance SLA (`health-check`: ICMP, HTTP, TWAMP, DNS, TCP-echo) | L7 synthetic + passive flow telemetry (TCP RTT, init failure, jitter) | Continuous tunnel probes + packet loss/latency/jitter | Continuous VCMP probes + per-packet DMPO telemetry |
| **App Identification** | Deep Packet Inspection (NBAR2 / SD-AVC) | ISDB (Internet Service Database) + FortiGuard App Control | Native App-ID (L7 behavioral classification) | First-packet iQ + DPI | DPI + Cloud Gateway app recognition |
| **Segmentation** | Service VPNs (VRFs 1–511, 513–65527); Transport VPN 0; Mgmt VPN 512 | VDOMs and/or VRFs (`vrf` IDs per interface/route) | VRFs / Security Zones + Contexts | Segments (VRFs) mapped to BIOs | Segments (isolated routing tables) |
| **Dynamic Spoke-to-Spoke** | Full mesh or Hub-and-Spoke via OMP TLOC distribution | ADVPN (IKEA/shortcut negotiation via Hub) | Direct VPN mesh or Hub-and-Spoke | Full mesh / Hub-and-Spoke per BIO | Dynamic Branch-to-Branch via Gateway/Hub |

---

## 2. Overlay, Underlay, TLOCs, and Colors

### Underlay Transport Design
- **Dual-Active Transports**: Standard branch design pairs at least two diverse underlays (e.g., MPLS + DIA Broadband, or Dual DIA from different physical last-mile providers, plus optional 5G/LTE backup).
- **Underlay Reachability**: Underlay interfaces only need IP reachability to peer WAN interfaces (for IPsec/GRE/VCMP), controllers, and DNS/NTP. Never leak corporate service-side prefixes into the underlay internet routing table.
- **MTU & Fragmentation**:
  - Standard Ethernet underlay MTU is 1500 bytes.
  - IPsec (ESP + UDP NAT-T) adds 50–73 bytes of overhead; GRE over IPsec adds ~80–100 bytes.
  - Set tunnel interface MTU (typically 1400–1420 bytes) and clamp TCP MSS (typically 1360 bytes) on LAN/tunnel ingress to avoid PMTUD blackholes when ICMP Fragmentation Needed (Type 3, Code 4) is filtered by ISPs.

### Cisco Catalyst SD-WAN TLOCs and Colors
A **TLOC (Transport Locator)** is a 3-tuple: `(System-IP, Color, Encapsulation)`.
- **Private Colors** (`mpls`, `metro-ethernet`, `private1`–`private6`): Control plane assumes private IP addressing; NAT traversal is not assumed between private colors unless configured.
- **Public Colors** (`biz-internet`, `public-internet`, `lte`, `3g`, `default`, `gold`, `silver`, `bronze`, `blue`, `green`, `red`, `custom1`–`custom3`): Control plane exchanges both public (post-NAT) and private (pre-NAT) IPs discovered via vBond STUN.
- **`restrict` Keyword**: By default, a Catalyst SD-WAN edge attempts to build full-mesh IPsec/BFD tunnels from every TLOC to every remote TLOC regardless of color. Apply `restrict` on private-transport TLOCs (such as `mpls`) so the router only forms tunnels with matching-color TLOCs and does not waste BFD sessions trying to reach `biz-internet` from an MPLS-only interface.
- **TLOC Extension**: Connects two dual-homed branch routers over a dedicated L2/L3 link so Router A (attached to MPLS) can reach the ISP attached to Router B (and vice versa), giving both routers visibility to both transports without requiring extra ISP handoffs or public IPs.

### Fortinet Secure SD-WAN Zones, Members, and ADVPN
- **SD-WAN Zones**: Logical groupings of member interfaces (e.g., `virtual-wan-link`, `underlay-inet`, `overlay-hub`). Firewall policies reference SD-WAN zones rather than individual interfaces, allowing seamless failover without rewriting security policy.
- **ADVPN (Auto-Discovery VPN)**:
  1. Spokes establish static IPsec tunnels to Hub(s) and peer via BGP (typically iBGP with Hub as Route Reflector, or eBGP with route-map next-hop preservation).
  2. When Spoke A sends traffic to Spoke B, the first packets transit the Hub.
  3. Hub sends an IKE shortcut offer to Spoke A containing Spoke B's public IP; Spoke A sends a shortcut query to Spoke B and establishes a direct dynamic IPsec tunnel.
  4. Idle shortcuts tear down automatically after `idle-timeout`.

---

## 3. Topology Models: Hub-and-Spoke vs Full Mesh vs Regional Mesh

| Topology | Best Fit | Trade-offs |
| :--- | :--- | :--- |
| **Hub-and-Spoke** | Centralized DC/cloud apps, strict east-west inspection at hub firewalls, small/medium branch count | Adds hub hairpin latency for branch-to-branch traffic; hub bandwidth scales linearly with spoke count |
| **Regional Hub-and-Spoke** | Global enterprises (AMER/EMEA/APAC); hubs interconnected via high-speed backbone or full mesh | Balances latency and tunnel scale; simplifies regional internet/SSE breakout |
| **Full Mesh** | Heavy branch-to-branch voice/video/UCaaS or peer-to-peer workloads | $O(N^2)$ IPsec/BFD tunnel state; hits control-plane and BFD session limits on branch hardware above ~50–100 sites |
| **Hub-and-Spoke + On-Demand Shortcuts (ADVPN / Dynamic Mesh)** | Large scale (500+ sites) with occasional branch-to-branch voice/video | Keeps steady-state tunnel count low while eliminating hairpin latency for active branch-to-branch flows |

---

## 4. DC / Hub Routing Integration (BGP and OSPF)

Integrating an SD-WAN Hub with an existing Data Center core requires strict loop prevention and symmetric path control.

### Key Design Patterns
1. **Prefer eBGP Between SD-WAN Hub and DC Core**:
   - Assign a dedicated private ASN per region/hub (e.g., `65100` for SD-WAN Hub, `65001` for DC Core).
   - Use **BFD** on the Hub-to-Core BGP peering (`fall-over bfd`) for sub-second convergence.
   - Advertise summarized LAN/DC prefixes into the SD-WAN overlay to keep branch RIB/FIB tables small.
2. **Loop Prevention During Redistribution (OMP <-> BGP / OSPF)**:
   - **Cisco Catalyst SD-WAN**:
     - OMP routes carry an `Originator` and `Site-ID`. When redistributing OMP -> BGP toward the DC Core, attach a **Site-of-Origin (SoO)** extended community or a unique BGP community/tag, and set `as-override` only if branches share the same ASN as the DC.
     - On dual-hub DCs, **never** allow Hub 1 to learn an OMP route, advertise it via BGP to the DC Core, and have Hub 2 re-inject it back into OMP with a better metric. Match and deny the SD-WAN SoO/tag on inbound BGP-to-OMP redistribution at both hubs.
     - Cisco OMP sets a default OMP Admin Distance of `251` (IOS-XE SD-WAN) / `250` (vEdge), which is higher than eBGP (`20`), OSPF (`110`), and iBGP (`200`). Plan redistribution and route-preference carefully so DC Core routes do not override overlay routes unintentionally.
   - **Fortinet Secure SD-WAN**:
     - Use BGP communities (`65100:10` for Hub-1 primary, `65100:20` for Hub-2 secondary) and `route-map` filtering on Hub-to-Core peering.
     - Enable `set recursive-next-hop enable` (or proper BGP next-hop-self/unchanged) depending on ADVPN vs non-ADVPN hub design.
   - **OSPF at DC/Hub**:
     - Avoid OSPF between SD-WAN Hub and DC Core if multi-homed hubs exist; OSPF lacks native AS-PATH loop prevention. If OSPF is mandatory, tag redistributed overlay routes (`route-map` with tag e.g. `1000`) and filter that tag inbound on all hubs, and set the SD-WAN OSPF `down-bit` / domain-tag consistently.
3. **Active/Active vs Active/Standby Dual Hubs**:
   - **Active/Standby (Recommended for Stateful Inspection)**: Prefer Hub 1 using higher OMP TLOC preference / lower BGP MED / shorter AS-PATH prepend on Hub 2. Guarantees symmetric flows through stateful DC firewalls.
   - **Active/Active (ECMP)**: Only use if DC firewalls share session state (active-active clustering) or if traffic is routed per-VRF/per-prefix deterministically (e.g., Odd sites prefer Hub 1, Even sites prefer Hub 2).

---

## 5. MPLS-to-SD-WAN Migration Strategy

Migrating an active enterprise WAN from legacy MPLS to SD-WAN must avoid blackholes and asymmetric routing while both networks coexist.

### Phased Cutover Blueprint
1. **Phase 0 — Hub & Control-Plane Bring-Up**:
   - Deploy SD-WAN Hubs in the Data Centers parallel to existing MPLS CE routers.
   - Establish underlay connectivity (MPLS + Internet) to Hubs and peer Hub service-side VRFs with the DC Core via eBGP.
   - Initially advertise Hub/DC routes into SD-WAN, but **prepend or deprioritize** SD-WAN routes toward the DC Core (higher MED / AS-PATH prepend) until pilot branches are ready.
2. **Phase 1 — Pilot Branch Cutover (Overlay over Existing MPLS + New DIA)**:
   - Install the SD-WAN edge inline or parallel to the legacy MPLS CE.
   - Connect the new DIA circuit directly to the SD-WAN edge.
   - Terminate MPLS on the SD-WAN edge (or peer underlay BGP to the legacy MPLS CE) so the SD-WAN edge builds overlays across **both** MPLS and DIA.
   - Shift LAN default gateway (VRRP/HSRP or L3 switch peering) to the SD-WAN edge during a maintenance window.
3. **Phase 2 — Coexistence Routing (Migrated vs Non-Migrated Branches)**:
   - Migrated branches reach DC via SD-WAN overlay.
   - Migrated branches reaching non-migrated MPLS branches: Route via DC Hub (which bridges SD-WAN to legacy MPLS) OR leak legacy MPLS routes into a controlled migration VRF with strict route-tag filtering.
   - **Critical Symmetry Check**: Ensure the DC Core prefers the SD-WAN Hub path for migrated branch prefixes (e.g., more specific route or better BGP Local Preference) and the legacy MPLS CE for non-migrated prefixes. Otherwise, DC->Branch goes over MPLS while Branch->DC goes over SD-WAN, causing stateful firewall drops.
4. **Phase 3 — Application Steering Validation & MPLS Decommissioning**:
   - Monitor SLA telemetry (loss, latency, jitter) on DIA vs MPLS for 2–4 weeks.
   - Gradually shift SLA policies to prefer DIA (or dual-DIA) and demote MPLS to backup.
   - Once traffic on MPLS is zero (verified via flow/interface counters), remove MPLS circuits and update HA to dual-DIA + 5G/LTE.

---

## 6. High Availability (HA) Design Patterns

- **Branch Dual-Edge Active/Standby (VRRP / HSRP)**:
  - Two SD-WAN appliances share a LAN virtual IP (VIP).
  - Track overlay/control-plane health (e.g., OMP/BFD tunnel count or SD-WAN SLA health-check) to decrement VRRP priority on WAN isolation.
  - Pair with **TLOC Extension** (Cisco) or **FGCP Active-Passive HA** (FortiGate) so a single WAN link failure does not force a full device failover.
- **FortiGate FGCP (Active-Passive)**:
  - Shares config, IPsec SAs, and session state across dedicated heartbeat links.
  - Requires L2 switches (or WAN switch VLANs) in front of the HA pair so both Primary and Secondary FortiGates can reach each ISP and MPLS circuit upon failover.
- **DC Hub HA**:
  - Deploy at least two independent SD-WAN Hub appliances per DC (prefer separate chassis/routing instances rather than stateful HA clusters at the WAN edge for faster BGP/BFD convergence and zero-downtime upgrades).
  - Connect each Hub to dual DC Core switches via separate eBGP sessions with BFD enabled.
