# BGP EVPN Route Types (1–5), RD/RT Auto-Derivation, and IRB Mechanics

This reference covers the BGP EVPN control plane (RFC 7432, RFC 8365, RFC 9135, RFC 9136) as implemented on modern data center fabrics (Cisco NX-OS, Arista EOS, Juniper Junos QFX, and FRR/SONiC).

---

## 1. EVPN Route Types 1–5 Summary

All EVPN routes are carried in MP-BGP under `AFI=25` (L2VPN), `SAFI=70` (EVPN).

| Type | Name | Primary Purpose | Key NLRI Fields | Key Extended Communities / Attributes |
|---|---|---|---|---|
| **Type 1** | Ethernet Auto-Discovery (A-D) | Fast convergence (mass MAC withdrawal), active-active aliasing, split-horizon filtering | RD, ESI, Ethernet Tag ID, MPLS/VNI Label | ESI Label (split-horizon), Route Target (per-EVI or per-ES) |
| **Type 2** | MAC/IP Advertisement | Advertise host MAC and optional MAC+IP bindings; populate MAC-VRF and IP-VRF | RD, ESI, Eth Tag, MAC len/addr, IP len/addr, Label1 (L2VNI), Label2 (L3VNI, optional) | Encap (VXLAN=8), Router MAC (symmetric IRB), MAC Mobility, Default Gateway, L2/L3 RTs |
| **Type 3** | Inclusive Multicast Ethernet Tag (IMET) | Auto-discover remote VTEPs participating in an L2VNI; build Ingress Replication (HER) flood list | RD, Eth Tag, IP len, Originating Router IP (VTEP) | PMSI Tunnel Attribute (PTA: Ingress Replication + L2VNI), L2 RT |
| **Type 4** | Ethernet Segment (ES) | Discover peer VTEPs attached to the same multi-homed ESI; run Designated Forwarder (DF) election | RD, ESI, IP len, Originating Router IP | ES-Import Route Target (derived from ESI bytes 1–6), DF Election community |
| **Type 5** | IP Prefix Route | Advertise IP subnets/external routes (e.g., from Border Leaves or silent subnets) without MAC bindings | RD, ESI, Eth Tag, IP Prefix len/addr, GW IP, Label (L3VNI) | Encap (VXLAN=8), Router MAC (RMAC), L3 VRF RT |

### Operational Details per Route Type

- **Type 1 (Per-ES vs Per-EVI)**:
  - *Per-ES A-D* (`Ethernet Tag = 0xFFFFFFFF`) carries the ESI Label extended community (used for split-horizon when a BUM frame loops back to a peer leaf on the same ESI) and enables **mass MAC withdrawal** when an ES link fails—remote leaves invalidate all MACs on that ESI without waiting for individual Type 2 withdrawals.
  - *Per-EVI A-D* (`Ethernet Tag = 0` for VLAN-based service) enables **aliasing**, allowing remote VTEPs to ECMP traffic across all active-active leaves attached to an ESI even if only one leaf originally learned the MAC.
  - Note: Cisco vPC and Arista MLAG use an anycast VTEP IP instead of EVPN Type 1/4 signaling. Type 1 and Type 4 are required for standards-based **EVPN Multihoming (EVPN-MH / ESI-LAG)**.
- **Type 2 (MAC-only vs MAC+IP)**:
  - MAC-only Type 2 populates the L2 bridge table (MAC-VRF) and carries Label1 = L2VNI and the L2VNI RT.
  - MAC+IP Type 2 (learned via ARP/ND snooping) carries Label1 = L2VNI, Label2 = L3VNI (in symmetric IRB), Router MAC extended community, and both L2VNI RT and L3VNI RT. Remote leaves use it to populate both the ARP suppression cache (L2) and `/32` or `/128` host route in the tenant IP-VRF (L3).
  - **MAC Mobility** extended community carries a sequence number. When a VM vMotions to a new leaf, the new leaf increments the sequence number (`seq + 1`), causing all VTEPs to prefer the newer advertisement and age out the stale entry. Rapid oscillation triggers **MAC move dampening / duplicate-MAC freezing** (defaults vary: e.g., NX-OS 5 moves in 180s).
- **Type 3 (IMET)**:
  - Required when using **Ingress Replication (IR / Head-End Replication)**. Each leaf advertises one Type 3 route per active L2VNI. When using an underlay multicast group per L2VNI, Type 3 is typically suppressed or unused for flooding (NX-OS does not require IMET when `mcast-group` is configured on the VNI).
- **Type 5 (IP Prefix)**:
  - Used for inter-VRF/external routing on Border Leaves (advertising `0.0.0.0/0` or external prefixes into the fabric) and for advertising connected SVI subnets so traffic can reach **silent hosts** (hosts that have not sent ARP/gratuitous ARP yet).
  - When a Border Leaf advertises a Type 5 route with `GW IP = 0.0.0.0` (the common L3VNI/RMAC model), the receiving leaf resolves the next-hop directly to the Border Leaf's VTEP IP using the Router MAC extended community and L3VNI label.

---

## 2. RD and RT Auto-Derivation

Manual RD/RT numbering across hundreds of VLANs and VRFs is error-prone. Production fabrics use deterministic auto-derivation, which must be understood carefully in **multi-vendor** fabrics because vendors derive RT differently.

| Vendor | Auto RD Format | Auto RT Format | Multi-Vendor Interop Note |
|---|---|---|---|
| **Cisco NX-OS** | `<Router-ID>:<32767 + VLAN-ID>` (L2) / `<Router-ID>:<VRF-ID>` (L3) | `<BGP-ASN>:<VNI>` (2-byte ASN) or `<ASN_2byte>:<VNI>` | With eBGP unique ASN per leaf, auto-RT produces *different* RTs per leaf! **Must** either configure explicit `route-target both <common-asn>:<vni>` or use `retain route-target all` + explicit RT. |
| **Arista EOS** | `rd auto` -> `<Router-ID>:<MAC-VRF-ID>` | `route-target both auto` -> `<VNI>:<VNI>` or `<ASN>:<VNI>` (depends on EOS config; explicit `<L2VNI>:<L2VNI>` or `<common-asn>:<vni>` is safest) | In eBGP per-leaf ASN designs, explicitly set `route-target both 65000:<vni>` or `<vni>:<vni>` so all leaves match. |
| **Juniper Junos** | `vrf-target auto` (requires `route-distinguisher <lo0>:<id>` per EVI/VRF or `auto`) | `vrf-target auto` derives RT from VNI (`<ASN>:<VNI>` or `target:<vni>:<vni>` in newer Junos with `evpn-vxlan`) | Explicit `vrf-target target:65000:<vni>` avoids ASN mismatch in eBGP-underlay fabrics. |
| **FRR / SONiC** | `<Router-ID>:<VNI-index>` (auto) | `<ASN>:<VNI>` (auto) | With per-leaf eBGP ASNs, FRR auto-RT will not match across leaves unless `route-target` is explicitly configured or all leaves share a common RT value (e.g., `65000:<vni>` or `route-target both <vni>:<vni>`). |

> **Production Rule**: In **eBGP-underlay + eBGP-overlay** fabrics where every leaf has a unique ASN, **never rely blindly on `<local-ASN>:<VNI>` auto-RT**. Use an explicit, vendor-neutral RT scheme such as `65000:<VNI>` (where `65000` is the fabric/spine ASN) or `<VNI>:<VNI>` (valid for VNIs up to 65535; for VNIs > 65535 use `<common-2byte-ASN>:<VNI>`).

---

## 3. Symmetric IRB vs Asymmetric IRB

Integrated Routing and Bridging (IRB) enables inter-VLAN routing across the VXLAN fabric.

### Asymmetric IRB
- **Mechanism**: Ingress leaf performs **Bridge -> Route -> Bridge**; egress leaf performs **Bridge only**.
- **VNI on the wire**: Destination L2VNI.
- **Requirement**: Every leaf that routes for a tenant **must** have **every** VLAN/L2VNI and SVI configured for that tenant, even if no local hosts exist in that VLAN.
- **Pros**: No L3VNI needed; slightly simpler packet header model.
- **Cons**: Poor VLAN/MAC scale (every leaf holds all VLANs and ARP/MAC entries for all tenant subnets); operational sprawl. Rarely used in medium-to-large production fabrics.

### Symmetric IRB (Industry Standard)
- **Mechanism**: Ingress leaf performs **Bridge -> Route** (encapsulates with **L3VNI** and egress leaf's **Router MAC** as inner DMAC); egress leaf performs **Route -> Bridge** (decapsulates L3VNI, looks up destination IP in tenant IP-VRF, rewrites inner DMAC to destination host MAC, forwards to local VLAN/port).
- **VNI on the wire**: Tenant **L3VNI** (1 per tenant VRF).
- **Requirement**: Leaves only instantiate L2VNIs for VLANs that actually have local hosts attached, plus the single L3VNI per tenant VRF.
- **Pros**: Scales to thousands of VLANs and hundreds of leaves; clean separation between L2 domains and L3 VRFs; native support for EVPN Type 5 external routes.

### Symmetric IRB Packet Walk (Host A on Leaf-1 VLAN 10 -> Host B on Leaf-2 VLAN 20, Tenant VRF `PROD`)
1. Host A (`203.0.113.10`, VLAN 10) sends Ethernet frame with `DMAC = Anycast-GW-MAC` (`00:00:5e:00:01:01`), `DIP = 203.0.113.140`.
2. **Leaf-1** receives frame in VLAN 10 (L2VNI `10010`), recognizes `DMAC` as local Distributed Anycast Gateway, decrements TTL, and looks up `203.0.113.140` in `VRF PROD`.
3. `VRF PROD` has a `/32` host route (learned via EVPN Type 2 from Leaf-2) pointing to `Next-Hop = Leaf-2 VTEP (192.0.2.66)`, `L3VNI = 50001`, `RMAC = Leaf-2-RMAC`.
4. **Leaf-1** encapsulates the IP packet:
   - Outer IP: `SIP = 192.0.2.65` (Leaf-1 VTEP), `DIP = 192.0.2.66` (Leaf-2 VTEP), `UDP dport = 4789`
   - VXLAN Header: `VNI = 50001` (L3VNI)
   - Inner Ethernet: `SMAC = Leaf-1-RMAC`, `DMAC = Leaf-2-RMAC`
   - Inner IP: `SIP = 203.0.113.10`, `DIP = 203.0.113.140` (TTL - 1)
5. Spine routes outer IP packet via ECMP (hashing on outer UDP source port derived from inner 5-tuple).
6. **Leaf-2** decapsulates VXLAN `50001`, sees `Inner DMAC == Leaf-2-RMAC`, strips inner Ethernet header, and performs an L3 lookup for `203.0.113.140` in `VRF PROD`.
7. `VRF PROD` resolves `203.0.113.140` via local ARP entry on `Vlan20` -> `DMAC = Host-B-MAC`, `SMAC = Anycast-GW-MAC`, TTL - 1, and transmits out the access port to Host B.

---

## 4. Distributed Anycast Gateway & ARP/ND Suppression

### Distributed Anycast Gateway
- Every leaf hosting VLAN `X` configures the **identical SVI IP address** and **identical virtual gateway MAC** (e.g., NX-OS `fabric forwarding anycast-gateway-mac 0000.5e00.0101`; EOS `ip virtual-router mac-address 00:00:5e:00:01:01`; Junos `virtual-gateway-v4-mac`; FRR/SONiC `sag` / macvlan virtual MAC).
- **Result**: Optimal first-hop routing (no tromboning to a central router), seamless VM live migration without ARP cache flush on the VM.
- **Caveat**: Never advertise the Anycast Gateway MAC as a normal host MAC in EVPN Type 2 without the Default Gateway extended community; vendors automatically mark it with the `Default Gateway` extended community or suppress advertisement as appropriate.

### ARP / ND Suppression
- **How it works**: Local leaves intercept ARP Requests (`Who has X?`) and IPv6 Neighbor Solicitations. If the target IP-to-MAC mapping is present in the local EVPN suppression cache (populated from remote Type 2 MAC+IP routes), the leaf replies locally on behalf of the remote host, preventing broadcast flooding across the fabric.
- **Fallback**: If the target IP is **not** in the suppression cache (e.g., a **silent host** that hasn't spoken yet), the leaf floods the ARP request over the L2VNI (via Ingress Replication or underlay multicast) so the silent host can respond and get learned.
- **Hardware prerequisite**: On Cisco NX-OS (Nexus 9000), ARP suppression requires TCAM carving (`hardware access-list tcam region arp-ether 256 double-wide`) and a reload before `suppress-arp` can be enabled on a VNI. Always verify TCAM allocation before enabling in production.
