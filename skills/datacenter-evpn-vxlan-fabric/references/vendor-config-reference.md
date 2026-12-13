# Multi-Vendor EVPN-VXLAN Configuration Reference

Topology assumed across all snippets (RFC 5737 documentation prefixes, private ASNs):
- **Spine-1**: ASN `65000`, Loopback0 `192.0.2.1/32`
- **Leaf-1**: ASN `65101`, Loopback0 `192.0.2.11/32`, Loopback1 (VTEP) `192.0.2.65/32`
- **P2P Spine-1 <-> Leaf-1**: `198.51.100.0/31` (Spine-1 `.0`, Leaf-1 `.1`), MTU `9216`
- **Tenant VRF**: `PROD`, L3VNI `50001` (RT `65000:50001`)
- **Tenant VLAN**: VLAN `10`, L2VNI `10010` (RT `65000:10010`), Anycast GW `203.0.113.1/25`, Virtual MAC `00:00:5e:00:01:01`

---

## 1. Cisco NX-OS (Nexus 9000, NX-OS 9.3+ / 10.x)

### Leaf-1 (eBGP Underlay + eBGP EVPN Overlay, Symmetric IRB, Ingress Replication)

```text
nv overlay evpn
feature bgp
feature bfd
feature interface-vlan
feature vn-segment-vlan-based
feature nv overlay

fabric forwarding anycast-gateway-mac 0000.5e00.0101

! --- Underlay interfaces ---
interface Ethernet1/1
  description TO-SPINE-1
  no switchport
  mtu 9216
  ip address 198.51.100.1/31
  no shutdown

interface loopback0
  description UNDERLAY-RID
  ip address 192.0.2.11/32

interface loopback1
  description VTEP-NVE-SOURCE
  ip address 192.0.2.65/32

! --- L3VNI & L2VNI VLANs ---
vlan 501
  name L3VNI-PROD
  vn-segment 50001

vlan 10
  name PROD-APP
  vn-segment 10010

! --- Tenant VRF ---
vrf context PROD
  vni 50001
  rd auto
  address-family ipv4 unicast
    route-target both 65000:50001
    route-target both 65000:50001 evpn

! --- L3VNI Transit SVI & Distributed Anycast Gateway SVI ---
interface Vlan501
  no shutdown
  vrf member PROD
  ip forward
  no ipv6 redirects

interface Vlan10
  no shutdown
  vrf member PROD
  ip address 203.0.113.1/25
  fabric forwarding mode anycast-gateway

! --- NVE (VTEP) ---
interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
  member vni 50001 associate-vrf
  member vni 10010
    ingress-replication protocol bgp
    ! Note: suppress-arp requires TCAM carving (arp-ether double-wide) + reload
    suppress-arp

! --- EVPN L2VNI RT/RD ---
evpn
  vni 10010 l2
    rd auto
    route-target import 65000:10010
    route-target export 65000:10010

! --- BGP Underlay + EVPN Overlay ---
route-map REDIS-LOOPBACK permit 10
  match interface loopback0 loopback1

router bgp 65101
  router-id 192.0.2.11
  log-neighbor-changes
  address-family ipv4 unicast
    redistribute direct route-map REDIS-LOOPBACK
    maximum-paths 4
  neighbor 198.51.100.0
    remote-as 65000
    description SPINE-1-UNDERLAY
    bfd
    address-family ipv4 unicast
  neighbor 192.0.2.1
    remote-as 65000
    description SPINE-1-EVPN
    update-source loopback0
    ebgp-multihop 3
    address-family l2vpn evpn
      send-community extended
  vrf PROD
    address-family ipv4 unicast
      advertise l2vpn evpn
      maximum-paths ibgp 4
```

### Spine-1 (NX-OS eBGP EVPN Route-Server / Next-Hop Unchanged)

```text
nv overlay evpn
feature bgp
feature bfd

route-map NH-UNCHANGED permit 10
  set ip next-hop unchanged

router bgp 65000
  router-id 192.0.2.1
  address-family ipv4 unicast
    maximum-paths 4
  address-family l2vpn evpn
    retain route-target all
  neighbor 198.51.100.1
    remote-as 65101
    bfd
    address-family ipv4 unicast
  neighbor 192.0.2.11
    remote-as 65101
    update-source loopback0
    ebgp-multihop 3
    address-family l2vpn evpn
      send-community extended
      route-map NH-UNCHANGED out
```

---

## 2. Arista EOS (4.26+)

### Leaf-1 (eBGP Underlay + eBGP EVPN Overlay, Symmetric IRB)

```text
service routing protocols model multi-agent
ip routing
ip virtual-router mac-address 00:00:5e:00:01:01

vrf instance PROD
ip routing vrf PROD

vlan 10
   name PROD-APP

interface Ethernet1
   description TO-SPINE-1
   no switchport
   mtu 9214
   ip address 198.51.100.1/31

interface Loopback0
   ip address 192.0.2.11/32

interface Loopback1
   ip address 192.0.2.65/32

interface Vlan10
   vrf PROD
   ip address virtual 203.0.113.1/25

interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vlan 10 vni 10010
   vxlan vrf PROD vni 50001

ip prefix-list PL-LOOPBACKS
   seq 10 permit 192.0.2.0/24 le 32

route-map RM-CONN-UNDERLAY permit 10
   match ip address prefix-list PL-LOOPBACKS

router bgp 65101
   router-id 192.0.2.11
   no bgp default ipv4-unicast
   maximum-paths 4 ecmp 4
   neighbor SPINE-UNDERLAY peer group
   neighbor SPINE-UNDERLAY remote-as 65000
   neighbor SPINE-UNDERLAY bfd
   neighbor 198.51.100.0 peer group SPINE-UNDERLAY
   neighbor SPINE-EVPN peer group
   neighbor SPINE-EVPN remote-as 65000
   neighbor SPINE-EVPN update-source Loopback0
   neighbor SPINE-EVPN ebgp-multihop 3
   neighbor SPINE-EVPN send-community extended
   neighbor 192.0.2.1 peer group SPINE-EVPN
   !
   vlan 10
      rd 192.0.2.11:10010
      route-target both 65000:10010
      redistribute learned
   !
   address-family evpn
      neighbor SPINE-EVPN activate
   !
   address-family ipv4
      neighbor SPINE-UNDERLAY activate
      redistribute connected route-map RM-CONN-UNDERLAY
   !
   vrf PROD
      rd 192.0.2.11:50001
      route-target import evpn 65000:50001
      route-target export evpn 65000:50001
      redistribute connected
```

### Spine-1 (EOS eBGP EVPN)

```text
service routing protocols model multi-agent
ip routing

router bgp 65000
   router-id 192.0.2.1
   no bgp default ipv4-unicast
   bgp asn notation asdot
   neighbor LEAF-EVPN peer group
   neighbor LEAF-EVPN next-hop-unchanged
   neighbor LEAF-EVPN update-source Loopback0
   neighbor LEAF-EVPN ebgp-multihop 3
   neighbor LEAF-EVPN send-community extended
   neighbor 192.0.2.11 peer group LEAF-EVPN
   neighbor 192.0.2.11 remote-as 65101
   address-family evpn
      neighbor LEAF-EVPN activate
```

---

## 3. Juniper Junos (QFX5120 / QFX5130, Junos 21.4+)

### Leaf-1 (eBGP Underlay + EVPN Overlay, Symmetric IRB via Type 5)

```text
set interfaces xe-0/0/0 description TO-SPINE-1
set interfaces xe-0/0/0 mtu 9216
set interfaces xe-0/0/0 unit 0 family inet address 198.51.100.1/31

set interfaces lo0 unit 0 family inet address 192.0.2.11/32 primary
set interfaces lo0 unit 0 family inet address 192.0.2.65/32

set interfaces irb unit 10 mac 00:00:5e:00:01:01
set interfaces irb unit 10 family inet address 203.0.113.1/25

set routing-options router-id 192.0.2.11
set routing-options autonomous-system 65101
set routing-options forwarding-table export ECMP-LB

set policy-options policy-statement ECMP-LB then load-balance per-packet
set policy-options policy-statement EXPORT-LO0 term 1 from protocol direct
set policy-options policy-statement EXPORT-LO0 term 1 from route-filter 192.0.2.0/24 orlonger
set policy-options policy-statement EXPORT-LO0 term 1 then accept

set protocols bgp group UNDERLAY type external
set protocols bgp group UNDERLAY export EXPORT-LO0
set protocols bgp group UNDERLAY multipath multiple-as
set protocols bgp group UNDERLAY bfd-liveness-detection minimum-interval 300
set protocols bgp group UNDERLAY bfd-liveness-detection multiplier 3
set protocols bgp group UNDERLAY neighbor 198.51.100.0 peer-as 65000

set protocols bgp group EVPN-OVERLAY type external
set protocols bgp group EVPN-OVERLAY multihop ttl 3
set protocols bgp group EVPN-OVERLAY multihop no-nexthop-change
set protocols bgp group EVPN-OVERLAY local-address 192.0.2.11
set protocols bgp group EVPN-OVERLAY family evpn signaling
set protocols bgp group EVPN-OVERLAY multipath multiple-as
set protocols bgp group EVPN-OVERLAY neighbor 192.0.2.1 peer-as 65000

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

---

## 4. SONiC / FRRouting (FRR 8.x / 9.x)

### Leaf-1 FRR Control Plane (`frr.conf`)

```text
frr defaults datacenter
!
vrf PROD
 vni 50001
exit-vrf
!
router bgp 65101
 bgp router-id 192.0.2.11
 no bgp default ipv4-unicast
 bgp bestpath as-path multipath-relax
 neighbor SPINE-UNDERLAY peer-group
 neighbor SPINE-UNDERLAY remote-as 65000
 neighbor SPINE-UNDERLAY bfd
 neighbor 198.51.100.0 peer-group SPINE-UNDERLAY
 neighbor SPINE-EVPN peer-group
 neighbor SPINE-EVPN remote-as 65000
 neighbor SPINE-EVPN ebgp-multihop 3
 neighbor SPINE-EVPN update-source lo
 neighbor 192.0.2.1 peer-group SPINE-EVPN
 !
 address-family ipv4 unicast
  network 192.0.2.11/32
  network 192.0.2.65/32
  neighbor SPINE-UNDERLAY activate
  maximum-paths 4
 exit-address-family
 !
 address-family l2vpn evpn
  neighbor SPINE-EVPN activate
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
 bgp router-id 192.0.2.11
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
  rd 192.0.2.11:50001
  route-target import 65000:50001
  route-target export 65000:50001
 exit-address-family
```

> **SONiC Note**: On SONiC, interfaces, VLANs, VRF-to-VNI mappings, and VTEP (`VXLAN_TUNNEL`, `VXLAN_EVPN_NVO`, `VXLAN_TUNNEL_MAP`) are configured in `config_db.json` (or via `config vxlan add ...`), while `bgpd` (FRR) handles the BGP EVPN sessions above.

---

## 5. Underlay Alternative: OSPF Unnumbered / Point-to-Point (NX-OS Example)

When using **OSPF** (or IS-IS) as the underlay with **iBGP EVPN** (spines as Route Reflectors in a single ASN `65000`):

```text
feature ospf
router ospf UNDERLAY
  router-id 192.0.2.11
  log-adjacency-changes

interface Ethernet1/1
  no switchport
  mtu 9216
  ip address 198.51.100.1/31
  ip ospf network point-to-point
  ip router ospf UNDERLAY area 0.0.0.0
  ip ospf bfd
  no shutdown

interface loopback0
  ip address 192.0.2.11/32
  ip router ospf UNDERLAY area 0.0.0.0

interface loopback1
  ip address 192.0.2.65/32
  ip router ospf UNDERLAY area 0.0.0.0
```
*(For IS-IS underlay: enable `feature isis`, `isis network point-to-point`, `isis circuit-type level-2`, and `metric-style wide` on all spine-leaf links.)*
