# Multi-Vendor NOS CLI Translation Matrix

Side-by-side command translation across Cisco IOS-XE, Cisco NX-OS, Cisco IOS-XR, Juniper Junos, Arista EOS, Nokia SR OS (MD-CLI), and FRRouting (FRR `vtysh`). Where syntax varies by hardware or OS train, notes are called out explicitly.

## 1. System, Session, and Config Inspection

| Task | Cisco IOS-XE | Cisco NX-OS | Cisco IOS-XR | Juniper Junos | Arista EOS | Nokia SR OS (MD-CLI) | FRR (`vtysh`) |
|---|---|---|---|---|---|---|---|
| **Disable paging** | `terminal length 0` | `terminal length 0` | `terminal length 0` | `set cli screen-length 0` | `terminal length 0` | `environment more false` | `terminal length 0` |
| **OS version & uptime** | `show version` | `show version` | `show version` | `show version` | `show version` | `show version` | `show version` |
| **Show running config** | `show running-config` | `show running-config` | `show running-config` | `show configuration` | `show running-config` | `admin show configuration` | `show running-config` |
| **Flat / set-style config** | N/A | N/A | `show running-config formal` | `show configuration \| display set` | N/A | `info flat` (in config mode) | N/A |
| **Filter config section** | `show running-config section <str>` | `show running-config section <str>` | `show running-config <stanza>` | `show configuration <stanza>` | `show running-config section <str>` | `admin show configuration \| match <str>` | `show running-config <daemon>` |
| **Diff running vs startup** | `show archive config differences nvram:startup-config system:running-config` | `show running-config diff` | N/A (commit persists) | N/A (commit persists) | `show running-config diffs` | `compare baseline` (in config mode) | `frr-reload.py --test /etc/frr/frr.conf` |
| **Save startup config** | `write memory` | `copy running-config startup-config` | Automatic on `commit` | Automatic on `commit` | `write memory` | `admin save` | `write memory` |
| **CPU & memory** | `show processes cpu sorted` / `show processes memory` | `show system resources` | `show processes cpu` / `show memory summary` | `show chassis routing-engine` | `show processes top once` | `show system cpu` / `show system memory-pools` | Linux `top` / `free -m` |
| **Recent syslog** | `show logging \| last 50` | `show logging last 50` | `show logging last 50` | `show log messages \| last 50` | `show logging last 50` | `show log log-id 99` | `journalctl -u frr -n 50` |
| **Check storage / flash** | `dir bootflash:` (or `dir flash:`) | `dir bootflash:` | `dir disk0:` / `show filesystem` | `show system storage` | `dir flash:` | `file list cf3:` | `df -h` |

## 2. Interfaces, L2, and ARP/ND

| Task | Cisco IOS-XE | Cisco NX-OS | Cisco IOS-XR | Juniper Junos | Arista EOS | Nokia SR OS (MD-CLI) | FRR (`vtysh`) |
|---|---|---|---|---|---|---|---|
| **IP interface summary** | `show ip interface brief` | `show ip interface brief` | `show ipv4 interface brief` | `show interfaces terse` | `show ip interface brief` | `show router interface` | `show interface brief` |
| **Switchport status** | `show interfaces status` | `show interface status` | N/A (router) | `show interfaces terse` | `show interfaces status` | `show port` | N/A |
| **Interface descriptions** | `show interfaces description` | `show interface description` | `show interfaces description` | `show interfaces descriptions` | `show interfaces description` | `show port description` | `show interface description` |
| **Detailed counters** | `show interfaces <int>` | `show interface <int>` | `show interfaces <int>` | `show interfaces <int> extensive` | `show interfaces <int>` | `show port <id> detail` | `show interface <int>` |
| **Optic / DOM levels** | `show interfaces transceiver detail` | `show interface transceiver details` | `show controllers <int> phy` | `show interfaces diagnostics optics` | `show interfaces transceiver detail` | `show port <id> optical` | Linux `ethtool -m <int>` |
| **LACP / Port-Channel** | `show etherchannel summary` | `show port-channel summary` | `show bundle bundle-ether` | `show lacp interfaces` | `show port-channel summary` | `show lag` | Linux `cat /proc/net/bonding/*` |
| **LLDP neighbors** | `show lldp neighbors detail` | `show lldp neighbors detail` | `show lldp neighbors detail` | `show lldp neighbors` | `show lldp neighbors detail` | `show system lldp neighbor` | `lldpctl` (lldpd) |
| **ARP table** | `show ip arp` | `show ip arp` | `show arp` | `show arp no-resolve` | `show arp` | `show router arp` | `show arp` / Linux `ip neigh` |
| **MAC table (L2)** | `show mac address-table` | `show mac address-table` | `show l2vpn forwarding mac-address-table` | `show ethernet-switching table` | `show mac address-table` | `show service fdb-mac` | Linux `bridge fdb show` |

## 3. Routing Protocols & RIB/FIB

| Task | Cisco IOS-XE | Cisco NX-OS | Cisco IOS-XR | Juniper Junos | Arista EOS | Nokia SR OS (MD-CLI) | FRR (`vtysh`) |
|---|---|---|---|---|---|---|---|
| **Route summary** | `show ip route summary` | `show ip route summary` | `show route summary` | `show route summary` | `show ip route summary` | `show router route-table summary` | `show ip route summary` |
| **Lookup prefix** | `show ip route <pfx>` | `show ip route <pfx>` | `show route <pfx>` | `show route <pfx> exact` | `show ip route <pfx>` | `show router route-table <pfx>` | `show ip route <pfx>` |
| **VRF route lookup** | `show ip route vrf <VRF> <pfx>` | `show ip route vrf <VRF> <pfx>` | `show route vrf <VRF> <pfx>` | `show route table <VRF>.inet.0 <pfx>` | `show ip route vrf <VRF> <pfx>` | `show router <svc-id> route-table <pfx>` | `show ip route vrf <VRF> <pfx>` |
| **BGP IPv4 summary** | `show bgp ipv4 unicast summary` | `show bgp ipv4 unicast summary` | `show bgp ipv4 unicast summary` | `show bgp summary` | `show ip bgp summary` | `show router bgp summary` | `show bgp ipv4 unicast summary` |
| **BGP received routes** | `show bgp ipv4 unicast neighbors <ip> received-routes` | `show bgp ipv4 unicast neighbors <ip> received-routes` | `show bgp ipv4 unicast neighbors <ip> received routes` | `show route receive-protocol bgp <ip>` | `show ip bgp neighbors <ip> received-routes` | `show router bgp routes hunt` / `neighbor <ip> received-routes` | `show bgp ipv4 unicast neighbors <ip> received-routes` |
| **BGP advertised routes** | `show bgp ipv4 unicast neighbors <ip> advertised-routes` | `show bgp ipv4 unicast neighbors <ip> advertised-routes` | `show bgp ipv4 unicast neighbors <ip> advertised` | `show route advertising-protocol bgp <ip>` | `show ip bgp neighbors <ip> advertised-routes` | `show router bgp neighbor <ip> advertised-routes` | `show bgp ipv4 unicast neighbors <ip> advertised-routes` |
| **BGP soft reset (in)** | `clear bgp ipv4 unicast <ip> soft in` | `clear bgp ipv4 unicast <ip> soft in` | `clear bgp ipv4 unicast <ip> soft in` | `clear bgp neighbor <ip> soft-inbound` | `clear ip bgp <ip> soft in` | `clear router bgp neighbor <ip> soft-inbound` | `clear bgp ipv4 unicast <ip> soft in` |
| **OSPF neighbors** | `show ip ospf neighbor` | `show ip ospf neighbors` | `show ospf neighbor` | `show ospf neighbor` | `show ip ospf neighbor` | `show router ospf neighbor` | `show ip ospf neighbor` |
| **IS-IS adjacencies** | `show isis neighbors` | `show isis adjacency` | `show isis neighbors` | `show isis adjacency` | `show isis neighbors` | `show router isis adjacency` | `show isis neighbor` |
| **BFD sessions** | `show bfd neighbors` | `show bfd neighbors` | `show bfd session` | `show bfd session` | `show bfd peers` | `show router bfd session` | `show bfd peers brief` |

## 4. Configuration Syntax Equivalents (Common Primitives)

### Static Default Route (Next-Hop `198.51.100.2`)

- **IOS-XE:** `ip route 0.0.0.0 0.0.0.0 198.51.100.2`
- **NX-OS:** `ip route 0.0.0.0/0 198.51.100.2` (inside `vrf context <VRF>` for non-default VRF)
- **IOS-XR:**
  ```cisco
  router static
   address-family ipv4 unicast
    0.0.0.0/0 198.51.100.2
  ```
- **Junos:** `set routing-options static route 0.0.0.0/0 next-hop 198.51.100.2`
- **EOS:** `ip route 0.0.0.0/0 198.51.100.2`
- **SR OS (MD-CLI):** `/configure router "Base" static-routes route 0.0.0.0/0 route-type unicast next-hop "198.51.100.2" admin-state enable`
- **FRR:** `ip route 0.0.0.0/0 198.51.100.2`

### Prefix Filter Allowing `203.0.113.0/24` (Exact)

- **IOS-XE / NX-OS / EOS / FRR:** `ip prefix-list ALLOW-CUST seq 10 permit 203.0.113.0/24`
- **IOS-XR:**
  ```cisco
  prefix-set ALLOW-CUST
    203.0.113.0/24
  end-set
  ```
- **Junos:** `set policy-options prefix-list ALLOW-CUST 203.0.113.0/24` (referenced via `from prefix-list-filter ALLOW-CUST exact` in a `policy-statement`)
- **SR OS (MD-CLI):** `/configure policy-options prefix-list "ALLOW-CUST" prefix 203.0.113.0/24 type exact`

### L3 Subinterface (VLAN 100, `192.0.2.1/24`)

- **IOS-XE / NX-OS / EOS:**
  ```cisco
  interface GigabitEthernet0/0/1.100   ! or Ethernet1/1.100 (NX-OS) / Ethernet1.100 (EOS)
   encapsulation dot1Q 100
   ip address 192.0.2.1 255.255.255.0  ! or 192.0.2.1/24 on NX-OS/EOS
  ```
- **IOS-XR:**
  ```cisco
  interface GigabitEthernet0/0/0/1.100
   encapsulation dot1q 100
   ipv4 address 192.0.2.1 255.255.255.0
  ```
- **Junos:**
  ```junos
  set interfaces xe-0/0/1 vlan-tagging
  set interfaces xe-0/0/1 unit 100 vlan-id 100
  set interfaces xe-0/0/1 unit 100 family inet address 192.0.2.1/24
  ```
- **SR OS (MD-CLI):**
  ```text
  /configure port 1/1/c1/1 ethernet encap-type dot1q
  /configure router "Base" interface "SUB-100" port 1/1/c1/1:100
  /configure router "Base" interface "SUB-100" ipv4 primary address 192.0.2.1 prefix-length 24
  ```
