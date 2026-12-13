# Multi-Vendor Show-Output Interpretation Guide

When comparing pre-change and post-change operational state across heterogeneous NOS platforms, subtle formatting differences can hide real regressions. This guide documents exact column semantics and failure signatures for interfaces, BGP summaries, route summaries, and HA status.

## 1. Interface Status Outputs

### Cisco IOS-XE (`show ip interface brief`)
```text
Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet0/0/0   192.0.2.1       YES NVRAM  up                    up
GigabitEthernet0/0/1   198.51.100.1    YES manual administratively down down
Loopback0              203.0.113.1     YES NVRAM  up                    up
```
- **Status** = L1 / administrative state (`up`, `down`, `administratively down`).
- **Protocol** = L2 / line protocol state (`up`, `down`).
- **Regression signal:** Any transition from `up/up` to `down/down`, `up/down` (keepalive/L2/encapsulation mismatch), or `administratively down/down`.

### Cisco NX-OS (`show interface brief`)
```text
Ethernet      VLAN    Type Mode   Status  Reason                   Speed     Port
Interface                                                                    Ch #
--------------------------------------------------------------------------------
Eth1/1        --      eth  routed up      none                       10G(D) --
Eth1/2        100     eth  trunk  down    SFP not inserted           auto(D) 10
```
- Note that NX-OS splits output into tables (Management, Ethernet, Port-Channel, SVI/Vlan, Loopback).
- Always inspect the **Reason** column: `SFP not inserted`, `Link not connected`, `xcvrAbsent`, `errDisable`, `vPC peer-link is down`, `LACP currently not enabled on the remote port`.

### Cisco IOS-XR (`show ipv4 interface brief`)
```text
Interface                      IP-Address      Status          Protocol Vrf-Name
Loopback0                      203.0.113.1     Up              Up       default
GigabitEthernet0/0/0/1         198.51.100.1    Up              Up       default
GigabitEthernet0/0/0/2         unassigned      Shutdown        Down     default
```
- Capitalized states (`Up`/`Down`/`Shutdown`) and includes explicit `Vrf-Name` column — verify VRF binding did not change unexpectedly.

### Juniper Junos (`show interfaces terse`)
```text
Interface               Admin Link Proto    Local                 Remote
xe-0/0/0                up    up
xe-0/0/0.0              up    up   inet     192.0.2.1/30
xe-0/0/1                up    down
lo0.0                   up    up   inet     203.0.113.1         --> 0/0
```
- Physical interfaces (`xe-0/0/0`) and logical units (`xe-0/0/0.0`) appear on separate rows.
- **Admin** = configured state (`up`/`down`); **Link** = operational state (`up`/`down`).
- Watch for `up/down` on physical interfaces and missing `inet`/`inet6` protocol rows on logical units.

### Arista EOS (`show ip interface brief` and `show interfaces status`)
```text
                                                                              Address
Interface         IP Address           Status       Protocol            MTU    Owner
----------------- -------------------- ------------ -------------- --------- -------
Ethernet1         198.51.100.1/30      up           up                 1500
Loopback0         203.0.113.1/32       up           up                65535
```
- EOS `show ip interface brief` shows L3 interfaces only (with MTU, which is valuable for catching MTU mismatches). Use `show interfaces status` (`connected`, `notconnect`, `errdisabled`, `disabled`) for L2 switchports.

---

## 2. BGP Summary Outputs

### Cisco IOS-XE / NX-OS / IOS-XR / Arista EOS
```text
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
198.51.100.2    4        64501    1420    1418      105    0    0 1d04h             412
198.51.100.6    4        64502       0       3        1    0    0 00:02:14 Active
198.51.100.10   4        64503     850     849      105    0    0 00:12:05 Idle (Admin)
```
- **State/PfxRcd column:**
  - An **integer** (`0`, `412`, etc.) means the session is **Established** and displays the number of accepted prefixes (`PfxRcd`).
  - A **non-numeric string** (`Idle`, `Connect`, `Active`, `OpenSent`, `OpenConfirm`, `Idle (Admin)`, `Idle (PfxCt)`) means the session is **NOT Established**.
  - On Arista EOS (`show ip bgp summary`), the columns are `State` (`Estab`, `Active`, `Idle`) and `PfxRcd` / `PfxAcc` in separate columns — e.g., `Estab   412   412`. Check `PfxAcc` vs `PfxRcd` to spot inbound policy filtering.
- **Warning indicators even when Established:**
  - `Up/Down` reset to `00:00:xx` when it was previously `5d12h` -> session flapped during the change!
  - `InQ` or `OutQ` persistently non-zero -> BGP convergence backlog or CPU/TCP stall.
  - `PfxRcd = 0` on a transit/peer that previously sent hundreds of prefixes -> broken inbound route-map/RPL or missing `route-policy` on IOS-XR/FRR.

### Juniper Junos (`show bgp summary`)
```text
Groups: 2 Peers: 2 Down peers: 0
Table          Tot Paths  Act Paths Suppressed    History Damp State    Pending
inet.0
                     824        412          0          0          0          0
Peer                     AS      InPkt     OutPkt    OutQ   Flaps Last Up/Dwn State|#Active/Received/Accepted/Damped...
198.51.100.2          64501       1420       1418       0       0    1d 4:12:05 Establ
  inet.0: 412/412/412/0
198.51.100.6          64502         12         15       0       2       00:02:14 Active
```
- Notice Junos prints the **summary header** (`Peers: X Down peers: Y`) first, then per-peer rows where `Establ` is followed on the next indented line by `<table-name>: <Active>/<Received>/<Accepted>/<Damped>`.
- **Regression signals:** `Down peers` increased, `Flaps` incremented, `State` changed from `Establ` to `Active`/`Idle`/`Connect`, or `Accepted`/`Received` count dropped.
- Note: On older Junos or single-AFI outputs, the `Active/Received/Accepted/Damped` tuple can appear inline in the `State` column (e.g., `412/412/412/0`) instead of `Establ` + indented line. Parsers should handle both formats.

---

## 3. Route Table Summary Outputs

- **IOS-XE (`show ip route summary`):** Look at the `Total` row (`Networks` and `Subnets` columns) and per-source rows (`connected`, `static`, `bgp 64500`, `ospf 1`).
- **NX-OS (`show ip route summary`):** Look at `Total number of routes:` and `Total number of paths:`, plus per-protocol lines (`bgp-64500`, `direct`, `local`, `static`, `ospf-1`).
- **IOS-XR (`show route summary`):** Look at the `Total` row (`Routes` column) and per-protocol rows (`connected`, `local`, `static`, `bgp 64500`, `isis`).
- **Junos (`show route summary`):** Grouped by routing table (`inet.0: 420 destinations, 832 routes (420 active, 0 holddown, 0 hidden)`). Watch the `hidden` count — a sudden jump in `hidden` routes indicates unresolved BGP next-hops!
- **Arista EOS (`show ip route summary`):** Look at `Total Routes` and per-protocol rows (`connected`, `static`, `bgp`, `ospf`).

---

## 4. High-Availability (HA) Health Quick Checks

| Platform | Command | Healthy State | Red Flag |
|---|---|---|---|
| **NX-OS vPC** | `show vpc brief` | `peer adjacency formed ok`, `peer is alive`, consistency `success` | `peer-link is down`, `Type-1 consistency failed` |
| **EOS MLAG** | `show mlag` | `state: Active`, `negotiation status: Connected`, `config-sanity: consistent` | `state: Inactive`, `config-sanity: inconsistent` |
| **Junos Dual-RE** | `show chassis routing-engine` | Master `Online`, Backup `Online`, GRES/NSR synced | Backup missing or `Present` (not `Online`) |
| **IOS-XE HA** | `show redundancy` | `SSO` mode, Standby `STANDBY HOT` | `RPR` fallback, `STANDBY COLD` |
| **IOS-XR HA** | `show redundancy summary` | Standby `Ready`, `NSR-ready` | `Not Ready` |
