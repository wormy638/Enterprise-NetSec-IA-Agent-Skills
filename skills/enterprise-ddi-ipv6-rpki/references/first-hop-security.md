# First-Hop Security (FHS) Deep Dive

First-Hop Security protects Layer 2/3 access segments against spoofing, rogue infrastructure, and neighbor-cache attacks. Deploy FHS in a strict dependency order: **snooping/binding database first**, then **inspection/enforcement** after verifying binding table completeness.

---

## 1. Threat Model & Control Matrix

| Attack Vector | IPv4 Control | IPv6 Control | Primary Failure Mode if Misconfigured |
| --- | --- | --- | --- |
| Rogue DHCP server | DHCP Snooping (`trust` on uplinks only) | DHCPv6 Guard (`device-role client` on access, `server` on uplinks) | Clients lose leases if uplink/trunk or DHCP server port is untrusted |
| ARP / ND spoofing (MITM) | Dynamic ARP Inspection (DAI) | Neighbor Discovery (ND) Inspection / SAVI | Static-IP hosts dropped unless static binding / ARP ACL is configured |
| IP source spoofing | IP Source Guard (IPSG) | IPv6 Source Guard (IPSGv6) | Static hosts or VMs with multiple IPs blocked if binding limit too low |
| Rogue Router Advertisements | N/A | RA Guard (`device-role host` on access, `router` on uplinks) | Legitimate default gateway RAs dropped if L3 SVI/router uplink has host policy |
| Neighbor Cache Exhaustion | Rate limiting / ARP limits | ND Inspection + `/64` prefix limits + `/127` P2P | Control-plane CPU spike on L3 gateway during scanning |
| IPv6 Extension Header Evasion | N/A | Hardware/ASIC parsing depth + RA Guard `match ipv6` / drop fragmented RAs (RFC 6980) | Legacy switches unable to inspect deep extension headers may bypass RA Guard |

---

## 2. Deployment Order (Zero-Outage Rollout)

1. **Audit Static Hosts**: Identify printers, APs, IP phones, servers, and management interfaces with static IPv4/IPv6 addresses. Create static bindings (or DHCP reservations) before enabling DAI/IPSG/ND Inspection.
2. **Enable DHCP Snooping (Passive Collection)**:
   - Mark all trunk uplinks, EtherChannels, and DHCP server ports as `trust`.
   - Disable Option 82 insertion (`no ip dhcp snooping information option`) on Cisco access switches if the upstream L3 relay does not accept `giaddr=0.0.0.0` with Option 82, OR enable `ip dhcp relay information trust-all` on the L3 relay.
   - Wait at least one full DHCP lease cycle (or 50% T1 renewal) so the binding table populates.
3. **Enable RA Guard & DHCPv6 Guard**:
   - Attach `host` / `client` policies to all access ports and `router` / `server` policies (or omit host policy) on uplinks.
   - Validate that legitimate RAs from the L3 gateway still reach endpoints.
4. **Enable DAI & ND Inspection**:
   - Apply ARP ACLs for static IPv4 devices (`ip arp inspection filter <acl> vlan <id>`).
   - Set realistic packet rate limits (default 15 pps on Cisco can trip busy VDI/hypervisor ports—raise to 50–100 pps on virtualization trunks, or trust server uplinks).
5. **Enable IP Source Guard (IPSG)**:
   - Enforce hardware TCAM filtering based on the verified snooping + static binding table. Monitor TCAM utilization on campus switches before enabling on dense ports.

---

## 3. Vendor Implementation Reference

### 3.1 Cisco IOS-XE (Catalyst 9200/9300/9400/9500)

- **IPv4 Binding Database**: `ip dhcp snooping` + `ip dhcp snooping vlan <list>`. Persist bindings across reloads with `ip dhcp snooping database flash:dhcp-snoop.db` (or TFTP/SCP) so DAI/IPSG do not drop hosts immediately after a switch reboot.
- **IPv6 Binding Database (SISF — Switch Integrated Security Features)**:
  - IOS-XE maintains a unified IPv6 Neighbor Discovery / DHCPv6 binding table (`show ipv6 neighbors binding`).
  - `ipv6 snooping policy <name>` populates the binding table passively without dropping traffic; attach it before turning on `ipv6 source-guard` or strict `ipv6 nd inspection`.
- **Policy Attachment**: Policies can be attached per-interface (`ipv6 nd raguard attach-policy ...`) or per-VLAN (`vlan configuration 10`). Per-interface attachment is safer when uplinks and access ports share VLANs; if attaching per-VLAN, explicitly attach a `trusted` / `device-role router` policy on the uplink interface to override the VLAN policy.
- **Port-Channel Caveat**: Apply `ip dhcp snooping trust`, `ip arp inspection trust`, and IPv6 trusted policies on the `Port-channel` interface (and verify member interfaces inherit it).

### 3.2 Arista EOS

- **DHCP Snooping**: `ip dhcp snooping` + `ip dhcp snooping vlan <list>`, with `ip dhcp snooping trust` on uplink `Ethernet` / `Port-Channel` interfaces.
- **DAI**: `ip arp inspection vlan <list>` and `ip arp inspection trust` on uplinks (verify hardware platform support in EOS release notes, as campus 720XP/710P vs. data center 7050X/7280R feature parity differs).
- **IPv6 RA Guard**: Supported on EOS 4.24+ via `ipv6 nd raguard policy <name>` (`device-role host` / `device-role router`) and `ipv6 nd raguard attach-policy <name>` on interfaces.
- **Platform Note**: Check EOS `show platform fap` / hardware TCAM profiles (`hardware tcam profile`) before enabling IPv6 FHS on Trident/Jericho ASICs, as some features require a specific TCAM profile reboot.

### 3.3 Juniper Junos (EX / QFX ELS)

- **ELS Hierarchy**: Modern Junos EX2300/EX3400/EX4100/EX4300/EX4400 and QFX5100+ use Enhanced Layer 2 Software (ELS) under `vlans <vlan-name> forwarding-options dhcp-security`:
  - `arp-inspection;` enables DAI on the VLAN.
  - `ip-source-guard;` enables IPSG on the VLAN.
  - `group <group-name> overrides trusted;` marks uplink interfaces (`interface ae0.0;`) as trusted for DHCP snooping and DAI.
  - Static bindings: `group STATIC-HOSTS interface ge-0/0/10.0 static-ip 192.0.2.50 mac 00:53:00:00:00:50;`
- **IPv6 FHS on Junos**:
  - `dhcpv6-snooping` and `neighbor-discovery-inspection` / `router-advertisement-guard` support varies significantly across EX/QFX hardware generations and Junos releases. Always verify exact support in the Junos Feature Explorer for your target platform/version before generating config; on unsupported platforms, enforce IPv6 L2 port filters (`family ethernet-switching filter` matching `icmp-type router-advertisement` / UDP 547) on access ports as a stateless fallback.

---

## 4. Operational Traps & Edge Cases

- **Virtualization / Hypervisor Ports**: ESXi/KVM hosts source multiple MACs and IPs behind a single switch port. Increase `ip dhcp snooping limit rate` and binding limits, or exclude hypervisor trunks from access-style FHS and enforce micro-segmentation at the vSwitch/NSX/OVS layer.
- **Wireless APs (FlexConnect / Local Switching)**: APs bridge client VLANs onto the switch port. If the AP port is untrusted, clients can trigger DAI/snooping rate limits. Either use centralized tunneling (CAPWAP/GRE to WLC) or raise rate limits and allow multiple bindings per port.
- **Err-Disable Recovery**: Enable automatic recovery for DAI/DHCP snooping rate-limit trips so a transient burst does not require manual `shut/no shut`:
  - Cisco IOS-XE: `errdisable recovery cause arp-inspection`, `errdisable recovery cause dhcp-rate-limit`, `errdisable recovery interval 300`.
- **Switch Reload Binding Loss**: Without a persistent snooping database (`ip dhcp snooping database`), rebooting a switch wipes the binding table, causing DAI/IPSG to drop all existing hosts until their DHCP leases renew.
