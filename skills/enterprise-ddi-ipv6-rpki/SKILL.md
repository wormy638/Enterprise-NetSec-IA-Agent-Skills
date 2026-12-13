---
name: enterprise-ddi-ipv6-rpki
description: "Design and operate enterprise IPv6 addressing, DDI (DHCP/DNS/IPAM), L2/L3 First-Hop Security, and Internet routing security (RPKI/ROV, IRR, FlowSpec, RTBH). Use when planning IPv6 migrations or NAT64/464XLAT, configuring ISC Kea, BIND, Unbound, or Infoblox DDI, hardening access switches with DHCP snooping, DAI, RA Guard, or ND Inspection, or deploying RPKI RTR validation, bgpq4 IRR filters, MANRS controls, and BGP FlowSpec/RTBH."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/enterprise-ddi-ipv6-rpki
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, ipv6, ddi, dhcp, dns, dnssec, first-hop-security, rpki, rov, bgp, irr, flowspec]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# Enterprise DDI, IPv6, First-Hop Security & Internet Routing Security

This skill guides enterprise network engineers through four tightly coupled infrastructure domains: hierarchical IPv6 architecture and transition (dual-stack, NAT64/DNS64/464XLAT), production DDI services (ISC Kea DHCPv4/v6 HA, Infoblox concepts, BIND 9/Unbound split-horizon DNS and DNSSEC), access-layer First-Hop Security (DHCP snooping, DAI, IPSG, RA Guard, DHCPv6 Guard, ND Inspection), and Internet edge routing security (RPKI ROAs/ROV, IRR filtering with `bgpq4`, MANRS, RTBH, and BGP FlowSpec). All configuration examples use RFC 5737 / RFC 3849 documentation prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and documentation/private ASNs (`64496`–`64511`, `64512`–`65534`).

## When to Use

- Designing an enterprise IPv6 addressing plan (`/48` per site, `/64` per VLAN, `/127` P2P) or migrating from dual-stack to IPv6-only/IPv6-mostly with NAT64, DNS64, and 464XLAT.
- Deploying or troubleshooting ISC Kea DHCPv4/v6 (including HA and Option 82 relay), Infoblox Grid DDI, BIND 9 / Unbound split-horizon views, or DNSSEC signing and validation.
- Hardening campus or data-center access switches on Cisco IOS-XE, Arista EOS, or Juniper Junos (ELS) with DHCP snooping, DAI, IPSG, RA Guard, DHCPv6 Guard, or ND Inspection.
- Standing up RPKI Relying Party validators (Routinator, `rpki-client`, StayRTR), configuring router RTR sessions and ROV policies, automating IRR prefix-lists with `bgpq4`, auditing MANRS compliance, or deploying RTBH / BGP FlowSpec DDoS mitigations.

## When Not to Use

- Designing internal IGP/BGP underlay/overlay fabrics, EVPN-VXLAN, or campus STP/L2 topology (use a dedicated routing/switching or data-center fabric skill).
- Authoring perimeter NGFW security policies, IPsec/ZTNA remote access, or cloud VPC peering (use a firewall or hybrid-cloud networking skill).
- Performing web-application DNS/CDN WAF tuning or application-layer TLS PKI management.

## Operating Rules

1. **Read-Only Discovery First**: Always capture current DHCP binding tables, DNS zone serials, switch port roles, BGP neighbor tables, and VRP counts before proposing or applying changes.
2. **Change Safety & Maintenance Windows**: Never push DDI, First-Hop Security, or BGP routing policy changes to production without documented pre-checks, a peer-reviewed rollback plan, and an approved maintenance window.
3. **Atomic Rollback Primitives**:
   - Juniper Junos: always apply edge BGP or switch security changes with `commit confirmed 5` (auto-reverts if management reachability is lost).
   - Cisco IOS-XE: archive running config before changes and roll back with `configure replace flash:<backup> force` or use `configure terminal revert timer 5`.
   - Cisco IOS-XR: use `commit confirmed 300` and `rollback configuration last 1`.
   - Arista EOS: use `configure session <name>` -> `diff` -> `commit timer 00:05:00` -> `commit`.
   - Linux DDI (Kea/BIND/Unbound): validate syntax offline (`kea-dhcp4 -t`, `named-checkconf`, `named-checkzone`, `unbound-checkconf`) before `systemctl reload`.
4. **Secret Hygiene**: Redact TSIG keys, Kea HA TLS private keys, RTR SSH/AO credentials, and Infoblox WAPI tokens from all outputs and artifacts.
5. **State Platform & Version Assumptions**: Explicitly declare target OS versions (e.g., Cisco IOS-XE 17.x, IOS-XR 7.x, Junos ELS 21.4+, Arista EOS 4.28+, ISC Kea 2.4+, BIND 9.18+) because FHS and RPKI syntax differ across releases and ASIC families.

## Core Concepts

### IPv6 Architecture & Transition

- **GUA vs. ULA**: Always use Global Unicast Addresses (ideally RIR Provider-Independent `/32`–`/44`) for production dual-stack and IPv6-only networks. RFC 6724 ranks ULA (`fc00::/7`, precedence 3) *below* IPv4 (`::ffff:0:0/96`, precedence 35), causing dual-stack hosts to silently fall back to IPv4 when ULA is used.
- **Hierarchy & Sizing**: Allocate `/48` per site (RFC 6177), `/64` per VLAN (mandatory for SLAAC/NDP), `/127` per point-to-point link (RFC 6164, prevents Neighbor Cache Exhaustion), and `/128` loopbacks from a dedicated infrastructure `/64`. Align boundaries on 4-bit nibbles.
- **SLAAC vs. DHCPv6**: Pure SLAAC + RDNSS (`A=1, M=0, O=0`) works on every OS including Android. Stateless DHCPv6 (`A=1, M=0, O=1`) adds extra options for Windows/macOS/Linux (still advertise RDNSS in RA for Android). Stateful DHCPv6 (`A=0, M=1`) breaks Android (RFC 7934). Use **DHCPv6-PD** (`IA_PD`, RFC 8415) for delegating `/56` or `/48` blocks to branch CPEs.
- **Dual-Stack vs. IPv6-Only & Happy Eyeballs**: IPv6-only access uses **NAT64 + DNS64** (`64:ff9b::/96` or NSP `/96` + RFC 8781 PREF64 RA) plus **464XLAT** (CLAT on endpoint/CPE + PLAT NAT64) for IPv4-literal apps. **IPv6-Mostly** (RFC 8925, DHCPv4 Option 108) lets modern clients opt into IPv6-only while legacy devices keep IPv4. Because **Happy Eyeballs v2** (RFC 8305) races IPv6/IPv4 and silently falls back to IPv4 on failure, always monitor IPv6 with dedicated synthetic probes.

### Enterprise DDI

- **ISC Kea DHCPv4/v6**: Modular JSON-configured daemons (`kea-dhcp4`, `kea-dhcp6`) with HA via `libdhcp_ha.so` (`hot-standby` or `load-balancing`, secured with mTLS) and `client-classes` matching Option 82 (`relay4[1].hex` Circuit-ID / `relay4[2].hex` Remote-ID).
- **Infoblox NIOS**: Grid Master + Grid Master Candidate + regional Grid Members; supports DNS Views, DHCP Failover (RFC protocol with MCLT), Extensible Attributes for metadata-driven automation, and WAPI REST integration.
- **Split-Horizon DNS & DNSSEC**: Separate authoritative servers (`recursion no;`) from recursive resolvers (Unbound or dedicated recursive BIND). Use BIND `view` blocks or Unbound `stub-zone:` for internal vs. external namespaces. Sign zones with `ECDSAP256SHA256` (Alg 13) using BIND `dnssec-policy default;` and ensure firewalls allow EDNS0 UDP >= 1232 bytes plus TCP/53.

### First-Hop Security (FHS)

- **Dependency Order**: Populate binding databases *first* (DHCP Snooping + static bindings for static-IP hosts; IPv6 Snooping / SISF), then enforce L2/L3 controls: **DAI** (IPv4 ARP validation), **IPSG** (IPv4 source IP filtering), **RA Guard** (blocks rogue ICMPv6 RAs), **DHCPv6 Guard** (blocks rogue DHCPv6 servers), and **ND Inspection** (validates IPv6 NS/NA).
- **Trust Boundaries**: Only trunk uplinks, L3 gateway ports, and legitimate DHCP server ports are marked `trust` / `device-role router` / `device-role server`. Never leave access ports trusted.

### Internet Routing Security

- **RPKI ROAs & ROV (RFC 6811)**: Publish minimal-`maxLength` ROAs (RFC 9319) at your RIR. Run >=2 diverse Relying Party validators (**Routinator**, **`rpki-client` + StayRTR**) feeding edge routers over RTR (TCP/3323, RFC 8210). Drop `Invalid` routes inbound on eBGP; accept `Valid` (optionally higher Local-Pref) and `NotFound`.
- **IRR Filtering & MANRS**: Generate customer/peer prefix-lists from IRR with `bgpq4` (with prefix-count drop guardrails). Implement all four MANRS actions: Filtering, Anti-Spoofing (uRPF), Coordination (PeeringDB/WHOIS), and Global Validation (ROAs + IRR).
- **RTBH & BGP FlowSpec**: Use **RTBH** (RFC 5635 / RFC 7999 community `65535:666`, strictly `/32` or `/128`) for volumetric emergencies; use **BGP FlowSpec** (RFC 8955 / RFC 8956) for surgical L3/L4 filtering with strict `maximum-prefix` TCAM limits.

Deep-dive theory and edge cases live in [ipv6-ddi-architecture.md](references/ipv6-ddi-architecture.md), [first-hop-security.md](references/first-hop-security.md), and [internet-routing-security.md](references/internet-routing-security.md).

## Workflows

### Workflow 1: Enterprise IPv6 & DDI Rollout

1. **Address Plan**: Obtain PI GUA block (e.g., `/32`–`/44`), run `scripts/ipv6_plan_generator.py` to generate nibble-aligned `/48` site aggregates, `/64` VLANs, `/128` loopbacks, and `/127` P2P links, and import into IPAM (NetBox/Infoblox).
2. **Core Routing & DNS**: Enable dual-stack IGP/BGP, verify ICMPv6 Path MTU Discovery (`Packet Too Big`, Type 2) is permitted across all firewalls, and publish `AAAA` + `ip6.arpa` reverse zones.
3. **DHCP / RA Provisioning**: Configure Kea DHCPv4/v6 HA (or Infoblox Failover), validate configs offline, and enable RAs (`A=1, M=0, O=0` with RDNSS for SLAAC, or `O=1` for stateless DHCPv6).
4. **Pilot IPv6-Mostly / IPv6-Only**: On a pilot VLAN, enable NAT64/DNS64 (`64:ff9b::/96`), advertise PREF64 (RFC 8781), and add DHCPv4 Option 108 (`>=300s`). Monitor CLAT/NAT64 sessions before expanding.

### Workflow 2: Zero-Outage First-Hop Security Deployment

1. **Inventory Static Devices**: Audit printers, APs, phones, and servers with static IPs; convert to DHCP reservations or prepare static bindings / ARP ACLs.
2. **Enable Snooping & Persistence**: Configure `ip dhcp snooping`, mark uplinks `trust`, configure persistent binding database (`flash:` or TFTP/SCP), and wait >=1 lease cycle.
3. **Deploy IPv6 Guards**: Apply `RA Guard` (`device-role host`) and `DHCPv6 Guard` (`device-role client`) on access ports; verify legitimate RAs and DHCPv6 replies still traverse uplinks.
4. **Enable Enforcement**: Enable DAI (with ARP ACLs + tuned rate limits + err-disable recovery), ND Inspection, and IPSG one VLAN at a time while watching drop counters.

### Workflow 3: RPKI ROV & IRR Filter Deployment

1. **Publish & Verify Own ROAs**: Create minimal-`maxLength` ROAs at your RIR for all originated prefixes; dry-run announcements with `scripts/rpki_rov_validator.py`.
2. **Deploy Redundant RP Validators**: Stand up two diverse RP servers (e.g., Routinator + `rpki-client`/StayRTR) on an OOB/management VRF.
3. **Connect RTR Sessions (Monitor First)**: Configure RTR on edge routers, verify VRP counts match between validators, and audit routes marked `Invalid` before enabling drop policy.
4. **Enforce Drop-Invalid & IRR**: Apply inbound eBGP policy rejecting `Invalid` routes, automate `bgpq4` customer prefix-lists with diff/drop-threshold checks, and verify `maximum-prefix` limits.

### Workflow 4: DDoS Mitigation via RTBH / FlowSpec

1. **Classify Attack**: Determine whether traffic is volumetric link saturation (use RTBH + upstream blackhole community `65535:666`) or filterable L3/L4 vectors (use FlowSpec).
2. **Validate Scope**: Ensure RTBH route is strictly `/32` (IPv4) or `/128` (IPv6) within your own prefix space; verify FlowSpec rule count is within router TCAM `maximum-prefix` budget.
3. **Inject & Verify**: Advertise mitigation route from trigger router/controller, confirm edge routers install `Null0`/discard or FlowSpec hardware filter, and set an expiry ticket to withdraw once the attack subsides.

## Configuration Examples

### 1. ISC Kea DHCPv4 HA (`hot-standby`) & Option 82 Relay Matching (Kea 2.4+)

```json
{
  "Dhcp4": {
    "interfaces-config": { "interfaces": [ "eth0" ] },
    "lease-database": { "type": "memfile", "persist": true, "name": "/var/lib/kea/kea-leases4.csv" },
    "hooks-libraries": [
      { "library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so" },
      {
        "library": "/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_ha.so",
        "parameters": {
          "high-availability": [{
            "this-server-name": "dhcp-primary",
            "mode": "hot-standby",
            "heartbeat-delay": 10000,
            "max-response-delay": 60000,
            "max-ack-delay": 5000,
            "max-unacked-clients": 5,
            "peers": [
              {
                "name": "dhcp-primary",
                "url": "https://192.0.2.21:8001/",
                "role": "primary",
                "trust-anchor": "/etc/kea/certs/ca.pem",
                "cert-file": "/etc/kea/certs/primary.pem",
                "key-file": "/etc/kea/certs/primary-key.pem",
                "require-client-certs": true
              },
              {
                "name": "dhcp-standby",
                "url": "https://192.0.2.22:8001/",
                "role": "standby",
                "trust-anchor": "/etc/kea/certs/ca.pem",
                "cert-file": "/etc/kea/certs/standby.pem",
                "key-file": "/etc/kea/certs/standby-key.pem",
                "require-client-certs": true
              }
            ]
          }]
        }
      }
    ],
    "client-classes": [
      {
        "name": "VLAN10-ACCESS-PORTS",
        "test": "substring(relay4[1].hex, 0, 2) == 0x000a"
      }
    ],
    "subnet4": [
      {
        "id": 10,
        "subnet": "198.51.100.0/24",
        "pools": [
          { "pool": "198.51.100.50 - 198.51.100.200", "client-class": "VLAN10-ACCESS-PORTS" }
        ],
        "option-data": [
          { "name": "routers", "data": "198.51.100.1" },
          { "name": "domain-name-servers", "data": "192.0.2.53, 192.0.2.54" },
          { "name": "v6-only-preferred", "data": "1800" }
        ]
      }
    ]
  }
}
```

### 2. BIND 9 Split-Horizon Views & DNSSEC (`named.conf`, BIND 9.18+)

```text
acl "corp-nets" { 192.0.2.0/24; 198.51.100.0/24; 2001:db8::/32; };

options {
    directory "/var/cache/bind";
    recursion no;
    dnssec-validation auto;
    minimal-responses yes;
};

view "internal" {
    match-clients { corp-nets; };
    zone "example.net" {
        type primary;
        file "/etc/bind/zones/db.example.net.internal";
    };
};

view "external" {
    match-clients { any; };
    zone "example.net" {
        type primary;
        file "/etc/bind/zones/db.example.net.external";
        dnssec-policy default;
        inline-signing yes;
    };
};
```

### 3. First-Hop Security (Cisco IOS-XE, Arista EOS, Juniper Junos ELS)

**Cisco IOS-XE (Catalyst 9300, 17.x)**:
```ios
ip dhcp snooping
ip dhcp snooping vlan 10,20
no ip dhcp snooping information option
ip dhcp snooping database flash:dhcp-snoop.db
ip arp inspection vlan 10,20
ip arp inspection validate src-mac dst-mac ip
errdisable recovery cause arp-inspection
errdisable recovery cause dhcp-rate-limit
errdisable recovery interval 300
!
ipv6 nd raguard policy HOST-RA-GUARD
 device-role host
ipv6 dhcp guard policy HOST-DHCPV6-GUARD
 device-role client
ipv6 nd inspection policy HOST-ND-INSPECT
 device-role host
 validate source-mac
!
interface GigabitEthernet1/0/1
 switchport mode access
 switchport access vlan 10
 ip dhcp snooping limit rate 15
 ip arp inspection limit rate 15
 ip verify source
 ipv6 nd raguard attach-policy HOST-RA-GUARD
 ipv6 dhcp guard attach-policy HOST-DHCPV6-GUARD
 ipv6 nd inspection attach-policy HOST-ND-INSPECT
!
interface Port-channel1
 switchport mode trunk
 ip dhcp snooping trust
 ip arp inspection trust
```

**Arista EOS (4.24+)**:
```eos
ip dhcp snooping
ip dhcp snooping vlan 10,20
!
ipv6 nd raguard policy HOST-RA-GUARD
   device-role host
!
interface Ethernet1
   switchport access vlan 10
   ipv6 nd raguard attach-policy HOST-RA-GUARD
!
interface Port-Channel1
   switchport mode trunk
   ip dhcp snooping trust
```

**Juniper Junos (EX/QFX ELS)**:
```junos
vlans {
    CORP-ACCESS {
        vlan-id 10;
        forwarding-options {
            dhcp-security {
                arp-inspection;
                ip-source-guard;
                group TRUSTED-UPLINKS {
                    overrides {
                        trusted;
                    }
                    interface ae0.0;
                }
            }
        }
    }
}
```
*(Note: IPv6 RA Guard / DHCPv6 snooping CLI hierarchy on Junos ELS varies by EX/QFX hardware generation and release; verify target platform support before enabling or use an `ethernet-switching` firewall filter on access ports as a stateless fallback.)*

### 4. RPKI RTR & ROV Drop-Invalid Policies

**Cisco IOS-XE (17.x)**:
```ios
router bgp 64496
 bgp rpki server tcp 192.0.2.10 port 3323 refresh 300
 bgp rpki server tcp 192.0.2.11 port 3323 refresh 300
 neighbor 203.0.113.1 remote-as 64500
 !
 address-family ipv4
  neighbor 203.0.113.1 activate
  neighbor 203.0.113.1 route-map RPKI-IN in
 exit-address-family
!
route-map RPKI-IN deny 10
 match rpki invalid
route-map RPKI-IN permit 20
 match rpki valid
 set local-preference 150
route-map RPKI-IN permit 30
 match rpki not-found
```

**Cisco IOS-XR (7.x)**:
```iosxr
router bgp 64496
 rpki server 192.0.2.10
  transport tcp port 3323
  refresh-time 300
 !
 rpki server 192.0.2.11
  transport tcp port 3323
  refresh-time 300
 !
 address-family ipv4 unicast
  bgp origin-as validation enable
 !
 neighbor 203.0.113.1
  remote-as 64500
  address-family ipv4 unicast
   route-policy RPKI-IN in
  !
!
route-policy RPKI-IN
  if validation-state is invalid then
    drop
  elseif validation-state is valid then
    set local-preference 150
    pass
  else
    pass
  endif
end-policy
```

**Juniper Junos**:
```junos
routing-options {
    validation {
        group RPKI-VALIDATORS {
            session 192.0.2.10 { port 3323; refresh-time 300; hold-time 600; }
            session 192.0.2.11 { port 3323; refresh-time 300; hold-time 600; }
        }
    }
}
policy-options {
    policy-statement RPKI-IN {
        term INVALID {
            from { protocol bgp; validation-database invalid; }
            then { validation-state invalid; reject; }
        }
        term VALID {
            from { protocol bgp; validation-database valid; }
            then { validation-state valid; local-preference 150; accept; }
        }
        term UNKNOWN {
            from { protocol bgp; validation-database unknown; }
            then { validation-state unknown; accept; }
        }
    }
}
```

**Arista EOS (4.26+)**:
```eos
router bgp 64496
   rpki cache VALIDATOR-1
      host 192.0.2.10 port 3323
      refresh-interval 300
      hold-interval 600
   rpki cache VALIDATOR-2
      host 192.0.2.11 port 3323
      refresh-interval 300
      hold-interval 600
   rpki origin-validation
      ebgp local
   neighbor 203.0.113.1 remote-as 64500
   neighbor 203.0.113.1 route-map RPKI-IN in
!
route-map RPKI-IN deny 10
   match origin-as validity invalid
route-map RPKI-IN permit 20
   match origin-as validity valid
   set local-preference 150
route-map RPKI-IN permit 30
   match origin-as validity not-found
```

### 5. IRR Prefix-List (`bgpq4`) & RTBH Trigger Guardrail (IOS-XE)

```bash
# Generate aggregated IPv4 customer prefix-list (allow up to /24)
bgpq4 -4 -A -R 24 -l CUST-AS64500-IN AS-EXAMPLE
```

```ios
ip route 192.0.2.1 255.255.255.255 Null0 name RTBH-SINK
ip prefix-list MY-PI-HOST-ROUTES seq 10 permit 198.51.100.0/24 ge 32 le 32
!
route-map RTBH-IN permit 10
 match ip address prefix-list MY-PI-HOST-ROUTES
 set ip next-hop 192.0.2.1
 set community 65535:666 no-export additive
```

## Verification & Troubleshooting

### Vendor Operational Commands

| Domain | Cisco IOS-XE | Cisco IOS-XR | Juniper Junos | Arista EOS |
| --- | --- | --- | --- | --- |
| DHCP Snooping / DAI | `show ip dhcp snooping`, `show ip arp inspection statistics` | N/A (L3) | `show dhcp server binding`, `show arp inspection statistics` | `show ip dhcp snooping` |
| IPv6 FHS | `show ipv6 nd raguard policy`, `show ipv6 neighbors binding` | N/A (L3) | `show ethernet-switching table` | `show ipv6 nd raguard` |
| RPKI RTR Session | `show ip bgp rpki servers` | `show bgp rpki summary` | `show validation session` | `show bgp rpki cache` |
| RPKI VRP Table | `show ip bgp rpki table` | `show bgp rpki table ipv4` | `show validation database` | `show bgp rpki origin-validation` |
| DDI / DNSSEC (Linux) | `kea-dhcp4 -t <cfg>`, `dig +dnssec +multi example.net DNSKEY`, `unbound-control stats_noreset` | — | — | — |

**Healthy State Indicators**:
- RTR sessions show `Established` / `Up` on >=2 validators with matching VRP counts (~500k+ global VRPs; exact count tracks global RPKI growth).
- Kea HA reports `state: hot-standby` on primary and standby with `unsent-update-count: 0`.
- `dig +dnssec` returns the `ad` (Authenticated Data) flag from validating resolvers and `NOERROR` with `RRSIG`.
- DAI / RA Guard drop counters remain near zero on legitimate access ports after rollout.

### Troubleshooting Matrix

| Symptom | Likely Cause | Check Command | Remediation |
| --- | --- | --- | --- |
| Dual-stack hosts use IPv4 instead of IPv6 | ULA (`fd00::/8`) deployed alongside IPv4 (RFC 6724 precedence) | `ip -6 route` / `netsh interface ipv6 show prefixpolicies` | Replace ULA with PI GUA; never use ULA for general dual-stack |
| Android clients fail to get IPv6 on Wi-Fi | Stateful DHCPv6 (`A=0, M=1`) configured; Android ignores DHCPv6 | `radvdump` or `show ipv6 interface <int>` | Enable SLAAC (`A=1`) + RDNSS (RFC 8106) in RAs |
| Clients lose IPv4 after enabling DHCP snooping | Uplink/trunk untrusted, or Option 82 inserted with `giaddr=0.0.0.0` | `show ip dhcp snooping` / `show ip dhcp snooping statistics` | Mark uplinks `trust`; set `no ip dhcp snooping information option` or trust relay |
| Static-IP printers/servers dropped after DAI | No snooping binding entry for static host | `show ip arp inspection statistics` | Add static ARP ACL / static binding or convert host to DHCP reservation |
| Legitimate prefix dropped by RPKI ROV | Missing ROA for more-specific (`/24` announced under `/22` ROA with `maxLength=22`) | `show bgp ipv4 unicast <pfx>` + `rpki_rov_validator.py` | Update RIR ROA to cover exact announced prefix/length |
| DNSSEC queries return `SERVFAIL` | Expired `RRSIG`, parent `DS` mismatch, or firewall dropping EDNS0/TCP 53 | `dig +dnssec +cd <name>` vs `dig +dnssec <name>` | Fix parent `DS` / zone re-signing; permit UDP >=1232B and TCP/53 |

## Common Pitfalls

- **Sub-`/64` User VLANs**: Assigning `/80` or `/96` to access VLANs breaks SLAAC, privacy extensions, and many IoT/mobile stacks. Always allocate `/64` per VLAN.
- **Over-Broad ROA `maxLength`**: Publishing a `/16` ROA with `maxLength=24` enables forged-origin sub-prefix hijacks (RFC 9319). Publish exact-length ROAs for only the prefixes you actually announce.
- **Single RPKI Validator**: Running one validator creates a single point of failure; if it crashes and hold-time expires, all routes become `NotFound` and ROV protection silently drops to zero.
- **Blocking ICMPv6 Globally**: Filtering ICMPv6 Type 2 (`Packet Too Big`) or Types 133–136 (NDP) breaks Path MTU Discovery and link-local neighbor resolution, causing blackholed TLS handshakes.
- **Blind `bgpq4` Automation**: Pushing empty or truncated IRR prefix-lists when an upstream IRR mirror is down will drop legitimate customer traffic. Always enforce a diff/threshold sanity check.
- **Missing Persistent Snooping DB**: Rebooting an access switch without `ip dhcp snooping database` wipes bindings and causes DAI/IPSG outages until DHCP renewals complete.

## Output Format

When completing a design or change request with this skill, deliver:
1. **Architecture / Design Summary**: Prefix plan, DDI topology, FHS trust boundary map, or RPKI/IRR policy design with explicit platform/version assumptions.
2. **Pre-Check Commands**: Read-only baseline commands to run before touching configuration.
3. **Device / Service Configurations**: Ready-to-apply, syntactically valid configs per device/daemon using actual customer prefixes (or RFC 5737/3849 placeholders when unspecified).
4. **Verification Plan**: Exact `show`/CLI checks and expected healthy outputs.
5. **Rollback Block**: Atomic revert procedure (`commit confirmed`, `configure replace`, or config reload) per platform.

## Helper Scripts

Both scripts require Python 3.9+ (standard library only) and support `--help` and offline `--demo` modes.

- **IPv6 Addressing Plan Generator** ([scripts/ipv6_plan_generator.py](scripts/ipv6_plan_generator.py)): Generates `/48` site aggregates, `/128` loopback pools, RFC 6164 `/127` P2P links, and BCD/hex/sequential `/64` VLAN subnets from a JSON spec.
  ```bash
  python3 scripts/ipv6_plan_generator.py --demo
  python3 scripts/ipv6_plan_generator.py --spec topology.json --format csv
  ```
- **RFC 6811 RPKI Route Origin Validator** ([scripts/rpki_rov_validator.py](scripts/rpki_rov_validator.py)): Evaluates BGP announcement CSVs against ROA CSVs, classifying `Valid`, `Invalid` (`invalid_asn`, `invalid_max_length`, `invalid_as0`), and `NotFound`, with CI-friendly `--fail-on-invalid`.
  ```bash
  python3 scripts/rpki_rov_validator.py --demo
  python3 scripts/rpki_rov_validator.py --roas vrps.csv --announcements bgp.csv --fail-on-invalid
  ```

## References

- **Local Deep-Dive References**:
  - [IPv6 Architecture & Enterprise DDI Deep Dive](references/ipv6-ddi-architecture.md)
  - [First-Hop Security (FHS) Deep Dive](references/first-hop-security.md)
  - [Internet Routing Security Deep Dive (RPKI, IRR, MANRS, FlowSpec, RTBH)](references/internet-routing-security.md)
- **Standards & RFCs**:
  - RFC 4291 (IPv6 Addressing Architecture), RFC 6164 (`/127` on Inter-Router Links), RFC 6177 (IPv6 Address Assignment to End Sites), RFC 6724 (Default Address Selection)
  - RFC 6146 / RFC 6147 (NAT64 / DNS64), RFC 6877 (464XLAT), RFC 8106 (RDNSS), RFC 8305 (Happy Eyeballs v2), RFC 8415 (DHCPv6), RFC 8781 (PREF64), RFC 8925 (IPv6-Only Preferred Option 108)
  - RFC 6810 / RFC 8210 (RPKI-to-Router Protocol), RFC 6811 (BGP Prefix Origin Validation), RFC 9319 (Use of `maxLength` in RPKI), RFC 5635 / RFC 7999 (RTBH), RFC 8955 / RFC 8956 (BGP FlowSpec)
- **Vendor & Open-Source Documentation**:
  - ISC Kea Administrator Reference Manual; ISC BIND 9 Administrator Reference Manual; NLnet Labs Unbound & Routinator Documentation
  - Cisco IOS-XE First-Hop Security & BGP RPKI Configuration Guides; Cisco IOS-XR BGP RPKI Guide; Juniper Junos ELS DHCP Security & RPKI Validation Guides; Arista EOS User Manual
  - MANRS Implementation Guide for Network Operators (`bgpq4` project documentation)
