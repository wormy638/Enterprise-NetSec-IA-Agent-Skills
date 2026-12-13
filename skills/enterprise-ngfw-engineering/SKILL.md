---
name: enterprise-ngfw-engineering
description: "Designs, configures, troubleshoots, and audits enterprise Next-Generation Firewalls across Palo Alto PAN-OS/Panorama, Fortinet FortiOS, and Cisco ASA/FTD, including NAT, SSL decryption, IKEv2/IPsec site-to-site VPNs, and rulebase hygiene. Use when authoring or reviewing firewall security policies, NAT/U-turn NAT, PBF, VDOMs, site-to-site IPsec tunnels, packet-path diagnostics, or rulebase cleanup audits."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/enterprise-ngfw-engineering
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, ngfw, firewall, palo-alto, fortinet, cisco-asa, cisco-ftd, ipsec, ikev2, nat, security-policy]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# Enterprise NGFW Engineering

Production engineering guidance for designing, operating, troubleshooting, and auditing multi-vendor enterprise Next-Generation Firewalls (Palo Alto PAN-OS / Panorama, Fortinet FortiOS, and Cisco ASA / Firepower Threat Defense). Covers zone-based security policy design, L7 inspection (App-ID, User-ID, Content-ID, SSL decryption), NAT ordering and U-turn NAT, Policy-Based Forwarding (PBF), multi-vendor IKEv2/IPsec site-to-site tunnels, dataplane packet-path verification, and rulebase hygiene auditing.

## When to Use

- Designing or modifying security policies, NAT rules (SNAT, DNAT, U-turn/hairpin NAT, Identity NAT), or PBF on Palo Alto PAN-OS/Panorama, Fortinet FortiOS, or Cisco ASA/FTD.
- Building or debugging multi-vendor IKEv2/IPsec site-to-site VPNs (Phase 1/2 proposals, PFS, NAT-T, DPD, route-based vs policy-based proxy-IDs, MTU/MSS clamping).
- Diagnosing dropped traffic, asymmetric routing, SSL decryption failures, or NAT mismatches using native dataplane tools (`test security-policy-match`, `diagnose debug flow`, `packet-tracer`, global counters, packet captures).
- Auditing firewall rulebases for shadowed, redundant, overly permissive (`any-any`), unlogged, or zero-hit rules and planning zero-outage decommissioning.

## When Not to Use

- **Dynamic routing architecture (BGP/OSPF/EIGRP, route redistribution, EVPN)** — use the enterprise routing / WAN engineering skill when the primary problem is routing protocol design rather than firewall policy or IPsec transport.
- **Campus L2 switching, STP, VLANs, or 802.1X NAC** — use the campus switching / NAC skill.
- **Cloud-native VPC security groups, AWS Network Firewall, or Azure Firewall** — use the cloud hybrid networking skill unless terminating an on-premises NGFW IPsec tunnel to a cloud VPN gateway.
- **Deep application-layer packet forensics (PCAP reassembly, TLS cipher debugging beyond firewall logs)** — use a packet-analysis skill after capturing packets on the NGFW.

## Operating Rules

1. **Read-Only Discovery First**: Always inspect current zones/interfaces, routing tables, active NAT rules, HA state, and policy matches (`test`, `diagnose`, `packet-tracer`, `show`) before proposing configuration changes.
2. **Change Safety & Maintenance Windows**: Never push firewall, NAT, PBF, or VPN changes to production without documented pre-checks, a peer-reviewed change ticket, a maintenance window, and a verified rollback procedure.
3. **Platform Rollback Primitives**:
   - **Palo Alto PAN-OS / Panorama**: Save a named config snapshot (`save config to pre-chg-<ticket>.xml`), validate (`validate full`), and commit with a rollback plan (`load config version <n>` or `load config from pre-chg-<ticket>.xml` + `commit`). On Panorama, preview Device Group pushes before committing.
   - **Fortinet FortiOS**: Enable `set cfg-save revert` with `set cfg-revert-timeout <seconds>` (e.g., `600`) under `config system global` before risky remote changes so the firewall auto-reverts if management access is lost; confirm with `execute cfg save` once verified.
   - **Cisco ASA / FTD**: Back up running config (`copy running-config disk0:/pre-chg-<ticket>.cfg`), set a safety timer on ASA (`reload in 15`, cancel with `reload cancel` after verification), or use FMC deployment rollback / configuration archive on FTD.
4. **Redact Secrets**: Never output real pre-shared keys (PSKs), private keys, API tokens, or customer public IPs. Use RFC 5737 documentation prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and placeholders like `<REDACTED_IKE_PSK>`.
5. **State Platform & Version Assumptions**: Explicitly note target OS versions (e.g., PAN-OS 10.2/11.x, FortiOS 7.2/7.4, ASA 9.16+ / FTD 7.2+ LINA) and operating modes (FortiOS `multi-vdom`, `central-nat`, `ngfw-mode`; FTD FMC-managed vs FDM-managed).

## Core Concepts

### Palo Alto PAN-OS & Panorama
- **Zone-Based Security & SP3 Pipeline**: Security policies match **pre-NAT** source zone/IP, **post-NAT** destination zone, and **pre-NAT** destination IP. NAT rules evaluate **pre-NAT** zones/IPs; if DNAT occurs, PAN-OS performs a second route lookup to determine the post-NAT egress zone. See [references/panos-fortios-asa-packet-flow.md](references/panos-fortios-asa-packet-flow.md).
- **App-ID, User-ID, Content-ID**: Restrict rules by explicit `application` (App-ID) with `service application-default` rather than raw ports where possible. Pair User-ID (LDAP/AD/WMI/Syslog/GlobalProtect IP-to-user mapping) with Security Profile Groups (Antivirus, Anti-Spyware, Vulnerability Protection, URL Filtering, File Blocking, WildFire) on every `allow` rule.
- **SSL Decryption**: Forward Proxy (outbound, using an internal Sub-CA) and Inbound Inspection (imported server cert/key). Always maintain `no-decrypt` exceptions for pinned apps (OS updates, EDR, cloud control planes), mTLS, and legally excluded categories (healthcare/finance) while still enforcing cert validation on `no-decrypt` rules.
- **U-Turn (Hairpin) NAT & PBF**: U-turn NAT requires **both** DNAT (public IP -> internal server IP) and SNAT (internal client -> firewall egress IP) to prevent asymmetric server-to-client direct replies. PBF overrides the Virtual Router FIB before route lookup; always attach a **Monitor Profile** (with `Disable this rule if nexthop/monitor ip is unreachable`) and enable **Enforce Symmetric Return** when ingress/egress ISP paths could diverge.
- **Panorama Hierarchy**: Effective policy order is `Shared Pre -> Parent DG Pre -> Local DG Pre -> Local Firewall -> Local DG Post -> Parent DG Post -> Shared Post -> Default Rules` (`intrazone-default` allow, `interzone-default` deny; override both to enable logging).

### Fortinet FortiOS
- **VDOM Awareness**: In `multi-vdom` mode, interfaces, routes, VIPs, IPsec tunnels, and firewall policies are isolated per VDOM. Always verify active VDOM (`config vdom` -> `edit <vdom>`). Cross-VDOM traffic requires an `inter-vdom link` (`vdom-link` or hardware `npu-vlink`) with routes and policies on both VDOMs.
- **Policy NAT vs Central NAT**:
  - *Policy NAT (default)*: SNAT is toggled per firewall policy (`set nat enable` + optional `poolname`); DNAT uses VIP objects referenced directly in policy `dstaddr`.
  - *Central NAT (`set central-nat enable`)*: Decouples SNAT (`config firewall central-snat-map`) and DNAT (`config firewall dnat`) from firewall policies; policies match **real (post-DNAT)** internal destination IPs. Mandatory for Policy-based NGFW mode.
- **Logging Default**: FortiOS defaults `logtraffic` to `utm` (logs only security profile events). Set `set logtraffic all` on enterprise policies for full SIEM flow visibility.

### Cisco ASA & Firepower Threat Defense (FTD)
- **LINA + Snort Architecture (FTD)**: LINA handles L2–L4 stateful inspection, routing, NAT, and VPN; Snort handles IPS, AVC, URL, and File/Malware inspection. On FTD, CLI diagnostic commands (`packet-tracer`, `capture`, `show nat`, `show crypto`) run in the LINA diagnostic CLI (`system support diagnostic-cli`), while configuration is managed via FMC or FDM (never persistently edited via LINA CLI).
- **Three-Section NAT Ordering**:
  1. **Section 1 (Manual / Twice NAT)**: Top-down order. Use for VPN NAT-exempt (Identity NAT), Policy NAT, and U-turn NAT.
  2. **Section 2 (Auto / Object NAT)**: Auto-sorted (Static before Dynamic, longest prefix first, lowest IP, alphabetical name).
  3. **Section 3 (After-Auto Manual NAT)**: Top-down order, evaluated last (ideal for catch-all outbound dynamic PAT).
- **ACL Evaluation (ASA 8.3+ / all FTD)**: Ingress ACLs match the **real (post-DNAT)** IP address, not the mapped public IP.

### Multi-Vendor IKEv2 / IPsec Site-to-Site VPNs
- **Prefer IKEv2 + Route-Based Tunnels**: Use `AES-256-GCM` (or `AES-256-CBC` + `SHA-256`), DH Group 14 or 19/20, PFS enabled with matching DH group, NAT-T (`UDP 4500`), and DPD (`10s` interval / `3-5` retries).
- **Proxy-ID / Traffic Selector Alignment**: Route-based peers (PAN-OS `tunnel.<id>`, FortiOS `phase1-interface`, ASA/FTD VTI `Tunnel<n>`) negotiate `0.0.0.0/0 <-> 0.0.0.0/0`. When interoperating with a policy-based ASA crypto map, configure matching explicit Proxy IDs (PAN-OS) or per-subnet `phase2-interface` entries (FortiOS) to avoid `TS_UNACCEPTABLE`.
- **MTU / TCP MSS Clamping**: Account for ~57–85 bytes of ESP/NAT-T overhead. Standardize on Tunnel MTU `1400` and TCP MSS clamping `1360` (IPv4) to prevent silent PMTUD blackholing. See [references/ikev2-ipsec-interop.md](references/ikev2-ipsec-interop.md).

### Rulebase Hygiene
- Continuously audit for **contradictory shadows** (critical: `allow` bypassing `deny` or `deny` blocking `allow`), **same-action shadows**, **exact duplicates**, **overly permissive rules** (`any-any`, `any` service/app, `/8` or wider CIDRs), **missing security profiles/logging**, and **zero-hit/stale rules**. See [references/rule-hygiene-audit-methodology.md](references/rule-hygiene-audit-methodology.md).

## Workflows

### 1. Pre-Change Discovery & Baseline Capture
1. Verify HA status, active/passive role, and sync state before touching config.
2. Confirm routing, interface-to-zone/VDOM mapping, and existing policy/NAT matches for the target flow using read-only simulation tools (`test security-policy-match`, `test nat-policy-match`, `packet-tracer`, `get router info routing-table details <ip>`).
3. Capture a named configuration backup / snapshot and confirm rollback timer or rollback version.

### 2. Deploying a Security Policy + NAT Rule (Including U-Turn NAT)
1. Define address objects and service objects (avoid raw inline IPs where naming standards exist).
2. Place NAT rules in the correct precedence slot (PAN-OS top-down; FortiOS VIP/Central NAT; ASA Section 1 vs 2 vs 3). For U-turn NAT, include both DNAT and SNAT.
3. Author the security policy using least-privilege zones, subnets, App-ID/ports, Security Profile Group, and session-end logging (`log-end yes` / `logtraffic all` / `log`).
4. Validate/commit in a maintenance window and immediately run policy-match, session table, and live traffic verification.

### 3. Designing & Deploying Multi-Vendor IKEv2/IPsec Site-to-Site
1. Agree on a shared parameter sheet with the remote peer: peer public IPs, IKEv2 Phase 1 (enc/prf/DH/lifetime), Phase 2 (ESP enc/auth/PFS/lifetime), DPD, authentication (PSK or PKI), and tunnel type (route-based `0.0.0.0/0` vs policy-based proxy-IDs).
2. Configure IKE Gateway / Phase 1, IPsec Tunnel / Phase 2, tunnel interface with MTU `1400` and TCP MSS `1360`, static/BGP routes, NAT-exempt (on ASA policy-based), and bidirectional security policies permitting VPN zone traffic.
3. Bring up the tunnel, verify Phase 1 (`IKE_SA`) and Phase 2 (`IPSEC_SA`), confirm both `encap` and `decap` counters increment, and test large-payload DF pings (`ping -f -l 1372` / `ping -M do -s 1372`).

### 4. End-to-End Packet Path Troubleshooting
1. Confirm the packet reaches the ingress interface (interface counters, packet capture, or `diagnose debug flow`).
2. Simulate policy & NAT evaluation (`test security-policy-match` + `test nat-policy-match` on PAN-OS; `packet-tracer` on ASA/FTD; `diagnose debug flow` on FortiOS).
3. Inspect the active session table (`show session all filter`, `diagnose sys session list`, `show conn`) to verify ingress/egress zones, translated IPs/ports, and return packet counts.
4. Check dataplane drop counters (`show counter global filter packet-filter yes delta yes` on PAN-OS; `show asp drop` on ASA/FTD; `diagnose debug flow` drop reason on FortiOS) and fix the exact stage failing.

### 5. Rulebase Hygiene Audit & Safe Decommissioning
1. Export the effective merged rulebase (including Panorama Shared/DG pre & post rules, or target FortiOS VDOM) with hit counts and last-hit timestamps after confirming >= 90 days of counter uptime.
2. Run `scripts/ngfw_rule_hygiene.py --input <export.csv|json>` to flag contradictory shadows, redundant duplicates, `any-any` rules, missing profiles/logging, and zero-hit rules.
3. Remediate contradictory shadows and `any-any` rules first; for zero-hit/redundant rules, follow the 4-stage lifecycle: verify owner -> tag & **disable** (do not delete) -> 14–30 day soak monitoring deny logs -> delete rule and orphaned objects.

## Configuration Examples

### Palo Alto PAN-OS (CLI `set` Mode — PAN-OS 10.2 / 11.x)
```text
# 1. Address objects & Security Policy (App-ID + User-ID + Profile Group + Log-End)
set address srv-app-internal ip-netmask 10.10.30.10/32
set address srv-app-public ip-netmask 203.0.113.10/32
set address net-corp-users ip-netmask 10.10.20.0/24

set rulebase security rules allow-corp-to-app from trust to dmz source net-corp-users destination srv-app-public
set rulebase security rules allow-corp-to-app source-user corp\grp-app-users
set rulebase security rules allow-corp-to-app application ssl web-browsing
set rulebase security rules allow-corp-to-app service application-default
set rulebase security rules allow-corp-to-app action allow
set rulebase security rules allow-corp-to-app profile-setting group corp-strict-pg
set rulebase security rules allow-corp-to-app log-end yes

# 2. U-Turn (Hairpin) NAT: trust -> untrust (public IP) translated to dmz server + SNAT
set rulebase nat rules uturn-corp-to-app from trust to untrust source net-corp-users destination srv-app-public
set rulebase nat rules uturn-corp-to-app service service-https
set rulebase nat rules uturn-corp-to-app source-translation dynamic-ip-and-port interface-address interface ethernet1/3
set rulebase nat rules uturn-corp-to-app destination-translation translated-address srv-app-internal

# 3. Policy-Based Forwarding (PBF) with Health Monitor and Symmetric Return
set profiles monitor-profile mon-isp2 action fail-over interval 5 threshold 3
set rulebase pbf rules pbf-guest-isp2 from zone guest source 10.10.99.0/24 destination any application any service any
set rulebase pbf rules pbf-guest-isp2 action forward egress-interface ethernet1/2 nexthop ip-address 198.51.100.1
set rulebase pbf rules pbf-guest-isp2 action forward symmetric-return enable
set rulebase pbf rules pbf-guest-isp2 action forward monitor profile mon-isp2 ip-address 198.51.100.1 disable-if-unreachable yes

# 4. SSL Forward Proxy Decryption & Pinned-App No-Decrypt Exception
set rulebase decryption rules no-decrypt-pinned from trust to untrust source any destination any category financial-services health-and-medicine
set rulebase decryption rules no-decrypt-pinned action no-decrypt
set rulebase decryption rules no-decrypt-pinned type ssl-forward-proxy
set rulebase decryption rules no-decrypt-pinned profile corp-nodecrypt-strict
set rulebase decryption rules decrypt-corp-outbound from trust to untrust source net-corp-users destination any category any
set rulebase decryption rules decrypt-corp-outbound action decrypt
set rulebase decryption rules decrypt-corp-outbound type ssl-forward-proxy
set rulebase decryption rules decrypt-corp-outbound profile corp-decrypt-tls12plus

# 5. IKEv2 / IPsec Route-Based Site-to-Site Tunnel
set network ike crypto-profiles ike-crypto-profiles ikev2-aes256gcm dh-group group19 hash sha256 encryption aes-256-gcm lifetime hours 8
set network ike crypto-profiles ipsec-crypto-profiles ipsec-aes256gcm esp encryption aes-256-gcm authentication none dh-group group19 lifetime hours 1
set network ike gateway gw-branch-01 protocol version ikev2
set network ike gateway gw-branch-01 protocol ikev2 ike-crypto-profile ikev2-aes256gcm dpd enable yes interval 10
set network ike gateway gw-branch-01 authentication pre-shared-key key <REDACTED_IKE_PSK>
set network ike gateway gw-branch-01 local-address interface ethernet1/1 ip 203.0.113.2/24
set network ike gateway gw-branch-01 peer-address ip 192.0.2.2
set network interface tunnel units tunnel.1 mtu 1400
set network tunnel ipsec tun-branch-01 auto-key ike-gateway gw-branch-01 ipsec-crypto-profile ipsec-aes256gcm
set network tunnel ipsec tun-branch-01 tunnel-interface tunnel.1
```

### Fortinet FortiOS (CLI — FortiOS 7.2 / 7.4, Multi-VDOM + IKEv2 + Policy/Central NAT)
```text
config vdom
    edit prod-vdom

# 1. Firewall Policy (Policy NAT mode with UTM profiles and full session logging)
config firewall policy
    edit 101
        set name "allow-corp-https-egress"
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "net-corp-10.10.20.0_24"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set utm-status enable
        set ssl-ssh-profile "deep-inspection"
        set av-profile "corp-av"
        set ips-sensor "corp-ips"
        set webfilter-profile "corp-web"
        set logtraffic all
        set nat enable
    next
end

# 2. Central NAT Alternative (only when 'set central-nat enable' is active in system settings)
# config firewall central-snat-map
#     edit 1
#         set srcintf "port2"
#         set dstintf "port1"
#         set orig-addr "net-corp-10.10.20.0_24"
#         set dst-addr "all"
#         set nat enable
#     next
# end

# 3. IKEv2 Route-Based IPsec Tunnel (Phase 1 + Phase 2 + MTU/MSS)
config vpn ipsec phase1-interface
    edit "vpn-hq-01"
        set interface "port1"
        set ike-version 2
        set peertype any
        set net-device disable
        set proposal aes256gcm-prfsha256
        set dhgrp 19
        set keylife 28800
        set remote-gw 203.0.113.2
        set psksecret <REDACTED_IKE_PSK>
        set dpd on-idle
        set dpd-retrycount 3
        set dpd-retryinterval 10
    next
end
config vpn ipsec phase2-interface
    edit "vpn-hq-01-p2"
        set phase1name "vpn-hq-01"
        set proposal aes256gcm
        set pfs enable
        set dhgrp 19
        set keylifeseconds 3600
        set src-subnet 0.0.0.0 0.0.0.0
        set dst-subnet 0.0.0.0 0.0.0.0
    next
end
config system interface
    edit "vpn-hq-01"
        set mtu-override enable
        set mtu 1400
        set tcp-mss 1360
    next
end
end
```

### Cisco ASA (CLI — ASA 9.16+; Diagnostic Equivalent on FTD LINA)
```text
! 1. Objects & NAT Ordering (Section 1 Identity NAT, Section 2 Auto NAT, Section 3 After-Auto PAT)
object network NET-CORP
 subnet 10.10.20.0 255.255.255.0
object network NET-REMOTE-BRANCH
 subnet 10.20.30.0 255.255.255.0
object network SRV-WEB-REAL
 host 10.10.30.10

! Section 1: Manual NAT (Identity NAT / VPN NAT-Exempt — evaluated FIRST)
nat (inside,outside) source static NET-CORP NET-CORP destination static NET-REMOTE-BRANCH NET-REMOTE-BRANCH no-proxy-arp route-lookup

! Section 2: Auto (Object) NAT — 1:1 Static NAT for DMZ server
object network SRV-WEB-REAL
 nat (dmz,outside) static 203.0.113.10

! Section 3: After-Auto Manual NAT — Catch-all outbound PAT (evaluated LAST)
nat (inside,outside) after-auto source dynamic NET-CORP interface

! 2. Ingress ACL (Matches REAL post-DNAT destination IP on ASA 8.3+ / FTD)
access-list OUTSIDE-IN extended permit tcp any object SRV-WEB-REAL eq https log informational
access-group OUTSIDE-IN in interface outside

! 3. IKEv2 / IPsec Route-Based VTI (ASA 9.7+) & TCP MSS Clamping
sysopt connection tcpmss 1360
crypto ikev2 policy 10
 encryption aes-gcm-256
 prf sha256
 group 19
 lifetime seconds 28800
crypto ikev2 enable outside
crypto ipsec ikev2 ipsec-proposal PROP-GCM256
 protocol esp encryption aes-gcm-256
 protocol esp integrity null
crypto ipsec profile PROF-VTI-BRANCH
 set ikev2 ipsec-proposal PROP-GCM256
 set pfs group19
 set security-association lifetime seconds 3600
tunnel-group 192.0.2.2 type ipsec-l2l
tunnel-group 192.0.2.2 ipsec-attributes
 ikev2 remote-authentication pre-shared-key <REDACTED_IKE_PSK>
 ikev2 local-authentication pre-shared-key <REDACTED_IKE_PSK>
interface Tunnel1
 nameif vpn-branch-01
 ip address 169.254.100.1 255.255.255.252
 mtu 1400
 tunnel source interface outside
 tunnel destination 192.0.2.2
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile PROF-VTI-BRANCH
```

## Verification & Troubleshooting

### Vendor Operational Commands

| Task | Palo Alto PAN-OS | Fortinet FortiOS (inside VDOM) | Cisco ASA / FTD (`diagnostic-cli`) |
|---|---|---|---|
| **Simulate Policy** | `test security-policy-match from trust to dmz source 10.10.20.50 destination 203.0.113.10 protocol 6 destination-port 443 application ssl` | `diagnose firewall iprope lookup 10.10.20.50 51234 203.0.113.10 443 6 port2` | `packet-tracer input inside tcp 10.10.20.50 51234 203.0.113.10 443 detailed` |
| **Simulate NAT** | `test nat-policy-match from trust to untrust source 10.10.20.50 destination 203.0.113.10 protocol 6 destination-port 443` | `diagnose debug flow` (shows DNAT/SNAT) | `packet-tracer ...` + `show nat detail` + `show xlate` |
| **Live Packet Trace** | `debug dataplane packet-diag set filter match source 10.10.20.50 destination 203.0.113.10` + `show counter global filter packet-filter yes delta yes` | `diagnose debug reset`<br>`diagnose debug flow filter addr 10.10.20.50`<br>`diagnose debug flow show function-name enable`<br>`diagnose debug enable`<br>`diagnose debug flow trace start 20` | `capture CAP1 interface inside match tcp host 10.10.20.50 host 203.0.113.10 eq 443`<br>`show capture CAP1` |
| **Session Table** | `show session all filter source 10.10.20.50 destination 203.0.113.10`<br>`show session id <id>` | `diagnose sys session filter src 10.10.20.50`<br>`diagnose sys session list` | `show conn address 10.10.20.50 detail` |
| **IKEv2 / IPsec SA** | `show vpn ike-sa gateway gw-branch-01`<br>`show vpn ipsec-sa tunnel tun-branch-01`<br>`show vpn flow name tun-branch-01` | `diagnose vpn ike gateway list name vpn-hq-01`<br>`diagnose vpn tunnel list name vpn-hq-01` | `show crypto ikev2 sa detail`<br>`show crypto ipsec sa peer 192.0.2.2` |
| **Effective Policy / Hit Counts** | `show running security-policy`<br>`show rule-hit-count vsys vsys-name vsys1 rule-base security rules all` | `show firewall policy`<br>`diagnose firewall iprope show 100004 <policy-id>` | `show access-list OUTSIDE-IN`<br>`show access-list OUTSIDE-IN brief` |

### Mandatory Diagnostic Teardown (Always Run After Troubleshooting)
- **PAN-OS**: `debug dataplane packet-diag set filter off` and `debug dataplane packet-diag clear all` (prevents leftover packet filters from distorting future counter checks or consuming dataplane CPU).
- **FortiOS**: `diagnose debug flow trace stop`, `diagnose debug disable`, `diagnose debug reset` (unbounded debugs can exhaust management/dataplane CPU).
- **Cisco ASA / FTD**: `no capture CAP1` (frees capture buffer memory in LINA).

### Healthy Baseline Indicators
- **Policy/NAT Match**: Intended rule name/ID matched; post-NAT destination zone/interface resolves to the expected segment; `packet-tracer` ends with `Action: allow` (and on FTD, Snort verdict is `ALLOW`).
- **Sessions**: Both `c2s` (client-to-server) and `s2c` (server-to-client) byte/packet counters increment; App-ID resolves beyond `incomplete`/`insufficient-data`; `show counter global filter packet-filter yes delta yes` shows zero unexpected `severity: drop` counters.
- **IPsec VPN**: Phase 1 `READY`/`UP`, Phase 2 active SPIs present, both `encap` and `decap` packet counters incrementing, and DF-bit ping (`1372` bytes payload) succeeds without fragmentation drops.

### Symptom -> Cause -> Check -> Fix Decision Table

| Symptom | Likely Root Cause | Diagnostic Check | Fix |
|---|---|---|---|
| PAN-OS rule never hits for DNAT server | Rule uses post-NAT IP instead of pre-NAT IP, or pre-NAT zone instead of post-NAT zone | `test security-policy-match` + `test nat-policy-match` | Set Security Policy `destination` = **pre-NAT IP** and `to` = **post-NAT zone**. |
| Internal client cannot reach internal server via public IP (U-turn) | Missing SNAT on hairpin NAT rule causing asymmetric direct reply from server | `show session id <id>` (`s2c` packets = 0) or `show counter global ...` (`flow_tcp_non_syn_drop`) | Add DIPP/interface SNAT to the U-turn NAT rule so server replies return through the firewall. |
| ASA/FTD VPN traffic matches outbound PAT instead of tunnel | Missing Section 1 Identity NAT (NAT-exempt) | `packet-tracer` shows `NAT` translating internal IP to outside interface IP | Insert Section 1 Manual Identity NAT rule before Section 2/3 NAT rules. |
| FortiOS policy allows traffic but SIEM has no logs | Default `logtraffic utm` only logs UTM triggers | `show firewall policy <id>` | Set `set logtraffic all` on the policy. |
| IKEv2 Phase 2 fails (`TS_UNACCEPTABLE`) | Route-based `0.0.0.0/0` peer negotiating against policy-based crypto-map peer | `ikemgr.log` / `diagnose debug application ike -1` / `debug crypto ikev2` | Configure matching explicit Proxy IDs (PAN-OS) or per-subnet Phase 2 selectors (FortiOS), or migrate ASA to VTI. |
| Tunnel UP, small pings work, HTTPS/SMB hangs | IPsec MTU blackhole / broken PMTUD | `ping -f -l 1372 <remote>` fails while `-l 100` succeeds | Set tunnel MTU `1400` and TCP MSS clamp `1360` on both peers. |
| HTTPS app fails after enabling SSL Decryption | Certificate pinning, mTLS, or untrusted enterprise Sub-CA | PAN-OS decryption log / `proxy_cert_validation_fail`; FortiOS SSL logs | Push Sub-CA to endpoint trust stores; add `no-decrypt` rule for pinned/mTLS destinations. |
| PBF causes intermittent drops on ISP2 | Missing monitor failover or asymmetric return path | `show pbf rule all` / `show session id <id>` | Enable PBF Monitor (`disable-if-unreachable`) and `symmetric-return enable`. |

## Common Pitfalls

- **Confusing PAN-OS vs ASA/FTD ACL IP Address Convention**: PAN-OS Security Policies match **pre-NAT** destination IP and **post-NAT** destination zone; ASA 8.3+/FTD ACLs match **real (post-DNAT)** IP. Mixing these up silently breaks inbound services.
- **Forgetting `no-proxy-arp` or `route-lookup` on ASA Section 1 NAT**: Omitting `route-lookup` on ASA Identity NAT can override the routing table and misroute traffic when multiple egress interfaces exist.
- **Leaving FortiOS `diagnose debug enable` Active**: Running unfiltered `diagnose debug flow` or `ike -1` on a busy FortiGate spikes CPU. Always set tight filters, cap trace count (`trace start 20`), and run `diagnose debug disable` + `diagnose debug reset` immediately afterward.
- **Enabling AES-GCM with a Separate ESP Integrity Hash**: In IKEv2 ESP, `AES-GCM` is AEAD and requires integrity `none`/`null`. Specifying `sha256` as ESP authentication alongside `aes-256-gcm` causes `NO_PROPOSAL_CHOSEN`.
- **Deleting Zero-Hit Rules Without a Soak Period**: Quarterly finance jobs, annual audits, and DR failover links show `0` hits over 30–60 days. Always verify >= 90–180 days of counter uptime and **disable first** for 14–30 days before deletion.
- **Auditing Only Local Rules on Panorama-Managed Firewalls**: Ignoring Shared and parent Device Group Pre/Post rules misses cross-layer shadowing. Always export and analyze the effective merged rulebase.

## Output Format

When completing an NGFW engineering or audit request, hand back a structured deliverable containing:
1. **Design / Findings Summary**: Target platforms/versions, operating modes (e.g., VDOM, Central NAT, Panorama DG), traffic flow summary, or prioritized audit findings (`CRITICAL` -> `LOW`).
2. **Pre-Change Discovery & Backup Checklist**: Exact read-only commands to verify baseline state plus config snapshot/backup command.
3. **Configuration Per Device**: Syntactically valid, copy-pasteable CLI (or FMC/Panorama policy table) with redacted secrets and documentation prefixes where placeholders apply.
4. **Verification Plan**: Exact `test` / `packet-tracer` / `diagnose` / `show` commands and expected healthy output.
5. **Rollback Plan**: Explicit revert commands (`load config version`, `cfg-save revert`, `reload in` / `no ...` statements) to restore pre-change state within minutes.

## Helper Scripts

Use [scripts/ngfw_rule_hygiene.py](scripts/ngfw_rule_hygiene.py) (Python 3.9+, stdlib only) to analyze normalized CSV or JSON firewall rulebase exports for contradictory shadows, same-action shadows, exact duplicates, overly permissive rules, missing security profiles/logging, and zero-hit/stale rules.

```powershell
# Exercise offline with built-in multi-zone demo rulebase
python skills/enterprise-ngfw-engineering/scripts/ngfw_rule_hygiene.py --demo

# Generate a Markdown audit table from a CSV export and fail CI if CRITICAL findings exist
python skills/enterprise-ngfw-engineering/scripts/ngfw_rule_hygiene.py --input rulebase_export.csv --output-format markdown --stale-days 90 --fail-on-critical

# Export machine-readable JSON findings
python skills/enterprise-ngfw-engineering/scripts/ngfw_rule_hygiene.py --input rulebase_export.json --output-format json
```

## References

- **Local Deep-Dive References**:
  - [references/panos-fortios-asa-packet-flow.md](references/panos-fortios-asa-packet-flow.md) — SP3/FortiOS/LINA packet processing order, U-turn NAT, Central vs Policy NAT, ASA 3-section NAT ordering, SSL decryption.
  - [references/ikev2-ipsec-interop.md](references/ikev2-ipsec-interop.md) — Multi-vendor IKEv2/IPsec proposal matrix, route-based vs policy-based proxy-ID alignment, MTU/MSS overhead math, error diagnostics.
  - [references/rule-hygiene-audit-methodology.md](references/rule-hygiene-audit-methodology.md) — Rule hygiene defect taxonomy, vendor hit-count exports, 4-stage zero-outage decommissioning workflow, CSV/JSON schema.
- **Standards & RFCs**:
  - RFC 7296 — *Internet Key Exchange Protocol Version 2 (IKEv2)*
  - RFC 8247 — *Algorithm Implementation Requirements and Usage Guidance for IKEv2*
  - RFC 4303 — *IP Encapsulating Security Payload (ESP)*
  - RFC 3947 / RFC 3948 — *Negotiation and UDP Encapsulation of IPsec ESP Packets (NAT-T)*
- **Vendor Documentation**:
  - Palo Alto Networks — *PAN-OS Administrator's Guide* (Packet Flow Sequence, NAT Policy, Decryption, Policy-Based Forwarding, Panorama Device Groups)
  - Fortinet — *FortiOS Administration Guide* (Packet Flow, Virtual Domains, Central SNAT/DNAT, IPsec VPN)
  - Cisco — *ASA Series Firewall CLI Configuration Guide* & *Firepower Management Center Configuration Guide* (NAT Order of Operations, Packet Tracer, Route-Based VPN / VTI)
