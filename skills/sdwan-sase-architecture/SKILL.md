---
name: sdwan-sase-architecture
description: "Design, configure, migrate, and troubleshoot enterprise SD-WAN overlays, application-aware SLA routing, and SSE/SASE cloud security integrations. Use when architecting Cisco Catalyst SD-WAN, Fortinet Secure SD-WAN, Prisma SD-WAN, Aruba EdgeConnect, or VeloCloud topologies, tuning SLA path selection, connecting branches via GRE/IPsec to Zscaler, Netskope, or Prisma Access, or debugging BFD, tunnel health, and asymmetric routing."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/sdwan-sase-architecture
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, sd-wan, sase, sse, ztna, fortios, cisco-sdwan, ipsec, bgp, routing]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# Enterprise SD-WAN & SASE/SSE Architecture

Design, deploy, migrate, and operate multi-transport enterprise SD-WAN overlays integrated with cloud Security Service Edge (SSE/SASE) platforms. This skill covers overlay/underlay engineering, application-aware SLA steering, DC/Hub BGP and OSPF integration, zero-downtime MPLS migration, and branch-to-SSE GRE/IPsec and ZTNA architectures across Cisco Catalyst SD-WAN, Fortinet Secure SD-WAN, Palo Alto Prisma SD-WAN, HPE Aruba EdgeConnect, and VMware VeloCloud.

## When to Use

- Designing or reviewing an enterprise SD-WAN overlay/underlay topology (hub-and-spoke, regional hub, full mesh, or dynamic ADVPN shortcuts).
- Defining application-aware routing (AAR) policies, SLA classes (loss, latency, jitter), and Direct Internet Access (DIA) vs regional hub vs SSE breakout rules.
- Integrating SD-WAN hubs with Data Center BGP/OSPF cores, planning MPLS-to-SD-WAN coexistence and cutovers, or designing dual-edge HA.
- Configuring branch GRE or IPsec IKEv2 tunnels to SSE POPs (Zscaler ZIA, Netskope, Palo Alto Prisma Access), PAC forwarding profiles, ZTNA app segments, and device posture enforcement.
- Troubleshooting BFD flaps, overlay tunnel failures, SLA steering non-failover, MTU/MSS blackholes, or asymmetric routing.

## When Not to Use

- Standalone site-to-site IPsec or DMVPN designs without SD-WAN path-steering or SSE integration (use a dedicated VPN/IPsec skill).
- Pure Data Center BGP/EVPN/VXLAN fabric or campus L2/L3 switching design outside the WAN edge (use a routing/DC fabric or campus LAN skill).
- Deep firewall rule-base auditing, IPS signature tuning, or WAF policy design unrelated to SD-WAN/SASE steering.
- Cloud-native VPC peering or AWS Transit Gateway / Azure Virtual WAN internals when no branch SD-WAN/SSE edge is involved.

## Operating Rules

1. **Read-Only Discovery First**: Before proposing or generating configuration changes, inspect current routing tables, BGP/OMP adjacencies, BFD/SLA health-check states, tunnel status, and interface MTU/NAT configurations.
2. **Change Safety & Maintenance Windows**: Never push SD-WAN policy, BGP redistribution, or SSE tunnel changes to production without documented pre-checks, a maintenance window, and a tested rollback path.
3. **Use Safe Commit / Rollback Primitives**:
   - **Cisco IOS-XE / Catalyst SD-WAN**: Use SD-WAN Manager (vManage) template version rollback or `configure replace` / `commit confirmed` (on controllers/vEdge/IOS-XE config-transaction where supported); validate centralized policy in staging/pilot site-lists before applying to production site-lists.
   - **FortiOS**: Set `config system global -> set cfg-save revert` with `set cfg-revert-timeout <seconds>` before risky WAN/routing changes so lost management access auto-reverts, and back up config via FortiManager revision history.
   - **Linux / strongSwan**: Stage `swanctl.conf` changes, validate syntax before `swanctl --load-all`, and keep an out-of-band rollback timer (`at` or `systemd-run`) when modifying default routes or XFRM policies.
4. **Redact Secrets**: Never emit real pre-shared keys (PSKs), private keys, API tokens, or customer public IPs. Use `<REDACTED_PSK>` and RFC 5737 / RFC 3849 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and documentation/private ASNs (`64496–64511`, `64512–65534`).
5. **State Platform & Version Assumptions**: Explicitly declare the target OS and version (e.g., FortiOS 7.2/7.4, Cisco IOS-XE SD-WAN 17.9+, strongSwan 5.9+) and call out controller-managed vs CLI-local behavior.

## Core Concepts

### Overlay, Underlay, TLOCs, and Vendor Control Planes
- **Underlay vs Overlay**: Underlay circuits (MPLS, DIA fiber/cable, 5G/LTE) provide basic IP reachability. The SD-WAN overlay builds encrypted tunnels (IPsec/GRE/VCMP) across underlays, decoupling corporate routing and segmentation from ISP networks.
- **Cisco Catalyst SD-WAN (Viptela)**: Uses Catalyst SD-WAN Manager (vManage), Controller (vSmart), and Validator (vBond). Edges exchange routes, service routes, and **TLOCs** `(System-IP, Color, Encapsulation)` via **OMP** over DTLS/TLS. Private colors (`mpls`, `private1–6`) should use `restrict` to prevent futile BFD attempts toward public colors (`biz-internet`, `public-internet`, `lte`). VPN 0 is the transport VRF, VPN 512 is out-of-band management, and VPNs 1–511 are service-side VRFs.
- **Fortinet Secure SD-WAN**: Combines SD-WAN zones/members, Performance SLA `health-check` probes (ICMP/HTTP/TWAMP/DNS), SD-WAN steering rules (`sla`, `priority`, `manual`, `load-balance`), and **ADVPN** (hub-mediated dynamic spoke-to-spoke IPsec shortcuts) with BGP overlay routing.
- **Palo Alto Prisma SD-WAN (CloudGenix)**: Uses ION appliances, Secure Fabric Links (SFL), and L7 App-ID behavioral telemetry (TCP RTT, init failure, jitter) with native Prisma Access SASE integration.
- **HPE Aruba EdgeConnect (Silver Peak)** & **VMware VeloCloud**: EdgeConnect groups tunnels into Business Intent Overlays (BIO) with First-packet iQ, FEC, and optional Boost WAN optimization. VeloCloud uses VCMP tunnels, cloud SD-WAN Gateways, and Dynamic Multipath Optimization (DMPO) for per-packet steering.

### Application-Aware Routing (AAR) & SLA Classes
Baseline enterprise SLA targets (verify whether your platform measures RTT or one-way):
- **Real-Time Voice (VoIP / Teams Audio)**: Latency <= 150 ms, Jitter <= 30 ms, Loss <= 1.0% (DSCP EF).
- **Interactive Video (Zoom / Webex)**: Latency <= 150 ms, Jitter <= 30 ms, Loss <= 1.5% (DSCP AF41).
- **Interactive SaaS / VDI / ERP (M365, Citrix, SAP)**: Latency <= 200 ms, Jitter <= 50 ms, Loss <= 2.0% (DSCP AF21).
- **Bulk / Best-Effort (Backups, Updates)**: Latency <= 400 ms, Jitter <= 100 ms, Loss <= 5.0% (DSCP CS1/0).

### Breakout, Segmentation, Topologies, and HA
- **Breakout**: Send trusted SaaS (M365 Optimize, Zoom) via local **DIA**; send general web/risky SaaS to **SSE POPs** (GRE/IPsec); send private DC apps over the **SD-WAN overlay** or **ZTNA**; use **regional hub breakout** only when static egress IPs or on-prem inspection are mandated.
- **Topologies**: Use **Hub-and-Spoke** for centralized DC inspection, **Regional Hub** for global WANs, **Full Mesh** only at small scale (< 50–100 sites due to $O(N^2)$ BFD/IPsec state), and **Hub-and-Spoke + ADVPN/Dynamic Mesh** for large-scale branch-to-branch voice/video.
- **DC/Hub Integration & MPLS Migration**: Prefer eBGP + BFD between SD-WAN Hubs and DC Core. Enforce loop prevention (Site-of-Origin / route tags / BGP communities) across dual hubs so redistributed OMP/overlay routes never re-enter the overlay. During MPLS coexistence, align DC Core return routing (Local Preference / more-specific prefixes) with migrated branches to prevent asymmetric firewall drops.
- **High Availability**: Deploy dual branch edges with VRRP/HSRP + WAN health tracking and TLOC extension (Cisco) or FGCP Active-Passive HA with WAN switch VLANs (FortiGate). At DC Hubs, deploy dual independent active/standby (or deterministic active/active) routers.

### SSE / SASE Integration (Zscaler, Netskope, Prisma Access)
- **Branch Tunnels**: **GRE** offers higher per-tunnel throughput and preserves client RFC 1918 IPs, but requires a static non-NATed WAN IP and is unencrypted. **IPsec (IKEv2)** encrypts traffic and works behind NAT/dynamic IPs using FQDN/UFQDN identity, but has per-tunnel throughput caps and stricter MTU/MSS requirements (MTU 1380–1400, TCP MSS 1340–1360). Always build dual tunnels to Primary and Secondary POPs.
- **PAC Files & Agents**: Avoid double-tunneling. Use Trusted Network Detection so endpoint agents (ZCC, Netskope Client, GlobalProtect) either defer SWG inspection to the branch GRE/IPsec tunnel on-prem or bypass the branch tunnel directly to DIA.
- **ZTNA & Device Posture**: Publish internal apps as granular FQDN+port **App Segments** via outbound-only **App Connectors / Publishers** (no inbound firewall ports). Gate access on IdP MFA + device posture (MDM enrollment, corporate cert, EDR running, disk encryption).

Deep-dive design details live in [vendor-architectures-and-routing.md](references/vendor-architectures-and-routing.md), [sase-sse-integration.md](references/sase-sse-integration.md), and [sla-and-troubleshooting-runbook.md](references/sla-and-troubleshooting-runbook.md).

## Workflows

### Workflow 1: Design Overlay/Underlay & Application SLA Matrix
1. Inventory site tiers (DC Hub, Regional Hub, Large Branch, Small Branch), available underlays (MPLS, DIA, LTE), bandwidths, and NAT conditions.
2. Assign transport colors/zones, private vs public `restrict` rules, and service-side VRF/VPN segmentation (e.g., Corporate, Guest, IoT/OT, PCI).
3. Map critical applications into 4–5 SLA classes with explicit loss/latency/jitter thresholds and steering strategies (`lowest-cost`, `best-quality`, `max-bandwidth`).
4. Validate path selection and brownout failover offline using `scripts/sdwan_sla_simulator.py` before writing controller policies.
5. Define breakout rules: DIA for M365 Optimize/UCaaS, SSE tunnels for general internet, overlay/ZTNA for private DC apps.

### Workflow 2: Integrate DC/Hub BGP and Migrate from MPLS
1. Deploy dual SD-WAN Hubs parallel to legacy MPLS CE routers and establish eBGP + BFD to the DC Core in each service VRF.
2. Configure loop-prevention tags/communities (SoO or BGP community) on Hub OMP/overlay-to-BGP redistribution and deny those tags inbound on both Hubs.
3. Verify symmetric preference: set Hub 1 primary (higher OMP TLOC preference + higher DC Core BGP Local Preference / lower MED) and Hub 2 secondary.
4. Cut over a pilot branch: terminate DIA + MPLS on the SD-WAN edge, validate overlay BFD/SLA probes, shift LAN gateway, and confirm symmetric traceroutes in both directions.
5. Monitor DIA vs MPLS SLA metrics for 2–4 weeks, shift policies to prefer DIA, confirm zero traffic on MPLS, and decommission MPLS circuits.

### Workflow 3: Connect Branch SD-WAN to SSE POPs & Enable ZTNA
1. Provision Primary and Secondary SSE POP locations in the SSE portal (Zscaler ZIA, Netskope, or Prisma Access) and record POP IPs and IKEv2 PSK/FQDN credentials.
2. Build dual route-based IPsec (or GRE if static public IP without NAT) tunnels from the branch edge to Primary and Secondary POPs with DPD, MTU 1380–1400, and TCP MSS clamping 1340–1360.
3. Attach SD-WAN Performance SLA HTTP/ICMP probes through both SSE tunnels so brownouts trigger automatic failover to the Secondary POP.
4. Configure Trusted Network Detection and PAC/forwarding bypasses so managed endpoints do not double-tunnel.
5. Deploy redundant outbound ZTNA App Connectors in DC/cloud subnets, define least-privilege FQDN+port app segments, and enforce EDR/MDM device posture checks.

### Workflow 4: Troubleshoot SLA Violations, BFD Flaps, and Asymmetric Routing
1. Verify underlay IP reachability and interface errors before inspecting the overlay.
2. Check control plane (OMP/DTLS or BGP) and data plane (BFD sessions / IKEv2 & IPsec SAs).
3. Inspect active SLA telemetry (`diagnose sys sdwan health-check` or `show sdwan app-route stats`) and confirm policy match order and hold-down/poll timers.
4. Run bidirectional traceroutes and check DC Core BGP active next-hops + firewall debug flows to isolate asymmetric routing or RPF drops.
5. Test DF-bit ping (`size 1372`–`1400`) across SSE/SD-WAN tunnels to rule out MTU/MSS blackholes.

## Configuration Examples

All examples use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), private/doc ASNs (`64500`, `65100`), and redacted secrets.

### 1. FortiOS 7.2/7.4 Secure SD-WAN (Zones, Performance SLA, Steering Rules, SSE IPsec)

```fortios
! Platform: FortiGate running FortiOS 7.2 / 7.4
! Pre-change safety: config system global -> set cfg-save revert

config vpn ipsec phase1-interface
    edit "SSE-POP1"
        set interface "port1"
        set ike-version 2
        set peertype any
        set net-device disable
        set proposal aes256gcm-prfsha256 aes256-sha256
        set dpd on-idle
        set dpd-retrycount 3
        set dpd-retryinterval 10
        set localid "br-nyc-01@example.com"
        set localid-type user-fqdn
        set remote-gw 203.0.113.10
        set psksecret <REDACTED_PSK>
    next
end

config vpn ipsec phase2-interface
    edit "SSE-POP1-P2"
        set phase1name "SSE-POP1"
        set proposal aes256gcm aes256-sha256
        set pfs disable
        set auto-negotiate enable
        set src-subnet 0.0.0.0 0.0.0.0
        set dst-subnet 0.0.0.0 0.0.0.0
    next
end

config system interface
    edit "SSE-POP1"
        set mtu-override enable
        set mtu 1380
        set tcp-mss 1340
    next
end

config system sdwan
    set status enable
    config zone
        edit "underlay-dia"
        next
        edit "overlay-hub"
        next
        edit "sse-cloud"
        next
    end
    config members
        edit 1
            set interface "port1"
            set zone "underlay-dia"
            set gateway 198.51.100.1
            set cost 10
            set priority 10
        next
        edit 2
            set interface "port2"
            set zone "underlay-dia"
            set gateway 192.0.2.1
            set cost 20
            set priority 20
        next
        edit 3
            set interface "HUB1-MPLS"
            set zone "overlay-hub"
            set cost 50
            set priority 5
        next
        edit 4
            set interface "SSE-POP1"
            set zone "sse-cloud"
            set cost 10
            set priority 10
        next
    end
    config health-check
        edit "SLA-VOICE-HUB"
            set server "10.255.0.1"
            set protocol ping
            set interval 500
            set failtime 5
            set recoverytime 5
            set members 3 1 2
            config sla
                edit 1
                    set latency-threshold 150
                    set jitter-threshold 30
                    set packetloss-threshold 1
                next
            end
        next
        edit "SLA-SSE-POP"
            set server "203.0.113.254"
            set protocol http
            set http-get "/health"
            set interval 1000
            set failtime 3
            set recoverytime 5
            set members 4
            config sla
                edit 1
                    set latency-threshold 200
                    set jitter-threshold 50
                    set packetloss-threshold 2
                next
            end
        next
    end
    config service
        edit 1
            set name "VoIP-Best-Quality"
            set mode priority
            set dst "Corp-Voice-Subnets"
            set health-check "SLA-VOICE-HUB"
            set link-cost-factor jitter
            set priority-members 3 1 2
        next
        edit 2
            set name "M365-DIA-Lowest-Cost"
            set mode sla
            set internet-service enable
            set internet-service-name "Microsoft-Office365"
            config sla
                edit "SLA-VOICE-HUB"
                    set id 1
                next
            end
            set priority-members 1 2
        next
        edit 3
            set name "General-Web-to-SSE"
            set mode sla
            set dst "all"
            config sla
                edit "SLA-SSE-POP"
                    set id 1
                next
            end
            set priority-members 4
        next
    end
end
```

### 2. Cisco Catalyst SD-WAN (IOS-XE SD-WAN 17.9+ Underlay TLOC + vSmart AAR Policy)

*Note*: On Catalyst SD-WAN, transport interfaces are configured via Feature Templates/Config Groups on SD-WAN Manager (shown in IOS-XE SD-WAN CLI form), and centralized AAR policies are pushed to vSmart controllers.

```ios
! Platform: Cisco IOS-XE SD-WAN 17.9+ (Branch Edge Transport VPN 0)
interface GigabitEthernet0/0/0
 description MPLS-Underlay
 ip address 192.0.2.10 255.255.255.252
 no shutdown
!
interface Tunnel0
 ip unnumbered GigabitEthernet0/0/0
 tunnel source GigabitEthernet0/0/0
 tunnel mode sdwan
!
interface GigabitEthernet0/0/1
 description DIA-Fiber-Underlay
 ip address 198.51.100.10 255.255.255.252
 no shutdown
!
interface Tunnel1
 ip unnumbered GigabitEthernet0/0/1
 tunnel source GigabitEthernet0/0/1
 tunnel mode sdwan
!
sdwan
 interface GigabitEthernet0/0/0
  tunnel-interface
   encapsulation ipsec
   color mpls restrict
   allow-service dhcp
   allow-service dns
   allow-service icmp
   no allow-service sshd
  exit
 !
 interface GigabitEthernet0/0/1
  tunnel-interface
   encapsulation ipsec
   color biz-internet
   allow-service dhcp
   allow-service dns
   allow-service icmp
   no allow-service sshd
  exit
 !
 app-route multiplier 3
 app-route poll-interval 60000
```

```text
! Platform: Cisco Catalyst SD-WAN Controller (vSmart) Centralized AAR Policy
policy
 lists
  vpn-list CORP-VPN10
   vpn 10
  !
  site-list BRANCH-SITES
   site-id 100-199
  !
  app-list VOICE-APPS
   app ms-teams-audio
   app sip
  !
 !
 sla-class VOICE-SLA
  loss    1
  latency 150
  jitter  30
 !
 app-route-policy AAR-BRANCH-CORP
  vpn-list CORP-VPN10
   sequence 10
    match
     app-list VOICE-APPS
    !
    action
     sla-class VOICE-SLA preferred-color mpls biz-internet
    !
   !
  !
 !
!
apply-policy
 site-list BRANCH-SITES
  app-route-policy AAR-BRANCH-CORP
 !
```

### 3. Cisco IOS-XE 17.x IKEv2 Route-Based IPsec VTI to SSE POP

```ios
! Platform: Cisco IOS-XE 17.x (Branch Edge -> SSE POP IPsec VTI)
crypto ikev2 proposal SSE-IKE-PROP
 encryption aes-gcm-256
 prf sha256
 group 14
!
crypto ikev2 policy SSE-IKE-POL
 proposal SSE-IKE-PROP
!
crypto ikev2 keyring SSE-KEYRING
 peer SSE-POP1
  address 203.0.113.10
  pre-shared-key <REDACTED_PSK>
!
crypto ikev2 profile SSE-IKE-PROF
 match identity remote address 203.0.113.10 255.255.255.255
 identity local email br-nyc-01@example.com
 authentication remote pre-share
 authentication local pre-share
 keyring local SSE-KEYRING
 dpd 10 3 on-demand
!
crypto ipsec transform-set SSE-TS esp-gcm 256
 mode tunnel
!
crypto ipsec profile SSE-IPSEC-PROF
 set transform-set SSE-TS
 set ikev2-profile SSE-IKE-PROF
!
interface Tunnel100
 description IPsec-VTI-to-SSE-POP1
 ip address 169.254.100.1 255.255.255.252
 ip mtu 1380
 ip tcp adjust-mss 1340
 tunnel source GigabitEthernet0/0/1
 tunnel mode ipsec ipv4
 tunnel destination 203.0.113.10
 tunnel protection ipsec profile SSE-IPSEC-PROF
```

### 4. strongSwan 5.9+ (`swanctl.conf`) Route-Based IPsec Tunnel to SSE POP

```conf
# Platform: Linux + strongSwan 5.9+ (XFRM route-based interface xfrm0 with if_id 100)
# Create XFRM interface first:
#   ip link add xfrm0 type xfrm dev eth0 if_id 100
#   ip link set xfrm0 mtu 1380 up
#   ip addr add 169.254.100.1/30 dev xfrm0

connections {
    sse-pop1 {
        version = 2
        local_addrs = 198.51.100.10
        remote_addrs = 203.0.113.10
        proposals = aes256gcm16-prfsha256-modp2048
        dpd_delay = 10s
        dpd_timeout = 30s
        rekey_time = 28800s

        local {
            auth = psk
            id = br-nyc-01@example.com
        }
        remote {
            auth = psk
            id = 203.0.113.10
        }
        children {
            sse-pop1-child {
                local_ts = 0.0.0.0/0
                remote_ts = 0.0.0.0/0
                esp_proposals = aes256gcm16-sha256
                start_action = start
                dpd_action = restart
                if_id_in = 100
                if_id_out = 100
            }
        }
    }
}

secrets {
    ike-sse-pop1 {
        id-1 = br-nyc-01@example.com
        id-2 = 203.0.113.10
        secret = "<REDACTED_PSK>"
    }
}
```

## Verification & Troubleshooting

### Vendor Operational Commands & Healthy Indicators

| Platform | Command | Healthy Output Indicator |
| :--- | :--- | :--- |
| **FortiOS** | `diagnose sys sdwan health-check` | Members show `alive`, `SLA(1): passed`, latency/jitter/loss below thresholds |
| **FortiOS** | `diagnose sys sdwan service` | Target rule shows expected `Seq_num` order with `selected` member matching SLA |
| **FortiOS** | `diagnose vpn ike gateway list` / `diagnose vpn tunnel list` | `status: established`, non-zero incrementing `in/out` packet counters |
| **FortiOS** | `get router info bgp summary` | Hub/Core neighbors `State/PfxRcd` show numeric prefix count (not `Idle`/`Active`) |
| **Cisco SD-WAN** | `show sdwan control connections` | `up` DTLS/TLS connections to vManage, vSmart(s), and vBond across active TLOCs |
| **Cisco SD-WAN** | `show sdwan bfd sessions` | `STATE` = `up` for expected color pairs; `DETECT MULTIPLIER` stable, no flaps |
| **Cisco SD-WAN** | `show sdwan omp peers` / `show sdwan omp routes` | Peers `up`, routes show `C,I,R` (Chosen, Installed, Resolved) |
| **Cisco SD-WAN** | `show sdwan app-route stats` | Loss, latency, and jitter within SLA class thresholds; expected color selected |
| **Cisco IOS-XE** | `show crypto ikev2 sa detailed` / `show crypto ipsec sa` | `READY` IKEv2 SA; incrementing `#pkts encaps` and `#pkts decaps`, zero `send errors` |
| **strongSwan** | `swanctl --list-sas` / `ip -s xfrm state` | `ESTABLISHED` IKE SA + `INSTALLED` CHILD_SA; incrementing `bytes_i` / `bytes_o` |

### Symptom -> Cause -> Check -> Fix Matrix

| Symptom | Likely Cause | Check Command | Fix |
| :--- | :--- | :--- | :--- |
| **BFD sessions stuck `down` between `mpls` and `biz-internet`** | Missing `restrict` on private MPLS TLOC color | `show sdwan bfd sessions` | Add `color mpls restrict` under VPN 0 tunnel-interface |
| **BFD flaps during peak bandwidth** | BFD/IPsec keepalives starved in default QoS queue | `show sdwan bfd history` / QoS queue drops | Place BFD (UDP 3784/4784) & control traffic in strict-priority queue |
| **SLA violated, but traffic stays on degraded link** | Poll window too long, wrong probe target (local GW), or pinned existing sessions | `diagnose sys sdwan health-check` / `show sdwan app-route stats` | Probe end-to-end target; tune `app-route poll-interval`; on FortiOS enable `snat-route-change` |
| **TCP connects then stalls across branch-to-DC** | Asymmetric routing across stateful DC firewall during MPLS coexistence | Bidirectional `traceroute` + `show ip bgp <prefix>` + `diagnose debug flow` | Align DC Core BGP Local Preference/MED with SD-WAN Hub primary preference |
| **SSE tunnel `up`, small pings work, HTTPS hangs** | Path MTU / fragmentation blackhole over IPsec/GRE | `ping <dst> df-bit size 1400` | Set tunnel MTU to `1380–1400` and clamp TCP MSS to `1340–1360` |
| **SSE drops branch web traffic ("Unknown Location")** | IKEv2 `local-id` / GRE source IP mismatch or unexpected ISP NAT | `diagnose vpn ike gateway list` / `show crypto ikev2 sa detailed` | Match IKEv2 FQDN/UFQDN to SSE portal; avoid GRE behind NAT |

## Common Pitfalls

- **Probing the Local ISP Gateway**: Pointing an SD-WAN SLA health-check at the local ISP first-hop IP masks upstream ISP/peering brownouts. Always probe an end-to-end hub loopback, SSE health endpoint, or diverse anycast/SaaS targets.
- **Default Cisco AAR Poll Window (60 Minutes)**: Leaving Cisco Catalyst SD-WAN `app-route poll-interval` (10 min) x `multiplier` (6) at defaults delays SLA failover by up to an hour. Tune to e.g. 10–60s x 3–5 for voice/video.
- **GRE Behind ISP NAT**: ISP CPE NAT breaks GRE (IP protocol 47) to SSE POPs. Use IKEv2 IPsec with UFQDN/FQDN identity whenever a static, un-NATed public IP is not guaranteed.
- **Double-Tunneling Endpoints Through Branch SSE Tunnels**: Running ZCC/Netskope/GlobalProtect Tunnel-2.0 inside a branch IPsec/GRE tunnel compounds MTU overhead and breaks visibility. Configure Trusted Network Detection or bypass agent control/data IPs to DIA.
- **Redistribution Loops on Dual-Hub DCs**: Re-advertising OMP/SD-WAN routes into DC BGP/OSPF on Hub 1 and learning them back into OMP on Hub 2 creates persistent routing loops. Always tag/mark with SoO or BGP communities and filter inbound on every hub.
- **Forgetting Stateful Session Re-Evaluation on FortiOS**: Without `snat-route-change` and proper SD-WAN SLA hold-down tuning, long-lived TCP/UDP flows stay stuck on a degraded WAN member even after new flows fail over.

## Output Format

When delivering an SD-WAN or SASE/SSE design, migration, or troubleshooting plan, hand back:
1. **Architecture & SLA Summary**: Topology diagram/table (underlays, overlays, breakout model, HA) and application SLA class matrix.
2. **Per-Device Configuration Blocks**: Ready-to-stage, syntactically valid configs labeled by platform/version, with RFC 5737 IPs and `<REDACTED_...>` placeholders.
3. **Pre-Check Checklist**: Exact read-only baseline commands to capture routing tables, BFD/SLA states, and tunnel counters before change execution.
4. **Verification Plan**: Post-change commands and pass/fail criteria (including simulated failover and bidirectional symmetry tests).
5. **Rollback Block**: Exact commands or controller template revert procedure to restore prior state within the maintenance window.

## Helper Scripts

Use `scripts/sdwan_sla_simulator.py` (Python 3.9+, stdlib only) to model per-link telemetry samples against application SLA classes and verify steering and fallback behavior before pushing production policies.

```powershell
# Run built-in enterprise branch demo (MPLS, Dual-DIA with ISP1 brownout, LTE, Dual-SSE)
python scripts/sdwan_sla_simulator.py --demo

# Override all applications to use best-quality steering and emit JSON
python scripts/sdwan_sla_simulator.py --demo --strategy best-quality --format json

# Evaluate a custom site telemetry and SLA policy JSON file
python scripts/sdwan_sla_simulator.py --input path/to/site_scenario.json
```

## References

- **Local Deep-Dive Guides**:
  - [Vendor Architectures, Routing Integration, and Migration](references/vendor-architectures-and-routing.md)
  - [SASE & SSE Integration Guide (Zscaler, Netskope, Prisma Access)](references/sase-sse-integration.md)
  - [SD-WAN Application SLA Reference & Troubleshooting Runbook](references/sla-and-troubleshooting-runbook.md)
- **Standards & RFCs**:
  - RFC 5880 — Bidirectional Forwarding Detection (BFD)
  - RFC 7296 — Internet Key Exchange Protocol Version 2 (IKEv2)
  - RFC 5357 — Two-Way Active Measurement Protocol (TWAMP)
  - RFC 2784 / RFC 2890 — Generic Routing Encapsulation (GRE)
  - RFC 4271 — Border Gateway Protocol 4 (BGP-4)
  - RFC 5737 / RFC 3849 — IPv4/IPv6 Address Blocks Reserved for Documentation
- **Vendor Documentation**:
  - Cisco Catalyst SD-WAN Systems and Interfaces / Policies Configuration Guides (IOS-XE 17.x)
  - Fortinet FortiOS 7.4 SD-WAN Administration Guide & ADVPN Reference Architecture
  - Zscaler ZIA/ZPA Deployment Guides (GRE/IPsec Tunneling, PAC Files, App Connectors)
  - Palo Alto Networks Prisma SD-WAN & Prisma Access Design Guides
  - HPE Aruba EdgeConnect (Silver Peak) SD-WAN Deployment Guide
