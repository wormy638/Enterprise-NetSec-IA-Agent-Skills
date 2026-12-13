---
name: network-telemetry-pcap-diagnostics
description: "Designs, configures, and troubleshoots enterprise network observability (NetFlow v9, IPFIX, sFlow, SNMPv3, BMP, TWAMP/IP SLA) and performs wire-level packet capture analysis (SPAN/ERSPAN/EPC, tcpdump, tshark, TCP/MTU/ECN/TLS/DNS). Use when deploying flow/SNMP/BMP telemetry, capturing traffic, diagnosing retransmissions, zero-window stalls, PMTUD blackholes, microbursts, or executing structured network root-cause analysis."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/network-telemetry-pcap-diagnostics
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, telemetry, netflow, ipfix, sflow, snmpv3, bmp, pcap, tshark, diagnostics]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# Network Telemetry, Flow Analytics & Packet Diagnostics

This skill provides production-grade procedures for instrumenting enterprise and hybrid networks with flow telemetry (NetFlow v9, IPFIX, sFlow), SNMPv3, BGP Monitoring Protocol (BMP), and active probes (TWAMP, IP SLA, Smokeping, perfSONAR), paired with disciplined wire-level packet analysis (`SPAN`/`RSPAN`/`ERSPAN`, IOS-XE EPC, `tcpdump`, `tshark`, `editcap`, `mergecap`). It upgrades passive packet-inspection workflows into a complete telemetry-to-packet root-cause methodology.

## When to Use

- Deploying or tuning **NetFlow v9 / IPFIX / sFlow** exporters (IOS-XE Flexible NetFlow, Junos `inline-jflow`, EOS sFlow) and collector pipelines (**Akvorado**, **ElastiFlow**, **pmacct**, **nfdump**).
- Hardening **SNMPv3** (`authPriv`, VACM views, traps/informs) and fixing counter-wrap or polling-load issues with **IF-MIB 64-bit HC counters**.
- Streaming BGP routing state to **OpenBMP** or **pmacct** via **BMP** (RFC 7854).
- Deploying active synthetic path monitoring (**TWAMP**, **IP SLA**, **Smokeping**, **perfSONAR**).
- Capturing and analyzing packets to isolate **TCP retransmissions**, **Zero Window** stalls, **Window Scaling / BDP** limits, **MTU/PMTUD blackholes**, **microbursts**, **ECN** marking, **TLS handshake failures**, or **DNS latency**.
- Running a structured **root-cause analysis (RCA)** across control, data, and application planes.

## When Not to Use

- Designing **gNMI / YANG / OpenConfig** model-driven streaming telemetry subscriptions, NetBox source-of-truth automation, or NETCONF/RESTCONF pipelines — use the sibling skill `netbox-yang-gnmi-programmability` instead.
- Authoring BGP/OSPF/EVPN routing policy, firewall rulebases, or QoS queueing designs from scratch — use the dedicated routing, security, or QoS skills after isolating the fault here.
- Performing offensive packet injection, unauthorized sniffing, or traffic interception without explicit operational authorization.

## Operating Rules

1. **Read-Only Discovery First**: Always gather interface counters, routing tables, flow/SNMP exporter status, and existing monitor sessions before adding any telemetry exporter or capture configuration.
2. **Change Safety & Rollback**: Never push exporter, SNMPv3, BMP, or SPAN/ERSPAN changes to production without pre-checks, a maintenance window (for data-plane or control-plane policy changes), and a concrete rollback plan. Use native safety primitives whenever available: Junos `commit confirmed 5`, IOS-XE `configure replace flash:baseline.cfg revert trigger timer 5`, IOS-XR `commit confirmed 300`, or EOS `configure session` with `commit timer 00:05:00`.
3. **Protect Device CPU & Buffers**:
   - Always bind a narrow match filter/ACL and a hard duration or buffer cap on IOS-XE Embedded Packet Capture (`monitor capture`).
   - Never mirror multiple high-utilization 10G/40G ports onto a single lower-speed SPAN destination without verifying oversubscription impact.
   - Always sample high-speed interfaces (10G/100G/400G) for flow export to avoid flow-cache exhaustion during DDoS or microbursts.
4. **Redact Secrets**: Never output cleartext SNMPv3 auth/priv passwords, community strings, or collector credentials; use `<REDACTED_*>` placeholders.
5. **State Platform & Version Assumptions**: Explicitly call out OS and hardware differences (e.g., IOS-XE 17.x Flexible NetFlow vs. Junos MX/PTX `inline-jflow` FPC sampling vs. Arista EOS hardware sFlow; control-plane `tcpdump` vs. ASIC data-plane capture).

## Core Concepts

### 1. Passive Observability Stack

- **Flow Analytics (NetFlow v9 / IPFIX / sFlow)**:
  - **NetFlow v9 (RFC 3954)** and **IPFIX (RFC 7011)** maintain a stateful flow cache on the exporter and export aggregated records on active timeout (recommended **60s**), inactive timeout (**15s**), or TCP FIN/RST. Template refresh (**60s**) is mandatory over UDP.
  - **sFlow v5 (RFC 3176)** is stateless hardware 1-in-N packet-header sampling (typically 128 bytes) plus periodic interface counter pushes—ideal for 100G/400G leaf-spine fabrics with minimal CPU/memory impact.
  - **Collectors**: **Akvorado** (ClickHouse + SNMP/BMP enrichment for peering/backbone), **ElastiFlow** (enterprise NOC/SOC dashboards + NBAR2/AppID), **pmacct** (`nfacctd`/`sfacctd`/`pmbmpd` modular pipeline), and **nfdump** (`nfcapd`/`sfcapd` flat-file forensic CLI).
- **SNMPv3 & IF-MIB 64-bit HC Counters**:
  - Enforce `authPriv` (SHA-256/SHA-1 + AES-128), least-privilege VACM views excluding `snmpUsmMIB` (`1.3.6.1.6.3.15`) and `snmpVacmMIB` (`1.3.6.1.6.3.16`), and management ACLs.
  - Poll **IF-MIB `ifXTable`** (`ifHCInOctets`, `ifHCOutOctets`, `ifHighSpeed`) for all links $\ge$ 100 Mbps; 32-bit `ifInOctets` wraps in **34.4 seconds** at 1 Gbps and **3.4 seconds** at 10 Gbps.
  - Use **Traps** (unacknowledged) for noisy telemetry and **Informs** (acknowledged, receiver EngineID) for critical state transitions.
- **BMP (BGP Monitoring Protocol — RFC 7854 / 8671 / 9069)**:
  - Streams real-time **Pre-Policy Adj-RIB-In**, **Post-Policy Adj-RIB-In**, **Local-RIB**, and peer-up/down events over TCP to **OpenBMP** or **pmacct (`pmbmpd`)** without participating in BGP best-path selection.
- **Streaming Telemetry Pointer**:
  - When sub-10-second counter granularity, event-driven RIB/interface notifications, or microburst queue-drop telemetry is required, pair or replace SNMP polling with **gNMI / OpenConfig** subscriptions (see `netbox-yang-gnmi-programmability`).

### 2. Active Synthetic Monitoring

- **TWAMP / TWAMP Light (RFC 5357)**: Hardware-timestamped one-way and two-way delay, jitter (PDV), and loss measured per DSCP class across WAN/core paths.
- **Cisco IP SLA**: Built-in router probes (UDP jitter, ICMP echo, TCP connect, DNS/HTTP) often tied to `track` objects for failover; pair UDP-jitter probes with `ip sla responder` on the remote Cisco device.
- **Smokeping**: Continuous RTT + latency-distribution ("smoke") graphs for spotting intermittent WAN congestion or routing shifts.
- **perfSONAR**: Dedicated Linux active-measurement mesh (`pScheduler`) scheduling `iperf3`, `owamp`, `paris-traceroute`, and MTU checks across campus/WAN backbones.

### 3. Wire-Level Packet Diagnostics

- **Capture Hygiene**: Distinguish host-level `tcpdump` (subject to NIC TSO/GSO/GRO offload "super-packets"), control-plane captures (only punted traffic on routers/switches), **SPAN/RSPAN/ERSPAN**, **IOS-XE EPC**, and inline optical TAPs.
- **TCP Diagnostics**: Separate *network drops* (**Fast Retransmission** via 3 Dup ACKs/SACK, **RTO** exponential backoff) from *host/app stalls* (**Zero Window**, slow app response after immediate TCP ACK) and *capacity bottlenecks* (missing **Window Scaling** capping throughput at $65535\text{ B} / \text{RTT}$).
- **MTU / PMTUD Blackholes**: 3-way handshake succeeds, then full-MSS segments with `DF=1` stall and retransmit because an intermediate tunnel/overlay (IPsec, GRE, VXLAN) drops oversized frames and a firewall blocks **ICMP Type 3 Code 4** / **ICMPv6 Type 2**.
- **Microbursts & ECN**: Sub-second bursts overflow shallow egress buffers while 1-minute SNMP utilization looks low; correlate `ifOutDiscards`/QoS drops with 10 ms `tshark` I/O stats. With **ECN (RFC 3168)**, switches mark IP `CE` (`11`), receivers echo TCP `ECE`, and senders reduce `cwnd` with `CWR` without packet loss.
- **TLS & DNS**: Separate network stalls from TLS `alert_message` failures (cipher/SNI/PKI) and DNS latency outliers (`dns.time` 1s/2s/5s retry steps, `SERVFAIL`, or blocked TCP/53 fallback on truncated responses).

See [references/flow-snmp-bmp-collectors.md](references/flow-snmp-bmp-collectors.md), [references/pcap-tshark-tcp-diagnostics.md](references/pcap-tshark-tcp-diagnostics.md), and [references/root-cause-methodology.md](references/root-cause-methodology.md) for deep dives.

## Workflows

### Workflow 1: Deploy Production Telemetry (Flow + SNMPv3 + BMP + Active Probes)

1. **Baseline & Sizing**: Inventory target platforms, OS versions, interface speeds, and collector IPs (using RFC 5737 examples below). Estimate exported flow/sample PPS and verify management-plane / collector reachability and NTP synchronization.
2. **Pre-Check**: Capture current exporter, SNMP, and BGP status (`show flow exporter`, `show snmp user`, `show bgp summary`). Save a rollback checkpoint.
3. **Configure Exporters**: Apply Flexible NetFlow / `inline-jflow` / sFlow with 60s active timeout, 15s inactive timeout, 60s template refresh, and platform-appropriate sampling rates.
4. **Harden SNMPv3**: Deploy `authPriv` users, least-privilege VACM views, and management ACLs; switch poller templates from 32-bit `ifTable` octets to 64-bit `ifXTable` (`ifHC*`).
5. **Enable BMP & Active Probes**: Point BMP to OpenBMP/pmacct (pre- and post-policy) and deploy TWAMP or IP SLA probes per critical QoS class.
6. **Verify End-to-End**: Confirm exported template/record counters increment on the router and decoded records + interface enrichment appear in the collector UI/CLI.

### Workflow 2: Safe Packet Capture & `tshark` Triage Pipeline

1. **Choose Capture Point**: Prefer dual-ended captures (client + server, or ingress + egress of the suspect firewall/router). Verify NTP/PTP clock alignment before starting.
2. **Apply Narrow Capture Filter**: Scope to the suspect 5-tuple **plus `icmp or icmp6`** (so PMTUD and unreachable errors are never blind-spotted). Set ring-buffer limits (`-W 10 -C 100` in `tcpdump` or `buffer size` + `limit duration` in IOS-XE EPC).
3. **Pre-Process with `editcap` / `mergecap`**:
   - Convert `pcapng` to classic `.pcap` if needed: `editcap -F pcap in.pcapng out.pcap`
   - Deduplicate SPAN multi-VLAN duplicates: `editcap -d in.pcap dedup.pcap`
   - Slice to the exact incident window: `editcap -A "YYYY-MM-DD HH:MM:SS" -B "YYYY-MM-DD HH:MM:SS" dedup.pcap win.pcap`
4. **Automated Triage**: Run `scripts/pcap_tcp_analyzer.py win.pcap` to surface flagged flows (retransmissions, zero-window, RSTs, low MSS, SYN RTT), then drill into specific `tcp.stream` IDs with `tshark`.
5. **Cleanup**: Stop and remove temporary SPAN/ERSPAN/EPC sessions immediately after exporting the capture so production hardware resources are freed.

### Workflow 3: Structured Root-Cause Analysis (Telemetry to Wire)

1. **Normalize Scope**: Record exact 5-tuple, UTC timestamp, blast radius, failure mode, and recent changes.
2. **Isolate Plane**: Check BMP/BGP (control plane), SNMP `if*Discards`/`if*Errors` + NetFlow/sFlow (data plane), TWAMP/Smokeping (path RTT/loss), and host `ss -ti` (endpoint).
3. **Correlate Dual-Ended Captures**: Match TCP sequence numbers across Capture A and Capture B to prove whether drops happen in-path, on the return path, at a middlebox (check IP TTL on RST), or inside the receiving application (Zero Window / app think-time).
4. **Validate Hypothesis & Remediate**: Confirm with a targeted single-variable test (e.g., `ping -M do -s 1472`), apply fix under change control with rollback timer, and re-verify zero anomalies.

## Configuration Examples

All examples use RFC 5737 documentation addresses (`192.0.2.1` router loopback, `198.51.100.50` flow collector, `198.51.100.55` BMP collector, `198.51.100.60` SNMP poller, `203.0.113.2` BGP peer) and documentation ASN `64500`.

### 1. Flow Exporters (IOS-XE Flexible NetFlow, Junos `inline-jflow`, EOS sFlow)

#### Cisco IOS-XE (17.x) — Flexible NetFlow (IPFIX, Sampled 1:1000)

```cisco
flow record REC-IPV4-STD
 match ipv4 source address
 match ipv4 destination address
 match ipv4 protocol
 match transport source-port
 match transport destination-port
 match interface input
 collect interface output
 collect counter bytes long
 collect counter packets long
 collect timestamp sys-uptime first
 collect timestamp sys-uptime last
 collect transport tcp flags
!
flow exporter EXP-AKVORADO
 destination 198.51.100.50
 source Loopback0
 transport udp 4739
 export-protocol ipfix
 template data timeout 60
 option interface-table
 option sampler-table
!
flow monitor MON-IPV4-EDGE
 exporter EXP-AKVORADO
 record REC-IPV4-STD
 cache timeout active 60
 cache timeout inactive 15
!
sampler SAMP-1000
 mode random 1 out-of 1000
!
interface GigabitEthernet0/0/0
 ip flow monitor MON-IPV4-EDGE sampler SAMP-1000 input
```

#### Juniper Junos (MX/PTX) — Inline IPFIX (`inline-jflow`, Sampled 1:1000)

```junos
set chassis fpc 0 sampling-instance INST-EDGE
set services flow-monitoring version-ipfix template IPV4-TMPL flow-active-timeout 60
set services flow-monitoring version-ipfix template IPV4-TMPL flow-inactive-timeout 15
set services flow-monitoring version-ipfix template IPV4-TMPL template-refresh-rate seconds 60
set services flow-monitoring version-ipfix template IPV4-TMPL option-refresh-rate seconds 60
set services flow-monitoring version-ipfix template IPV4-TMPL ipv4-template
set forwarding-options sampling instance INST-EDGE input rate 1000
set forwarding-options sampling instance INST-EDGE family inet output flow-server 198.51.100.50 port 4739
set forwarding-options sampling instance INST-EDGE family inet output flow-server 198.51.100.50 version-ipfix template IPV4-TMPL
set forwarding-options sampling instance INST-EDGE family inet output inline-jflow source-address 192.0.2.1
set interfaces xe-0/0/0 unit 0 family inet sampling input
```

#### Arista EOS — Hardware sFlow (1:4096)

```eos
sflow sample 4096
sflow polling-interval 30
sflow destination 198.51.100.50 6343
sflow source-interface Loopback0
sflow run
```

### 2. SNMPv3 (`authPriv` + VACM View + ACL)

#### Cisco IOS-XE

```cisco
ip access-list standard ACL-SNMP-POLLERS
 permit 198.51.100.60
 deny   any log
!
snmp-server view VIEW-NOC-RO iso included
snmp-server view VIEW-NOC-RO snmpUsmMIB excluded
snmp-server view VIEW-NOC-RO snmpVacmMIB excluded
snmp-server group GRP-NOC-RO v3 priv read VIEW-NOC-RO access ACL-SNMP-POLLERS
snmp-server user noc-poller GRP-NOC-RO v3 auth sha <REDACTED_AUTH> priv aes 128 <REDACTED_PRIV> access ACL-SNMP-POLLERS
snmp-server trap-source Loopback0
snmp-server enable traps bgp
snmp-server host 198.51.100.60 informs version 3 priv noc-poller
```

#### Juniper Junos

```junos
set snmp view VIEW-NOC-RO oid .1 include
set snmp view VIEW-NOC-RO oid .1.3.6.1.6.3.15 exclude
set snmp view VIEW-NOC-RO oid .1.3.6.1.6.3.16 exclude
set snmp v3 usm local-engine user noc-poller authentication-sha authentication-password "<REDACTED_AUTH>"
set snmp v3 usm local-engine user noc-poller privacy-aes128 privacy-password "<REDACTED_PRIV>"
set snmp v3 vacm security-to-group security-model usm security-name noc-poller group GRP-NOC-RO
set snmp v3 vacm access group GRP-NOC-RO default-context-prefix security-model usm security-level privacy read-view VIEW-NOC-RO
```

#### Arista EOS

```eos
snmp-server view VIEW-NOC-RO iso included
snmp-server view VIEW-NOC-RO 1.3.6.1.6.3.15 excluded
snmp-server view VIEW-NOC-RO 1.3.6.1.6.3.16 excluded
snmp-server group GRP-NOC-RO v3 priv read VIEW-NOC-RO
snmp-server user noc-poller GRP-NOC-RO v3 auth sha <REDACTED_AUTH> priv aes <REDACTED_PRIV>
```

### 3. BMP (BGP Monitoring Protocol) to OpenBMP / `pmacct`

#### Juniper Junos

```junos
set routing-options bmp station OPENBMP-1 connection-mode active
set routing-options bmp station OPENBMP-1 station-address 198.51.100.55
set routing-options bmp station OPENBMP-1 station-port 11019
set routing-options bmp station OPENBMP-1 local-address 192.0.2.1
set routing-options bmp station OPENBMP-1 route-monitoring pre-policy
set routing-options bmp station OPENBMP-1 route-monitoring post-policy
set routing-options bmp station OPENBMP-1 statistics-timeout 60
```

#### Cisco IOS-XR

```cisco
bmp server 1
 host 198.51.100.55 port 11019
 update-source Loopback0
 stats-reporting-period 60
 initial-delay 5
 flapping-delay 60
 no shut
!
router bgp 64500
 neighbor 203.0.113.2
  bmp-activate server 1
```

### 4. Active Monitoring & On-Box Packet Capture

#### Cisco IOS-XE — IP SLA UDP Jitter (EF / DSCP 46 = ToS 184)

```cisco
! On far-end Cisco responder:
ip sla responder
! On source router:
ip sla 100
 udp-jitter 198.51.100.1 16384 codec g711ulaw
 tos 184
 frequency 60
ip sla schedule 100 life forever start-time now
```

#### Cisco IOS-XE — Embedded Packet Capture (EPC)

```cisco
monitor capture CAP-INCIDENT interface GigabitEthernet0/0/0 both
monitor capture CAP-INCIDENT match ipv4 protocol tcp host 192.0.2.10 any eq 443
monitor capture CAP-INCIDENT buffer size 20 circular
monitor capture CAP-INCIDENT limit duration 60
monitor capture CAP-INCIDENT start
! After capture completes:
monitor capture CAP-INCIDENT stop
monitor capture CAP-INCIDENT export flash:cap-incident.pcap
no monitor capture CAP-INCIDENT
```

#### Cisco IOS-XE & Arista EOS — ERSPAN (L3 Routed Mirror to Collector `198.51.100.70`)

```cisco
! Cisco IOS-XE ERSPAN Source
monitor session 10 type erspan-source
 source interface GigabitEthernet0/0/0 both
 destination
  erspan-id 10
  mtu 1464
  ip address 198.51.100.70
  origin ip address 192.0.2.1
 no shutdown
! Cleanup / Rollback:
! no monitor session 10
```

```eos
! Arista EOS GRE Mirroring (ERSPAN)
monitor session ERSPAN-1 source Ethernet1 both
monitor session ERSPAN-1 destination tunnel mode gre source 192.0.2.1 destination 198.51.100.70
! Cleanup / Rollback:
! no monitor session ERSPAN-1
```

#### Host `tcpdump`, `editcap`, `mergecap`, and `tshark` Automation

```bash
# Safe ring-buffered host capture (classic .pcap, includes ICMP for PMTUD visibility)
tcpdump -i eth0 -nn -s 0 -W 10 -C 100 -w /tmp/incident.pcap \
  'host 198.51.100.20 and (tcp port 443 or icmp or icmp6)'

# Convert pcapng -> classic pcap, deduplicate SPAN frames, and merge dual-ended captures
editcap -F pcap input.pcapng output.pcap
editcap -d output.pcap deduped.pcap
mergecap -w merged.pcap client_side.pcap server_side.pcap

# Fast tshark triage: expert summary, TCP anomalies, TLS alerts, and DNS latency > 100ms
tshark -r deduped.pcap -q -z expert
tshark -r deduped.pcap -Y "tcp.analysis.retransmission || tcp.analysis.zero_window || tcp.flags.reset == 1" \
  -T fields -e frame.time_relative -e tcp.stream -e ip.src -e ip.dst -e tcp.analysis.retransmission -e tcp.analysis.zero_window -e tcp.flags.reset
tshark -r deduped.pcap -Y "tls.alert_message" -T fields -e frame.time_relative -e tcp.stream -e ip.src -e ip.dst -e tls.alert_message.desc
tshark -r deduped.pcap -Y "dns.flags.response == 1 && (dns.time > 0.1 || dns.flags.rcode != 0)" \
  -T fields -e frame.time_relative -e dns.qry.name -e dns.flags.rcode -e dns.time
```

#### Collector Quick Reference (`nfdump` & `pmacct` BMP/IPFIX)

```bash
# nfdump: top talkers by bytes in an incident window
nfdump -R /var/cache/nfdump/2026/12/12 -t 2026/12/12.14:00:00-2026/12/12.14:15:00 -s srcip/bytes -n 20

# Minimal pmacct nfacctd.conf snippet (IPFIX + BMP enrichment)
# nfacctd_port: 4739
# bmp_daemon: true
# bmp_daemon_port: 11019
# nfacctd_as: bmp
# nfacctd_net: bmp
# aggregate: src_host, dst_host, src_port, dst_port, proto, src_as, dst_as, in_iface, out_iface
```

## Verification & Troubleshooting

### Vendor Operational Verification Commands

| Domain | Cisco IOS-XE / IOS-XR | Juniper Junos | Arista EOS | Healthy Indicator |
|---|---|---|---|---|
| **Flow Export** | `show flow exporter statistics` / `show flow monitor MON-IPV4-EDGE statistics` | `show services accounting flow inline-jflow fpc-slot 0` / `show services accounting errors inline-jflow` | `show sflow` | Exported packets/records incrementing; 0 cache-allocation drops; templates sent |
| **SNMPv3** | `show snmp user` / `show snmp group` / `show snmp` | `show snmp statistics` / `show snmp v3` | `show snmp user` / `show snmp group` | `authPriv` active; 0 `usmStatsWrongDigests` or `usmStatsUnknownEngineIDs` |
| **BMP** | `show bgp bmp summary` (IOS-XR) | `show bgp bmp` | `show bgp monitoring` (version-dependent) | Session state `Established`; pre/post-policy updates and stats incrementing |
| **Active Probes** | `show ip sla statistics 100` | `show services rpm probe-results` / `show services twamp client` | `show monitor session` (for SPAN) | Return code `OK`; RTT/jitter/loss within SLA threshold |
| **Capture / SPAN** | `show monitor capture CAP-INCIDENT` / `show monitor session all` | `show ethernet-switching monitor-session` | `show monitor session` | Capture active/stopped cleanly; 0 destination-port output drops |

### Symptom-to-Root-Cause Triage Matrix

| Symptom | Likely Cause | First Check | Fix |
|---|---|---|---|
| Flow collector shows 1/1000th of real traffic | Collector unaware of exporter sampling rate | Check `option sampler-table` (IOS-XE) or `option-refresh-rate` (Junos) and collector sampling multiplier | Enable sampler option template or set explicit sampling override in Akvorado/ElastiFlow/pmacct |
| SNMP interface graphs show flatlines or sawtooth drops on 10G+ links | Polling 32-bit `ifInOctets` / `ifOutOctets` (wraps in 3.4s at 10G) | Inspect poller OIDs (`.1.3.6.1.2.1.2.2.1.10` vs `.1.3.6.1.2.1.31.1.1.1.6`) | Switch poller to 64-bit IF-MIB `ifHCInOctets` / `ifHCOutOctets` and `ifHighSpeed` |
| TCP handshake succeeds, bulk transfer hangs with repeated RTOs | MTU / PMTUD blackhole (overlay/tunnel drops `DF=1` frames, firewall drops ICMP Type 3 Code 4) | Check SYN MSS vs. retransmitted full-length `DF=1` segments; test `ping -M do -s 1472 <dst>` | Permit ICMP Type 3 Code 4 / ICMPv6 Type 2; clamp TCP MSS on tunnel interface (e.g. 1360) |
| High TCP latency/stalls with zero packet loss in pcap | Receiver **Zero Window** (`tcp.window_size == 0`) | Run `pcap_tcp_analyzer.py` or `tshark -Y "tcp.analysis.zero_window"` | Escalate to receiver host/app owner (socket buffer exhaustion, CPU/GC/disk stall) |
| WAN transfer capped at ~10 Mbps on 1G link (50 ms RTT) | Missing TCP Window Scaling or undersized socket buffer (BDP limit) | Check `wscale` in SYN/SYN-ACK (`pcap_tcp_analyzer.py`); verify `sysctl net.ipv4.tcp_rmem` | Enable TCP Window Scaling and size socket buffers $\ge$ BDP |
| Intermittent app stalls while 1-min SNMP utilization < 20% | Switch egress **microbursts** overflowing shallow buffers | Check `ifOutDiscards` / QoS tail drops + `tshark -q -z io,stat,0.01` | Enable ECN/WRED where supported, adjust QoS buffer allocation, or pace bursty senders |
| TLS ClientHello followed immediately by TCP RST | Inline firewall SSL inspection block, SNI mismatch, or cipher rejection | Compare IP TTL of RST vs. SYN-ACK; check `tls.alert_message.desc` in `tshark` | Whitelist/bypass SSL inspection or align TLS version/SNI/cipher policy |
| Periodic 1s / 2s / 5s connection setup delays | DNS UDP/53 loss or primary resolver timeout, or blocked TCP/53 fallback | Run `tshark -Y "dns.time > 0.1 \|\| dns.flags.truncated == 1"` | Fix resolver reachability/loss and permit TCP/53 for EDNS0 truncated responses |

## Common Pitfalls

- **Missing SYN/SYN-ACK in Captures**: Starting a capture mid-flow hides negotiated **MSS**, **Window Scale (`wscale`)**, and **SACK Permitted**, causing Wireshark/`tshark` to miscalculate window sizes and miss MSS clamping.
- **Forgetting ICMP in Capture Filters**: Capturing only `tcp port 443` hides ICMP Type 3 Code 4 / ICMPv6 Type 2 messages, making PMTUD blackholes harder to prove conclusively.
- **Control-Plane `tcpdump` Blind Spot**: Running `tcpdump` on a router/switch management shell captures only CPU-punted traffic, not hardware-forwarded transit flows—use SPAN/ERSPAN/EPC or an inline TAP for data-plane flows.
- **NIC Offload Artifacts (TSO/GSO/GRO)**: Host-side captures routinely show 4 KB–64 KB "packets" on egress/ingress because segmentation happens in the NIC; do not mistake TSO frames for jumbo-frame MTU violations.
- **SNMPv3 AES-256 Interoperability**: Key localization for AES-192/256 varies between vendor implementations (Blumenthal vs. Reeder); standardize on **SHA-256 + AES-128** unless both agent and poller are verified compatible.
- **Leaving EPC or Unfiltered SPAN Active**: Forgotten captures silently consume router RAM/CPU or saturate uplink trunks during peak traffic.

## Output Format

When responding to a telemetry deployment or packet-diagnostics request, return:

1. **Design / Diagnostic Summary**: Scope, platform/OS assumptions, telemetry architecture or root-cause verdict with wire/counter evidence.
2. **Pre-Check Commands**: Exact read-only commands to run before any change.
3. **Configuration Blocks (Per Device)** or **Capture / `tshark` Commands**: Syntactically valid, redacted secrets, RFC 5737/3849 examples where illustrative.
4. **Verification Checklist**: Exact `show` commands, collector checks, or `pcap_tcp_analyzer.py` / `tshark` criteria proving healthy state.
5. **Rollback / Cleanup Plan**: Exact commands to revert exporters, SNMPv3/BMP changes, or remove temporary SPAN/EPC sessions.

## Helper Scripts

`scripts/pcap_tcp_analyzer.py` is a Python 3.9+ stdlib-only classic libpcap (`.pcap`) parser that summarizes bidirectional TCP flows and flags retransmissions, out-of-order segments, zero-window stalls, RST terminations, ECN signaling, SYN RTT, Window Scale, and advertised MSS values.

```bash
# Run offline self-test (synthesizes a 3-flow classic .pcap in a temp directory)
python scripts/pcap_tcp_analyzer.py --demo

# Analyze a real classic libpcap capture (convert pcapng first via: editcap -F pcap in.pcapng out.pcap)
python scripts/pcap_tcp_analyzer.py /path/to/incident.pcap --top 20 --low-mss 1400

# Filter to HTTPS traffic and emit machine-readable JSON for automation
python scripts/pcap_tcp_analyzer.py /path/to/incident.pcap --filter-port 443 --json
```

## References

- **Local Deep-Dive Guides**:
  - [Flow Analytics, SNMPv3, BMP, and Active Monitoring Reference](references/flow-snmp-bmp-collectors.md)
  - [Packet Capture, `tshark` Automation, and Wire-Level Diagnostics Reference](references/pcap-tshark-tcp-diagnostics.md)
  - [Structured Network Root-Cause Analysis (RCA) Methodology](references/root-cause-methodology.md)
  - [Classic Libpcap TCP Flow Analyzer Script](scripts/pcap_tcp_analyzer.py)
- **RFCs & Standards**:
  - RFC 3954 (NetFlow v9), RFC 7011 / RFC 7012 (IPFIX), RFC 3176 (sFlow v5)
  - RFC 3414 / RFC 3415 / RFC 3826 / RFC 7860 (SNMPv3 USM, VACM, AES-128, SHA-2)
  - RFC 2863 (IF-MIB 64-bit High-Capacity Counters)
  - RFC 7854 / RFC 8671 / RFC 9069 (BGP Monitoring Protocol — BMP)
  - RFC 5357 (TWAMP), RFC 2018 (TCP SACK), RFC 3168 (ECN), RFC 7323 (TCP Window Scaling & Timestamps), RFC 4821 (Packetization Layer PMTUD)
- **Vendor & Tool Documentation**:
  - Cisco IOS-XE Flexible NetFlow Configuration Guide & Embedded Packet Capture (EPC) Guide
  - Juniper Junos Flow Monitoring (`inline-jflow`) & BMP Configuration Guide
  - Arista EOS System Configuration Guide (sFlow, SNMPv3, Mirroring/ERSPAN)
  - Wireshark / `tshark` / `editcap` / `mergecap` User's Guide; Akvorado, ElastiFlow, pmacct, nfdump, OpenBMP, Smokeping, and perfSONAR Documentation
