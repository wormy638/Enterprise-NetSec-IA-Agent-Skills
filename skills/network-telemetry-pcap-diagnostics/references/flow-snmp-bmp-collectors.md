# Flow Analytics, SNMPv3, BMP, and Active Monitoring Reference

Deep-dive operational reference for network observability exporters, collectors, SNMPv3 polling architecture, BGP Monitoring Protocol (BMP), and active synthetic measurement.

---

## 1. Flow Export Architecture: NetFlow v9, IPFIX, and sFlow

### Protocol Comparison

| Attribute | NetFlow v9 (RFC 3954) | IPFIX (RFC 7011 / 7012) | sFlow v5 (RFC 3176 / sFlow.org) |
|---|---|---|---|
| **Mechanism** | Stateful flow cache on exporter; exports flow records on timeout or TCP FIN/RST | Standardized evolution of NetFlow v9; extensible Information Elements (IEs) | Stateless packet-header sampling (1-in-N) + periodic interface counter samples |
| **Transport** | UDP (commonly 2055 / 9995) | UDP, TCP, or SCTP (default port 4739) | UDP (default port 6343) |
| **Templates** | Required; collector cannot decode records until template arrives | Required; supports enterprise-specific IEs (PEN) | Not required; self-describing XDR datagrams |
| **Visibility** | L3/L4 flow aggregates, ASNs, BGP next-hop, input/output SNMP ifIndex | Same as NFv9 plus MPLS, VXLAN, NAT, DPI/AppID IEs | Full raw packet header (default 128 bytes): L2/VLAN/MPLS/VXLAN/L3/L4 + drop reasons |
| **Hardware Impact** | Flow cache memory + CPU/NPU table pressure (risk of cache exhaustion under DDoS) | Same as NFv9; inline hardware sampling mitigates CPU load | Minimal; ASIC hardware sampler, ideal for high-speed 100G/400G fabrics |

### Sampling Rate and Timeout Tuning

- **Active Timeout**: Forces export of long-lived flows so billing/capacity graphs do not show artificial spikes. Recommended: **60 seconds** (aligns with 1-minute collector buckets; matches Akvorado/ElastiFlow expectations).
- **Inactive Timeout**: Flushes idle flows quickly to conserve exporter cache. Recommended: **15 seconds**.
- **Template Refresh**: Send templates at least every **60 seconds** (or every 20–50 packets) over UDP so a restarted collector recovers within one minute.
- **Sampling Rates**:
  - 1G–10G edge/WAN: 1:1 (unsampled) or 1:100 to 1:500 depending on platform PPS and DDoS exposure.
  - 40G–400G peering/core/leaf-spine: 1:1000 to 1:8192 (sFlow or inline-jflow).
  - Verify the collector multiplies sampled octets/packets by the reported sampling interval (IPFIX IE `305` / NFv9 sampling option template; sFlow datagram header carries explicit `sampling_rate`). If the exporter omits the sampling-rate option template, configure a static override on the collector.

### Collector Selection & Architecture

| Collector | Strengths | Storage / Pipeline | Typical Deployment |
|---|---|---|---|
| **Akvorado** | Purpose-built for ISP/enterprise peering & backbone traffic; enriches flows via SNMP (ifDescr/ifAlias/ifSpeed) + BMP (ASN, AS-path, communities) | ClickHouse + Kafka (optional) + built-in web UI | Peering edges, multi-homed WAN, sFlow + IPFIX + BMP correlation |
| **ElastiFlow** | Rich enterprise dashboards, threat intel, NAT/firewall/NBAR2/AppID IEs, multi-vendor template library | Elasticsearch / OpenSearch / ClickHouse | Enterprise SOC + NOC unified flow visibility |
| **pmacct (`nfacctd` / `sfacctd` / `pmbmpd`)** | Ultra-lightweight, scriptable C daemon; supports NFv9, IPFIX, sFlow, BMP, BGP, Kafka, ClickHouse, SQL, Prometheus | Pluggable (Kafka, ClickHouse, JSON, files) | Custom telemetry pipelines, high-PPS aggregation, BMP-to-flow enrichment |
| **nfdump (`nfcapd` / `sfcapd` / `nfdump`)** | Zero-dependency binary flat-file store; sub-second CLI ad-hoc forensic queries | Local compressed files (5-min rotation) | Incident response, forensics, low-overhead jump-host collector |

#### Example `nfdump` Forensic Queries

```bash
# Top 20 talkers by bytes in a 15-minute window
nfdump -R /var/cache/nfdump/2026/12/12 -t 2026/12/12.14:00:00-2026/12/12.14:15:00 -s srcip/bytes -n 20

# Find TCP SYN floods or port scans targeting 198.51.100.0/24 (SYN without ACK)
nfdump -R /var/cache/nfdump/2026/12/12 'dst net 198.51.100.0/24 and proto tcp and flags S and not flags A' -s srcip/flows -n 20

# Inspect flows traversing a specific SNMP output interface index (ifIndex 42)
nfdump -R /var/cache/nfdump/2026/12/12 'out if 42' -o extended -c 50
```

---

## 2. SNMPv3 Security, IF-MIB 64-Bit Counters, and Polling Design

### SNMPv3 USM & VACM Best Practices

- **Always use `authPriv`**:
  - Authentication: `SHA-256` or `SHA-512` (RFC 7860 / USM-HMAC-SHA2) where supported; fall back to `SHA-1` only on legacy devices. Never use `MD5` or `noAuthNoPriv`.
  - Privacy (encryption): `AES-128` (CFB128, RFC 3826) or `AES-256` (note: AES-192/256 key localization differs between Cisco/Blumenthal and Reeder drafts—verify interoperability with your poller, e.g., Net-SNMP / Prometheus `snmp_exporter`, before standardizing on AES-256; `AES-128` is universally interoperable).
- **EngineID Stability**: Explicitly configure or preserve the SNMP EngineID; changing it invalidates localized USM user keys.
- **Least-Privilege Views (VACM)**: Restrict read-only pollers to required subtrees (e.g., `iso` excluding `snmpUsmMIB` `1.3.6.1.6.3.15` and `snmpVacmMIB` `1.3.6.1.6.3.16`, plus `ciscoConfigCopyMIB` if read-write is ever used). Always bind an ACL / management-plane filter restricting UDP/161 to poller IPs.
- **Traps vs. Informs**:
  - **Traps** (UDP/162, unacknowledged): Lower overhead, used for high-volume events; uses the *sender's* EngineID.
  - **Informs** (UDP/162, acknowledged): Reliable delivery for critical state changes (BGP peer down, PSU/fan failure); uses the *receiver's* EngineID (must be configured or discovered on the agent).

### IF-MIB 32-Bit vs. 64-Bit High-Capacity (HC) Counters

32-bit `ifInOctets` (`1.3.6.1.2.1.2.2.1.10`) / `ifOutOctets` (`1.3.6.1.2.1.2.2.1.16`) wrap at $2^{32} - 1 \approx 4.29 \times 10^9$ bytes:

| Link Speed | 32-bit Wrap Time (at 100% line rate) | 64-bit (`ifHC*`) Wrap Time |
|---|---|---|
| 100 Mbps | ~5.7 minutes | > 46,000 years |
| 1 Gbps | **~34.4 seconds** | > 4,600 years |
| 10 Gbps | **~3.4 seconds** | > 460 years |
| 100 Gbps | **~0.34 seconds** | > 46 years |

**Rule**: For any interface $\ge$ 100 Mbps, always poll **IF-MIB `ifXTable`** (`1.3.6.1.2.1.31.1.1.1`):
- `ifHCInOctets` (`.6`), `ifHCOutOctets` (`.10`)
- `ifHCInUcastPkts` (`.7`), `ifHCOutUcastPkts` (`.11`)
- `ifHighSpeed` (`.15`, in Mbps—avoids 32-bit `ifSpeed` ceiling of 4.29 Gbps)
- `ifAlias` (`.18`, interface description)
- Pair with `ifInDiscards`, `ifOutDiscards`, `ifInErrors`, `ifOutErrors` from `ifTable` (`1.3.6.1.2.1.2.2.1`) to spot tail drops, microbursts, and L1/CRC issues.

### Polling Design Guidelines

- Use **SNMP `GETBULK`** (`max-repetitions` 10–25) instead of sequential `GETNEXT` to reduce RTTs and control-plane CPU load.
- Stagger polling intervals across devices (jitter) so all switches do not spike CPU simultaneously.
- Polling cadence: 60s for interface counters/errors; 300s for inventory/entity/optics DOM; rely on **gNMI streaming telemetry** (see `netbox-yang-gnmi-programmability`) when sub-10-second granularity is required (e.g., microburst queue-drop tracking).
- Watch `sysUpTime` / `snmpEngineTime` resets and `ifCounterDiscontinuityTime` to avoid false rate spikes after linecard reloads.

---

## 3. BGP Monitoring Protocol (BMP — RFC 7854 / RFC 8671 / RFC 9069)

BMP streams real-time BGP routing state from routers to a passive collector over TCP (commonly port `11019` or `1790`) without participating in BGP best-path or altering peering sessions.

### Key BMP Views & Message Types

- **Pre-Policy Adj-RIB-In** (RFC 7854): Raw routes received from each peer *before* inbound route-maps/policies—essential for detecting route leaks, RPKI-invalid announcements, and prefix-limit breaches.
- **Post-Policy Adj-RIB-In** (RFC 7854): Routes accepted after inbound policy.
- **Local-RIB** (RFC 9069): Best paths actually installed in BGP Loc-RIB (requires newer IOS-XR/Junos/EOS/FRR releases).
- **Adj-RIB-Out** (RFC 8671): Pre- and post-policy routes advertised to peers.
- **Peer Up / Peer Down / Stats Reports**: Real-time session flap telemetry, notification error codes, and route-count summaries.

### Collectors: OpenBMP and `pmacct` (`pmbmpd`)

- **OpenBMP**: Dedicated BMP daemon that normalizes BMP feeds into Apache Kafka topics (`openbmp.parsed.unicast_prefix`, `openbmp.parsed.peer`, `openbmp.parsed.ls_node`), enabling historical RIB playback and alerting.
- **`pmacct` (`pmbmpd`)**: Lightweight BMP daemon that writes structured JSON/Avro to Kafka, files, or ClickHouse, and directly shares BGP/BMP tables with `nfacctd`/`sfacctd` for flow-to-ASN/community enrichment.
- **Akvorado**: Includes a native BMP listener to enrich sFlow/IPFIX records with real-time AS-path, BGP communities, and RPKI status without running a separate BGP session.

---

## 4. Active Monitoring: TWAMP, IP SLA, Smokeping, and perfSONAR

Passive telemetry (flows, SNMP) shows *traffic volume and interface drops*, while active probes measure *path latency, jitter, and loss* even when user traffic is low.

| Tool / Protocol | Scope | Key Metrics | Operational Notes |
|---|---|---|---|
| **TWAMP / TWAMP Light (RFC 5357)** | Router-to-router or probe-to-router L3/UDP active measurement | One-way and two-way delay, jitter (PDV), packet loss per DSCP class | Preferred modern standard; supports hardware timestamping on IOS-XR, Junos, EOS for sub-millisecond accuracy; test per QoS DSCP (EF, AF41, BE) |
| **Cisco IP SLA** | IOS-XE / IOS-XR / NX-OS built-in active probes | ICMP echo, UDP jitter (VoIP MOS/ICPIF), TCP connect, HTTP, DNS | Pair with `track` objects for failover; configure `ip sla responder` on the far-end Cisco router for UDP-jitter accuracy |
| **Smokeping** | Lightweight ICMP/DNS/HTTP/TCP latency-distribution graphing | Median RTT + "smoke" (min/max/jitter dispersion) + loss % | Ideal for spotting intermittent WAN congestion, asymmetric routing shifts, or ISP peering degradation over days/weeks |
| **perfSONAR** | Research & enterprise backbone active test mesh (`pScheduler`) | Scheduled `iperf3` throughput, `owamp` one-way delay, `traceroute`/`paris-traceroute`, MTU checks | Dedicated 1G/10G/100G Linux measurement nodes; requires PTP/NTP-disciplined clocks for accurate one-way delay |
