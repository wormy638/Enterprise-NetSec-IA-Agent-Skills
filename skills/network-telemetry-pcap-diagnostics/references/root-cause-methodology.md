# Structured Network Root-Cause Analysis (RCA) Methodology

A repeatable, evidence-driven workflow for isolating enterprise and hybrid network faults from initial symptom report to wire-level proof.

---

## 1. Five-Phase Fault Isolation Framework

### Phase 1: Scope & Symptom Normalization
Before touching any CLI or capture tool, lock down five concrete facts:
1. **Exact 5-tuple & timestamp (UTC)**: Source IP/port, destination IP/port, protocol, and exact time window.
2. **Blast radius**: Single host, single subnet/VLAN, single site/VRF, single application/port, or global?
3. **Failure mode**: Hard down (no connectivity), intermittent loss, high latency, low throughput, or protocol-specific abort (TLS/DNS/DB reset).
4. **Recent changes**: Deployments, firewall rules, routing/BGP policy changes, ISP maintenance, or certificate rotations within the last 24–72 hours.
5. **Reproducibility**: Can the issue be reproduced on demand with `curl`, `dig`, `ping -M do`, or a test flow?

### Phase 2: Telemetry-First Triage (Fast Plane Isolation)
Pivot from broad telemetry to narrow down the failing domain in < 5 minutes:

| Plane | Signals to Check | Tools / Telemetry |
|---|---|---|
| **Control Plane** | BGP/OSPF flaps, route withdrawals, asymmetric paths, RPKI invalidation | BMP (OpenBMP/pmacct), `show bgp summary`, `show ip route`, Looking Glass |
| **Data Plane (Macro)** | Link saturation, interface errors/CRCs, QoS/buffer tail drops, DDoS spikes | SNMPv3 (`ifHC*Octets`, `if*Discards`, `if*Errors`), gNMI streaming counters, NetFlow/IPFIX/sFlow (Akvorado/ElastiFlow/nfdump) |
| **Path Health (Synthetic)** | RTT spikes, jitter, per-DSCP loss, path changes | TWAMP, IP SLA, Smokeping, perfSONAR, `mtr` / `paris-traceroute` |
| **Application / Host** | Socket backlog, TCP Zero Window, TLS alerts, DNS `SERVFAIL`/timeouts | Host `ss -ti`, `netstat -s`, application logs, targeted packet capture |

### Phase 3: Dual-Ended Packet Capture Correlation
When telemetry points to a path or middlebox without explaining *why* packets fail, capture simultaneously at **both ends** (or ingress + egress of the suspect firewall/router/tunnel):

1. Synchronize clocks (verify NTP/PTP offset before capture).
2. Filter tightly on the suspect 5-tuple + ICMP/ICMPv6 (never drop ICMP from your capture filter—you need PMTUD/Unreachable messages).
3. Compare packet counts and sequence numbers between **Capture A (sender side)** and **Capture B (receiver side)**:

| Observation (Capture A vs. Capture B) | Root Cause Classification |
|---|---|
| Segment leaves A, never arrives at B | **In-path drop**: firewall policy, ACL, QoS tail drop, microburst, MTU/PMTUD blackhole, or L1/CRC drop |
| Segment leaves A and arrives at B; B sends ACK/response, never arrives at A | **Return-path drop or asymmetric routing**: stateful firewall dropping return traffic, reverse-path filtering (uRPF), or return-path congestion |
| Segment arrives at B cleanly; B takes > 500 ms to send application response (after immediate TCP ACK) | **Server/application processing delay** (not network) |
| B sends TCP `ZeroWindow` | **Receiver socket backpressure** (application not draining receive buffer) |
| RST arrives at A with lower TTL than B's SYN-ACK TTL | **Inline middlebox / firewall / IPS injected RST** (compare IP TTL of RST vs. SYN-ACK) |
| SYN leaves A with MSS 1460, arrives at B with MSS 1360 | **Inline MSS clamping** active (expected on IPsec/GRE/WAN overlays) |

### Phase 4: Hypothesis Verification & Controlled Remediation
- State a falsifiable hypothesis: *"Packets > 1400 bytes with DF=1 are dropped on Tunnel10 because the path MTU is 1400 and FW-EDGE drops ICMP Type 3 Code 4."*
- Validate with a single targeted test (`ping -M do -s 1372` succeeds, `-s 1472` fails).
- Apply remediation via change control (pre-check, maintenance window, rollback timer such as `commit confirmed` or `configure replace ... revert trigger`).
- Re-capture or re-poll to confirm the anomaly counter returns to zero.

### Phase 5: Evidence Package & Post-Incident Action
Every closed RCA should include:
- **Timeline (UTC)** with exact frame numbers or telemetry timestamps.
- **Root cause** (specific device, interface, policy, or host behavior) vs. **contributing factors** (e.g., missing ICMP PMTUD permit, 32-bit SNMP counter blind spot).
- **Evidence**: `tshark` filter/output, `pcap_tcp_analyzer.py` summary, interface/flow counter deltas.
- **Permanent fix & monitoring gap closed**: Alert/dashboard or active probe added so the condition is caught proactively next time.
