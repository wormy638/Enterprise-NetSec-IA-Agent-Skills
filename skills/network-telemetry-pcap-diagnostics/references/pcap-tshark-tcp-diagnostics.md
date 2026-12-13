# Packet Capture, `tshark` Automation, and Wire-Level Diagnostics Reference

Deep-dive reference for enterprise packet capture points, `tshark`/`editcap`/`mergecap` automation, and wire-level diagnosis of TCP, MTU/PMTUD, microbursts, ECN, TLS, and DNS anomalies.

---

## 1. Capture Points and Tap Hygiene

| Method | Platform / Scope | Caveats & Operational Safeguards |
|---|---|---|
| **SPAN (Local Mirror)** | Access/distribution switches | Mirroring multiple busy 10G ports to a single 1G/10G destination causes destination-port oversubscription and *artificial* drops in the capture. Check destination port `output drops`. |
| **RSPAN (VLAN Mirror)** | L2 domain across switches | Carries mirrored traffic across trunks in a dedicated `remote-span` VLAN; consumes trunk bandwidth and can starve production queues if unfiltered. |
| **ERSPAN (GRE Type II/III)** | Routed L3 mirror (IOS-XE, NX-OS, EOS, Junos) | Encapsulates mirrored frames in GRE (`proto 47`) to a remote collector IP. Watch MTU (GRE adds overhead) and rate-limit/ACL-filter the source. |
| **IOS-XE Embedded Packet Capture (EPC)** | `monitor capture` on IOS-XE | Captures directly on the router control/data plane into a circular RAM buffer or flash. **Always** bind a narrow ACL/match filter and set `limit duration` or `buffer size` (e.g., 10–50 MB) to protect CPU/memory. |
| **Host `tcpdump`** | Linux servers, routers (Junos `monitor traffic`, EOS `bash tcpdump`) | On switches/routers, `tcpdump` on the control plane usually sees *only* punted/control-plane traffic, NOT hardware-forwarded transit traffic. On Linux hosts, disable or account for NIC offloads (TSO/GSO/LRO/GRO) which produce >1500-byte "super-packets" in local captures. |
| **Optical / Network TAP** | Inline physical passive/active tap | Zero packet loss, preserves exact wire timing and FCS/CRC errors; gold standard for microburst and latency forensics. |

### Safe `tcpdump` Capture Command Pattern

```bash
# Ring buffer: 10 files x 100 MB, no DNS resolution (-n), full packet (-s 0), classic pcap
tcpdump -i eth0 -nn -s 0 -W 10 -C 100 -w /tmp/incident.pcap \
  'host 198.51.100.20 and (tcp port 443 or icmp or icmp6)'
```

---

## 2. `tshark`, `editcap`, and `mergecap` Automation Recipes

### Format Conversion, Slicing, Splitting, and Merging

```bash
# Convert pcapng to classic libpcap (required by legacy tools and stdlib parsers)
editcap -F pcap input.pcapng output.pcap

# Extract a 30-second incident window (local time or UTC matching TZ)
editcap -A "2026-12-12 14:05:00" -B "2026-12-12 14:05:30" full.pcap window.pcap

# Split a 2 GB capture into 100,000-packet chunks for parallel processing
editcap -c 100000 huge.pcap chunk.pcap

# Remove duplicate packets within a 5-packet window (common on multi-VLAN SPANs)
editcap -d span_dups.pcap deduped.pcap

# Merge dual-ended captures chronologically (requires NTP/PTP-synced clocks)
mergecap -w merged.pcap client_side.pcap server_side.pcap
```

### High-Signal `tshark` Diagnostic One-Liners

```bash
# 1. TCP conversation summary (packets, bytes, duration)
tshark -r capture.pcap -q -z conv,tcp

# 2. Expert info summary (errors, warnings, retransmissions, zero windows, RSTs)
tshark -r capture.pcap -q -z expert

# 3. Extract all TCP anomalies with stream ID, endpoints, and delta time
tshark -r capture.pcap -Y "tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.zero_window || tcp.flags.reset == 1" \
  -T fields -e frame.number -e frame.time_relative -e tcp.stream \
  -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport \
  -e tcp.analysis.retransmission -e tcp.analysis.zero_window -e tcp.flags.reset

# 4. Initial RTT (3-way handshake) and MSS per TCP stream
tshark -r capture.pcap -Y "tcp.flags.syn == 1" \
  -T fields -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport \
  -e tcp.options.mss_val -e tcp.options.wscale.shift -e tcp.analysis.initial_rtt

# 5. TLS handshake alerts and version/SNI inspection
tshark -r capture.pcap -Y "tls.handshake.type == 1 || tls.handshake.type == 2 || tls.alert_message" \
  -T fields -e frame.time_relative -e tcp.stream -e ip.src -e ip.dst \
  -e tls.handshake.extensions_server_name -e tls.handshake.version -e tls.alert_message.desc

# 6. DNS latency outliers (> 100 ms) and non-NOERROR responses (NXDOMAIN=3, SERVFAIL=2)
tshark -r capture.pcap -Y "dns.flags.response == 1 && (dns.time > 0.1 || dns.flags.rcode != 0)" \
  -T fields -e frame.time_relative -e ip.src -e dns.qry.name -e dns.flags.rcode -e dns.time
```

---

## 3. Wire-Level Protocol Diagnostics

### TCP Retransmissions, Windowing, SACK, and RTT

- **Fast Retransmission vs. RTO (Timeout) Retransmission**:
  - *Fast Retransmission*: Triggered by 3 Duplicate ACKs (or SACK blocks indicating a hole) within ~1 RTT. Indicates isolated packet loss or reordering.
  - *RTO Retransmission*: Triggered after `RTO` (typically 200 ms minimum on Linux, backing off exponentially: 200ms -> 400ms -> 800ms -> 1.6s). Indicates tail loss, severe congestion, or a path blackhole.
- **Spurious Retransmission**: Sender retransmits a segment that was actually delivered, usually caused by sudden RTT spikes (bufferbloat, asymmetric reroute, wireless handoff) exceeding the smoothed RTT estimate.
- **Zero Window (`tcp.window_size == 0`)**: The *receiver's* TCP receive buffer is full because the local application is not calling `recv()` fast enough (CPU/GC pause, disk I/O stall, DB lock). **Not a network drop**—escalate to application/host team, showing `ZeroWindow` -> `ZeroWindowProbe` -> `WindowUpdate` timestamps.
- **Window Scaling (`wscale`) & Bandwidth-Delay Product (BDP)**:
  - $\text{BDP (bytes)} = \frac{\text{Bandwidth (bps)} \times \text{RTT (s)}}{8}$.
  - Example: 1 Gbps link at 50 ms RTT requires $\frac{10^9 \times 0.05}{8} = 6.25\text{ MB}$ in flight. Without TCP Window Scaling (RFC 7323), max window is 65,535 bytes, capping throughput to $\frac{65535 \times 8}{0.05} \approx 10.5\text{ Mbps}$ regardless of link speed.
  - **Capture Gotcha**: If you miss the SYN/SYN-ACK packets in the pcap, Wireshark/`tshark` cannot see the negotiated `wscale` shift and will misreport calculated window sizes.
- **SACK (RFC 2018)**: Allows a receiver to acknowledge non-contiguous blocks above a lost segment, preventing full-window retransmission. If `SACK_PERM` is missing in SYN/SYN-ACK, loss recovery on high-BDP WAN links degrades sharply.

### MTU / PMTUD Blackholes and MSS Clamping

- **Symptom**: Small packets (ICMP ping, SSH keystrokes, TCP 3WHS, TLS ClientHello) succeed, but larger data transfers (TLS ServerHello certificate chain, HTTP POST, SMB file copy) hang immediately after handshake and trigger repeated RTO retransmissions of full-size segments (e.g., 1460-byte payload / 1500-byte IP packet with `DF=1`).
- **Root Cause**: An intermediate link has MTU < 1500 (IPsec, GRE, VXLAN, PPPoE, SD-WAN overlay) and drops oversized `DF=1` frames, while a firewall drops the resulting **ICMP Type 3 Code 4 (Fragmentation Needed)** or **ICMPv6 Type 2 (Packet Too Big)** message.
- **Wire Proof**:
  1. SYN/SYN-ACK advertises MSS `1460` (implying 1500-byte MTU).
  2. First full-length segment (`len == 1460`, `IP.DF == 1`) is retransmitted at 0.2s, 0.6s, 1.4s, 3.0s with zero ACK progress.
  3. No ICMP Type 3 Code 4 / ICMPv6 Type 2 reaches the sender.
- **Fixes**:
  1. Permit ICMP Type 3 Code 4 (IPv4) and ICMPv6 Type 2 (IPv6) end-to-end on all firewalls/ACLs.
  2. Configure **TCP MSS Clamping** on tunnel/WAN interfaces (e.g., `ip tcp adjust-mss 1360` on IOS-XE, `set security flow tcp-mss ipsec-vpn mss 1350` on Junos SRX, `ip tcp mss ceiling 1360` on EOS).
  3. Verify effective path MTU with `ping -M do -s 1472 <dst>` (Linux) or `ping <dst> size 1500 df-bit` (IOS-XE).

### Microbursts and ECN (RFC 3168)

- **Microbursts**: Sub-second traffic bursts (1–50 ms) that overflow shallow switch egress buffers (e.g., 10G/25G/100G-to-1G/10G speed step-downs or TCP incast in storage/AI clusters). Average 1-minute SNMP utilization may read < 20% while `ifOutDiscards` / QoS queue tail-drops increment steadily.
  - *Detection*: Correlate switch hardware buffer/queue drop counters (gNMI 1–5s telemetry, Arista LANZ, Cisco Nexus/IOS-XE QoS queue counters) with `tshark -q -z io,stat,0.01` (10 ms I/O buckets).
- **ECN (Explicit Congestion Notification)**:
  - IP header bits: `ECT(0)` (`01`), `ECT(1)` (`10`), `CE` (Congestion Experienced, `11`).
  - TCP flags: `ECE` (ECN-Echo) from receiver back to sender; `CWR` (Congestion Window Reduced) from sender.
  - Healthy ECN behavior: Switches with WRED/ECN mark `CE` instead of dropping packets; receiver echoes `ECE`; sender reduces `cwnd` and sets `CWR` with **zero packet loss**. If `CE` is marked continuously without `ECE`/`CWR`, check endpoint ECN enablement or middlebox ECN-bleaching.

### TLS Handshake Failures

- **ClientHello -> Immediate RST**: Middlebox/firewall SSL inspection block, SNI mismatch, or unsupported TLS version/cipher suite.
- **ClientHello -> Retransmissions -> Timeout**: PMTUD blackhole on large ServerHello + certificate chain (> 1500 bytes), or asymmetric firewall state drop.
- **TLS Alert (`tls.alert_message.desc`)**:
  - `handshake_failure (40)` / `protocol_version (70)`: Cipher/TLS version mismatch.
  - `certificate_unknown (46)` / `unknown_ca (48)` / `certificate_expired (45)`: PKI/trust-store issue (not a network fault).
  - `unrecognized_name (112)`: Wrong SNI / virtual host routing.

### DNS Latency Diagnosis

- Measure `dns.time` (query-to-response delta) in `tshark`:
  - **Local cache hit**: < 5 ms.
  - **Recursive upstream miss**: 20–150 ms.
  - **Exact 1s / 2s / 5s spikes**: UDP/53 packet loss triggering stub-resolver timeout & retry, or primary nameserver unreachable causing failover to secondary `/etc/resolv.conf` entry.
  - **TCP/53 fallback (`dns.flags.truncated == 1`)**: Large DNSSEC/TXT responses exceeding EDNS0 UDP buffer size; if TCP/53 is blocked by a firewall, resolution hangs until timeout.
