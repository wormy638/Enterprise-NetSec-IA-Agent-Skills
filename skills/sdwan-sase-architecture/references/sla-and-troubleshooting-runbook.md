# SD-WAN Application SLA Reference & Troubleshooting Runbook

This reference defines production SLA class thresholds, path-selection mechanics, and systematic troubleshooting workflows for BFD/tunnel health, SLA violations, and asymmetric routing.

## 1. Enterprise Application SLA Classes

Use these baseline thresholds (one-way or RTT—always confirm whether your vendor measures **one-way** or **round-trip** latency and jitter!).

| SLA Class | Representative Applications | Max RTT Latency | Max Jitter | Max Packet Loss | Recommended Steering Strategy | Optional Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Real-Time Voice** | VoIP (SIP/RTP), MS Teams Audio, Cisco Webex Voice | <= 150 ms | <= 30 ms | <= 1.0% | Lowest Cost (SLA) or Best Quality (minimize jitter/loss) | Packet Duplication (if loss > 1% & BW allows) + DSCP EF (46) |
| **Interactive Video** | Zoom, Teams Video, Webex Video | <= 150 ms | <= 30 ms | <= 1.5% | Best Quality (latency/jitter weighted) | Adaptive FEC + DSCP AF41 (34) |
| **Interactive Business / SaaS** | VDI (Citrix/AVD), ERP (SAP), CRM (Salesforce), M365 | <= 200 ms | <= 50 ms | <= 2.0% | Lowest Cost (SLA) across DIA + MPLS | TCP optimization / MSS clamping + DSCP AF21 (18) |
| **Transactional / API** | POS, Warehouse Scanners, SQL/REST APIs | <= 250 ms | <= 60 ms | <= 2.0% | Priority / Lowest Cost (SLA) | DSCP AF21 (18) |
| **Bulk / Best-Effort** | Backups, OS Updates, Software Distribution, General Web | <= 400 ms | <= 100 ms | <= 5.0% | Maximize Bandwidth / DIA Lowest Cost | Scavenger / Best-Effort DSCP CS1 (8) or 0 |

*Measurement Note*:
- **Cisco Catalyst SD-WAN** BFD measures **RTT** (or one-way if synchronized) over the `poll-interval` (default 10 min / 600,000 ms for AAR buckets, configurable down to e.g. 10–60s in production with `app-route poll-interval` and `multiplier`).
- **Fortinet FortiOS** Performance SLA (`health-check`) measures **RTT latency**, **jitter**, and **packet loss** per probe interval (default 500 ms interval, 5 failures to mark dead, 5 recoveries to restore).

---

## 2. Path-Selection Strategies & Tie-Breaking

1. **Lowest Cost (SLA)** *(FortiOS `sla` / Cisco AAR with preferred color)*:
   - Filter candidate links to those meeting **all** SLA thresholds (loss, latency, jitter).
   - Among compliant links, pick the link with the lowest configured cost (or preferred transport order).
   - If **no** link meets SLA, fall back to the configured fallback order or best-performing link (avoid blackholing unless `strict` drop is explicitly required).
2. **Best Quality** *(FortiOS `priority` / Prisma SD-WAN / EdgeConnect)*:
   - Score all live links by a primary metric (e.g., latency, jitter, packet loss, or weighted composite) and steer to the highest-scoring link, applying a **hold-down / hysteresis** margin (e.g., only switch if the new link is >= 10% better or current link breaches SLA) to prevent route flapping.
3. **Maximize Bandwidth (Load Balance)**:
   - Distribute flows across all SLA-compliant links using ECMP, weighted round-robin, or spillover thresholds.
4. **Hysteresis & Dampening**:
   - Always configure `sla-fail-log-period`, `hold-down-time` (FortiOS), or `app-route multiplier` (Cisco) so transient 1–2 second microbursts do not cause mid-call session resets.

---

## 3. Troubleshooting Playbooks

### Playbook A: BFD / Overlay Tunnel Down or Flapping
1. **Verify Underlay First**:
   - Ping the remote WAN IP or next-hop ISP gateway from the transport VRF (VPN 0 in Cisco; underlay VRF/interface in FortiOS).
   - Check interface errors, CRC/drops, duplex mismatches, or ISP PPPoE/DHCP lease renewals.
2. **Check Control Plane & IKE/IPsec**:
   - **Cisco**: `show sdwan control connections` (verify DTLS/TLS to vBond, vSmart, vManage). If control is down, check system clock/NTP (certificate validity!), firewall ports (UDP 12346–12426), and NAT traversal.
   - **FortiOS**: `diagnose vpn ike gateway list` and `diagnose debug application ike -1`. Check Phase 1/2 proposal mismatches, PSK/certificate errors, or NAT-T UDP 4500 blocking.
3. **Check BFD Timers & Color Restriction**:
   - **Cisco**: `show sdwan bfd sessions` and `show sdwan bfd history`. If BFD attempts to form between `mpls` and `biz-internet` and stays `down`, verify `restrict` is set on the `mpls` TLOC.
   - If BFD flaps under heavy load, check QoS queuing: **BFD control packets (UDP 3784/4784) and IPsec keepalives must be placed in a high-priority/strict-priority queue** so congestion does not starve BFD and trigger false failovers.

### Playbook B: SLA Violated, But Traffic Does Not Fail Over
1. **Verify Health-Check / Probe State**:
   - **FortiOS**: `diagnose sys sdwan health-check` — confirm the member actually shows `SLA_FAILED` or `dead`, not `alive` due to a probe target that is still reachable locally (e.g., pinging the local ISP gateway instead of an end-to-end target!).
   - **Cisco**: `show sdwan app-route stats` — confirm the current bucket loss/latency/jitter exceeds the SLA class thresholds and check the `poll-interval` x `multiplier` window (default 60 min if untuned!).
2. **Check Policy Matching Order**:
   - **FortiOS**: `diagnose sys sdwan service <id>` — verify the rule is hit, the destination matches (ISDB / FQDN / subnet), and no higher-priority policy route (`get router info routing-table all`) overrides SD-WAN.
   - **Cisco**: `show sdwan policy from-vsmart` and `show sdwan app-route data-policy-filter` — confirm the VPN list, site list, and app-list match the flow.
3. **Check Existing Stateful Sessions**:
   - On FortiOS, existing TCP/UDP sessions stay pinned to the old interface unless `set snat-route-change enable` (under `config system global`) and `set route-tag` / `set sla-compare-method` / session-re-evaluation are properly configured. Verify with `diagnose sys session list`.

### Playbook C: Asymmetric Routing (Stateful Firewall Drops / One-Way Audio)
1. **Symptoms**: Ping succeeds, TCP SYN/SYN-ACK succeeds, then connection stalls or resets; or intermittent drops only on branch-to-DC flows.
2. **Common Causes**:
   - Branch sends traffic to DC via **SD-WAN overlay (Hub 1)**, while DC Core returns traffic via **legacy MPLS CE** or **Hub 2** through a different stateful firewall.
   - Branch has two WAN links with NAT, and return traffic hits a different ingress path (rare with SNAT, common with un-NATed GRE/IPsec to SSE or DC).
3. **Verification**:
   - Run traceroute from Branch LAN -> DC Server AND from DC Server -> Branch LAN simultaneously.
   - On DC Core: `show ip bgp <branch-prefix>` (Cisco) or `get router info bgp network <branch-prefix>` (FortiOS) — verify the active next-hop is the same SD-WAN Hub that receives ingress traffic from the branch.
   - On FortiGate: `diagnose debug flow filter addr <dst-ip>` + `diagnose debug flow trace start 20` — look for `iprope_in_check() check failed` or `reverse path check fail, drop` (RPF failure).
4. **Fix**:
   - Align BGP Local Preference / MED / AS-PATH prepend on DC Hubs with OMP TLOC Preference (Cisco) or SD-WAN Hub priority (FortiOS).
   - During MPLS migration, advertise more-specific prefixes or higher Local Preference from the SD-WAN Hub for migrated branches.

### Playbook D: SSE Tunnel Up, But Web Traffic Fails or Hangs
1. **Check MTU / MSS**:
   - Test with DF bit set: `ping -M do -s 1372 <target>` (Linux) or `ping <target> df-bit size 1400` (IOS-XE). If large packets fail while small pings succeed, lower tunnel MTU to `1380–1400` and clamp TCP MSS to `1340–1360`.
2. **Check NAT & Tunnel Identity**:
   - Verify whether the SSE POP expects the branch's **private RFC 1918 IP** (no NAT inside tunnel) or a **NATed IP**. If Zscaler/Netskope drops packets with "Unknown Location", verify the IPsec IKEv2 local-id (FQDN/UFQDN) or GRE source IP matches the configured Location in the SSE portal.
3. **Check Double-Tunneling**:
   - Ensure endpoint SSE agents (ZCC / Netskope Client / GlobalProtect) are not encapsulating traffic inside an already-tunneled branch GRE/IPsec link unless explicitly designed and MTU-budgeted for it.
