# NGFW Packet Processing, NAT Ordering, and Inspection Deep Dive

This reference covers packet-processing pipelines, NAT evaluation order, SSL/TLS decryption mechanics, and session/flow diagnostics across Palo Alto PAN-OS, Fortinet FortiOS, and Cisco ASA/FTD.

---

## 1. Palo Alto PAN-OS Packet Processing & NAT Mechanics

### Single-Pass Parallel Processing (SP3) Packet Flow
When a packet arrives on a PAN-OS dataplane interface (applicable to PAN-OS 10.x / 11.x):

1. **Ingress Stage**: L2/L3 header parsing, IP defragmentation, Zone Protection Profile checks (flood, reconnaissance, packet-based attack protection), and DoS Protection policy evaluation.
2. **Session Lookup (Fast Path vs Slow Path)**:
   - **Fast Path**: If the 6-tuple (src IP, dst IP, src port, dst port, protocol, ingress zone) matches an existing active session in the session table, bypass slow path and proceed directly to L7/Content-ID inspection (if applicable) and egress forwarding.
   - **Slow Path (Session Setup)**: Executed for the first packet of a new flow:
     1. **Ingress Zone** determined from ingress interface (or subinterface/tunnel interface).
     2. **Forwarding Lookup**: PBF (Policy-Based Forwarding) is evaluated *before* the Virtual Router (VR) RIB/FIB. If a PBF rule matches and its next-hop/egress interface is up (or monitor passes), PBF determines the egress interface/zone; otherwise the VR route table is consulted.
     3. **NAT Policy Evaluation**: Evaluates NAT rules top-down (first match wins) using **pre-NAT** source/destination zones and **pre-NAT** IP addresses. Determines source translation (DIPP, DIP, Static IP) and/or destination translation (Static IP, Dynamic IP).
        - *Destination NAT Route Re-lookup*: If Destination NAT changes the destination IP, PAN-OS performs a second route lookup using the **post-NAT** destination IP to determine the actual egress interface and **post-NAT destination zone**.
     4. **Security Policy Evaluation**: Evaluates Security Policy rules top-down using:
        - **Pre-NAT** Source Zone and **Pre-NAT** Source IP
        - **Post-NAT** Destination Zone and **Pre-NAT** Destination IP
        - Initial App-ID (`unknown-tcp`/`incomplete` on SYN; reclassified once payload arrives), User-ID (IP-to-user mapping), and Service/URL category.
     5. **Session Allocation**: Allocates session ID, installs NAT translation (if any), and applies Security Profiles (Antivirus, Anti-Spyware, Vulnerability Protection, URL Filtering, File Blocking, WildFire).
3. **App-ID & Content-ID Inspection**: As payload arrives, App-ID identifies the application. If the resolved application no longer matches the initially matched Security Policy rule, PAN-OS re-evaluates the Security Policy table (rule shift) and either binds to a new matching rule or resets/drops the session.
4. **SSL/TLS Decryption**: If a Decryption Policy matches (Forward Proxy for outbound client-to-internet, Inbound Inspection for internal servers with imported private key), the firewall terminates/proxies TLS after the TLS ClientHello/SNI and certificate exchange, then feeds cleartext back into App-ID and Content-ID.
5. **Egress Stage**: Applies NAT header rewrites, IPsec encapsulation (if egress is `tunnel.<id>`), QoS, fragmentation (if needed), and transmits out the egress interface.

### PAN-OS U-Turn (Hairpin) NAT Design
U-turn NAT occurs when an internal client (e.g., `10.10.20.50` in `trust`) accesses an internal server (`10.10.30.10` in `dmz` or `trust`) using the server's public IP (`203.0.113.10`, owned by `untrust`).

Why it breaks without Source NAT:
- Client sends `10.10.20.50 -> 203.0.113.10`.
- Firewall DNATs to `10.10.20.50 -> 10.10.30.10`.
- If client and server are in the same subnet (or server has a direct route to `10.10.20.50`), the server replies directly `10.10.30.10 -> 10.10.20.50`.
- Client drops the reply because it expected a response from `203.0.113.10` (asymmetric routing / TCP RST).

**Correct U-Turn NAT Rule Design (PAN-OS)**:
- **Original Packet**: Source Zone = `trust`, Destination Zone = `untrust` (route lookup for `203.0.113.10` points to `untrust`), Source Address = `10.10.20.0/24`, Destination Address = `203.0.113.10`.
- **Translated Packet**:
  - **Source Translation**: Dynamic IP and Port (DIPP) using the firewall's `trust`/`dmz` egress interface IP (or a dedicated SNAT pool) so the server replies back to the firewall.
  - **Destination Translation**: Static IP `10.10.30.10`.
- **Security Policy**:
  - Source Zone = `trust`, Destination Zone = `dmz` (or `trust` — **post-NAT destination zone**), Source IP = `10.10.20.0/24`, Destination IP = `203.0.113.10` (**pre-NAT destination IP**).

### Panorama Rulebase Hierarchy
When Panorama manages PAN-OS firewalls, policy evaluation order within a Device Group (DG) is strictly:
1. `Shared` Pre-Rules
2. Parent Device Group(s) Pre-Rules (top-down in hierarchy)
3. Local Device Group Pre-Rules
4. Local Firewall Rules (configured directly on the firewall)
5. Local Device Group Post-Rules
6. Parent Device Group(s) Post-Rules (bottom-up toward root)
7. `Shared` Post-Rules
8. Built-in Default Rules (`intrazone-default` = allow, `interzone-default` = deny — both have logging **disabled** by default; override them to enable logging).

### PAN-OS Global Counter Diagnostic Categories
When running `show counter global filter packet-filter yes delta yes`:
- `severity: drop` counters pinpoint exact dataplane drop reasons:
  - `flow_policy_deny`: Dropped by Security Policy.
  - `flow_policy_nat_land`: NAT resulted in source == destination.
  - `flow_fwd_l3_noarp` / `flow_fwd_l3_noroute`: Missing ARP or route.
  - `flow_tcp_non_syn_drop`: Mid-stream TCP packet with no existing session (asymmetric routing).
  - `flow_ipsec_dec_err` / `flow_tunnel_ipsec_err`: IPsec SPI/decryption mismatch.
  - `proxy_decrypt_unsupp_param` / `proxy_cert_validation_fail`: SSL decryption failure.

---

## 2. Fortinet FortiOS Packet Flow, VDOMs, and NAT Modes

### FortiOS Packet Processing Order (FortiOS 7.0 / 7.2 / 7.4)
1. **Ingress Interface & VDOM Assignment**: Physical, VLAN, aggregate, or IPsec tunnel interface maps the packet into a specific VDOM (when `vdom-mode` is `multi-vdom`).
2. **DoS Policy / Interface Policy**: Evaluated before session lookup.
3. **Session Table Lookup**: Existing session hits fast path (potentially offloaded to NP6/NP7 ASIC if eligible).
4. **DNAT / VIP Lookup**:
   - In **Policy NAT mode** (default), Virtual IPs (VIPs) referenced by firewall policies are matched to translate the destination IP *before* routing.
   - In **Central NAT mode** (`set central-nat enable` under `config system settings`), `config firewall dnat` (referencing VIPs) is evaluated independently of firewall policies.
5. **Routing Lookup**: Policy Routes (`config router policy`) are evaluated before the main FIB (`get router info routing-table all`). Reverse Path Forwarding (RPF) check runs here (default: loose RPF).
6. **Firewall Policy Evaluation** (`config firewall policy`):
   - Top-down, first match wins.
   - In **Profile-based NGFW mode** (default), security profiles (AV, IPS, Web Filter, App Control) are attached to the firewall policy.
   - In **Policy-based NGFW mode** (`set ngfw-mode policy-based`), applications and URL categories are matched directly in `config firewall security-policy`, and Central NAT is mandatory.
   - Note: In FortiOS, firewall policies match the **post-DNAT** destination interface and (when using VIPs in Policy NAT mode) the **VIP object** as `dstaddr` (unless `match-vip enable` is used on deny rules).
7. **UTM / Security Profile Inspection** (Flow-based or Proxy-based) & **SSL/SSH Inspection** (`deep-inspection` or `certificate-inspection`).
8. **SNAT Evaluation**:
   - In **Policy NAT mode**: `set nat enable` on the firewall policy uses the outgoing interface IP (overload) or an attached IP Pool (`set ippool enable`).
   - In **Central NAT mode**: `config firewall central-snat-map` is evaluated top-down after the firewall policy permits the traffic.
9. **Egress & IPsec Encryption**.

### Central NAT vs Policy NAT Comparison
| Dimension | Policy NAT (Default) | Central NAT (`central-nat enable`) |
|---|---|---|
| SNAT configuration | Per-rule (`set nat enable` + optional `poolname`) | Separate table (`config firewall central-snat-map`) |
| DNAT configuration | VIP object referenced directly in `dstaddr` of policy | VIP in `config firewall dnat`; policy `dstaddr` uses **real (mapped)** internal IP |
| Migration impact | N/A | Cannot toggle `central-nat` if existing policies reference VIPs or IP pools; requires maintenance window and policy refactor |
| Best fit | Small/medium deployments, simple egress | Enterprise parity with PAN-OS/Check Point, complex multi-NAT environments, mandatory for Policy-based NGFW mode |

### Multi-VDOM Inter-VDOM Routing
- VDOMs are completely isolated routing, session, and policy domains.
- Traffic between VDOMs requires an **Inter-VDOM Link** (`config system vdom-link`, creating paired virtual interfaces `<name>0` and `<name>1`) or a hardware-accelerated `npu-vlink` on platforms with NP6/NP7 processors.
- Both VDOMs must have routes pointing across the VDOM link **and** explicit firewall policies permitting traffic in each VDOM.

---

## 3. Cisco ASA and FTD (LINA + Snort) Packet Flow & NAT Ordering

### Cisco ASA / FTD LINA Packet Flow
On Cisco FTD, packets enter the **LINA** (ASA-derived) engine first for L2-L4 stateful firewalling, routing, NAT, and VPN, and are then punted to the **Snort** engine for IPS, Application Visibility and Control (AVC), URL filtering, and File/Malware inspection before returning to LINA for egress.

LINA new-connection order of operations:
1. **Ingress Interface & Existing Connection Lookup**.
2. **UN-NAT (Destination NAT Lookup)**: Evaluates NAT rules to determine if the destination IP is translated.
3. **Ingress Access-List (ACL)**: Evaluated using the **real (post-DNAT)** IP address on ASA 8.3+ and all FTD versions (unlike legacy ASA 8.2 which used pre-NAT IPs).
4. **Route Lookup**: Determines egress interface using the **real (post-DNAT)** destination IP.
5. **NAT Translation Execution**: Performs source and/or destination translation per the 3-section NAT table.
6. **L3/L4 Stateful Inspection / MPF (Modular Policy Framework)** & (on FTD) **Snort Inspection**.
7. **Egress ACL** (if configured) & Egress Interface Transmission.

### Cisco ASA / FTD Three-Section NAT Ordering
Understanding NAT section order prevents the most common Cisco firewall outages:

| Section | Name | Config Syntax (ASA CLI) | Evaluation Order | Typical Use Cases |
|---|---|---|---|---|
| **Section 1** | Manual NAT (Twice NAT) | `nat (<src_if>,<dst_if>) source ... destination ...` | Strictly **top-down** by line number | Identity NAT (VPN NAT-exempt), Policy NAT (translate based on both src and dst), U-turn/hairpin NAT, Static PAT overrides |
| **Section 2** | Auto NAT (Object NAT) | Defined inside `object network <name>` with `nat (<src_if>,<dst_if>) ...` | **Auto-sorted**: Static before Dynamic; then longest prefix length (`/32` before `/24`); then lowest IP address; then alphabetical object name | Standard 1:1 static NAT, standard outbound dynamic PAT, basic port forwarding |
| **Section 3** | After-Auto Manual NAT | `nat (<src_if>,<dst_if>) after-auto source ...` | Strictly **top-down** by line number, evaluated only if Sections 1 and 2 did not match | Catch-all outbound dynamic PAT (`any` -> egress interface) |

> **Critical Rule**: VPN NAT-exempt (Identity NAT) MUST reside in **Section 1** (with `route-lookup` if needed) so it matches *before* Section 2 Auto NAT or Section 3 catch-all PAT rules.

---

## 4. SSL/TLS Decryption Operational Guidelines

Decrypting TLS traffic (PAN-OS SSL Forward Proxy, FortiOS Deep Inspection, FTD TLS/SSL Policy) is required for L7 IPS, Malware/WildFire, and accurate App-ID/AVC, but breaks applications if deployed without discipline:

- **PKI Trust**: Deploy an internal Subordinate CA certificate from the enterprise PKI to the NGFW for Forward Proxy signing; never use a self-signed firewall cert in production.
- **Mandatory Bypass Categories**:
  - Regulatory/privacy categories: `financial-services`, `health-and-medicine`, `government` (per corporate legal policy).
  - Certificate-pinned applications: OS update services (Windows Update, Apple, Linux repos), cloud control planes (Azure/AWS CLI endpoints, M365 optimize-category endpoints), EDR/MDM agents, and mutual TLS (mTLS / client-certificate authentication) flows.
- **No-Decrypt Visibility**: Even on bypassed (`no-decrypt`) rules, enforce certificate validation (block expired, untrusted issuer, weak cipher suites, and unsupported TLS versions < 1.2).
- **Hardware Capacity**: TLS decryption significantly increases dataplane CPU and memory usage (typically 30–60% throughput reduction depending on platform and cipher suite). Monitor dataplane CPU (`show running resource-monitor` on PAN-OS, `diagnose sys top` on FortiOS, `show cpu usage` on ASA/FTD) before expanding decryption scope.
