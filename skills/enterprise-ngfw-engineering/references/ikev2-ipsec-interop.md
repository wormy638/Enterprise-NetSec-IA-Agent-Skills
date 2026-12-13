# Multi-Vendor IKEv2 / IPsec Site-to-Site Interoperability Reference

This reference provides production design standards, parameter matrices, MTU/MSS calculations, and failure diagnostics for site-to-site IKEv2/IPsec tunnels between Palo Alto PAN-OS, Fortinet FortiOS, and Cisco ASA/FTD.

---

## 1. Recommended Baseline Cryptographic Suite (RFC 7296 / RFC 8247)

Always prefer **IKEv2** over IKEv1. Avoid legacy algorithms (3DES, DES, MD5, SHA-1, DH Group 2/5).

| Parameter | Recommended (AEAD) | Fallback (CBC + HMAC) | Notes |
|---|---|---|---|
| **IKE Version** | IKEv2 | IKEv2 | Faster rekey, native NAT-T, built-in DPD/liveness, no aggressive-mode PSK hash leak |
| **Phase 1 Encryption** | `aes-256-gcm` (or `aes-128-gcm`) | `aes-256-cbc` | AEAD (GCM) combines encryption + integrity; omit separate hash in ESP when using GCM (PRF still required in IKEv2) |
| **Phase 1 PRF / Integrity** | `sha256` (or `sha384`) | `sha256` (or `sha384`) | In IKEv2 with AES-GCM, PRF is still negotiated (`sha256`/`sha384`) |
| **Phase 1 DH Group** | Group 14 (2048-bit MODP) or Group 19 (256-bit ECP) or Group 20 (384-bit ECP) | Group 14 or Group 19 | Group 19/20 (ECDH) are faster and stronger than MODP |
| **Phase 1 Lifetime** | `28800` sec (8 hours) | `28800` sec (8 hours) | Must match or allow peer-initiated rekey cleanly |
| **Phase 2 (ESP) Encryption** | `aes-256-gcm` (or `aes-128-gcm`) | `aes-256-cbc` | On PAN-OS: `aes-256-gcm` with `authentication none` |
| **Phase 2 (ESP) Integrity** | `none` (built into GCM) | `sha256` | Mismatching `none` vs `sha256` on GCM causes `NO_PROPOSAL_CHOSEN` |
| **Phase 2 PFS (DH Group)** | Enabled — Group 14 or Group 19 | Enabled — Group 14 or Group 19 | **Both peers must agree on PFS on/off and exact DH group** |
| **Phase 2 Lifetime** | `3600` sec (1 hour) | `3600` sec (1 hour) | Avoid volume-based (`lifesize`) mismatches across vendors unless both sides align |
| **DPD (Dead Peer Detection)** | Interval `10` sec, Retry `3`–`5` | Interval `10` sec, Retry `3`–`5` | RFC 7296 liveness check via empty `INFORMATIONAL` exchange |
| **NAT-T** | Enabled (`UDP 4500`) | Enabled (`UDP 4500`) | Auto-detected via `NAT_DETECTION_SOURCE_IP` / `NAT_DETECTION_DESTINATION_IP` payloads |

---

## 2. Route-Based vs Policy-Based Interoperability

### Route-Based (Strongly Preferred)
- **PAN-OS**: `tunnel.<id>` interface + IPsec Tunnel + Static Route or BGP/OSPF over tunnel. Default proxy-ID is `0.0.0.0/0 <-> 0.0.0.0/0` (universal traffic selector).
- **FortiOS**: `phase1-interface` / `phase2-interface` (default in FortiOS) with `src-subnet 0.0.0.0/0` and `dst-subnet 0.0.0.0/0` + static route or BGP over the IPsec virtual interface.
- **Cisco ASA/FTD**: Route-Based VPN (VTI — `interface Tunnel<n>` with `tunnel mode ipsec ipv4`, supported on ASA 9.7+ and FTD 6.7+). Uses `0.0.0.0/0 <-> 0.0.0.0/0` traffic selectors.

### Interoperating Route-Based (PAN-OS / FortiOS) with Policy-Based (Cisco ASA Crypto Map)
When one peer is a policy-based Cisco ASA crypto map (or legacy peer requiring explicit interesting-traffic ACLs), `0.0.0.0/0 <-> 0.0.0.0/0` will fail with **`TS_UNACCEPTABLE`** (Traffic Selector unacceptable).

**Required Alignment**:
1. **Exact Subnet Mirroring**: Every local/remote subnet pair in the ASA `crypto map` ACL (`access-list VPN-INTERESTING extended permit ip <local> <remote>`) must have a matching explicit entry on the remote peer:
   - **PAN-OS**: Configure explicit **Proxy IDs** under the IPsec Tunnel (`network tunnel ipsec <name> auto-key proxy-id <id> local <cidr> remote <cidr> protocol any`). Limit: PAN-OS supports up to 250 proxy-IDs per tunnel (platform-dependent), each creating a separate Child SA pair.
   - **FortiOS**: Configure separate `config vpn ipsec phase2-interface` entries per local/remote subnet pair (each with matching `src-subnet` and `dst-subnet`), or summarize into a single supernet on both sides.
2. **ASA Traffic-Selector Narrowing**: On Cisco ASA IKEv2, ensure `crypto map` ACLs do not overlap across different peers, and verify whether `no sysopt connection permit-vpn` is configured (if enabled, explicit interface ACLs are also required).

---

## 3. MTU & TCP MSS Clamping Engineering

IPsec encapsulation adds overhead to every packet. If Path MTU Discovery (PMTUD) is broken by intermediate ICMP `Fragmentation Needed` (Type 3, Code 4) drops, large packets (TLS handshakes, SMB, RDP, database queries) silently blackhole while small pings (`ping -l 64`) succeed.

### Overhead Breakdown (IPv4 Tunnel Mode)
| Component | AES-256-CBC + SHA-256 | AES-256-GCM (16-byte ICV) |
|---|---|---|
| Outer IPv4 Header | 20 bytes | 20 bytes |
| UDP Header (if NAT-T UDP 4500) | 8 bytes | 8 bytes |
| ESP Header (SPI + Seq) | 8 bytes | 8 bytes |
| IV / Nonce | 16 bytes | 8 bytes |
| ESP Padding + Pad Length + Next Header (worst case) | up to 17 bytes | up to 5 bytes |
| ESP Auth / ICV (SHA-256-128 / GCM-16) | 16 bytes | 16 bytes |
| **Total Overhead (without NAT-T)** | **~61–77 bytes** | **~57 bytes** |
| **Total Overhead (with NAT-T)** | **~69–85 bytes** | **~65 bytes** |

### Recommended Production Values (1500-byte WAN MTU)
- **Tunnel Interface MTU**: **`1400` bytes** (safe conservative baseline; `1420` bytes if no PPPoE/GRE/NAT-T; `1360` bytes if over PPPoE 1492 or cloud underlay with extra encapsulation).
- **TCP MSS Clamping**: **`1360` bytes** (`1400 - 20 IPv4 - 20 TCP = 1360`). For IPv6 inside the tunnel (`1400 - 40 IPv6 - 20 TCP`), use **`1340` bytes**.
- **Where to configure**:
  - **PAN-OS**: `set network interface tunnel units tunnel.<id> mtu 1400` and enable **Adjust TCP MSS** on the tunnel interface (or Zone Protection / interface TCP MSS adjustment, `adjust-tcp-mss enable ipv4-mss-adjustment 1360` — note PAN-OS `ipv4-mss-adjustment` specifies the *reduction* or *absolute value* depending on knob: `set network interface tunnel units tunnel.1 adjust-tcp-mss enable ipv4-mss-adjustment 40` subtracts from interface MTU; verify exact syntax on target PAN-OS version).
  - **FortiOS**: On the IPsec interface (`config system interface` -> `edit <tunnel>`) set `set mtu-override enable`, `set mtu 1400`, `set tcp-mss 1360` (or per-policy `set tcp-mss-sender 1360` / `set tcp-mss-receiver 1360`).
  - **Cisco ASA/FTD**: Global `sysopt connection tcpmss 1360` (applies to all TCP SYN packets traversing the firewall) and `mtu <tunnel-if> 1400` on VTI.

---

## 4. Multi-Vendor IKEv2 Error & Symptom Matrix

| IKEv2 Notify / Symptom | Root Cause | Vendor Diagnostic Command | Resolution |
|---|---|---|---|
| `NO_PROPOSAL_CHOSEN` (Phase 1) | Encryption, PRF/hash, or DH group mismatch in `IKE_SA_INIT` | PAN-OS: `less mp-log ikemgr.log`<br>FortiOS: `diagnose debug application ike -1`<br>ASA: `debug crypto ikev2 protocol 127` | Align exact encryption, PRF/integrity, and DH group on both peers. |
| `AUTHENTICATION_FAILED` | PSK mismatch, wrong peer ID (`local-id`/`peer-id`), or certificate/trustpoint mismatch | Same IKE debug logs above | Verify PSK (watch trailing whitespace/escaping), verify IKE ID type (IPv4 vs FQDN vs U-FQDN). |
| `TS_UNACCEPTABLE` (Phase 2) | Proxy-ID / Traffic Selector subnet or protocol mismatch | PAN-OS: `show vpn ipsec-sa` + `ikemgr.log`<br>FortiOS: `diagnose vpn tunnel list`<br>ASA: `show crypto ikev2 sa detail` | Match exact local/remote CIDRs on both sides, or migrate both to `0.0.0.0/0` route-based VTI. |
| `INVALID_KE_PAYLOAD` | DH group mismatch in Phase 1 or Phase 2 PFS | IKE debug logs | Align DH group (Phase 1) and PFS group (Phase 2). |
| Tunnel UP, traffic drops one-way | Missing route, missing security policy, asymmetric return, or ASA missing NAT-exempt (Section 1 Identity NAT) | PAN-OS: `show vpn flow` (check `encap`/`decap` counters)<br>FortiOS: `diagnose vpn tunnel list` (`enc`/`dec` bytes)<br>ASA: `show crypto ipsec sa` (`#pkts encaps`/`#pkts decaps`) | Check `encaps` vs `decaps` counters; verify routes, firewall policies, and NAT-exempt rules on both sides. |
| Small pings work, HTTPS/SMB stalls | MTU blackhole / broken PMTUD | `ping` with DF bit (`ping -f -l 1372 <dst>` on Windows, `ping -M do -s 1372 <dst>` on Linux) | Set tunnel MTU `1400` and TCP MSS clamp `1360`. |
| Tunnel flaps every 1 hour / 8 hours | Phase 2 or Phase 1 rekey mismatch (PFS mismatch on rekey, or volume `lifesize` limit hit on one side) | Check SA lifetime remaining and rekey logs | Align lifetime values, disable mismatched `lifesize` triggers, confirm PFS matches. |
