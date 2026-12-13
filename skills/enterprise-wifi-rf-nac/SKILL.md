---
name: enterprise-wifi-rf-nac
description: "Designs, configures, and troubleshoots enterprise Wi-Fi 6/6E/7 RF networks, wireless controllers/cloud platforms, 802.1X/MAB NAC, RADIUS/TACACS+, and MACsec 802.1AE. Use when planning 5/6 GHz channel and capacity designs, tuning roaming or WPA3-Enterprise, deploying Cisco Catalyst 9800/Meraki/Aruba/Mist WLANs, configuring FreeRADIUS/ISE/ClearPass/IBNS 2.0, or securing links with MACsec."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/enterprise-wifi-rf-nac
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, wifi, rf-design, 802-1x, nac, radius, tacacs, macsec, wpa3, wireless]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# Enterprise Wi-Fi 6/6E/7 RF Design, Wireless Platforms & NAC

This skill provides production-grade engineering workflows, configurations, and verification procedures for enterprise wireless networks (Wi-Fi 6/6E/7, 802.11ax/be) and Network Access Control (802.1X, MAB, RADIUS, TACACS+, Cisco ISE, Aruba ClearPass, IBNS 2.0, and MACsec 802.1AE). It bridges physical-layer RF design and predictive/validation surveys with controller/cloud WLAN architecture and wired/wireless zero-trust access enforcement.

## When to Use

- Designing Wi-Fi 6, 6E, or 7 (802.11ax/be) RF coverage, capacity, 5/6 GHz channel reuse, PSC/AFC planning, or Ekahau predictive and validation surveys.
- Troubleshooting roaming failures, sticky clients, co-channel interference (CCI), DFS radar hits, or airtime congestion.
- Configuring WPA3-Enterprise (including 192-bit CNSA mode), 802.11k/v/r, OKC, or wireless platforms (Cisco Catalyst 9800, Meraki, HPE Aruba AOS 8/10, Juniper Mist).
- Implementing or migrating wired/wireless NAC with 802.1X (EAP-TLS/PEAP/TEAP), MAB, FreeRADIUS, Cisco ISE, Aruba ClearPass, dynamic VLAN/dACL/SGT, CoA (RFC 5176), or Cisco IBNS 2.0.
- Configuring TACACS+ device administration or IEEE 802.1AE MACsec (switch-to-switch PSK or host-to-switch dynamic MKA).

## When Not to Use

- Campus L2/L3 switching fabric design (STP, MLAG, EVPN-VXLAN, routing) unrelated to access-layer NAC/MACsec — use a campus switching or EVPN fabric skill.
- WAN/SD-WAN/BGP/MPLS transport or perimeter firewall policy — use a routing or firewall engineering skill.
- Internal PKI / Active Directory Certificate Services (AD CS) hierarchy design from scratch — coordinate with PKI specialists before rolling out EAP-TLS or WPA3-Enterprise 192-bit.

## Operating Rules

1. **Read-only discovery first:** Always collect current RF state (`show ap summary`, channel/Tx-power tables, utilization), AAA server reachability, and active client/port sessions before proposing changes.
2. **Never push directly to production without guardrails:** Require pre-checks, a documented rollback plan, and an approved maintenance window.
3. **Use platform rollback primitives:**
   - **Cisco IOS-XE (Catalyst 9800 / 9300):** Archive config and apply risky AAA/NAC/RF changes with `configure terminal revert timer <minutes>` (auto-reverts unless `configure confirm` is issued) or `configure replace flash:<backup> force`.
   - **Juniper Junos:** Always use `commit confirmed <minutes>` followed by `commit` after verifying reachability and auth sessions.
   - **Arista EOS:** Use `configure session <name>` with `commit timer <hh:mm:ss>` so broken AAA/MACsec changes auto-rollback.
4. **Phased NAC enforcement only:** Roll out wired 802.1X/IBNS 2.0 in **Monitor Mode -> Low-Impact Mode -> Closed Mode**. Never jump directly to Closed Mode on populated user ports.
5. **Preserve out-of-band / local fallback:** Always retain a local fallback admin user for TACACS+ and a console/OOB path; verify `critical-auth` (inaccessible AAA) behavior before enabling Closed Mode.
6. **Redact secrets & state assumptions:** Never emit real RADIUS/TACACS+ shared secrets, MACsec CAKs, or private keys (use `<REDACTED>` placeholders). Explicitly state target OS version (e.g., IOS-XE 17.9/17.12, Junos 23.4, EOS 4.30, FreeRADIUS 3.2) and regulatory domain (FCC vs ETSI).

## Core Concepts

### Wi-Fi 6 / 6E / 7 RF Design & Channel Planning
- **Capacity vs. Coverage:** Modern enterprise spaces are **capacity-limited**, not coverage-limited. Size AP count by `max(throughput_aps, client_limit_aps)` targeting <= 30–35 active clients per radio and <= 60–65% airtime utilization (<= 45–50% for voice).
- **RF Targets:** Voice/video requires **>= -65 dBm** primary RSSI, **>= -70 dBm** secondary overlap (15–20%), **SNR >= 25 dB**, and **CCI <= 1 neighbor above -85 dBm**. General data relaxes to >= -67 dBm and SNR >= 20 dB.
- **Channel Widths & Bands:**
  - **5 GHz:** Use **20 MHz** in high-density (up to 22 non-TDWR channels in FCC) and **40 MHz** in standard offices only when **DFS** (UNII-2A/2C) is enabled. Exclude **TDWR** weather-radar channels (**120, 124, 128**) near airports/radar sites. Avoid 80/160 MHz on 5 GHz in multi-AP interiors.
  - **6 GHz (Wi-Fi 6E/7):** FCC provides 1,200 MHz (UNII-5/6/7/8 = 59 x 20 MHz, 14 x 80 MHz); ETSI provides 480 MHz (UNII-5 only). Under **LPI** (Low Power Indoor), AP EIRP scales +3 dB per width doubling (5 dBm/MHz PSD), keeping SNR constant and making **80 MHz on PSC primary channels** (`16n + 5`: 5, 21, 37, ..., 229) the FCC enterprise sweet spot. Outdoor or external-antenna deployments require **Standard Power (SP)** with **AFC** (Automated Frequency Coordination) in UNII-5 and UNII-7.
- **Transmit Power & Minimum Data Rates:** Match client EIRP (~11–15 dBm) by capping 5 GHz AP Tx power to **11–14 dBm** and 2.4 GHz to **6–9 dBm** (6–9 dB below 5 GHz). Disable 802.11b rates (1/2/5.5/11 Mbps) and set **12 Mbps** (or **24 Mbps** in high-density) mandatory to shrink cell edges and cut beacon airtime.
- **Roaming & WPA3-Enterprise:** Enable **802.11k** (Neighbor Reports) and **802.11v** (BSS Transition Management) on all corporate WLANs; use **802.11r** (Adaptive 11r on mixed 5 GHz, mandatory FT-802.1X on 6 GHz) for < 50 ms roams, with **OKC** as fallback for non-11r Windows/Android clients. Mandate **WPA3-Enterprise** (PMF required, SHA-256) on 6 GHz; use **WPA3-Enterprise 192-bit** (GCMP-256, BIP-GMAC-256, ECDHE P-384 / RSA 3072+) only when every client, AP, RADIUS server, and CA supports CNSA Suite-B-192.

For full RF tables, Ekahau APoS/validation methodology, and roaming details, see [references/rf-design-and-roaming.md](references/rf-design-and-roaming.md).

### Controller & Cloud Platforms
- **Cisco Catalyst 9800 (IOS-XE):** Tag-based model separating **Policy Tag** (WLAN + Policy Profile), **Site Tag** (AP Join + Flex Profile), and **RF Tag** (2.4/5/6 GHz RF Profiles). Supports HA SSO and ISSU.
- **Cisco Meraki:** Cloud control plane with local-switched AP data plane, dashboard RF Profiles, Group Policies mapped via RADIUS `Filter-Id`, and CoA.
- **HPE Aruba (AOS 8 / AOS 10):** AOS 8 uses Mobility Conductor/Controllers with AP Groups and stateful User Roles; AOS 10 moves to Aruba Central cloud with Bridge/Tunnel/Mixed modes and ClearPass Downloadable User Roles (DUR).
- **Juniper Mist:** Cloud-native microservices with real-time **SLEs** (Time to Connect, Roaming, Coverage, Capacity), Mist RRM, WxLAN identity policies, and Mist Access Assurance.

For detailed architecture and CLI comparison across all four platforms, see [references/wireless-platforms-comparison.md](references/wireless-platforms-comparison.md).

### NAC, 802.1X, RADIUS/TACACS+, and MACsec
- **EAP-TLS vs. PEAP vs. MAB:** Standardize on **EAP-TLS** (mutual X.509 certificates; immune to credential theft and compatible with Windows Credential Guard). Migrate off PEAP-MSCHAPv2. Restrict **MAB** to headless IoT devices backed by endpoint profiling and least-privilege dACL/VLAN/SGT.
- **Policy Enforcement & CoA:** Cisco ISE and Aruba ClearPass separate **Authentication** (identity verification) from **Authorization** (dynamic VLAN via RFC 3580, dACL, SGT, or DUR). Use **RADIUS CoA (RFC 5176)** for dynamic re-auth, port bounce, and quarantine. Enforce `Message-Authenticator` (RFC 3579) or **RadSec (TCP 2083)** to mitigate Blast-RADIUS (CVE-2024-3596).
- **TACACS+ (TCP 49):** Use for network device administration (full-payload encryption + per-command authorization and accounting).
- **MACsec (802.1AE + MKA):** Encrypts Layer 2 frames hop-by-hop (GCM-AES-256). Use PSK/CAK key chains on switch-to-switch uplinks and dynamic EAP-TLS-derived MKA (`should-secure` -> `must-secure`) on host-facing access ports. Account for 32-byte SecTAG+ICV overhead.

For FreeRADIUS configs, ISE/ClearPass policy architecture, and IBNS 2.0 migration details, see [references/nac-8021x-and-policy.md](references/nac-8021x-and-policy.md).

## Workflows

### Workflow 1: Enterprise Wi-Fi 6/6E/7 RF Design & Validation
1. **Define LCMI & SLA:** Identify the Least Capable, Most Important client (e.g., VoIP handset, barcode scanner, corporate laptop), required RSSI/SNR, and peak concurrent devices per zone.
2. **Size Capacity & Link Budget:** Run `scripts/wifi_rf_planner.py` (`link-budget` and `capacity`) to validate AP count and cell-edge RSSI/SNR at 11–14 dBm Tx power.
3. **Plan 5/6 GHz Channels:** Run `scripts/channel_reuse_planner.py` for target region (FCC/ETSI), width (20/40 MHz on 5 GHz, 40/80 MHz PSC on 6 GHz), and DFS/TDWR/AFC constraints.
4. **Build Predictive Model (Ekahau):** Scale floor plans accurately, model walls and floor bleed, place APs at real ceiling heights, and verify primary/secondary coverage and CCI <= -85 dBm.
5. **Execute APoS (Complex RF):** Measure real attenuation on-site with target AP model for warehouses, hospitals, or masonry buildings; recalibrate predictive model.
6. **Post-Install Validation Survey:** Perform passive + active + spectrum walkthrough; verify RSSI, SNR, CCI, 802.11k/v/r IEs, roam latency (< 50 ms), and LCMI client throughput.

### Workflow 2: Phased Wired & Wireless NAC Rollout (802.1X / IBNS 2.0 / ISE or ClearPass)
1. **Pre-Checks:** Confirm NTP/PTP sync across switches, WLCs, AD, PKI, and NAC nodes; validate RADIUS `Message-Authenticator` / RadSec, UDP 1812/1813, and CoA UDP 3799/1700 reachability.
2. **Deploy Certificates & Supplicants:** Push trusted root/issuing CA and machine/user certificates via GPO/Intune/Jamf; configure EAP-TLS with explicit RADIUS server SAN validation.
3. **Stage 1 — Monitor Mode:** Apply `authentication open` + IBNS 2.0 `dot1x` + `mab` + RADIUS accounting. Audit ISE/ClearPass Live Logs for 2–4 weeks to classify all endpoints and fix broken supplicants.
4. **Stage 2 — Low-Impact Mode:** Attach a Pre-Auth ACL (permit DHCP, DNS, AD/PKI, ISE portals; deny lateral RFC 1918) while keeping `authentication open` to validate AuthZ rules without locking out users.
5. **Stage 3 — Closed Mode:** Remove `authentication open`, enable `critical-auth` (inaccessible AAA -> Critical VLAN + Voice VLAN), and enforce dynamic VLAN/dACL/SGT + CoA.

### Workflow 3: Enabling MACsec (802.1AE) Without Outages
1. **Verify Hardware & MTU:** Confirm MACsec license/ASIC support on both ends and ensure uplink MTU >= 1532–1600 (or 9216) to absorb 32-byte SecTAG/ICV overhead.
2. **Switch-to-Switch PSK:** Configure identical `key chain ... macsec` (CKN + 64-hex CAK) and `mka policy` (`gcm-aes-256`) on both switches during a maintenance window using `configure terminal revert timer` or `commit confirmed`.
3. **Host-to-Switch Dynamic MKA:** Start with `macsec access-control should-secure` so non-MACsec clients continue working while 802.1X EAP-TLS clients negotiate MKA; flip to `must-secure` only after 100% of port endpoints negotiate cleanly.

## Configuration Examples

All examples use RFC 5737 documentation addresses (`192.0.2.0/24` infrastructure, `198.51.100.0/24` AAA/NAC servers) and redacted credentials.

### 1. Cisco Catalyst 9800 (IOS-XE 17.9+) — WPA3-Enterprise, 802.11k/v/r, RF & Tags

```ios
aaa new-model
!
radius server ISE-01
 address ipv4 198.51.100.10 auth-port 1812 acct-port 1813
 automate-tester username dummy probe-on
 key <REDACTED_RADIUS_SECRET>
!
aaa group server radius ISE_RADIUS_GRP
 server name ISE-01
!
aaa authentication dot1x CORP_DOT1X group ISE_RADIUS_GRP
aaa authorization network CORP_AUTHZ group ISE_RADIUS_GRP
aaa accounting network CORP_ACCT start-stop group ISE_RADIUS_GRP
!
aaa server radius dynamic-author
 client 198.51.100.10 server-key <REDACTED_RADIUS_SECRET>
!
! --- WLAN Profile (WPA3-Enterprise + Adaptive 11r + 11k/v) ---
wlan CORP-WIFI 10 CORP-WIFI
 assisted-roaming neighbor-list
 bss-transition
 security wpa wpa3
 security wpa akm dot1x-sha256
 security pmf mandatory
 security ft
 security ft adaptive
 security dot1x authentication-list CORP_DOT1X
 no shutdown
!
! --- Policy Profile (Central Switching + AAA Override + CoA) ---
wireless profile policy CORP-POLICY
 aaa-override
 accounting-list CORP_ACCT
 nac
 session-timeout 28800
 vlan 110
 no shutdown
!
! --- 5 GHz & 6 GHz RF Profiles ---
ap dot11 5ghz rf-profile CORP-5G-RF
 channel chan-width 40
 rate RATE_6M unsupported
 rate RATE_9M unsupported
 rate RATE_12M mandatory
 rate RATE_18M supported
 rate RATE_24M supported
 tx-power-min 11
 tx-power-max 14
 no shutdown
!
ap dot11 6ghz rf-profile CORP-6G-RF
 channel chan-width 80
 tx-power-min 14
 tx-power-max 18
 no shutdown
!
! --- Policy, Site, and RF Tags ---
wireless tag policy BLDG1-POLICY-TAG
 wlan CORP-WIFI policy CORP-POLICY
!
wireless tag site BLDG1-SITE-TAG
 ap-profile default-ap-profile
 local-site
!
wireless tag rf BLDG1-RF-TAG
 5ghz-rf-profile CORP-5G-RF
 6ghz-rf-profile CORP-6G-RF
```

> **WPA3-Enterprise 192-bit Mode Note:** On Catalyst 9800 (IOS-XE 17.9+), replace the WLAN security lines with `security wpa akm dot1x-sha384`, `security wpa ciphers gcmp256`, `security pmf mandatory`, and ensure ISE/PKI uses Suite-B-192 (ECDHE P-384 or RSA 3072+). Verify client driver support before enabling on general corporate SSIDs.

### 2. Cisco Catalyst 9300 (IOS-XE 17.9+) — TACACS+, IBNS 2.0 (Closed Mode), & MACsec

```ios
aaa new-model
dot1x system-auth-control
!
! --- TACACS+ Device Administration with Local Fallback ---
tacacs server ISE-TACACS-01
 address ipv4 198.51.100.11
 key <REDACTED_TACACS_SECRET>
!
aaa group server tacacs+ TACACS_ADMIN
 server name ISE-TACACS-01
!
aaa authentication login default group TACACS_ADMIN local
aaa authorization exec default group TACACS_ADMIN local
aaa authorization commands 15 default group TACACS_ADMIN local
aaa accounting commands 15 default start-stop group TACACS_ADMIN
!
! --- RADIUS & CoA for IBNS 2.0 ---
radius server ISE-01
 address ipv4 198.51.100.10 auth-port 1812 acct-port 1813
 automate-tester username dummy probe-on
 key <REDACTED_RADIUS_SECRET>
!
aaa group server radius ISE_RADIUS_GRP
 server name ISE-01
!
aaa authentication dot1x default group ISE_RADIUS_GRP
aaa authorization network default group ISE_RADIUS_GRP
aaa accounting dot1x default start-stop group ISE_RADIUS_GRP
!
aaa server radius dynamic-author
 client 198.51.100.10 server-key <REDACTED_RADIUS_SECRET>
 auth-type any
!
! --- IBNS 2.0 Critical-Auth Service Template & Policy Map ---
service-template CRITICAL_DATA_ACCESS
 vlan 110
!
class-map type control subscriber match-all DOT1X_FAILED
 match method dot1x
 match result-type method dot1x authoritative
!
class-map type control subscriber match-all AAA_DOWN
 match result-type aaa-timeout
!
policy-map type control subscriber PMAP_IBNS2_CLOSED
 event session-started match-all
  10 class always do-until-failure
   10 authenticate using dot1x priority 10
 event authentication-failure match-first
  10 class AAA_DOWN do-until-failure
   10 activate service-template CRITICAL_DATA_ACCESS
   20 authorize
   30 pause reauthentication
  20 class DOT1X_FAILED do-until-failure
   10 authenticate using mab priority 20
 event agent-found match-all
  10 class always do-until-failure
   10 terminate mab
   20 authenticate using dot1x priority 10
 event aaa-available match-all
  10 class always do-until-failure
   10 resume reauthentication
!
! --- MACsec Switch-to-Switch (Uplink PSK) & Host-to-Switch ---
key chain KC_UPLINK macsec
 key 01
  cryptographic-algorithm aes-256-cmac
  key-string <REDACTED_64_HEX_CHAR_CAK>
!
mka policy MKA_GCM256
 macsec-cipher-suite gcm-aes-256
!
interface TwentyFiveGigE1/1/1
 description UPLINK-TO-DIST01-MACSEC
 switchport mode trunk
 macsec network-link
 mka policy MKA_GCM256
 mka pre-shared-key key-chain KC_UPLINK
!
interface GigabitEthernet1/0/10
 description ACCESS-USER-IBNS2-MACSEC
 switchport access vlan 110
 switchport mode access
 switchport voice vlan 120
 spanning-tree portfast
 access-session host-mode multi-domain
 access-session port-control auto
 dot1x pae authenticator
 mab
 macsec access-control should-secure
 mka policy MKA_GCM256
 service-policy type control subscriber PMAP_IBNS2_CLOSED
```

> **Phased Migration Note:** For **Stage 1 (Monitor Mode)**, add `access-session closed`? **No** — keep default open mode (omit `access-session closed`) so traffic passes while logging; add `access-session closed` on the interface only in **Stage 3 (Closed Mode)**.

### 3. Juniper Junos (EX4300/EX4400) — 802.1X + MAB and Uplink MACsec

```junos
set access radius-server 198.51.100.10 port 1812
set access radius-server 198.51.100.10 accounting-port 1813
set access radius-server 198.51.100.10 secret "<REDACTED_RADIUS_SECRET>"
set access radius-server 198.51.100.10 dynamic-request-port 3799
set access profile DOT1X_PROF authentication-order radius
set access profile DOT1X_PROF radius authentication-server 198.51.100.10
set access profile DOT1X_PROF radius accounting-server 198.51.100.10
!
set protocols dot1x authenticator authentication-profile-name DOT1X_PROF
set protocols dot1x authenticator interface ge-0/0/10.0 supplicant multiple
set protocols dot1x authenticator interface ge-0/0/10.0 mac-radius
set protocols dot1x authenticator interface ge-0/0/10.0 reauthentication 28800
set protocols dot1x authenticator interface ge-0/0/10.0 server-fail use-cache
!
set security macsec connectivity-association CA_UPLINK cipher-suite gcm-aes-256
set security macsec connectivity-association CA_UPLINK security-mode static-cak
set security macsec connectivity-association CA_UPLINK pre-shared-key ckn 0123456789abcdef0123456789abcdef
set security macsec connectivity-association CA_UPLINK pre-shared-key cak "<REDACTED_64_HEX_CHAR_CAK>"
set security macsec interfaces xe-0/1/0 connectivity-association CA_UPLINK
```

### 4. Arista EOS (4.28+) — TACACS+ Admin & Switchport 802.1X/MAB

```eos
tacacs-server host 198.51.100.11 key <REDACTED_TACACS_SECRET>
aaa group server tacacs+ TACACS_ADMIN
   server 198.51.100.11
aaa authentication login default group TACACS_ADMIN local
aaa authorization exec default group TACACS_ADMIN local
aaa authorization commands all default group TACACS_ADMIN local
aaa accounting commands all default start-stop group TACACS_ADMIN
!
radius-server host 198.51.100.10 key <REDACTED_RADIUS_SECRET>
aaa group server radius ISE_RADIUS_GRP
   server 198.51.100.10
aaa authentication dot1x default group ISE_RADIUS_GRP
!
dot1x system-auth-control
!
interface Ethernet1
   switchport access vlan 110
   dot1x pae authenticator
   dot1x port-control auto
   dot1x mac based authentication
   dot1x host-mode multi-host
```

## Verification & Troubleshooting

### Vendor Verification Commands & Healthy Indicators

| Platform | Verification Command | Healthy Output Indicator |
| :--- | :--- | :--- |
| **Cisco 9800 WLC** | `show ap summary` | All APs `Registered`, expected Policy/Site/RF tags bound. |
| **Cisco 9800 WLC** | `show ap dot11 5ghz summary` / `6ghz summary` | Non-overlapping channels, Tx power 11–14 dBm (5 GHz), no stuck DFS channels. |
| **Cisco 9800 WLC** | `show wireless client mac-address <mac> detail` | State `Run`, expected WPA3/FT AKM, VLAN, dACL/SGT, RSSI >= -67 dBm, SNR >= 20 dB. |
| **Cisco 9800 WLC** | `show logging profile wireless filter mac <mac> to-file ...` | Radioactive Trace shows clean EAP-Success + 4-way handshake / FT roam < 50 ms. |
| **Cisco Catalyst 9300** | `show access-session interface Gi1/0/10 details` | `Status: Authorized`, `Method: dot1x` (or `mab`), expected VLAN/dACL/SGT. |
| **Cisco Catalyst 9300** | `show mka sessions` & `show macsec interface Tw1/1/1` | MKA status `Secured`, `Key Server` elected, `GCM-AES-256`, 0 ICV/replay errors. |
| **Cisco IOS-XE AAA** | `show aaa servers` | `State: UP`, `Quarantined: No`, 0 dead/timeout spikes. |
| **Juniper Junos** | `show dot1x interface ge-0/0/10 detail` | `Supplicant: Authenticated`, expected RADIUS dynamic VLAN. |
| **Juniper Junos** | `show security macsec connections` | `Cipher suite: GCM-AES-256`, `Inbound/Outbound SA: Active`. |
| **Arista EOS** | `show dot1x hosts` & `show aaa counters` | `State: SUCCESS`, 0 RADIUS/TACACS timeouts. |
| **Aruba AOS / Mist** | `show user-table mac <mac>` / Mist `Client Events` | Expected User Role / WxLAN label, green Time-to-Connect & Roaming SLEs. |

### Symptom -> Cause -> Check -> Fix Matrix

| Symptom | Likely Cause | Check | Fix |
| :--- | :--- | :--- | :--- |
| **Clients stick to distant AP (-78 dBm) and drop VoIP calls** | AP Tx power too high (asymmetric link), low mandatory rate (1–6 Mbps), or 802.11k/v disabled. | Inspect `show ap dot11 5ghz summary` Tx power and client RSSI/roam logs. | Lower 5 GHz Tx to 11–14 dBm, set 12/24 Mbps mandatory, enable 802.11k + 802.11v BTM. |
| **6 GHz clients cannot see or join corporate SSID** | WPA2/WPA3 transition mode configured, PMF not mandatory, or non-PSC 40 MHz without RNR/FILS. | Check WLAN security settings and beacon RNR IEs in packet capture / survey. | Configure WPA3-only + PMF mandatory on 6 GHz; use 80 MHz PSC primary channels and verify RNR. |
| **802.1X EAP-TLS fails with TLS handshake error** | Expired/untrusted client or RADIUS cert, clock skew, or broken CRL/OCSP reachability. | Check ISE/ClearPass/FreeRADIUS live logs (`radiusd -X`) and `show clock` on NAS/AAA. | Sync NTP, distribute issuing CA chain, verify RADIUS cert SAN matches client policy, fix OCSP/CRL access. |
| **CoA VLAN change / quarantine does not take effect** | CoA port mismatch (UDP 1700 vs 3799), missing `dynamic-author` client, or firewall blocking CoA. | Run `show aaa servers` / ISE CoA logs; check firewall for UDP 3799/1700 from PSN to NAS. | Match `dynamic-author` IP + secret + port on NAS and NAC; allow CoA in ACL/firewall. |
| **MACsec uplink stays `Pending` or drops large packets** | CAK/CKN mismatch, cipher suite mismatch, or intermediate L2 transport lacks >= 1532-byte MTU. | Run `show mka sessions detail` and `show macsec interface <intf>` (check ICV/MTU drops). | Verify identical CKN/CAK hex and `gcm-aes-256`; raise trunk/transport MTU to >= 1600 or 9216. |

## Common Pitfalls

- **Designing 5 GHz with 80 MHz channels indoors:** Leaves only 5–6 non-overlapping channels (only 2 without DFS), causing severe CCI across multi-floor offices.
- **Enabling 802.11r (mandatory) on mixed-fleet 5 GHz SSIDs:** Legacy IoT/medical/scanner clients that do not parse Mobility Domain IEs fail to associate; use **Adaptive 11r** on 5 GHz and mandatory FT on 6 GHz.
- **Deploying PEAP-MSCHAPv2 without server cert validation or on Windows Credential Guard hosts:** Exposes NTLMv2 hashes to evil-twin APs and breaks SSO; migrate to EAP-TLS or EAP-TEAP.
- **Skipping Monitor Mode on wired IBNS 2.0:** Breaks printers, badge readers, and IP phones immediately; always profile in Monitor Mode first.
- **Forgetting `Message-Authenticator` on RADIUS:** Leaves RADIUS vulnerable to Blast-RADIUS (CVE-2024-3596) response forgery; enforce RFC 3579 or RadSec.

## Output Format

When responding to a user request with this skill, deliver:
1. **Design / Assessment Summary:** RF targets, band/width choices, NAC enforcement model, and platform/version assumptions.
2. **Per-Device Configuration Blocks:** Clean, syntactically valid configs with RFC 5737 IPs and `<REDACTED>` secrets.
3. **Pre-Check List:** Read-only discovery commands and baseline metrics to record before changes.
4. **Verification Checklist:** Exact `show`/dashboard checks and expected healthy output.
5. **Rollback Plan:** Exact `configure terminal revert timer` / `commit confirmed` / `configure replace` rollback steps.

## Helper Scripts

Both scripts use Python 3.9+ standard library only and support `--help`, `--demo`, and `--json`.

1. **Wi-Fi Link Budget & Capacity Estimator** — [scripts/wifi_rf_planner.py](scripts/wifi_rf_planner.py):
   ```powershell
   python scripts/wifi_rf_planner.py --demo
   python scripts/wifi_rf_planner.py link-budget --freq-ghz 6.175 --distance-m 18 --tx-power 14 --obstacles drywall:2,glass:1 --width 80 --wifi7
   python scripts/wifi_rf_planner.py capacity --devices 300 --concurrency 0.75 --mbps-per-device 4.0 --band 5ghz --width 20 --standard wifi6
   ```
2. **5 GHz & 6 GHz Channel Reuse Planner** — [scripts/channel_reuse_planner.py](scripts/channel_reuse_planner.py):
   ```powershell
   python scripts/channel_reuse_planner.py --demo
   python scripts/channel_reuse_planner.py --band 5ghz --width 40 --rows 4 --cols 5
   python scripts/channel_reuse_planner.py --band 6ghz --width 80 --region fcc --afc-sp --rows 3 --cols 4
   ```

## References

- **Local Deep-Dive References:**
  - [RF Design, Surveys & Roaming Reference](references/rf-design-and-roaming.md)
  - [NAC, 802.1X, WPA3-Enterprise, RADIUS/TACACS+ & MACsec Reference](references/nac-8021x-and-policy.md)
  - [Wireless Platforms Comparison (Catalyst 9800, Meraki, Aruba, Mist)](references/wireless-platforms-comparison.md)
- **Standards & RFCs:**
  - IEEE 802.11ax-2021 (Wi-Fi 6/6E), IEEE 802.11be (Wi-Fi 7), IEEE 802.11k / 802.11v / 802.11r / 802.11w
  - IEEE 802.1X-2020 (Port-Based Network Access Control & MKA), IEEE 802.1AE (MACsec)
  - RFC 2865 / 2866 (RADIUS), RFC 3579 (RADIUS EAP & Message-Authenticator), RFC 3580 (802.1X RADIUS Guidelines), RFC 5176 (RADIUS CoA), RFC 6614 (RadSec), RFC 7170 (TEAP), RFC 8907 (TACACS+)
- **Vendor Documentation:**
  - *Cisco Catalyst 9800 Series Configuration Best Practices* & *Cisco Identity-Based Networking Services (IBNS) 2.0 Deployment Guide*
  - *Wi-Fi Alliance WPA3 Specification (incl. WPA3-Enterprise 192-bit Mode)*
  - *HPE Aruba Validated Solution Guide: Campus Wireless & ClearPass Policy Manager*
  - *Juniper Mist Wireless Architecture & SLE Operations Guide*
