# Enterprise Wireless Controller & Cloud Platforms Architecture Reference

## 1. Cisco Catalyst 9800 (IOS-XE Tag-Based Architecture)

Unlike legacy AireOS (AP Groups + FlexConnect Groups), Catalyst 9800 decouples wireless configuration into **three independent tags** assigned to each AP (statically, via AP filter/regex, or via DNA Center / Catalyst Center):

| Tag | Contains | Purpose |
| :--- | :--- | :--- |
| **Policy Tag** | Maps **WLAN Profile(s)** (L2 SSID, WPA3, 802.11r/k/v) -> **Policy Profile(s)** (L3 VLAN, central/local switching, AAA override, QoS, session timeout) | Defines *what SSIDs* an AP broadcasts and *how client traffic is switched and secured*. |
| **Site Tag** | **AP Join Profile** (CAPWAP timers, SSH/mgmt, PoE, LED, syslog) + optional **Flex Profile** (local VLANs, local auth, native VLAN) | Defines *where the AP lives* (Central Switching when `local-site` is enabled; FlexConnect remote branch when `no local-site`). |
| **RF Tag** | **5 GHz RF Profile** + **2.4 GHz RF Profile** + **6 GHz RF Profile** | Defines *RF behavior* (DCA channel widths, min/max Tx power, mandatory data rates, RxSOP, 6 GHz PSC/RNR). |

- **High Availability:** Stateful Switchover (**HA SSO**) with sub-second failover over an RP link + Redundancy Management Interface (RMI); **N+1** for geographic redundancy.
- **Zero-Downtime Upgrades:** Supports **ISSU** (In-Service Software Upgrade) on HA SSO pairs and **Rolling AP Upgrade** (staggered 5%/15%/25% AP waves using RRM neighbor awareness).

## 2. Cisco Meraki (Cloud-Managed)

- **Control Plane:** Out-of-band cloud management (HTTPS/UDP tunnel to Meraki dashboard); **data plane is always local-switched** (Bridge mode) or NAT/Teleworker VPN at the AP — no centralized WLC bottleneck.
- **RF Profiles:** Configured per network/floor (`Wireless > Configure > RF profiles`). Set band steering/dual-band operation, 5 GHz channel width (20/40 MHz), 6 GHz width (80 MHz, PSC), min bitrate (12/24 Mbps), and min/max Tx power (AutoRF).
- **NAC & Policy:**
  - `Access control`: WPA3-Enterprise (or 192-bit on supported Wi-Fi 6E/7 MR/CW models), 802.11r/k/v, RADIUS servers + CoA enabled.
  - **Dynamic Policy:** RADIUS `Filter-Id` maps directly to Meraki **Group Policies** (L3/L7 firewall rules, bandwidth limits, VLAN tagging), or use RFC 3580 dynamic VLAN assignment.
  - **Adaptive Policy (SGT):** Supported on MS390 / Catalyst-in-Meraki-mode switches and Wi-Fi 6/6E/7 APs with ISE.

## 3. HPE Aruba (AOS 8 vs AOS 10)

| Aspect | ArubaOS 8 (On-Premises) | ArubaOS 10 (Aruba Central Cloud) |
| :--- | :--- | :--- |
| **Management** | Mobility Conductor (MCR) -> Mobility Controllers (MC) | Aruba Central (cloud-native) |
| **Data Plane** | Tunneled (GRE to MC), Bridge, or Split-Tunnel | **Bridge** (local), **Tunnel** (to SD-Branch/VPNC Gateways), or **Mixed** per SSID |
| **RF Management** | **ARM** (Adaptive Radio Management) + **AirMatch** (24-hour RF optimization) | **AirMatch** + **ClientMatch** (cloud-coordinated 802.11v steering) |
| **Policy & NAC** | **AP Groups** -> Virtual AP -> AAA Profile -> **User Roles** (stateful firewall per role) | Central Groups + **Role-Based Access Control** + **ClearPass Downloadable User Roles (DUR)** |

- **Key Strength:** Aruba APs/Gateways enforce stateful L4–L7 **User Roles** right at the AP or Gateway, tightly integrated with **Aruba ClearPass Policy Manager** (CPPM) via RADIUS CoA and DUR.

## 4. Juniper Mist (Cloud-Native AI-Driven)

- **Architecture:** Microservices cloud control plane (no on-prem WLC); APs switch client traffic locally (or tunnel to Mist Edge for campus-wide L2 mobility/guest anchor).
- **SLEs (Service Level Expectations):** Continuous per-client telemetry tracking 7 core wireless metrics:
  1. Time to Connect (Association, Auth, DHCP, ARP/DNS breakdown)
  2. Successful Connects
  3. Coverage (RSSI/asymmetry)
  4. Capacity (utilization, interference, client load)
  5. Roaming (latency, sticky clients)
  6. Throughput
  7. AP Health
- **RF & NAC:**
  - **Mist RRM:** Event-driven + scheduled channel/power optimization using AP-to-AP telemetry and BLE/vBLE location arrays.
  - **WxLAN Policies:** Identity-aware micro-segmentation at the AP using RADIUS `Filter-Id` / Mist Labels.
  - **Mist Access Assurance:** Cloud-native RADIUS/NAC service (EAP-TLS, RadSec, dynamic VLAN/role assignment) replacing or complementing ISE/ClearPass.

## 5. Cross-Vendor Operational & Verification Mapping

| Task | Cisco Catalyst 9800 (IOS-XE) | HPE Aruba (AOS 8 / CLI) | Juniper Mist (Dashboard / API) | Cisco Meraki (Dashboard) |
| :--- | :--- | :--- | :--- | :--- |
| **AP Status / Summary** | `show ap summary` | `show ap database` | `Access Points > Status` | `Wireless > Access points` |
| **Radio Channel / Tx Power** | `show ap dot11 5ghz summary` / `6ghz summary` | `show ap active` / `show ap arm state` | `AP Insights > Radio` / `Site > RRM` | `Wireless > Radio settings` |
| **Client Session & Auth State** | `show wireless client mac-address <mac> detail` | `show user-table mac <mac>` | `Clients > WiFi Clients > Insights` | `Network-wide > Clients` |
| **Roaming / Disconnect Events** | `show wireless stats client delete reasons` | `show ap debug client-table` / `show log security` | `Client Events` (roam/auth/DHCP timeline) | `Network-wide > Event log` |
| **RADIUS / AAA Health** | `show aaa servers` / `test aaa group radius ...` | `show aaa authentication-server radius statistics` | `Access Assurance > Auth Events` | `Wireless > Access control > Test RADIUS` |
| **Live Client Debug / Trace** | `show logging profile wireless filter mac <mac> to-file ...` (Radioactive Trace) | `show auth-tracebuf mac <mac>` | `Dynamic Packet Capture` (auto-triggered on failures) | `Network-wide > Packet capture` |
