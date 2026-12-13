# Enterprise Wi-Fi 6/6E/7 RF Design, Surveys, and Roaming Reference

## 1. Wi-Fi 6 / 6E / 7 Capabilities That Impact Enterprise Design

| Feature | 802.11ax (Wi-Fi 6 / 6E) | 802.11be (Wi-Fi 7) | Enterprise Design Impact |
| :--- | :--- | :--- | :--- |
| **Bands** | 2.4 / 5 GHz (Wi-Fi 6); + 6 GHz (Wi-Fi 6E) | 2.4 / 5 / 6 GHz | 6 GHz eliminates legacy 802.11a/b/g/n/ac overhead and mandates WPA3 + PMF. |
| **Max Channel Width** | 160 MHz | 320 MHz (6 GHz only) | Enterprise indoor still uses **20/40 MHz on 5 GHz** and **40/80 MHz on 6 GHz** to preserve reuse. |
| **Max Modulation** | 1024-QAM (MCS 10–11) | 4096-QAM (MCS 12–13) | 4096-QAM requires ~38–41 dB SNR; only realistic within a few meters of the AP. |
| **OFDMA / Multi-RU** | Single RU per STA | Multi-RU (MRU) + Preamble Puncturing | Preamble puncturing lets 80/160/320 MHz channels notch out narrowband interference. |
| **MLO (Multi-Link Operation)** | No | Yes (STR / NSTR / eMLSR) | Allows simultaneous 5 + 6 GHz links for lower latency and faster band failover; requires WPA3. |
| **BSS Coloring** | Yes (SR / OBSS-PD) | Yes (enhanced) | Improves spatial reuse in high-density deployments when client support is uniform. |

## 2. 5 GHz and 6 GHz Channel Plans

### 5 GHz Band (FCC/US Reference)
- **UNII-1 (ch 36–48):** 4 x 20 MHz non-DFS channels. Universally supported.
- **UNII-2A (ch 52–64):** 4 x 20 MHz DFS channels. Requires 60-second Channel Availability Check (CAC) before transmit; 30-minute Non-Occupancy Period (NOL) on radar detection.
- **UNII-2C (ch 100–144):** 12 x 20 MHz DFS channels.
  - **TDWR weather radar (ch 120, 124, 128):** Exclude in enterprise designs near airports/weather stations (ETSI requires 10-minute CAC; FCC restricts near TDWR installations).
  - **Channel 144:** Supported by modern clients; verify legacy barcode scanners/VoIP handsets before enabling.
- **UNII-3 (ch 149–165):** 5 x 20 MHz non-DFS channels (ch 165 is 20 MHz only).
- **Enterprise width rule:**
  - **20 MHz** in high-density (auditoriums, classrooms, dense offices): up to 22 usable non-TDWR channels (9 if DFS disabled).
  - **40 MHz** in standard offices with DFS enabled (up to 10 non-TDWR channels; only 4 if DFS disabled — too few for multi-floor reuse).
  - **Avoid 80/160 MHz on 5 GHz** in multi-AP enterprise spaces; CCI destroys any PHY-rate gain.

### 6 GHz Band (5925–7125 MHz)
- **FCC/US:** 1,200 MHz total across UNII-5 (ch 1–93), UNII-6 (ch 97–113), UNII-7 (ch 117–185), UNII-8 (ch 189–233) = **59 x 20 MHz**, **29 x 40 MHz**, **14 x 80 MHz**, **7 x 160 MHz**, or **3 x 320 MHz** channels.
- **ETSI/Europe:** Currently 480 MHz in UNII-5 only (ch 1–93) = 24 x 20 MHz, 12 x 40 MHz, 6 x 80 MHz, 3 x 160 MHz.
- **Preferred Scanning Channels (PSC):** Every fourth 20 MHz channel starting at ch 5 (`16n + 5`: 5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229). Clients scanning 6 GHz prioritize PSCs to avoid scanning all 59 channels.
  - At **80 MHz**, every non-overlapping block naturally contains one PSC (use that PSC as the primary 20 MHz channel).
  - At **40 MHz**, only half the blocks contain a PSC; use Out-of-Band discovery (**Reduced Neighbor Report — RNR** advertised in 2.4/5 GHz beacons) + **FILS** (Fast Initial Link Setup, 20 ms discovery frames) or unsolicited probe responses so clients find non-PSC channels rapidly.
- **Power Classes & AFC:**
  - **LPI (Low Power Indoor):** Indoor-only, integrated antennas, no battery power. AP max PSD 5 dBm/MHz (20 MHz = 18 dBm EIRP, 40 MHz = 21 dBm, 80 MHz = 24 dBm, 160 MHz = 27 dBm, 320 MHz = 30 dBm). Client max -1 dBm/MHz (6 dB below AP). **Important:** Because LPI is PSD-limited, doubling channel width increases total EIRP by +3 dB while also increasing noise floor by +3 dB, keeping SNR roughly flat! This makes **80 MHz on 6 GHz** viable in FCC enterprise offices (14 non-overlapping channels).
  - **SP (Standard Power) + AFC (Automated Frequency Coordination):** Required for outdoor APs, external antennas, or high-power indoor (up to 36 dBm EIRP / 23 dBm/MHz). Operates only in **UNII-5 and UNII-7**. APs must report GPS/geolocation + height uncertainty to an FCC-approved AFC database every 24 hours to protect incumbent 6 GHz fixed microwave links.
  - **VLP (Very Low Power):** Max 14 dBm EIRP, portable/client-to-client use; not used for enterprise ceiling APs.

## 3. Enterprise RF Design Targets

| Metric | Voice / Real-Time Video | General Enterprise Data | High-Density (Auditorium) | Location / RTLS |
| :--- | :--- | :--- | :--- | :--- |
| **Primary RSSI** | >= -65 dBm | >= -67 dBm | >= -65 dBm | >= -67 dBm |
| **Secondary RSSI (Overlap)** | >= -67 to -70 dBm (15–20% cell overlap) | >= -70 to -72 dBm | >= -67 dBm | >= -75 dBm from 3+ APs |
| **Minimum SNR** | >= 25 dB | >= 20 dB | >= 25 dB | >= 20 dB |
| **Co-Channel Interference (CCI)** | <= 1 neighbor above -85 dBm | <= 2 neighbors above -85 dBm | <= 1 neighbor above -85 dBm | <= 2 neighbors above -85 dBm |
| **Channel Utilization** | <= 40–50% | <= 60–65% | <= 50% | <= 60% |
| **Packet Loss / Jitter** | < 1% loss, < 30 ms jitter | < 2% loss | < 1% loss | N/A |

### Transmit Power & Minimum Data Rates
- **Match client transmit power:** Enterprise smartphones/laptops typically transmit at **11–15 dBm** EIRP. Running APs at 20–23 dBm creates asymmetric links (client hears AP, AP cannot hear client ACKs) and sticky clients.
  - Typical **5 GHz** AP Tx power range: **11–14 dBm** (conducted, with ~4 dBi internal antenna = 15–18 dBm EIRP).
  - Typical **2.4 GHz** AP Tx power range: **6–9 dBm** (keep 2.4 GHz 6–9 dB lower than 5 GHz to compensate for lower 2.4 GHz FSPL and encourage dual-band clients onto 5/6 GHz). Disable redundant 2.4 GHz radios in dense deployments (e.g., via DCA/FRA).
  - Typical **6 GHz** LPI AP Tx power: **14–18 dBm** (2–3 dB higher than 5 GHz to match 5 GHz cell edge due to ~1.5–2 dB higher FSPL at 6 GHz).
- **Minimum Basic (Mandatory) Data Rates:**
  - **2.4 GHz:** Disable 1, 2, 5.5, 11 Mbps (802.11b). Set **12 Mbps** mandatory (6, 9 disabled; 18–54 supported). Cuts beacon/management airtime overhead dramatically.
  - **5 GHz:** Set **12 Mbps** (standard) or **24 Mbps** (high-density) mandatory; disable lower rates.
  - **SSID Limit:** Keep to **<= 3–4 SSIDs per radio**. Each SSID sends beacons every 102.4 ms; at 1 Mbps, 8 SSIDs consume >25% of airtime on beacons alone.

## 4. Predictive and Validation Surveys (Ekahau Workflow)

1. **Requirements Gathering:** Define Least Capable, Most Important (LCMI) client device (e.g., Zebra scanner, iPhone, corporate laptop), application SLA, and concurrency.
2. **Predictive Modeling:**
   - Import CAD/PDF floor plans, set exact scale using a measured architectural dimension (not a doorway estimate).
   - Trace walls with measured attenuation values (typical 5 GHz: drywall 3 dB, hollow wood door 3–4 dB, glass 2–3 dB, coated/low-E glass 6–10 dB, cinderblock/concrete 10–15 dB, elevator core/metal 25–30 dB).
   - Define attenuation areas (cubicles, warehouse racking stocked vs empty) and floor-to-floor bleed (typically 15–20 dB for concrete slab, less for wood/open atriums).
   - Place APs with correct mounting height, orientation (ceiling horizontal vs wall directional), and realistic Tx power (11–14 dBm on 5 GHz).
3. **Pre-Deployment AP-on-a-Stick (APoS):**
   - Mandatory for warehouses, hospitals, stadiums, historic masonry, or outdoor areas where wall attenuation is uncertain.
   - Mount the exact target AP model on a tripod/mast at intended ceiling height, transmit on a clean test SSID at planned Tx power, walk the cell boundary with a calibrated spectrum/survey tool (e.g., Ekahau Sidekick 2), and measure real attenuation to calibrate the predictive model.
4. **Post-Installation Validation Survey:**
   - Run **passive survey** (all channels, recording RSSI, SNR, CCI, beacon rates, 802.11k/v/r IEs) + **active survey** (associated to production SSID, measuring roam times, packet loss, DHCP/RADIUS join, iPerf throughput) + **spectrum analysis** (identifying non-Wi-Fi interferers: Bluetooth, microwave ovens, wireless cameras, motion sensors).
   - Always verify with the actual LCMI client, accounting for antenna offset between the survey adapter and the client device.

## 5. Roaming Optimization & Sticky Client Mitigation

| Mechanism | Standard | Function | Production Recommendation |
| :--- | :--- | :--- | :--- |
| **Neighbor Reports** | 802.11k | AP sends client a ranked list of nearby AP channels so client skips full-band scanning. | **Enable on all enterprise WLANs.** |
| **BSS Transition Mgmt (BTM)** | 802.11v | AP suggests a better target AP (and optionally sets Disassociation Imminent) to nudge sticky clients. | **Enable** (with conservative RSSI/load thresholds). |
| **Fast BSS Transition (FT)** | 802.11r | Caches PMK-R0/R1 keys across APs, cutting 802.1X roam from ~150–400 ms to **< 50 ms** (4-way handshake folded into Reassoc). | Use **Adaptive 11r** (Cisco/Aruba) on mixed 5 GHz SSIDs so legacy non-11r clients still associate; **FT-802.1X Over-the-Air** is mandatory on 6 GHz / modern fleets. |
| **OKC** | Proprietary (Cisco/MS) | Opportunistic Key Caching: client derives new PMKID from cached PMK without full EAP exchange. | Enable as fallback for Windows/Android clients when 802.11r is off. (Apple iOS/macOS does not support OKC; it uses 802.11r or sticky PMK caching.) |

### Fixing Sticky Clients
1. **Never rely on RxSOP as a first resort:** Aggressive RxSOP (Receive Start of Packet) causes APs to ignore distant clients, leading to retransmissions before the client decides to roam.
2. **Fix root RF causes first:** Lower AP Tx power to 11–14 dBm, raise minimum basic rate to 12/24 Mbps, verify 15–20% cell overlap at -67 dBm, and enable 802.11k + 802.11v BTM.
3. **Check client roaming aggressiveness:** Windows Intel Wi-Fi drivers default to medium aggressiveness; tune only after RF is verified.
