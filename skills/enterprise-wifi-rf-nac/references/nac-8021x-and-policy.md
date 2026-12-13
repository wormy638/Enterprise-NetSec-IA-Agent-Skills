# Enterprise NAC, 802.1X, WPA3-Enterprise, RADIUS/TACACS+, and MACsec Reference

## 1. WPA3-Enterprise and 192-Bit Mode (CNSA Suite)

| Mode | AKM Suite | Pairwise Cipher | Group Mgmt Cipher (PMF) | Certificate / Key Requirements |
| :--- | :--- | :--- | :--- | :--- |
| **WPA2-Enterprise** | 00-0F-AC:1 (802.1X) / :3 (FT-802.1X) | CCMP-128 (AES) | Optional (BIP-CMAC-128) | RSA 2048+ or ECDSA P-256 |
| **WPA3-Enterprise** | 00-0F-AC:5 (SHA-256) / :9 (FT-SHA-256) | CCMP-128 or GCMP-128 | **Mandatory** (802.11w) | RSA 2048+ or ECDSA P-256; mandatory server cert validation |
| **WPA3-Enterprise 192-bit** | 00-0F-AC:12 (Suite-B-192) | **GCMP-256** | **BIP-GMAC-256** | TLS 1.2/1.3 with **ECDHE P-384** (ECDSA) or **RSA >= 3072-bit**; SHA-384; EAP-TLS only |

- **6 GHz Requirement:** WPA3 (or OWE for open/guest) with PMF **Required** is mandatory by Wi-Fi Alliance and 802.11ax/be spec. WPA2/WPA3 transition mode is **not allowed** on 6 GHz; deploy a dedicated WPA3-only SSID or separate 6 GHz-capable corporate SSID.
- **192-bit Mode Caveat:** All components in the chain — client supplicant, AP/WLC, RADIUS server (ISE/ClearPass/FreeRADIUS), and PKI CA — must support Suite-B-192 ciphers (`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` or `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`) and 384-bit ECDSA / 3072-bit RSA keys.

## 2. EAP Methods and MAB

- **EAP-TLS (Recommended Gold Standard):** Mutual X.509 certificate authentication (machine cert + optional user cert). Immune to credential phishing and MSCHAPv2 offline cracking. Works seamlessly with Windows Credential Guard and WPA3-Enterprise 192-bit.
- **EAP-TEAP (RFC 7170):** Modern tunneled EAP successor to EAP-FAST/PEAP; supports **EAP Chaining** (authenticating both machine certificate and user credential/cert in one tunnel). Supported natively in Windows 10/11, Cisco ISE, and Aruba ClearPass.
- **PEAP-MSCHAPv2 (Legacy — Migrate Away):** Server cert protects outer TLS tunnel, inner MSCHAPv2 authenticates user password against AD. **Critical pitfalls:**
  1. If clients do not validate the RADIUS server certificate + SAN/CN, attackers can run evil-twin APs to harvest NTLMv2/MSCHAPv2 hashes.
  2. Windows **Credential Guard** blocks NTLMv1/MSCHAPv2 SSO, breaking seamless PEAP-MSCHAPv2 domain logins.
- **MAB (MAC Authentication Bypass):** Switch/WLC sends the endpoint MAC address as both RADIUS `User-Name` and `User-Password` (PAP/CHAP) after 802.1X times out or immediately on IoT ports. Easily spoofed — **always** pair MAB with endpoint profiling (DHCP fingerprint, LLDP/CDP, HTTP User-Agent, RADIUS Accounting, NMAP/SNMP probes) and restrict to least-privilege VLAN + downloadable ACL (dACL) or SGT.

## 3. RADIUS (RFC 2865/2866/5176) & FreeRADIUS Production Patterns

- **Ports:** UDP 1812 (Authentication/Authorization), UDP 1813 (Accounting), UDP 3799 (CoA/Disconnect per RFC 5176; Cisco IOS-XE defaults to UDP 1700 unless configured for 3799).
- **Critical RADIUS Security:** Always enforce `Message-Authenticator` (RFC 3579) on all Access-Request/Response packets to mitigate **Blast-RADIUS (CVE-2024-3596)**, or wrap RADIUS in **RadSec (RADIUS over TLS, TCP 2083, RFC 6614)**.

### FreeRADIUS 3.x Production Snippets (RFC 5737 Documentation IPs)

`/etc/freeradius/3.0/clients.conf`:
```text
client cat9300-access-01 {
    ipaddr = 192.0.2.20
    secret = "<REDACTED_STRONG_32CHAR_SECRET>"
    nas_type = cisco
    require_message_authenticator = yes
}

client wlc9800-01 {
    ipaddr = 192.0.2.10
    secret = "<REDACTED_STRONG_32CHAR_SECRET>"
    nas_type = cisco
    require_message_authenticator = yes
}
```

`/etc/freeradius/3.0/mods-available/eap` (EAP-TLS excerpt):
```text
eap {
    default_eap_type = tls
    timer_expire = 60
    ignore_unknown_eap_types = no
    max_sessions = ${max_requests}

    tls-config tls-common {
        private_key_file = /etc/freeradius/3.0/certs/radius-server.key
        certificate_file = /etc/freeradius/3.0/certs/radius-server.pem
        ca_file = /etc/freeradius/3.0/certs/corp-root-chain.pem
        ca_path = /etc/freeradius/3.0/certs
        tls_min_version = "1.2"
        tls_max_version = "1.3"
        cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256"
        check_crl = yes
        ocsp {
            enable = yes
            override_cert_url = no
        }
    }

    tls {
        tls = tls-common
    }
}
```

Dynamic VLAN / Filter-Id return in `post-auth` (`sites-available/default`):
```text
post-auth {
    if (&TLS-Client-Cert-Common-Name =~ /\.corp\.example$/) {
        update reply {
            &Tunnel-Type := VLAN
            &Tunnel-Medium-Type := IEEE-802
            &Tunnel-Private-Group-Id := "110"
            &Session-Timeout := 28800
            &Termination-Action := RADIUS-Request
        }
    }
    else {
        update reply {
            &Tunnel-Type := VLAN
            &Tunnel-Medium-Type := IEEE-802
            &Tunnel-Private-Group-Id := "199"
        }
    }
}
```

## 4. TACACS+ (RFC 8907) for Device Administration

- **Why TACACS+ instead of RADIUS for CLI/GUI Admin:**
  - Encrypts the **entire packet body** (not just the password attribute) over TCP port 49.
  - Separates **Authentication**, **Authorization** (per-command granularity: e.g., allow `show *` and `clear access-session`, deny `configure terminal`), and **Accounting** (full command audit log).
- **Safety Rule:** Always retain a local `fallback` emergency account (`aaa authentication login default group TACACS_SERVERS local`) and console fallback so a TACACS+ outage never locks engineers out of switches/WLCs.

## 5. Cisco ISE and Aruba ClearPass Policy Set Design

Both Cisco ISE and Aruba ClearPass evaluate NAC requests in a structured pipeline:

1. **Policy Set / Service Selection:** Match NAS type or access method (e.g., `Wired_802.1X`, `Wired_MAB`, `Wireless_802.1X`, `Device_Admin_TACACS`).
2. **Authentication Policy (AuthC):** Verify identity against PKI/AD/LDAP/Internal Endpoints. Configure `If User Not Found -> Continue` for MAB so unknown devices can still hit a restricted/quarantine Authorization rule rather than dropping silently.
3. **Authorization Policy (AuthZ):** Match identity group + AD group + endpoint profile + posture state (`Compliant`, `NonCompliant`, `Unknown`) and return enforcement attributes:
   - **Dynamic VLAN:** RFC 3580 (`Tunnel-Type=13`, `Tunnel-Medium-Type=6`, `Tunnel-Private-Group-Id=<VLAN>`).
   - **Downloadable ACL (dACL):** Cisco AVPair `ACS:CiscoSecure-Defined-ACL=<dacl-name>` (switch downloads ACEs over RADIUS).
   - **Security Group Tag (SGT):** Cisco TrustSec `cts:security-group-tag=<hex>-00` for micro-segmentation without IP-based ACL sprawl.
   - **Aruba Downloadable User Role (DUR) / Airespace-ACL-Name:** Pushes full role/ACL policy directly to Aruba switches/gateways or Cisco WLCs.
4. **CoA (Change of Authorization, RFC 5176):** Triggered automatically when an endpoint's profile changes (e.g., printer profiled via DHCP), posture transitions from `Unknown` to `Compliant`, or SIEM quarantines a compromised host. Actions: `Reauthenticate`, `Port Bounce` (forces DHCP renewal on VLAN change), or `Port Shutdown`.

## 6. Phased Wired IBNS 2.0 Rollout Strategy

Never jump straight to Closed Mode on live access switches:
1. **Monitor Mode (Open Authentication):** `authentication open` + `dot1x` + `mab` + `accounting`. All traffic passes; ISE/ClearPass logs every endpoint, exposes missing supplicants, misconfigured certs, and unknown IoT devices.
2. **Low-Impact Mode:** Keep `authentication open`, apply a **Pre-Auth ACL** allowing only DHCP, DNS, PXE, AD/PKI, and ISE/ClearPass portals while blocking lateral traffic until AuthZ succeeds.
3. **Closed Mode:** Remove `authentication open`. Only EAPOL (802.1X) frames pass before authentication; switch enforces dynamic VLAN, dACL/SGT, and critical-auth fallback (`inaccessible` AAA server -> Critical VLAN + Voice VLAN).

## 7. MACsec (IEEE 802.1AE + MKA 802.1X-2010)

MACsec provides wire-rate Layer 2 hop-by-hop confidentiality (GCM-AES-128 or GCM-AES-256 + XPN for >= 40G/100G links) and integrity (ICV), protecting against passive taps and L2 injection.

- **Switch-to-Switch (Uplink / WAN MACsec):** Uses **Pre-Shared Key (PSK)** MKA with a 64-hex-char CAK (Connectivity Association Key) and CKN (Key Name) configured in a `key chain ... macsec` with overlapping lifetimes for hitless key rotation.
- **Host-to-Switch (Downlink MACsec):** Dynamic MKA where the CAK is derived from the **802.1X EAP-TLS Master Session Key (MSK)** and pushed from ISE/ClearPass to the switch via RADIUS (`Cisco-AVPair: linksec-policy=must-secure` or `should-secure`).
  - Use **`should-secure`** during migration (allows non-MACsec endpoints to connect unencrypted).
  - Use **`must-secure`** on high-security ports (drops traffic if MKA fails to negotiate).
- **MTU Consideration:** MACsec adds **32 bytes** of overhead (16-byte SecTAG + 16-byte ICV). Ensure switch-to-switch trunks support baby giants (>= 1532–1600 bytes) or jumbo frames (9216 bytes) to prevent silent fragmentation/drops.
