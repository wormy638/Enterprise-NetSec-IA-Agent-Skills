# SASE & SSE Integration Guide (Zscaler, Netskope, Prisma Access)

This reference covers architectural patterns and operational details for integrating enterprise SD-WAN branches and roaming users with Security Service Edge (SSE) / Secure Access Service Edge (SASE) platforms.

## 1. Breakout Models: DIA vs Regional Hub vs SSE Cloud Inspection

| Traffic Category | Recommended Breakout Model | Security & Steering Rationale |
| :--- | :--- | :--- |
| **Trusted SaaS (Microsoft 365 Optimize/Allow, Zoom, Webex, Salesforce)** | **Direct Internet Access (DIA)** with local NAT (bypassing SSE TLS inspection where vendor-recommended) | Reduces latency and SSE proxy overhead; Microsoft explicitly recommends bypassing TLS decrypt/proxy for M365 Optimize endpoints (Exchange Online, SharePoint, Teams media) |
| **General Web / Uncategorized Internet / High-Risk SaaS** | **Branch -> SSE POP (GRE or IPsec)** for SWG, CASB, DLP, Sandbox, and TLS inspection | Enforces consistent cloud security policy without backhauling internet traffic to on-prem DC firewalls |
| **Private Internal Apps (DC / IaaS / Legacy ERP)** | **SD-WAN Overlay to Hub/DC** or **ZTNA (ZPA / Prisma Access ZTNA / Netskope NPA)** | Branch users reach DC apps via SD-WAN overlay; remote/hybrid users and zero-trust branch segments reach apps via ZTNA App Connectors without exposing inbound firewall ports |
| **Regulated / Static-IP-Allowlisted Partner Apps** | **Regional Hub Breakout** or **SSE Dedicated Static Egress IP** | Satisfies third-party IP allowlists without maintaining per-branch static IPs |

---

## 2. SSE Platform Comparison

| Component | Zscaler (ZIA / ZPA) | Netskope (Intelligent SSE) | Palo Alto Prisma Access |
| :--- | :--- | :--- | :--- |
| **Internet / Web Security (SWG/CASB/DLP)** | Zscaler Internet Access (ZIA) | Netskope Next Gen SWG + CASB | Prisma Access (Cloud SWG + Threat Prevention + DLP) |
| **Private App Access (ZTNA)** | Zscaler Private Access (ZPA) via App Connectors | Netskope Private Access (NPA) via Publishers | Prisma Access ZTNA 2.0 via Service Connections / ZTNA Connectors |
| **Branch Tunnel Options** | GRE (preferred for high throughput, unencrypted inside tunnel; requires static public IP) or IPsec (IKEv2, supports NAT/dynamic IP, per-tunnel throughput cap) | IPsec (IKEv2) or GRE to Netskope NewEdge POPs | IPsec (IKEv2) Remote Networks (or native Prisma SD-WAN SFL integration) |
| **Endpoint Agent** | Zscaler Client Connector (ZCC) | Netskope Client | GlobalProtect / Prisma Access Agent |
| **Branch Identity / Location** | Location / Sub-location (mapped by static IP, IPsec FQDN/UFQDN, or X-Forwarded-For) | Site / Location mapped via IPsec/GRE tunnel identity | Remote Network / Bandwidth Allocation per compute location |

---

## 3. Branch-to-SSE Tunnel Architecture: GRE vs IPsec

### GRE Tunnels (e.g., Zscaler ZIA, Netskope)
- **Pros**:
  - High throughput per tunnel (e.g., Zscaler supports up to 1 Gbps per GRE tunnel without IPsec crypto overhead, subject to platform/license limits).
  - Preserves original client RFC 1918 source IP inside the tunnel (no NAT needed before tunnel), enabling granular sub-location policies and per-user logging without XFF.
- **Cons**:
  - **Requires a static, non-NATed public IP** on the branch WAN interface (NAT breaks GRE protocol 47 in most ISP CPEs).
  - Unencrypted transport (relies on HTTPS/TLS inside the payload; unsuitable if compliance mandates full link-layer encryption).
- **Resiliency**: Always build **two GRE tunnels** per branch to **Primary and Secondary SSE POPs** in geographically diverse data centers. Use keepalives / HTTP or ICMP SLA probes through each tunnel to detect POP or path brownouts.

### IPsec Tunnels (IKEv2 Route-Based / VTI)
- **Pros**:
  - Full transport encryption (AES-256-GCM or AES-256-CBC + SHA-256, DH Group 14/19/20).
  - Works behind NAT (UDP 4500 NAT-T) and with dynamic WAN IPs using **UFQDN (`user@domain`) or FQDN** IKEv2 local identity + PSK (or certificate).
- **Cons**:
  - Per-tunnel throughput ceiling on many SSE POPs (e.g., 250 Mbps–400 Mbps per IPsec tunnel on standard Zscaler ZENs without multi-tunnel ECMP; verify vendor limits).
  - Requires careful **MTU (1380–1400)** and **TCP MSS clamping (1340–1360)** to prevent fragmentation drops across the POP.
- **Best Practice**:
  - Use **IKEv2** with **DPD (Dead Peer Detection)** enabled (e.g., 10s interval, 3 retries).
  - Use **NAT-free** source routing inside the tunnel if the SSE platform supports RFC 1918 sub-locations; otherwise NAT to a branch-unique loopback/interface IP and confirm XFF/authentication settings.
  - Pair with SD-WAN SLA health checks (e.g., HTTP GET to an SSE probe URL or reliable anycast target through each tunnel) so SD-WAN fails over to the Secondary SSE POP if the Primary POP degrades even while IKE SA remains up.

---

## 4. PAC Files and Traffic Forwarding Profiles

When endpoints use an agent (ZCC, Netskope Client, GlobalProtect) or browser-based proxy forwarding, **PAC (Proxy Auto-Config)** files control which traffic goes direct vs to the SSE proxy.

### Forwarding Hierarchy
1. **App Profile PAC / Tunnel-2.0 (Preferred for Managed Devices)**:
   - Endpoint agent intercepts traffic at the OS virtual NIC (TUN/WFP) and forwards via DTLS/TLS tunnel to the nearest SSE POP.
   - Local/trusted bypasses (RFC 1918 internal subnets, SD-WAN voice/video, M365 Optimize IPs, captive portals) are enforced in the Forwarding Profile / VPN bypass list.
2. **Browser PAC File (Fallback / Unmanaged / VDI)**:
   - Hosted on the SSE cloud or internal HTTPS server; tells browsers `PROXY <gateway>:80` or `DIRECT`.
   - **Rule of Thumb**: Never double-tunnel! If a branch forwards traffic to SSE via GRE/IPsec **and** laptops run an SSE agent, configure **Trusted Network Detection** (based on DNS suffix + internal DNS resolution or gateway MAC/IP) so the agent either disables SWG tunneling on-prem (letting the branch GRE/IPsec tunnel handle it) OR keeps Tunnel 2.0 active while the branch SD-WAN bypasses the agent's DTLS/TLS control/data IPs directly to DIA.

### Minimal Safe PAC Example (Conceptual)
```javascript
function FindProxyForURL(url, host) {
    // Bypass plain hostnames and internal corporate domains
    if (isPlainHostName(host) ||
        dnsDomainIs(host, ".corp.example.com") ||
        shExpMatch(host, "*.local")) {
        return "DIRECT";
    }
    // Bypass RFC 1918 and link-local ranges
    var resolved_ip = dnsResolve(host);
    if (resolved_ip && (
        isInNet(resolved_ip, "10.0.0.0", "255.0.0.0") ||
        isInNet(resolved_ip, "172.16.0.0", "255.240.0.0") ||
        isInNet(resolved_ip, "192.168.0.0", "255.255.0.0") ||
        isInNet(resolved_ip, "169.254.0.0", "255.255.0.0"))) {
        return "DIRECT";
    }
    // Forward all other web traffic to primary/secondary SSE proxies
    return "PROXY gateway.primary.sse.example.net:80; PROXY gateway.secondary.sse.example.net:80; DIRECT";
}
```
*Note*: Calling `dnsResolve()` excessively in PAC files can slow down browsers if DNS is unreachable. Minimize `dnsResolve()` calls or rely on host/domain matching first.

---

## 5. ZTNA Application Segments & Device Posture

### ZTNA Architecture (ZPA / Netskope NPA / Prisma Access ZTNA)
- **Outbound-Only Connectors**: Lightweight VMs/containers (App Connectors / Publishers) deployed inside private DC/cloud subnets establish **outbound TLS** connections to the SSE broker cloud. No inbound firewall rules or public IPs are exposed for private apps.
- **Application Segments**: Define access by **FQDN + TCP/UDP Port** (e.g., `erp.corp.example.com:443`, `ssh-bastion.corp.example.com:22`) rather than broad `/16` IP subnets.
  - Group apps by sensitivity/owner (e.g., `Tier-0-Admin`, `Finance-ERP`, `Eng-Git`).
  - Avoid wildcard `*` or broad CIDR segments unless migrating legacy discovery workloads temporarily.
- **Double Encryption & Micro-Segmentation**: Traffic is encrypted client-to-broker and broker-to-connector (optionally mTLS end-to-end). Lateral movement between apps is blocked by default because the user never receives L3 network adjacency to the server VLAN.

### Device Posture Checks
Before granting access to ZTNA segments or sensitive SaaS (CASB), evaluate continuous posture signals:
1. **Identity & Authentication**: IdP SAML/OIDC + phishing-resistant MFA (FIDO2/WebAuthn) + group membership.
2. **Device Ownership**: Corporate client certificate (PKI) or MDM/UEM enrollment check (Intune, Jamf, CrowdStrike ZTA score).
3. **Endpoint Health**: EDR agent running (CrowdStrike, Defender, SentinelOne), disk encryption enabled (BitLocker/FileVault), OS patch level within N days, host firewall active.
4. **Tiered Enforcement**:
   - *Compliant Corporate Device* -> Full ZTNA + SaaS upload/download.
   - *Non-Compliant / Unmanaged Device* -> Block ZTNA; browser-isolated or read-only SaaS access (no download).
