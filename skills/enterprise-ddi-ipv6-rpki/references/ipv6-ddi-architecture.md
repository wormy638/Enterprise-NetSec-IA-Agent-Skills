# IPv6 Architecture & Enterprise DDI Deep Dive

This reference covers enterprise IPv6 addressing, transition mechanisms, ISC Kea DHCPv4/v6 HA and relay design, Infoblox Grid concepts, BIND 9 / Unbound split-horizon DNS, and DNSSEC operations. All examples use RFC 3849 (`2001:db8::/32`) and RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) documentation prefixes.

---

## 1. IPv6 Addressing Architecture

### 1.1 GUA vs. ULA Selection

| Attribute | Global Unicast Address (GUA, `2000::/3`) | Unique Local Address (ULA, `fc00::/7`, specifically `fd00::/8`) |
| --- | --- | --- |
| Scope | Globally routable (RIR PI or ISP PA) | Private / site-local only; never routed on public Internet |
| RFC 6724 Source/Dest Precedence | Higher than IPv4 (`::ffff:0:0/96` precedence 35 vs `::/0` precedence 40) | **Lower than IPv4** (RFC 6724 assigns `fc00::/7` precedence 3, below IPv4's 35) |
| Enterprise Recommendation | Primary addressing for all dual-stack and IPv6-only networks | Avoid for general dual-stack clients (causes fallback to IPv4); acceptable for isolated OOB/management or lab networks |
| PI vs. PA | Obtain RIR Provider-Independent (PI) `/32`–`/44` for multi-homed enterprises; avoids renumbering on ISP change | Generate 40-bit Global ID with RFC 4193 pseudo-random algorithm (never pick `fd00:1::/48`) |

> **RFC 6724 Impact**: Deploying ULA alongside IPv4 on dual-stack endpoints causes OS stacks to prefer IPv4 over ULA IPv6 for destination selection. Use GUA (ideally RIR PI space) for production dual-stack and IPv6-only networks.

### 1.2 Hierarchical Allocation Plan (Nibble-Aligned)

Align subnet boundaries on 4-bit hex nibbles (`/32`, `/36`, `/40`, `/44`, `/48`, `/52`, `/56`, `/60`, `/64`) so reverse DNS (`ip6.arpa`), ACLs, and route summarization remain readable and compact.

Example enterprise allocation from a `/32` PI block (`2001:db8::/32`):

```text
2001:db8::/32               Enterprise PI allocation
├── 2001:db8:0000::/40      Region 0 (Americas) — 256 x /48 sites
│   ├── 2001:db8:0000::/48  Site 000 (HQ / Core DC)
│   │   ├── 2001:db8:0000:0000::/56  Infrastructure (loopbacks, P2P, OOB)
│   │   │   ├── 2001:db8:0000:0000::/64  Loopbacks (/128 host routes carved from /64)
│   │   │   └── 2001:db8:0000:0001::/64  Point-to-Point links (/127 per RFC 6164, allocated from /64 blocks)
│   │   ├── 2001:db8:0000:0100::/56  Server / Production VLANs (256 x /64)
│   │   ├── 2001:db8:0000:0200::/56  Campus User / Voice / Wi-Fi VLANs (256 x /64)
│   │   └── 2001:db8:0000:0f00::/56  DMZ / Perimeter VLANs
│   └── 2001:db8:0001::/48  Site 001 (Branch East)
├── 2001:db8:0100::/40      Region 1 (EMEA) — 256 x /48 sites
└── 2001:db8:0200::/40      Region 2 (APAC) — 256 x /48 sites
```

**Sizing Rules**:
- **Site**: `/48` per physical site (RFC 6177). Provides 65,536 `/64` subnets.
- **VLAN / Broadcast Domain**: Always `/64` (required by SLAAC, NDP, and RFC 4291). Never use `/80` or `/96` on user LANs.
- **Point-to-Point Links**: `/127` per RFC 6164 (mitigates Neighbor Cache Exhaustion / ping-pong attacks). Reserve a `/64` per P2P link or carve `/127`s sequentially out of a dedicated infrastructure `/64` with `::0` and `::1` (even/odd pairs).
- **Loopbacks**: `/128` carved from a dedicated `/64` per site (e.g., `2001:db8:0:0::1/128`).
- **VLAN-ID Encoding**: Encoding decimal VLAN ID directly into the 4th hextet (e.g., VLAN 100 -> `2001:db8:0:0100::/64` or hex `0064`) aids troubleshooting; standardize on decimal-as-hex-digits (BCD-style, up to VLAN 4094 fits in 4 hex digits `0001`–`4094`) or pure hex, and document it in IPAM.

### 1.3 Address Assignment: SLAAC vs. DHCPv6

Router Advertisement (RA) flags control host behavior:

| Mode | RA `A` (Autonomous) | RA `M` (Managed) | RA `O` (Other) | Client Behavior | OS Compatibility Notes |
| --- | --- | --- | --- | --- | --- |
| Pure SLAAC + RDNSS (RFC 8106) | 1 | 0 | 0 | Generates GUA via SLAAC (RFC 7217 opaque + RFC 8981 temporary); learns DNS from RA RDNSS/DNSSL | Universal (Android, iOS, macOS, Windows 10+, Linux) |
| Stateless DHCPv6 (SLAAC + DHCPv6 Options) | 1 | 0 | 1 | Generates GUA via SLAAC; queries DHCPv6 (`Information-Request`) for DNS, NTP, search domains | Supported by Windows, macOS, Linux; **Android ignores DHCPv6** (provide RDNSS in RA as well) |
| Stateful DHCPv6 (IA_NA) | 0 | 1 | 0 (or 1) | Requests IPv6 address + options from DHCPv6 server | **Android does not support DHCPv6** (RFC 7934); breaks Android Wi-Fi/campus networks |
| Dual SLAAC + Stateful DHCPv6 | 1 | 1 | 0 | Host gets both SLAAC addresses and a DHCPv6 IA_NA address | Increases ND table entries and audit complexity; use only during controlled migrations |

**DHCPv6 Prefix Delegation (DHCPv6-PD, RFC 8415)**:
- Used between an ISP/hub PE router (Delegating Router) and a branch CPE/edge router (Requesting Router) to assign a `/56` or `/48` dynamically (`IA_PD`).
- Delegating router installs a static/dynamic route for the delegated prefix pointing to the requesting router's link-local address.

### 1.4 Transition: Dual-Stack vs. IPv6-Only (NAT64 / DNS64 / 464XLAT) & Happy Eyeballs

- **Dual-Stack**: Simplest initial step for enterprise campus/DC, but doubles state (two routing tables, two ACLs, two DHCP stacks) and does not solve RFC 1918 exhaustion.
- **IPv6-Only Access with NAT64 + DNS64 (RFC 6146 / RFC 6147)**:
  - Clients receive only IPv6 (SLAAC + RDNSS + PREF64 RA option per RFC 8781).
  - **DNS64**: When a client queries `AAAA` for an IPv4-only domain, the recursive resolver synthesizes an `AAAA` record by prepending the NAT64 prefix (`64:ff9b::/96` Well-Known Prefix, or a Network-Specific Prefix `/96` from GUA) to the `A` record.
  - **NAT64**: Stateful translator at the edge translates `64:ff9b::/96` packets to IPv4 using a public IPv4 pool.
  - **DNSSEC Caveat**: DNS64 breaks DNSSEC validation on validating stub resolvers because the synthesized `AAAA` lacks a valid `RRSIG`.
- **464XLAT (RFC 6877)**:
  - Solves IPv4-literal applications (e.g., legacy VoIP, hardcoded `198.51.100.10`) on IPv6-only networks.
  - **CLAT** (Customer-side Translator on endpoint or CPE): Stateless SIIT (RFC 7915) translates local `192.0.0.0/29` IPv4 traffic to IPv6 toward the **PLAT** (Provider-side NAT64).
  - Supported natively on Android, Windows 10/11 (WWAN & Ethernet/Wi-Fi in newer builds), macOS/iOS (CLAT in recent releases when PREF64 is advertised), and Linux (`clatd` / `tayga` / `jool`).
- **IPv6-Mostly (RFC 8925 — DHCPv4 Option 108)**:
  - Access VLAN runs dual-stack, but DHCPv4 server advertises Option 108 (`IPv6-Only Preferred`, value >= 300s). Modern clients (macOS, iOS, Android, modern Linux/Windows with CLAT) voluntarily drop IPv4 and run IPv6-only + NAT64/464XLAT, while legacy IPv4-only devices still receive DHCPv4 leases.
- **Happy Eyeballs v2 (RFC 8305)**:
  - Dual-stack clients issue `AAAA` and `A` DNS queries concurrently, sort destination addresses (preferring IPv6), and race TCP connections with a short Connection Attempt Delay (typically 250 ms). If IPv6 is broken (e.g., PMTUD blackhole), Happy Eyeballs silently falls back to IPv4, masking IPv6 outages from end users—always monitor IPv6 reachability explicitly with synthetic probes.

---

## 2. Enterprise DDI (DHCP, DNS, IPAM)

### 2.1 ISC Kea DHCPv4/v6 Architecture

ISC Kea replaces legacy ISC DHCPd (EOL 2022) with modular daemons (`kea-dhcp4`, `kea-dhcp6`, `kea-dhcp-ddns`, `kea-ctrl-agent`), JSON configuration, REST API control, and hook libraries.

**High Availability (HA) Hook (`libdhcp_ha.so`)**:
- **Modes**:
  - `load-balancing`: Active-Active; both servers answer different clients based on RFC 3074 hash of client identifier.
  - `hot-standby`: Active-Standby; `primary` serves all clients and synchronously replicates leases to `standby`. Simpler for enterprise troubleshooting and smaller scopes.
- **Key Timers**: `heartbeat-delay` (e.g., 10000 ms), `max-response-delay` (e.g., 60000 ms), `max-ack-delay` (e.g., 5000 ms), `max-unacked-clients` (e.g., 5).
- **Security**: Always enable mutual TLS (`trust-anchor`, `cert-file`, `key-file`, `require-client-certs: true`) on the HA control channel; never expose `kea-ctrl-agent` unauthenticated on a management VLAN.

**Option 82 (DHCPv4 Relay Agent Information, RFC 3046) & DHCPv6 Interface-ID / Remote-ID (RFC 8415)**:
- Access switches insert Circuit-ID (VLAN + switch port) and Remote-ID (switch MAC/hostname) via DHCP snooping.
- In Kea `client-classes`, match Option 82 sub-options using `relay4[1].hex` (Circuit-ID) or `relay4[2].hex` (Remote-ID) to steer IoT/VoIP/quarantine ports into specific pools without manual MAC reservations.

### 2.2 Infoblox NIOS DDI Concepts

Many enterprises run Infoblox NIOS instead of raw ISC Kea/BIND:
- **Grid Architecture**: One **Grid Master** (authoritative configuration database, GUI/WAPI endpoint), one **Grid Master Candidate** (HA failover for GM), and multiple **Grid Members** (DNS/DHCP protocol appliances deployed regionally).
- **DHCP Failover**: Uses RFC failover protocol between Member pairs (50/50 load-balance or active/passive) with MCLT (Maximum Client Lead Time, typically 3600 s).
- **Views & Extensible Attributes (EAs)**: DNS Views enforce split-horizon; Extensible Attributes attach metadata (`Site`, `Owner`, `CostCenter`, `VLAN`) to networks and host records for automation via Infoblox WAPI (`/wapi/v2.12/`).
- **IPAM Discovery**: Network Insight / SNMP / ARP polling reconciles actual switch/router state against IPAM reservations.

### 2.3 BIND 9 & Unbound Split-Horizon DNS

- **Split-Horizon (Views)**: Serve internal RFC 1918 / internal GUA records to corporate subnets (`match-clients { corp-nets; };`) and public-only records to the Internet (`match-clients { any; };`).
- **Role Separation (Best Practice)**: Run **Unbound** (or BIND configured strictly as recursive resolver with `recursion yes; allow-recursion { corp-nets; };`) for client recursion, and separate **authoritative** BIND 9 / NSD servers with `recursion no;` for zone hosting. Mixing authoritative and recursive roles on the same IP increases cache-poisoning and amplification risk.
- **Unbound Local-Zone / Forward-Zone**: In Unbound, internal corporate domains are forwarded to internal authoritative servers via `stub-zone:` (preferred for authoritative targets) or `forward-zone:` (for upstream resolvers), while public domains resolve iteratively from the root hints with QNAME minimization (`qname-minimisation: yes`).

### 2.4 DNSSEC Basics

- **Record Types**:
  - `DNSKEY`: Public ZSK (Zone Signing Key, flags 256) and KSK (Key Signing Key, flags 257).
  - `RRSIG`: Cryptographic signature over an RRset.
  - `DS`: Delegation Signer hash of the KSK published in the **parent** zone (establishes the chain of trust).
  - `NSEC` / `NSEC3`: Authenticated denial of existence (`NSEC3` hashes owner names to hinder zone walking).
- **Algorithm Choice**: Prefer `ECDSAP256SHA256` (Algorithm 13) or `ED25519` (Algorithm 15) for small packet sizes (avoids UDP fragmentation / TCP fallback compared to RSA-2048).
- **Modern BIND 9 Automation**: Use `dnssec-policy default;` (BIND 9.16+) instead of legacy `auto-dnssec maintain;` + manual `dnssec-keygen`. BIND automatically generates CSK/ZSK/KSK, signs zones, and manages rollovers.
- **Validator Side**: Enable `dnssec-validation auto;` in BIND or `auto-trust-anchor-file` in Unbound. Ensure firewalls permit EDNS0 UDP payloads >= 1232 bytes (DNS Flag Day 2020) and **TCP/53** for truncated responses (`TC=1`).
