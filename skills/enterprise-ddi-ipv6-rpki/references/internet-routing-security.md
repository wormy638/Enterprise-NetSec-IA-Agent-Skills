# Internet Routing Security Deep Dive (RPKI, IRR, MANRS, FlowSpec, RTBH)

This reference covers RPKI Route Origin Validation (ROV) with Relying Party (RP) validators and router RTR sessions, IRR prefix filtering via `bgpq4`, MANRS operational controls, and BGP DDoS mitigation with RTBH and FlowSpec.

---

## 1. RPKI Architecture & RFC 6811 Validation

### 1.1 Components

1. **RIR Trust Anchors (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC)**: Publish signed certificates and Route Origin Authorizations (**ROAs**).
2. **ROA Contents**: `(Prefix, MaxLength, Origin ASN)`. Example: `(198.51.100.0/24, maxLength=24, AS64496)`.
3. **Relying Party (RP) Validator**: Runs on dedicated Linux servers (redundant pair in different failure domains), fetches RPKI repositories via RRDP (HTTPS) with rsync fallback, validates cryptographic signatures, and serves Validated ROA Payloads (VRPs) to edge routers over the **RPKI-to-Router (RTR) protocol** (RFC 6810 / RFC 8210, default TCP/3323).
4. **Edge Routers (BGP Speakers)**: Maintain RTR sessions to >=2 RP validators and evaluate eBGP routes against the local VRP table per **RFC 6811**.

### 1.2 RFC 6811 State Machine

Given a BGP route `(P, L, ASN)` (prefix `P`, prefix length `L`, origin `ASN`) and the set of covering VRPs (where VRP prefix `V` covers `P`, meaning `V.len <= L` and `P` is a subnet of `V`):

- **NotFound** (`Unknown`): Zero VRPs cover `P`.
- **Valid**: At least one covering VRP has `VRP.asn == ASN` (and `VRP.asn != 0`) **AND** `L <= VRP.maxLength`.
- **Invalid**: At least one VRP covers `P`, **AND** no covering VRP satisfies both `VRP.asn == ASN` and `L <= VRP.maxLength`.
  - Two distinct Invalid causes:
    1. **Invalid-ASN**: Origin ASN does not match any covering VRP (or VRP specifies `AS0`, which explicitly marks unallocated/unannounced space as Invalid).
    2. **Invalid-Length**: Origin ASN matches, but announced prefix length `L > VRP.maxLength`.

> **MaxLength Best Practice (RFC 9319)**: Set `maxLength` equal to the exact prefix length you announce (minimal ROAs). Overly broad `maxLength` (e.g., `/16` with `maxLength=24`) allows forged-origin sub-prefix hijacks where an attacker spoofs your ASN on a more-specific `/24`.

### 1.3 Relying Party (RP) Validators

| Software | Maintainer | Highlights | Typical RTR Launch |
| --- | --- | --- | --- |
| **Routinator** | NLnet Labs (Rust) | Fast, built-in RRDP/rsync, Prometheus metrics, built-in RTR server | `routinator server --rtr 192.0.2.10:3323 --http 192.0.2.10:8323` |
| **rpki-client** | OpenBSD (C) | Security-focused, privilege-separated; outputs JSON/OpenBGPD/BIRD formats; pair with **StayRTR** for RTR | `rpki-client -j /var/db/rpki-client` + `stayrtr -cache /var/db/rpki-client/json -bind 192.0.2.10:3323` |
| **OctoRPKI + StayRTR** | Cloudflare / BGPalerter ecosystem | Decoupled validation (OctoRPKI) and lightweight RTR serving (StayRTR) | `stayrtr -cache https://rpki.example.net/rpki.json -bind 192.0.2.10:3323` |

**Redundancy Rule**: Deploy at least **two** RP validators using **diverse software** (e.g., one Routinator + one `rpki-client` + StayRTR) so a single validator bug cannot empty your VRP table. Transport RTR over a dedicated management/OOB VRF or IPsec/SSH tunnel; never expose TCP/3323 to the public Internet.

---

## 2. IRR Filtering with `bgpq4`

RPKI validates **origin** (prefix -> origin ASN), not the full AS-PATH. Combine RPKI ROV with **IRR (Internet Routing Registry)** prefix filters generated from RPSL `route`/`route6`/`as-set` objects using `bgpq4`.

Common `bgpq4` flags:
- `-4` / `-6`: IPv4 or IPv6 prefix lists.
- `-A`: Aggregate contiguous prefixes.
- `-R <len>`: Allow more-specifics up to `<len>` (e.g., `-R 24` for IPv4, `-R 48` for IPv6).
- `-m <len>`: Maximum prefix length filter.
- `-S <sources>`: Restrict IRR sources (e.g., `RPKI,RADB,RIPE,ARIN,APNIC`).
- Target syntax flags:
  - `-l <name>`: Cisco IOS-XE (`ip prefix-list`)
  - `-X -l <name>`: Cisco IOS-XR (`prefix-set`)
  - `-J -l <name>`: Juniper Junos (`policy-options prefix-list`)
  - `-F`: Custom format (useful for Arista EOS / FRR)

Example commands:
```bash
# Cisco IOS-XE IPv4 prefix-list for customer AS-SET
bgpq4 -4 -A -R 24 -l CUST-AS64500-IN AS-EXAMPLE

# Cisco IOS-XR IPv6 prefix-set
bgpq4 -6 -A -R 48 -X -l CUST-AS64500-V6-IN AS-EXAMPLE

# Juniper Junos IPv4 prefix-list
bgpq4 -4 -A -R 24 -J -l CUST-AS64500-IN AS-EXAMPLE
```

**Automation Safety**: Never push `bgpq4` output blindly to routers. Diff against the previous prefix-list and abort if the prefix count drops by >50% or goes to 0 (guards against upstream IRR outages or corrupted AS-SETs).

---

## 3. MANRS (Mutually Agreed Norms for Routing Security)

For Enterprise / Network Operator participants, the four core MANRS actions are:
1. **Filtering**: Prevent propagation of incorrect routing information (strict outbound prefix lists for your own PI space, inbound RPKI ROV drop-invalid + IRR customer filters, bogon/martian filtering, `maximum-prefix` limits on every eBGP session).
2. **Anti-Spoofing**: Prevent traffic with spoofed source IP addresses using uRPF (Strict on single-homed customer/stub edges; Loose or ACL-based on multi-homed transit edges) and SAVI/IPSG on access LANs.
3. **Coordination**: Maintain accurate, up-to-date NOC/abuse contacts in PeeringDB, WHOIS, and RIR portals.
4. **Global Validation**: Publish accurate RPKI ROAs (minimal `maxLength`) and IRR `route`/`route6` objects for all announced prefixes.

---

## 4. DDoS Mitigation: RTBH & BGP FlowSpec

### 4.1 Remotely Triggered Black Hole (RTBH, RFC 5635 / RFC 7999)

- **Destination-based RTBH**: Inject a `/32` (IPv4) or `/128` (IPv6) route for the victim IP with a well-known blackhole BGP community (`65535:666` per RFC 7999, or ISP-specific blackhole community) and/or a dedicated next-hop (`192.0.2.1` routed statically to `Null0` / `discard` on all edge routers).
- **Trade-off**: Immediately stops volumetric floods from saturating transit links, but takes the victim IP completely offline.
- **Safety Guardrails**:
  - Only accept `/32` (IPv4) and `/128` (IPv6) on the RTBH trigger session—never allow `/24` or larger to be blackholed by mistake.
  - Restrict RTBH advertisements strictly to your own prefix space via an explicit prefix-list.

### 4.2 BGP FlowSpec (RFC 8955 / RFC 8956)

- Distributes fine-grained L3/L4 firewall rules (source/dest prefix, protocol, ports, ICMP type/code, packet length, TCP flags, DSCP) via BGP NLRI (`ipv4 flowspec` / `ipv6 flowspec`) with actions: `traffic-rate 0` (drop), `traffic-rate <bytes/s>` (police), `redirect` (to scrubbing VRF), or `traffic-marking`.
- **RFC 8955 Validation Rule**: By default, a router only accepts a FlowSpec rule if the advertising BGP peer is also the best-path next-hop for the destination prefix (prevents unauthorized peers from injecting filters for prefixes they don't originate). For an internal FlowSpec controller (e.g., ExaBGP / FastNetMon), either run it as an iBGP peer or explicitly disable origin validation on the dedicated internal controller session (`validation disable` / `no-validation`) with strict prefix-list filtering.
- **TCAM Risk**: Each FlowSpec rule consumes hardware ACL/TCAM entries on edge routers. Always configure a `maximum-prefix` limit on FlowSpec BGP sessions (e.g., 500–2000 rules depending on router TCAM budget) to prevent a buggy controller from exhausting line-card memory.
