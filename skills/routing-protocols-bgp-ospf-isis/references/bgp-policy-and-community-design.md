# BGP Policy, Architecture, and Community-Based Traffic Control

This reference covers production eBGP/iBGP architecture, the BGP best-path selection algorithm across vendors, a complete intra-AS community taxonomy with multi-vendor ingress/egress implementations, and operational guardrails (max-prefix, graceful restart, add-path).

All examples use RFC 5737 / RFC 3849 documentation prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and RFC 5398 documentation ASNs (`64496`-`64511`) or private 4-byte ASNs (`4200000000`-`4294967294`).

---

## 1. eBGP and iBGP Scaling Architectures

### Route Reflectors (RFC 4456)

iBGP split-horizon prevents a router from re-advertising a route learned from one iBGP peer to another iBGP peer. Route Reflectors (RRs) relax this rule while preventing control-plane loops:

| Route Received From | Reflected / Advertised To |
|---|---|
| eBGP peer | All clients, all non-clients, all eBGP peers |
| RR client (iBGP) | All other clients, all non-clients, all eBGP peers |
| Non-client (iBGP) | All clients and all eBGP peers (never to other non-clients) |

**Loop prevention attributes (non-transitive, stripped on eBGP export):**
- `ORIGINATOR_ID`: 4-byte BGP Router-ID of the route's originator inside the local AS. If a router sees its own Router-ID in `ORIGINATOR_ID`, it discards the update.
- `CLUSTER_LIST`: Sequence of 4-byte Cluster-IDs traversed. If an RR sees its own `cluster-id` in `CLUSTER_LIST`, it discards the update.

**Redundant RR pair design (unique vs. shared `cluster-id`):**
- **Unique `cluster-id` per RR (default, usually Router-ID):** Recommended for most enterprise and SP designs. RRs exchange routes with each other, preserving backup paths if a client loses its session to one RR. Consumes slightly more RR control-plane memory.
- **Shared `cluster-id`:** RRs discard each other's reflected routes, saving memory, but if a client loses its session to RR-1 while RR-1 loses its session to another client, RR-2 cannot heal the partition via the RR-to-RR link.

**Next-hop handling:**
- By default, an RR does **not** modify `NEXT_HOP` on reflected routes (unless explicitly forced, which is almost always a mistake for out-of-band RRs because it puts the RR in the data plane).
- Edge routers should apply `next-hop-self` on iBGP sessions toward RRs (or carry eBGP transit link subnets as passive interfaces in the IGP).
- Out-of-band RRs can cause **suboptimal routing** because the RR picks a single best path based on its *own* IGP metric to each egress router. Mitigations: place RRs topologically near the clients they serve, use **BGP Optimal Route Reflection (ORR, RFC 9107)**, or deploy **BGP Add-Path (RFC 7911)** so clients receive multiple candidate paths and run IGP tie-breaking locally.

### Confederations (RFC 5065)

Confederations partition an AS into sub-ASes (member-ASes, typically from the private ASN range `64512`-`65534`). Between member-ASes, routers run confederation-eBGP:
- `LOCAL_PREF`, `MED`, and `NEXT_HOP` are preserved across member-AS boundaries (unlike standard eBGP).
- Member-AS numbers are recorded in `AS_CONFED_SEQUENCE` / `AS_CONFED_SET` segments for intra-confederation loop detection, which do **not** count toward `AS_PATH` length in best-path selection and are stripped before advertising to external eBGP peers.
- **Operational awareness:** Modern networks overwhelmingly prefer hierarchical Route Reflectors over confederations because confederations complicate IGP/MPLS boundaries, require `AS_CONFED` awareness in route policies, and add migration friction. You still encounter confederations in legacy SPs and mergers/acquisitions where two ASes must appear externally as one.

---

## 2. BGP Best-Path Selection Algorithm

Before best-path runs, a path is **ineligible** if:
- Its `NEXT_HOP` is inaccessible (not recursively resolvable in the RIB).
- Its `AS_PATH` contains the local ASN (unless `allowas-in` is configured).
- Its `ORIGINATOR_ID` equals the local Router-ID, or `CLUSTER_LIST` contains the local `cluster-id`.
- It is marked RPKI Invalid and policy drops invalid prefixes.

### Step-by-Step Comparison (Cisco IOS-XE / IOS-XR / NX-OS vs. Juniper Junos vs. RFC 4271)

| Step | Criterion | Preference | Platform Notes |
|---|---|---|---|
| 1 | **Weight** | Highest | Cisco / Arista / FRR local-only attribute (not advertised). Not present in Junos or RFC 4271. |
| 2 | **LOCAL_PREF** | Highest | Default `100` across Cisco, Junos, EOS. Transitive within AS and confederation. |
| 3 | **Locally Originated** | Local over learned | Cisco: `network` / `aggregate` / `redistribute` (next-hop `0.0.0.0`). Junos does not have a dedicated step here; local routes win via route preference (AD) or higher Local-Pref. |
| 4 | **AIGP** (if configured) | Lowest | RFC 7311 Accumulated IGP metric (evaluated before AS-Path length on IOS-XR / Junos when enabled). |
| 5 | **AS_PATH Length** | Shortest | `AS_SET` counts as 1; `AS_CONFED_SEQUENCE`/`AS_CONFED_SET` count as 0. Skipped if `bgp bestpath as-path ignore` is set. |
| 6 | **ORIGIN** | `IGP (i)` < `EGP (e)` < `Incomplete (?)` | Lowest origin code wins. |
| 7 | **MED** | Lowest | By default, compared **only** between paths from the **same neighbor AS** (unless `bgp always-compare-med` is configured). Missing MED = `0` unless `bgp bestpath med missing-as-worst` is set (`4294967295`). Enable `bgp deterministic-med` on Cisco to avoid arrival-order non-determinism. |
| 8 | **Path Type** | eBGP over iBGP | Confederation-eBGP is treated as iBGP at this step (Cisco/Junos). |
| 9 | **IGP Metric to Next-Hop** | Lowest | Hot-potato routing. On Cisco, paths that tie through this step are candidates for **BGP Multipath (ECMP)** if `maximum-paths` is enabled (requires identical `AS_PATH` unless `as-path multipath-relax` is set). |
| 10 | **Oldest eBGP Path** | Oldest (first received) | Cisco/EOS stability tie-breaker for eBGP paths. Skipped if `bgp bestpath compare-routerid` is enabled or if paths are iBGP. |
| 11 | **Router-ID / Originator-ID** | Lowest | Uses `ORIGINATOR_ID` if present (reflected route), otherwise BGP Router-ID. |
| 12 | **Cluster-List Length** | Shortest | Prefers fewer RR hops. |
| 13 | **Neighbor IP Address** | Lowest | Final deterministic tie-breaker. |

---

## 3. Traffic Engineering Attributes and Communities

### Core Attributes
- **`LOCAL_PREF` (outbound traffic):** Controls which egress router the AS uses to reach a destination. Higher wins. Standard practice: Customer (`200`) > Peer/IXP (`150`) > Transit (`100`) > Backup (`80`).
- **`MED` (inbound traffic from a single neighbor AS):** Suggests preferred entry point across multiple links to the same neighboring AS. Lower wins. Non-transitive (never leaves the receiving AS). Always pair with `deterministic-med` on Cisco IOS-XE/NX-OS so evaluation order does not depend on route arrival time.
- **`AS_PATH` Prepending (inbound traffic across multiple ASes):** Artificially lengthens `AS_PATH` on egress to discourage remote ASes from choosing a backup link. Prepending more than 3-5 times rarely provides additional benefit and can trigger transit-provider max-AS-path filters; remember that remote `LOCAL_PREF` always overrides `AS_PATH` length.

### Community Types
- **Standard Communities (RFC 1997, 32-bit `AA:NN`):** Widely supported, but cannot natively encode a 4-byte ASN as `AA`.
  - Well-known communities:
    - `NO_EXPORT` (`65535:65281` / `0xFFFFFF01`): Do not advertise outside the local AS (or confederation).
    - `NO_ADVERTISE` (`65535:65282` / `0xFFFFFF02`): Do not advertise to any BGP peer.
    - `NO_EXPORT_SUBCONFED` (`65535:65283` / `0xFFFFFF03`): Do not advertise outside the local member-AS.
    - `NOPEER` (`65535:65284`, RFC 3765): Advisory to upstream not to advertise to bilateral settlement-free peers.
    - `BLACKHOLE` (`65535:666`, RFC 7999): Trigger Remotely Triggered Black Hole (RTBH) filtering.
    - `GRACEFUL_SHUTDOWN` (`65535:0`, RFC 8326): Signal planned maintenance; receiving routers lower `LOCAL_PREF` to `0` so traffic drains cleanly before session teardown.
- **Extended Communities (RFC 4360, 64-bit):** Used for MPLS VPN Route Target (`RT`), Route Origin / Site of Origin (`SoO`, loop prevention in multi-homed sites), BGP Cost Community (pre-bestpath/IGP tie-break), and Link Bandwidth (unequal-cost multipath, `dmzlink-bw`).
- **Large Communities (RFC 8092, 96-bit `GlobalAdmin:LocalData1:LocalData2`):** Mandatory for clean policy design with 4-byte ASNs (`4200000100:100:200`). Never collide with 2-byte ASN space.

---

## 4. Production Intra-AS Community Scheme (ASN `64500`)

A maintainable BGP network separates **ingress classification** (tagging *where* and *how* a route entered) from **egress policy** (deciding *what* to advertise and *how* to modify it). This avoids brittle per-prefix lists scattered across border routers.

### Community Taxonomy (`64500:XYZZ` Standard / `4200000100:X:YZZ` Large Equivalent)

| Category | Standard Community | Large Equivalent | Meaning |
|---|---|---|---|
| **Origin / Peer Class** | `64500:1000` | `4200000100:1:0` | Locally originated / internal infrastructure |
| | `64500:1100` | `4200000100:1:100` | Learned from Customer eBGP |
| | `64500:1200` | `4200000100:1:200` | Learned from Settlement-Free Peer / IXP |
| | `64500:1300` | `4200000100:1:300` | Learned from Paid Transit Provider |
| **Region / POP Tag** | `64500:2101` | `4200000100:2:101` | US-East POP (Ashburn) |
| | `64500:2102` | `4200000100:2:102` | US-West POP (San Jose) |
| | `64500:2201` | `4200000100:2:201` | EU-Central POP (Frankfurt) |
| **Intra-AS Local-Pref Action** | `64500:4080` | `4200000100:4:80` | Set `LOCAL_PREF` = 80 (backup) |
| | `64500:4150` | `4200000100:4:150` | Set `LOCAL_PREF` = 150 (prefer over transit) |
| | `64500:4250` | `4200000100:4:250` | Set `LOCAL_PREF` = 250 (primary customer override) |
| **Egress Action (Transit)** | `64500:5000` | `4200000100:5:0` | Do NOT advertise to Transit peers |
| | `64500:5001` | `4200000100:5:1` | Prepend `64500` 1x to Transit peers |
| | `64500:5002` | `4200000100:5:2` | Prepend `64500` 2x to Transit peers |
| **Maintenance / Security** | `65535:0` | — | `GRACEFUL_SHUTDOWN` (RFC 8326, set LP=0) |
| | `64500:666` | `4200000100:666:0` | Trigger RTBH (`/32` IPv4 or `/128` IPv6 only) |

### Policy Rules
1. **Ingress scrub:** On every eBGP ingress policy, **strip** all internal informational communities (`64500:1xxx`, `64500:2xxx`) so an external peer cannot spoof being a customer or a local POP. Only accept explicitly permitted action communities (`64500:4xxx`, `64500:5xxx`, `64500:666`) from authenticated customers.
2. **Ingress tagging:** Stamp peer class (`64500:1100`/`1200`/`1300`) and POP (`64500:2101`), then apply default `LOCAL_PREF` (Customer=200, Peer=150, Transit=100; override to 0 if `GRACEFUL_SHUTDOWN` `65535:0` is present).
3. **Egress valley-free enforcement:** Advertise **only** `64500:1000` (internal) and `64500:1100` (customer) to Transit and Peer sessions—never re-advertise `64500:1200` (peer) or `64500:1300` (transit) to other transits/peers (prevents route leaks).
4. **Egress action & scrub:** Honor `64500:5000` (suppress) and `64500:5001`/`5002` (prepend), then strip internal `64500:*` communities before sending updates externally.

### Multi-Vendor Implementation of the Community Scheme

#### Cisco IOS-XE (Prefix-Lists, Community-Lists, Route-Maps)
```ios
ip bgp-community new-format
!
ip prefix-list PFX-BOGONS seq 10 permit 0.0.0.0/8 le 32
ip prefix-list PFX-BOGONS seq 20 permit 10.0.0.0/8 le 32
ip prefix-list PFX-BOGONS seq 30 permit 127.0.0.0/8 le 32
ip prefix-list PFX-BOGONS seq 40 permit 169.254.0.0/16 le 32
ip prefix-list PFX-BOGONS seq 50 permit 172.16.0.0/12 le 32
ip prefix-list PFX-BOGONS seq 60 permit 192.168.0.0/16 le 32
ip prefix-list PFX-BOGONS seq 70 permit 224.0.0.0/3 le 32
!
ip prefix-list PFX-VALID-LEN seq 10 permit 0.0.0.0/0 ge 8 le 24
!
ip community-list expanded CL-INTERNAL-SCRUB permit ^64500:[12][0-9]{3}$
ip community-list expanded CL-ALL-INTERNAL permit ^64500:.*$
ip community-list standard CL-GSHUT permit 65535:0
ip community-list standard CL-ADVERTISE-TRANSIT permit 64500:1000
ip community-list standard CL-ADVERTISE-TRANSIT permit 64500:1100
ip community-list standard CL-TRANSIT-NOADV permit 64500:5000
ip community-list standard CL-TRANSIT-PREP1 permit 64500:5001
ip community-list standard CL-TRANSIT-PREP2 permit 64500:5002
!
! --- Transit Ingress (US-East POP 2101) ---
route-map RM-TRANSIT-IN deny 10
 match ip address prefix-list PFX-BOGONS
!
route-map RM-TRANSIT-IN permit 20
 match ip address prefix-list PFX-VALID-LEN
 match community CL-GSHUT
 set comm-list CL-INTERNAL-SCRUB delete
 set community 64500:1300 64500:2101 additive
 set local-preference 0
!
route-map RM-TRANSIT-IN permit 30
 match ip address prefix-list PFX-VALID-LEN
 set comm-list CL-INTERNAL-SCRUB delete
 set community 64500:1300 64500:2101 additive
 set local-preference 100
!
! --- Transit Egress ---
route-map RM-TRANSIT-OUT deny 10
 match community CL-TRANSIT-NOADV
!
route-map RM-TRANSIT-OUT permit 20
 match community CL-ADVERTISE-TRANSIT
 match community CL-TRANSIT-PREP2
 set as-path prepend 64500 64500
 set comm-list CL-ALL-INTERNAL delete
!
route-map RM-TRANSIT-OUT permit 30
 match community CL-ADVERTISE-TRANSIT
 match community CL-TRANSIT-PREP1
 set as-path prepend 64500
 set comm-list CL-ALL-INTERNAL delete
!
route-map RM-TRANSIT-OUT permit 40
 match community CL-ADVERTISE-TRANSIT
 set comm-list CL-ALL-INTERNAL delete
```

#### Cisco IOS-XR (RPL — Route Policy Language)
```iosxr
prefix-set PFX-BOGONS
  0.0.0.0/8 le 32,
  10.0.0.0/8 le 32,
  127.0.0.0/8 le 32,
  169.254.0.0/16 le 32,
  172.16.0.0/12 le 32,
  192.168.0.0/16 le 32,
  224.0.0.0/3 le 32
end-set
!
community-set CS-INTERNAL-SCRUB
  ios-regex '^64500:[12][0-9]{3}$'
end-set
!
community-set CS-ALL-INTERNAL
  ios-regex '^64500:.*$'
end-set
!
community-set CS-ADVERTISE-TRANSIT
  64500:1000,
  64500:1100
end-set
!
route-policy RPL-TRANSIT-IN($pop_comm)
  if destination in PFX-BOGONS or not destination in (0.0.0.0/0 ge 8 le 24) then
    drop
  endif
  delete community in CS-INTERNAL-SCRUB
  set community (64500:1300, $pop_comm) additive
  if community matches-any (65535:0) then
    set local-preference 0
  else
    set local-preference 100
  endif
  pass
end-policy
!
route-policy RPL-TRANSIT-OUT
  if not community matches-any CS-ADVERTISE-TRANSIT then
    drop
  elseif community matches-any (64500:5000) then
    drop
  endif
  if community matches-any (64500:5002) then
    prepend as-path 64500 2
  elseif community matches-any (64500:5001) then
    prepend as-path 64500 1
  endif
  delete community in CS-ALL-INTERNAL
  pass
end-policy
```

#### Juniper Junos (`policy-options`)
```junos
policy-options {
    prefix-list PFX-BOGONS {
        0.0.0.0/8;
        10.0.0.0/8;
        127.0.0.0/8;
        169.254.0.0/16;
        172.16.0.0/12;
        192.168.0.0/16;
        224.0.0.0/3;
    }
    community CM-INTERNAL-SCRUB members "^64500:[12][0-9]{3}$";
    community CM-ALL-INTERNAL members "^64500:.*$";
    community CM-GSHUT members 65535:0;
    community CM-ORIGIN-INTERNAL members 64500:1000;
    community CM-ORIGIN-CUST members 64500:1100;
    community CM-ORIGIN-TRANSIT members 64500:1300;
    community CM-POP-US-EAST members 64500:2101;
    community CM-TRANSIT-NOADV members 64500:5000;
    community CM-TRANSIT-PREP1 members 64500:5001;
    community CM-TRANSIT-PREP2 members 64500:5002;

    policy-statement POL-TRANSIT-IN {
        term REJECT-BOGONS {
            from {
                prefix-list-filter PFX-BOGONS orlonger;
            }
            then reject;
        }
        term REJECT-INVALID-LEN {
            from {
                route-filter 0.0.0.0/0 prefix-length-range /8-/24;
            }
            then next term;
        }
        term DROP-OTHER-LEN {
            then reject;
        }
        term SCRUB-AND-TAG {
            then {
                community delete CM-INTERNAL-SCRUB;
                community add CM-ORIGIN-TRANSIT;
                community add CM-POP-US-EAST;
                next term;
            }
        }
        term HONOR-GSHUT {
            from community CM-GSHUT;
            then {
                local-preference 0;
                accept;
            }
        }
        term DEFAULT-ACCEPT {
            then {
                local-preference 100;
                accept;
            }
        }
    }

    policy-statement POL-TRANSIT-OUT {
        term DROP-NON-ORIGIN-OR-CUST {
            from community [ CM-ORIGIN-INTERNAL CM-ORIGIN-CUST ];
            then next term;
        }
        term DROP-LEAKS {
            then reject;
        }
        term SUPPRESS-ON-TAG {
            from community CM-TRANSIT-NOADV;
            then reject;
        }
        term PREPEND-2X {
            from community CM-TRANSIT-PREP2;
            then {
                as-path-prepend "64500 64500";
                community delete CM-ALL-INTERNAL;
                accept;
            }
        }
        term PREPEND-1X {
            from community CM-TRANSIT-PREP1;
            then {
                as-path-prepend "64500";
                community delete CM-ALL-INTERNAL;
                accept;
            }
        }
        term NORMAL-EXPORT {
            then {
                community delete CM-ALL-INTERNAL;
                accept;
            }
        }
    }
}
```

---

## 5. Operational Hardening & Convergence Features

### Maximum-Prefix Limits
Protect router memory and TCAM from accidental full-table leaks on customer or peer sessions:
- Set the limit to ~1.5x-2x expected prefix count (e.g., `1000` for a customer announcing 300 routes; `1200000` for a full IPv4 DFZ transit session).
- Use an 80% warning threshold and a restart timer (e.g., `restart 15` minutes) so transient leaks recover automatically after the peer fixes their filter, rather than leaving the session permanently Idle.
- **IOS-XE:** `neighbor 198.51.100.2 maximum-prefix 1000 80 restart 15`
- **IOS-XR:** `maximum-prefix 1000 80 restart 15` (under neighbor address-family)
- **Junos:** `prefix-limit { maximum 1000; teardown 80 idle-timeout 15; }` (under `family inet unicast`)
- **Arista EOS:** `neighbor 198.51.100.2 maximum-routes 1000 warning-limit 80 percent`

### Graceful Restart (RFC 4724) & Long-Lived Graceful Restart (RFC 9494)
- Allows a router with separate control/data planes (NSF/NSR) to restart its BGP process while peers retain its routes as **stale** in the FIB until the `restart-time` (default 120s) and `stalepath-time` (default 360s) expire.
- **Operational caveat:** Do **not** blindly combine aggressive BFD teardown with Graceful Restart without verifying platform interaction—on several platforms, a BFD down event immediately purges stale routes (which is desirable for link failure, while Control-Plane Independent / `C-bit` BFD allows GR to survive a planned control-plane restart). Always test GR + BFD behavior in a lab on your exact NOS version.

### BGP Add-Path (RFC 7911)
- Standard BGP advertises only a single best path per prefix, causing **path hiding** behind Route Reflectors.
- Add-Path adds a 4-byte Path Identifier to each NLRI so an RR can advertise multiple paths (`send` on RR, `receive` on clients) for the same prefix.
- Enables:
  - **iBGP Multipath (ECMP)** across diverse egress routers behind an RR.
  - **BGP PIC Edge** (fast sub-second failover to a pre-programmed backup path in the FIB when a primary egress PE fails).
- **Capability negotiation:** Both peers must negotiate Add-Path capability per address-family; enabling it resets the BGP session unless dynamic capability refresh is supported.
