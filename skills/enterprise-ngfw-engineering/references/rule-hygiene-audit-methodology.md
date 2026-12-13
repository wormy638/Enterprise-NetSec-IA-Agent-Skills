# Firewall Rulebase Hygiene Audit & Safe Decommissioning Methodology

Enterprise firewall rulebases degrade over time through emergency tickets, project migrations, and staff turnover. This reference defines the formal taxonomy of rule hygiene defects, platform-specific data collection methods, and a zero-outage decommissioning workflow.

---

## 1. Rule Hygiene Defect Taxonomy

| Defect Class | Formal Definition | Security / Operational Risk | Severity |
|---|---|---|---|
| **Contradictory Shadow** | An earlier enabled rule with the **opposite** action (`allow` vs `deny`) completely subsumes a later rule's match space (src/dst zones, src/dst IPs, services/ports, apps). | **Critical**: Either an explicit `deny` rule is silently bypassed by an earlier `allow`, or a requested `allow` rule is permanently blocked. | Critical |
| **Same-Action Shadow** | An earlier enabled rule with the **same** action completely subsumes a later rule's match space. | Later rule is dead code; inflates policy table, confuses operators, and may hide missing security profiles/logging intended for the narrower rule. | High |
| **Exact Duplicate / Redundant** | Two enabled rules share identical match tuples and identical action. | Policy bloat, drift during future edits (updating one copy while leaving the other). | Medium |
| **Overly Permissive (`any-any` / Wide CIDR)** | An `allow` rule with `source=any` AND `destination=any`, or `service=any` AND `application=any`, or broad prefixes (`/0`, `/8`) without justification. | Violates least privilege; enables lateral movement and data exfiltration. | Critical / High |
| **Missing Inspection / Logging** | An `allow` rule lacks Security Profiles (IPS/AV/URL/File-Blocking) or has session-end logging disabled. | Blind spots in SIEM/SOC detection and incident response; no L7 threat prevention. | Medium / High |
| **Zero-Hit / Stale Rule** | An enabled rule has `0` hits over a full business cycle (typically 90–180 days, or at least one quarterly/annual cycle for finance/DR rules). | Unnecessary attack surface left open after application retirement. | Medium |
| **Disabled Rule Clutter** | Rules left disabled for > 30–90 days after decommissioning soak period. | Policy bloat and confusion during incident triage. | Low |

---

## 2. Vendor Hit-Count & Rulebase Export Commands

### Palo Alto PAN-OS / Panorama
- **CLI Hit Counts**:
  - `show rule-hit-count vsys vsys-name vsys1 rule-base security rules all`
  - `show rule-hit-count vsys vsys-name vsys1 rule-base nat rules all`
  - Check **Rule Usage** (`First Hit`, `Last Hit`, `Apps Seen`, `Hit Count`) in Panorama/PAN-OS GUI (`Policies -> Security -> Rule Usage`).
- **Caveat**: Rebooting or HA failover on older PAN-OS versions could reset local counters if hit-count sync is not enabled; verify `Rule Hit Count` timestamp (`last-reset-timestamp`) before trusting zero-hit findings.
- **Panorama Precedence**: Always evaluate the **effective merged rulebase** (Shared Pre + Parent DG Pre + Local DG Pre + Local + Local DG Post + Parent DG Post + Shared Post) — auditing only a single Device Group misses cross-layer shadowing.

### Fortinet FortiOS
- **CLI Hit Counts**:
  - `diagnose firewall iprope show 100004 <policy-id>` (shows hit count, byte count, and first/last used timestamps inside the active VDOM).
  - `get firewall policy` / `show firewall policy` (audit `logtraffic`, `utm-status`, `srcaddr`, `dstaddr`, `service`).
- **Caveat**: Ensure you enter the target VDOM (`config vdom` -> `edit <vdom>`) before inspecting policies. Also check `set logtraffic all` vs `set logtraffic utm` (the default `utm` only logs when a security profile triggers, hiding normal allowed flows unless changed to `all`).

### Cisco ASA / FTD
- **CLI Hit Counts (ASA & FTD LINA)**:
  - `show access-list <acl-name>` — inspect `(hitcnt=<n>)` on every ACE (Access Control Entry).
  - `show access-list <acl-name> brief` — compact hex hash and hit counts.
  - Note: Check `show version` uptime and `clear access-list <name> counters` history before trusting `hitcnt=0`.
- **FTD FMC**: Use **Policy Analysis** (Shadowed / Redundant rules report) and **Hit Counts** (must be refreshed from managed FTD devices in FMC under `Policies -> Access Control -> Hit Counts`).

---

## 3. Safe Rule Decommissioning Workflow (Zero-Outage Pattern)

Never delete a production firewall rule in a single step unless it is an active security emergency. Follow the 4-stage lifecycle:

1. **Stage 1 — Verify Observation Window (Day 0)**:
   - Confirm hit-count observation window is at least **90 days** (180+ days for quarterly/annual batch jobs, tax/audit systems, and DR failover paths).
   - Enable **session-end logging** on candidate rules if logging was previously disabled, and wait at least 30 days before proceeding.
   - Cross-check rule comments, ticket IDs, and CMDB/application owners.
2. **Stage 2 — Tag & Disable (Maintenance Window 1)**:
   - Do **not** delete yet. Tag the rule (e.g., `decom-YYYY-MM-DD`, change ticket ID) and **disable** it.
   - Take a pre-change configuration snapshot / named backup.
   - Monitor SIEM/firewall deny logs (`interzone-default` / implicit deny) for traffic matching the disabled rule's tuple.
3. **Stage 3 — Soak Period (14–30 Days)**:
   - If a legitimate business flow breaks, re-enabling a disabled rule is a 10-second rollback (preserving original position, profiles, and metadata).
4. **Stage 4 — Delete & Clean Up Orphaned Objects (Maintenance Window 2)**:
   - After zero reported incidents and zero matching deny-log hits during the soak period, delete the disabled rule and any unreferenced address/service objects.
   - Re-run the rule hygiene analyzer to confirm no new shadowing or policy gaps were introduced.

---

## 4. Expected CSV / JSON Schema for `scripts/ngfw_rule_hygiene.py`

The companion script `scripts/ngfw_rule_hygiene.py` accepts a normalized CSV or JSON export with the following fields (case-insensitive headers in CSV; extra vendor columns are preserved/ignored gracefully):

| Field | Required | Format / Example |
|---|---|---|
| `name` | Yes | Rule name or ID (`allow-web-egress`, `POL-104`) |
| `position` | Optional | Integer evaluation order (defaults to row order `1..N`) |
| `enabled` | Optional | `true`/`false` (default `true`) |
| `src_zone` | Optional | Zone/interface name(s), comma/semicolon-separated, or `any` |
| `dst_zone` | Optional | Zone/interface name(s), comma/semicolon-separated, or `any` |
| `src_addr` | Yes | IPv4/IPv6 CIDRs, IPs, `any`, or object names (`10.10.20.0/24;10.10.21.0/24`) |
| `dst_addr` | Yes | IPv4/IPv6 CIDRs, IPs, `any`, or object names (`203.0.113.10/32`) |
| `service` | Optional | `any`, `icmp`, `tcp/443`, `tcp/8000-8080`, `udp/53` (default `any`) |
| `application` | Optional | App-ID / AVC list or `any` (default `any`) |
| `action` | Yes | `allow` / `permit` / `accept` or `deny` / `drop` / `reject` |
| `hit_count` | Optional | Non-negative integer (e.g., `0`, `14820`) |
| `last_hit_days` | Optional | Days since last hit (integer or blank if never hit) |
| `security_profile` | Optional | Profile group name or `none`/blank |
| `log_enabled` | Optional | `true`/`false` (default `true`) |
