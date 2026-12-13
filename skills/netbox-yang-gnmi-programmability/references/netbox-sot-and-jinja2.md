# NetBox / Nautobot Source-of-Truth Modeling & Jinja2 Config Generation

## 1. Source-of-Truth (SoT) Data Modeling

A network Source of Truth (SoT) stores **intended state** — what the network *should* look like — rather than discovered operational state. NetBox (v3.x/v4.x) and Nautobot (v2.x) share a common lineage and cover DCIM, IPAM, Circuits, Virtualization, and Tenancy, with differences in extensibility (NetBox Event Rules & Scripts vs. Nautobot Jobs, Dynamic Groups, and the Golden Config app).

### Core Object Hierarchy

Model infrastructure top-down so every interface IP and BGP session has unambiguous parent context:

| Domain | Core Objects | Modeling Guidance |
|---|---|---|
| Organization | Region → Site Group → Site → Location → Rack | Use `Site` as the primary failure/deployment domain (e.g., `iad-dc1`, `fra-pop2`). |
| DCIM | Manufacturer → Device Type → Device Role → Platform → Device | Map `Platform` `slug` (e.g., `cisco_iosxe`, `arista_eos`, `juniper_junos`) directly to Netmiko/NAPALM/Scrapli/Nornir driver names and Jinja2 template directories. |
| Connectivity | Interface, Front/Rear Port, Cable, LAG (`lag`), VLAN, VRF | Model LAG parent (`Port-Channel1` / `ae0`) first, then assign member interfaces to it. Mark `mgmt_only: true` on out-of-band management interfaces so templates never strip OOB access. |
| IPAM | Aggregate → Prefix → IP Address → VRF → Route Target | Always assign `primary_ip4` (or `primary_ip6`) on the `Device` object — automation inventories use this as `ansible_host` / target endpoint. |
| Extensibility | Custom Fields, Config Contexts, Tags | Keep schema extensions minimal and typed (see below). |

### Custom Fields vs. Config Contexts vs. Tags

Choosing the wrong extension mechanism creates brittle templates:

- **Custom Fields**: Strongly typed, per-object scalar or list attributes indexed for filtering (e.g., `bgp_asn` as integer on `Device` or `Site`, `isis_net` as string on `Device`, `deployment_ring` as selection `canary|prod`). Validated on write by the API.
- **Config Contexts**: Hierarchical JSON/YAML dictionaries merged dynamically onto devices by scope (Region, Site, Role, Platform, Tenant, Tag) using explicit `weight` precedence (default `1000`; higher weight wins). Ideal for shared policy data: NTP/Syslog/DNS servers, AAA/TACACS groups, SNMP/telemetry collector targets, QoS maps, and BGP community tables.
  - **Precedence rule**: Global defaults (`weight: 500`) → Region/Site overrides (`weight: 1000`) → Role overrides (`weight: 1500`) → Device-local `local_context_data` (always wins).
- **Tags**: Lightweight boolean labels for grouping, filtering, and webhook triggers (e.g., `golden-config-managed`, `gnmi-enabled`, `bgp-evpn-leaf`, `change-freeze`). Do not encode key-value data in tags (avoid `asn:65001`).

### NetBox vs. Nautobot Differences to Account For

| Capability | NetBox (v4.x) | Nautobot (v2.x) |
|---|---|---|
| API Auth Header | `Authorization: Token <token>` (v4.x also supports v2 tokens `Bearer nbt_...`) | `Authorization: Token <token>` |
| Status Model | Choice field (`active`, `staged`, `planned`, `offline`) | Dedicated `Status` model (`status__name=Active`) |
| Device Role Endpoint | `/api/dcim/device-roles/` | `/api/extras/roles/` (unified Role model in v2.x) |
| Event Automation | Event Rules (`extras.EventRule`) + Webhooks + Custom Scripts | Webhooks + Jobs (`nautobot.apps.jobs`) + Job Hooks |
| Golden Config / Drift | Community plugins or external CI (Nornir/Ansible/NAPALM) | Official `nautobot-golden-config` app (Backup → Intended → Compliance → Remediation) |

---

## 2. REST & GraphQL APIs and `pynetbox`

### REST API Best Practices

- **Pagination**: Always follow the `next` URL or pass `limit=100` (avoid `limit=0` on large tables — it can exhaust server memory or hit reverse-proxy timeouts).
- **Brief mode**: Use `?brief=true` for lightweight lookups when you only need `id`, `url`, `name`, and `display`.
- **Filtering**: Push filters to the server (`?site=iad-dc1&role=leaf&status=active&tag=golden-config-managed`) instead of fetching all devices and filtering in Python.
- **Idempotent writes**: Look up by natural key (`name` + `site`, or `address` + `vrf`) before `POST`; use `PATCH` for partial updates rather than `PUT`.

### GraphQL API (`/graphql/`)

GraphQL eliminates the REST N+1 problem when building a device's full rendering context (device + platform + site + interfaces + assigned IPs + VLANs + config context in a single round-trip):

```graphql
query DeviceRenderContext($site: String!, $status: String!) {
  device_list(filters: { site: { slug: { exact: $site } }, status: { exact: $status } }) {
    name
    serial
    platform { slug }
    role { slug }
    site { slug }
    primary_ip4 { address }
    config_context
    custom_fields
    tags { slug }
    interfaces {
      name
      enabled
      mtu
      description
      mgmt_only
      mode
      untagged_vlan { vid name }
      tagged_vlans { vid name }
      ip_addresses {
        address
        vrf { name rd }
      }
    }
  }
}
```

> **Version note**: NetBox v4.0+ migrated GraphQL from Graphene to Strawberry, changing filter syntax from `device_list(site: "iad-dc1")` to structured `filters: { site: { slug: { exact: "iad-dc1" } } }`. Nautobot v2.x uses Graphene-style filter arguments (`devices(site: "iad-dc1")`). Always check `/graphql/` schema introspection against your running version.

### `pynetbox` Usage Patterns

```python
import os
import pynetbox

nb = pynetbox.api(
    url=os.environ["NETBOX_URL"],
    token=os.environ["NETBOX_TOKEN"],
)
# Enforce TLS verification (default True); pass CA bundle path for private PKI
nb.http_session.verify = os.environ.get("NETBOX_CA_BUNDLE", True)

# Fetch active leaf switches at a site (returns RecordSet iterator)
devices = nb.dcim.devices.filter(site="iad-dc1", role="leaf", status="active")
for dev in devices:
    # Batch-fetch interfaces per device (or fetch all site interfaces once and group by device.id)
    ifaces = list(nb.dcim.interfaces.filter(device_id=dev.id))
    print(f"{dev.name}: {dev.primary_ip4} ({len(ifaces)} interfaces)")
```

**Performance tip**: For >50 devices, fetch `nb.dcim.interfaces.filter(site="iad-dc1")` and `nb.ipam.ip_addresses.filter(device_id=[...])` in bulk and index by `device.id` / `assigned_object_id` in memory instead of calling `.filter()` inside a per-device loop.

---

## 3. Event-Driven Automation (Webhooks & Event Rules)

In NetBox v3.7+/v4.x, **Event Rules** decouple trigger conditions from actions (Webhooks, Scripts, or Notification Groups):

1. **Condition**: Match `dcim.device` or `dcim.interface` or `ipam.ipaddress` on `object_updated` where `status == "active"` and tag contains `golden-config-managed`.
2. **Action**: POST signed JSON payload (`X-Hook-Signature` HMAC-SHA512 using a shared secret) to a CI/CD trigger (GitLab/GitHub Actions dispatch, AWX/EDA webhook, or internal orchestrator).
3. **Debounce & Safety**:
   - **Never** let a single webhook push directly to production without a diff gate.
   - Route webhooks to a pipeline that: (a) opens a PR with rendered intended config + compliance diff, or (b) triggers a read-only drift check and alerts Slack/PagerDuty if drift is detected.
   - Deduplicate burst edits (e.g., bulk CSV import updating 200 interfaces) using a 30–60s queue/debounce window keyed by `device_id`.

---

## 4. Golden Config & Drift Remediation Pattern

The standard four-stage Golden Config loop (implemented natively in `nautobot-golden-config` or in CI with Nornir + NAPALM/Scrapli/NetBox):

1. **Backup**: Pull running configs on a schedule (e.g., hourly/daily), scrub volatile lines (timestamps, NTP clock-period, encrypted secret salts if normalized), and commit to a Git repository.
2. **Intended**: Render target configs from SoT data + version-controlled Jinja2 templates.
3. **Compliance (Diff)**: Compare Backup vs. Intended per feature block (e.g., `ntp`, `snmp`, `aaa`, `interfaces`, `bgp`) using hierarchical diff tools (`hier_config` or `netutils.config.compliance`). Produce a per-device, per-feature compliance report (`compliant` / `non-compliant` / `missing`).
4. **Remediation**:
   - Generate ordered remediation commands (`hier_config` handles parent/child ordering and negation rules such as `no ip address` before changing VRF).
   - Stage changes behind a change-control approval gate, push via NETCONF `confirmed-commit` or candidate replace, verify post-checks, and re-run Compliance to confirm zero drift.

---

## 5. Jinja2 Config Generation Architecture

### Recommended Directory Layout

```text
templates/
├── macros/
│   ├── ip_helpers.j2          # CIDR -> IP/mask, prefix-list formatting
│   └── bgp_helpers.j2         # Peer-group and route-map macros
├── cisco_iosxe/
│   ├── base.j2                # Master entrypoint including feature partials
│   ├── system.j2              # Hostname, NTP, DNS, AAA, logging
│   ├── interfaces.j2          # Loopbacks, routed links, SVIs, LAGs
│   └── bgp.j2                 # Underlay/overlay BGP
├── arista_eos/
│   └── base.j2
└── juniper_junos/
    └── base.j2
```

### Strict Environment Settings

Always instantiate Jinja2 with `StrictUndefined`, `trim_blocks=True`, and `lstrip_blocks=True`:

```python
from jinja2 import Environment, FileSystemLoader, StrictUndefined

env = Environment(
    loader=FileSystemLoader("templates"),
    undefined=StrictUndefined,   # Fail loud on missing SoT keys instead of rendering blank CLI!
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)
```

> **Why `StrictUndefined` is mandatory**: Without it, a missing `bgp_asn` custom field silently renders `router bgp ` — invalid or destructive CLI that only fails mid-push.

### Modular Macro Pattern (`macros/ip_helpers.j2`)

```jinja2
{# Render Cisco-style "ip address <addr> <mask>" from CIDR string #}
{% macro ipv4_address_cmd(cidr) -%}
{%- set parts = cidr.split('/') -%}
{%- set prefixlen = parts[1] | int -%}
{%- set mask_map = {
  32: '255.255.255.255', 31: '255.255.255.254', 30: '255.255.255.252',
  29: '255.255.255.248', 28: '255.255.255.240', 27: '255.255.255.224',
  26: '255.255.255.192', 25: '255.255.255.128', 24: '255.255.255.0'
} -%}
ip address {{ parts[0] }} {{ mask_map[prefixlen] }}
{%- endmacro %}
```

In production Python environments, register a custom filter backed by `ipaddress.IPv4Interface(cidr)` so any prefix length `/0`–`/32` converts cleanly without a lookup table.

### Template Testing Strategy (CI Gate)

1. **Schema validation**: Validate extracted SoT JSON against a Pydantic or JSON Schema model before rendering (catches missing `primary_ip4`, invalid ASNs, duplicate IPs).
2. **Golden-snapshot unit tests (`pytest`)**: Render templates against fixture JSON files for each platform/role and assert exact equality against reviewed golden `.cfg` files.
3. **Syntax & semantic checks**:
   - Check for forbidden patterns (unresolved `{{`, `None`, empty `description `, plaintext passwords).
   - Validate rendered configs in Batfish or Containerlab (cEOS, vJunos, IOS-XRd) before production change windows.
