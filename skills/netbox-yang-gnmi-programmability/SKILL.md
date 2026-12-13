---
name: netbox-yang-gnmi-programmability
description: "Models network state in NetBox or Nautobot as a Source of Truth, generates device configurations with Jinja2, manages devices via NETCONF, RESTCONF, YANG, and gNMI/gNOI, and builds OpenConfig streaming telemetry pipelines. Use when designing SoT schemas, writing pynetbox or GraphQL integrations, templating configs, automating NETCONF/RESTCONF/gNMI changes, or deploying gnmic and Telegraf telemetry collectors."
category: devops
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/netbox-yang-gnmi-programmability
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [networking, netbox, nautobot, yang, netconf, restconf, gnmi, gnoi, openconfig, telemetry, jinja2, automation]
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---

# NetBox, YANG, NETCONF/RESTCONF, and gNMI Programmability

This skill guides production network automation across the full intent-to-telemetry lifecycle: modeling intended state in NetBox or Nautobot as a Source of Truth (SoT), rendering deterministic configurations with Jinja2, pushing validated transactional changes over NETCONF, RESTCONF, or gNMI, and streaming OpenConfig operational telemetry into Prometheus, InfluxDB, or Kafka. It emphasizes multi-vendor accuracy across Cisco IOS-XE, IOS-XR, NX-OS, Arista EOS, and Juniper Junos while enforcing strict change-safety guardrails.

## When to Use

- Designing or auditing a NetBox (v3.x/v4.x) or Nautobot (v2.x) DCIM/IPAM schema, custom fields, config contexts, tags, or event-driven webhook/event-rule pipelines.
- Extracting structured device inventories via NetBox REST API, GraphQL, or `pynetbox`, and rendering vendor configurations with Jinja2 templates and macros.
- Implementing golden-config compliance checks and drift remediation loops.
- Inspecting YANG models (`pyang -f tree`) and deciding between OpenConfig, IETF, and vendor-native models.
- Automating configuration reads/writes with NETCONF (`ncclient`, `candidate`, `confirmed-commit`), RESTCONF (RFC 8040), or gNMI (`Get`/`Set`) and operational RPCs with gNOI.
- Building OpenConfig streaming telemetry pipelines using `gnmic` or Telegraf (`inputs.gnmi`) into Prometheus, InfluxDB, or Kafka.

## When Not to Use

- **Pure routing/switching protocol design** (e.g., BGP EVPN/VXLAN fabric design, OSPF/IS-IS convergence tuning, MPLS/SR-TE) without an automation or telemetry focus — use dedicated routing, campus/DC fabric, or MPLS skills instead.
- **CLI screen-scraping over legacy SSH** (Netmiko/Paramiko/TextFSM) on platforms that lack YANG, NETCONF, RESTCONF, or gNMI support.
- **Cloud-native VPC/Transit Gateway IaC** (Terraform/Bicep for AWS/Azure/GCP networking) — use cloud networking or IaC skills rather than device YANG programmability.
- **Firewall policy authoring or NGFW security rule reviews** — use firewall/security policy skills unless specifically automating them via NetBox + RESTCONF/gNMI.

## Operating Rules

1. **Read-only discovery first**: Always run capability discovery (`<hello>` / `gnmic capabilities` / `GET /restconf/data/ietf-yang-library:modules-state`), filtered `<get-config>`, or `gnmic get` before proposing any state mutation.
2. **Never push directly to production without guardrails**: Every production write requires: (a) a pre-change state capture (config backup + operational baselines), (b) a peer-reviewed diff, (c) an explicit maintenance window, and (d) an automated rollback timer.
3. **Prefer atomic rollback primitives**:
   - **NETCONF**: Lock `candidate`, run `<validate>`, and use `commit confirmed` (`:confirmed-commit:1.1`, e.g., 180–300s timeout) with an automated post-check before sending the confirming `<commit/>`.
   - **CLI / Golden Config**: Prefer `configure replace` (IOS-XE/EOS), `commit confirmed` (Junos/IOS-XR), or checkpoint rollback (`rollback running-config checkpoint <name>` on NX-OS).
   - **RESTCONF**: Remember RFC 8040 writes commit immediately to `running` without a rollback timer; avoid RESTCONF for high-risk routing or management-plane changes unless wrapped in a platform checkpoint.
4. **Redact secrets everywhere**: Read API tokens and device credentials exclusively from environment variables or a secrets manager (`NETBOX_TOKEN`, `NETCONF_PASS`, `GNMI_PASS`). Never hardcode tokens, passwords, or private keys in templates, CLI flags, logs, or Git.
5. **Enforce TLS verification**: Never ship `--insecure`, `--skip-verify`, or `verify=False` to production. Pin an internal CA bundle (`--tls-ca` / `NETBOX_CA_BUNDLE`) and use mTLS where supported.
6. **State platform and version assumptions explicitly**: YANG module coverage, `ON_CHANGE` telemetry support, NETCONF `:confirmed-commit:1.1`, and gNMI ports vary by OS version (e.g., IOS-XE 17.6+, IOS-XR 7.x, NX-OS 10.x, Arista EOS 4.27+, Junos 21.x+). Call out version prerequisites up front.

## Core Concepts

### 1. NetBox / Nautobot Source-of-Truth Modeling
- **DCIM & IPAM Hierarchy**: Model `Region → Site → Location → Rack → Device` with explicit `Platform` slugs matching automation drivers (`arista_eos`, `cisco_iosxe`, `juniper_junos`), `Interface` objects (`mgmt_only: true` for OOB interfaces so templates never delete management access), and `primary_ip4`/`primary_ip6` assigned on each `Device`.
- **Extensibility Boundaries**:

| Mechanism | Best Used For | Avoid Using For |
|---|---|---|
| **Custom Fields** | Typed per-object scalars/selections (`bgp_asn`, `isis_net`, `deployment_ring`) indexed for API filtering. | Large nested JSON blobs or shared site-wide policies. |
| **Config Contexts** | Hierarchical JSON/YAML policy dictionaries merged by scope & `weight` (global → site → role → device `local_context_data`) for NTP, syslog, AAA, QoS, and telemetry targets. | Per-interface IPs or primary topology links (use native DCIM/IPAM models). |
| **Tags** | Lightweight boolean labels for inventory slicing and Event Rule triggers (`golden-config-managed`, `gnmi-enabled`, `change-freeze`). | Encoding key-value data (avoid `asn:64501`). |

- **APIs & Automation Hooks**: Use paginated REST (`/api/dcim/devices/`) or single-round-trip GraphQL (`/graphql/`) via `pynetbox` or HTTP clients. Pair NetBox **Event Rules** (v3.7+/v4.x) or Nautobot **Webhooks/Jobs** with a debounced CI/CD pipeline (never direct webhook-to-device pushes) to run the 4-stage **Golden Config** loop: *Backup → Intended → Compliance Diff → Approved Remediation*. See [references/netbox-sot-and-jinja2.md](references/netbox-sot-and-jinja2.md).

### 2. Jinja2 Config Generation from SoT Data
- Structure templates by platform (`templates/<platform>/base.j2` including modular feature partials) with reusable macros in `templates/macros/`.
- Always initialize Jinja2 with `undefined=StrictUndefined`, `trim_blocks=True`, and `lstrip_blocks=True` so missing SoT attributes fail loudly during CI rather than rendering broken CLI.
- Gate every template change with schema validation (Pydantic/JSON Schema), `pytest` golden-snapshot diffs, and syntax/lab verification (Containerlab/Batfish).

### 3. YANG, NETCONF, and RESTCONF
- **YANG Model Selection**: Use **OpenConfig** for vendor-neutral telemetry and baseline config (interfaces, BGP, system), **IETF** for standard NETCONF/RESTCONF plumbing (`ietf-interfaces`, `ietf-yang-library`), and **Vendor Native** where OpenConfig lacks a required feature or vendor deviations restrict leaves. Inspect exact target schemas with `pyang -f tree`.
- **NETCONF (RFC 6241)**: SSH port `830`, XML RPCs (`<get>`, `<get-config>`, `<edit-config>`, `<lock>`, `<validate>`, `<commit>`). Always filter reads (subtree or XPath) and target `candidate` + `:confirmed-commit:1.1` when advertised.
- **RESTCONF (RFC 8040)**: HTTPS port `443`, `application/yang-data+json`. `GET` reads (`?content=config|nonconfig`), `PATCH` merges, `PUT` replaces the entire target resource, `POST` creates or runs `/operations` RPCs, `DELETE` removes. Percent-encode `/` in list keys (`GigabitEthernet1%2F0%2F1`). See [references/netconf-restconf-yang.md](references/netconf-restconf-yang.md).

### 4. gNMI, gNOI, and OpenConfig Streaming Telemetry
- **gNMI RPCs**: `Capabilities` (discover models/encodings), `Get` (unary read), `Set` (atomic `delete` → `replace` → `update` transaction), and `Subscribe` (`STREAM`, `ONCE`, `POLL`).
- **Stream Modes**: Use `SAMPLE` (e.g., `15s`–`60s`) for counters, DOM optics, and CPU/memory; use `ON_CHANGE` (with `heartbeat-interval`) for BGP session state, interface `oper-status`, and hardware alarms; use `TARGET_DEFINED` for mixed containers.
- **gNOI**: Operational RPCs over the same gRPC/TLS channel (`System.Ping`/`Reboot`, `Cert.Rotate`, `File.Put`, `OS.Install`, `BGP.ClearBGPNeighbor`). Verify per-platform RPC support before relying on it.
- **Telemetry Pipeline**: Dial-in collectors (`gnmic` or Telegraf `[[inputs.gnmi]]`) subscribe to OpenConfig paths over TLS/mTLS and fan out to **Prometheus** (metrics/alerting), **InfluxDB** (high-resolution time-series), and **Kafka** (event bus/anomaly detection). Never stream full RIB/AFT tables into Prometheus. See [references/gnmi-gnoi-telemetry-pipeline.md](references/gnmi-gnoi-telemetry-pipeline.md).

### 5. Protocol Selection Matrix

| Protocol | Transport / Default Port | Encoding | Transaction & Rollback | Primary Production Role |
|---|---|---|---|---|
| **NETCONF** (RFC 6241) | SSH / TCP `830` | XML | `:candidate`, `:validate`, `:confirmed-commit:1.1` | High-safety transactional config pushes and full/filtered config reads. |
| **RESTCONF** (RFC 8040) | HTTPS / TCP `443` | JSON (`yang-data+json`) / XML | Stateless immediate commit (no built-in confirm timer) | Lightweight CRUD integrations, web/CI hooks, and low-risk reads/RPCs. |
| **gNMI** | HTTP/2 + gRPC + TLS (vendor ports) | Protobuf / `JSON_IETF` | Atomic `Set` (`delete` → `replace` → `update`) | High-frequency OpenConfig streaming telemetry (`Subscribe`) and modern config pushes. |
| **gNOI** | HTTP/2 + gRPC + TLS (same as gNMI) | Protobuf | RPC-specific | Operational actions: `Ping`, `Traceroute`, `Cert.Rotate`, `File.Put`, `OS.Install`, `ClearBGPNeighbor`. |

## Workflows

### Workflow 1: Model Intent in NetBox & Export Normalized Inventory
1. Define required `Site`, `Device Role`, `Platform` (matching automation slugs), `Custom Fields` (`bgp_asn`), and `Config Contexts` (NTP/syslog/telemetry endpoints) in NetBox.
2. Assign `mgmt_only: true` on OOB management interfaces and set `primary_ip4` on every target device.
3. Extract inventory via GraphQL (`/graphql/`) or batch-paginated REST (`/api/dcim/devices/`, `/api/dcim/interfaces/`, `/api/ipam/ip-addresses/`) using `scripts/netbox_inventory_exporter.py` or `pynetbox`.
4. Validate exported JSON against your schema (non-null `primary_ip4`, valid private/doc ASNs, no duplicate interface IPs) before rendering.

### Workflow 2: Render & Validate Golden Configs with Jinja2
1. Render per-device intended configs from the validated JSON inventory using `StrictUndefined` templates and shared macros.
2. Run automated checks: verify no unresolved `{{`, `None`, or plaintext secrets; compare against golden snapshots in `pytest`.
3. Pull live running backups (read-only) and compute hierarchical compliance diffs (`hier_config` / `netutils`) per feature block.
4. Generate an ordered remediation plan and open a change request with the exact diff and rollback plan.

### Workflow 3: Push Validated Changes via NETCONF (`confirmed-commit`) or gNMI `Set`
1. **Pre-checks**: Capture current running config, interface oper-status, and BGP/IGP neighbor counts.
2. **Capability check**: Confirm `:candidate:1.0` and `:confirmed-commit:1.1` (NETCONF) or run `gnmic capabilities` (gNMI).
3. **Stage & validate**:
   - NETCONF: `lock("candidate")` → `discard_changes()` → `edit_config(target="candidate", error_option="rollback-on-error")` → `validate("candidate")`.
   - gNMI: Dry-run payload structure against `pyang` / lab target, then submit a single atomic `gnmic set` RPC.
4. **Commit with safety net**: Execute `commit(confirmed=True, timeout="180")`, run automated reachability and BGP/interface post-checks, and send the confirming `commit()` only if all post-checks pass (otherwise let the timer roll back or call `cancel_commit()`).

### Workflow 4: Deploy an OpenConfig Streaming Telemetry Pipeline
1. Enable gNMI with valid PKI certificates on target devices (see Configuration Examples).
2. Verify reachability and model support from the collector host with `gnmic capabilities` and a short interactive `gnmic subscribe`.
3. Separate high-frequency `SAMPLE` paths (counters) from `ON_CHANGE` paths (BGP/link state) in `gnmic.yaml` or `telegraf.conf`.
4. Configure outputs (Prometheus with `expiration >= 3x sample-interval`, InfluxDB batching, or Kafka SASL/TLS), verify metrics ingestion in Prometheus/Grafana, and alert on collector target-disconnect events.

## Configuration Examples

All examples use RFC 5737 / RFC 3849 documentation prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and documentation ASNs (`64500`–`64511`).

### 1. Enabling NETCONF, RESTCONF, and gNMI (Multi-Vendor)

**Cisco IOS-XE (17.6+, Network Advantage/DNA Advantage for `gnxi`)**
```text
netconf-yang
!
ip http secure-server
ip http authentication local
restconf
!
gnxi
gnxi secure-init
gnxi secure-trustpoint TP-NET-TELEMETRY
gnxi secure-server
```

**Arista EOS (4.27+)**
```text
management api netconf
   transport ssh default
      vrf MGMT
!
management api gnmi
   transport grpc default
      ssl profile GNMI-TLS-PROFILE
      vrf MGMT
      port 6030
   provider eos-native
```

**Juniper Junos (21.x+)**
```text
set system services netconf ssh
set system services extension-service request-response grpc ssl port 32767
set system services extension-service request-response grpc ssl local-certificate GNMI-SERVER-CERT
set system services extension-service request-response grpc max-connections 4
```

**Cisco IOS-XR (7.x)**
```text
netconf-yang agent
 ssh
!
ssh server netconf vrf MGMT
!
grpc
 port 57400
 vrf MGMT
 tls-cipher default
!
```

**Cisco NX-OS (10.x)**
```text
feature netconf
feature restconf
feature grpc
grpc port 50051
grpc certificate TP-NET-TELEMETRY
```

### 2. NetBox GraphQL Query & `pynetbox` Batch Extraction

**GraphQL (`/graphql/`, NetBox v4.x Strawberry filter syntax)**
```graphql
query ActiveSiteDevices($site: String!) {
  device_list(filters: { site: { slug: { exact: $site } }, status: { exact: "active" } }) {
    name
    platform { slug }
    role { slug }
    primary_ip4 { address }
    custom_fields
    config_context
    interfaces {
      name
      enabled
      mgmt_only
      mtu
      description
      ip_addresses { address vrf { name } }
    }
  }
}
```

**`pynetbox` Batch Fetch (avoids N+1 per-device REST loops)**
```python
import os
import pynetbox

nb = pynetbox.api(url=os.environ["NETBOX_URL"], token=os.environ["NETBOX_TOKEN"])
nb.http_session.verify = os.environ.get("NETBOX_CA_BUNDLE", True)

devices = list(nb.dcim.devices.filter(site="iad-dc1", role="leaf", status="active"))
device_ids = [d.id for d in devices]
interfaces = list(nb.dcim.interfaces.filter(device_id=device_ids))
ip_addrs = list(nb.ipam.ip_addresses.filter(device_id=device_ids))
```

### 3. Jinja2 Template with Macro (IOS-XE / EOS Interface & BGP Rendering)

```jinja2
{# templates/macros/ip_helpers.j2 #}
{% macro render_ips(ip_list) -%}
{% for ip in ip_list %}
{% if ip.family == 4 %}
 ip address {{ ip.host }} {{ ip.netmask }}
{% else %}
 ipv6 address {{ ip.address }}
{% endif %}
{% endfor %}
{%- endmacro %}

{# templates/cisco_iosxe/interfaces.j2 #}
{% from 'macros/ip_helpers.j2' import render_ips %}
{% for iface in device.interfaces if not iface.mgmt_only %}
interface {{ iface.name }}
{% if iface.description %}
 description {{ iface.description }}
{% endif %}
{% if iface.mtu %}
 mtu {{ iface.mtu }}
{% endif %}
{{ render_ips(iface.ip_addresses) }}
{% if iface.enabled %}
 no shutdown
{% else %}
 shutdown
{% endif %}
!
{% endfor %}
```

### 4. NETCONF `confirmed-commit` Snippet (`ncclient`)

```python
import os
from ncclient import manager

PAYLOAD = """
<config>
  <interfaces xmlns="http://openconfig.net/yang/interfaces">
    <interface>
      <name>Loopback0</name>
      <config>
        <name>Loopback0</name>
        <description>SOT-MANAGED-LOOPBACK</description>
      </config>
    </interface>
  </interfaces>
</config>
"""

with manager.connect(
    host="192.0.2.21", port=830,
    username=os.environ["NETCONF_USER"], password=os.environ["NETCONF_PASS"],
    hostkey_verify=True, device_params={"name": "iosxe"},
) as m:
    with m.locked("candidate"):
        m.discard_changes()
        m.edit_config(target="candidate", config=PAYLOAD, error_option="rollback-on-error")
        m.validate(source="candidate")
        m.commit(confirmed=True, timeout="180")
        # Run post-checks here before confirming:
        m.commit()
```

### 5. RESTCONF `curl` Read & `PATCH` (Cisco IOS-XE)

```bash
# Read operational interface state (percent-encode '/' in list keys as %2F)
curl --cacert /etc/pki/net-ca.pem -u "$NET_USER:$NET_PASS" \
  -H "Accept: application/yang-data+json" \
  "https://192.0.2.21/restconf/data/ietf-interfaces:interfaces-state/interface=GigabitEthernet1%2F0%2F1"

# Partial merge update on Loopback0 using PATCH (never PUT for partial edits)
curl --cacert /etc/pki/net-ca.pem -u "$NET_USER:$NET_PASS" \
  -X PATCH \
  -H "Content-Type: application/yang-data+json" \
  -H "Accept: application/yang-data+json" \
  -d '{"ietf-interfaces:interface":{"name":"Loopback0","description":"SOT-MANAGED-LOOPBACK"}}' \
  "https://192.0.2.21/restconf/data/ietf-interfaces:interfaces/interface=Loopback0"
```

### 6. YANG Tree Inspection (`pyang`) & `gnmic` Interactive CLI

```bash
# Inspect OpenConfig interface subtrees before writing paths
pyang -f tree --tree-depth 4 -p ./openconfig/release/models openconfig-interfaces.yang

# Discover gNMI capabilities & encodings on Arista EOS (port 6030)
gnmic -a 192.0.2.11:6030 -u "$GNMI_USER" -p "$GNMI_PASS" \
  --tls-ca /etc/pki/net-ca.pem capabilities

# Unary Get of OpenConfig interface state
gnmic -a 192.0.2.11:6030 -u "$GNMI_USER" -p "$GNMI_PASS" \
  --tls-ca /etc/pki/net-ca.pem \
  get --type state --encoding json_ietf \
  --path "/interfaces/interface[name=Ethernet1]/state"

# Atomic Set update on Loopback0 description
gnmic -a 192.0.2.11:6030 -u "$GNMI_USER" -p "$GNMI_PASS" \
  --tls-ca /etc/pki/net-ca.pem \
  set --update-path "/interfaces/interface[name=Loopback0]/config/description" \
      --update-value "GNMI-MANAGED-LOOPBACK"
```

### 7. `gnmic` & Telegraf Streaming Telemetry Collector Configs

**`gnmic.yaml` (Prometheus + InfluxDB + Kafka fan-out)**

```yaml
username: ${GNMI_USER}
password: ${GNMI_PASS}
encoding: json_ietf
tls-ca: /etc/pki/net-ca.pem
targets:
  "leaf-01.iad:6030":
    address: 192.0.2.11:6030
    tags: ["site=iad-dc1", "role=leaf"]
subscriptions:
  if-counters:
    paths: ["/interfaces/interface/state/counters"]
    stream-mode: sample
    sample-interval: 15s
    outputs: ["prom-out"]
  bgp-state:
    paths: ["/network-instances/network-instance/protocols/protocol/bgp/neighbors/neighbor/state/session-state"]
    stream-mode: on_change
    heartbeat-interval: 300s
    outputs: ["prom-out", "kafka-out"]
outputs:
  prom-out:
    type: prometheus
    listen: ":9804"
    metric-prefix: gnmi
    expiration: 120s
  influx-out:
    type: influxdb
    url: "https://influx.example.internal:8086"
    org: "neteng"
    bucket: "openconfig_telemetry"
    token: ${INFLUX_TOKEN}
    batch-size: 1000
    flush-timer: 5s
  kafka-out:
    type: kafka
    address: "kafka-01.example.internal:9093"
    topic: "net.telemetry.openconfig"
    format: event
```

**Telegraf `[[inputs.gnmi]]` (`telegraf.conf`)**
```toml
[[inputs.gnmi]]
  addresses = ["192.0.2.11:6030", "192.0.2.12:57400"]
  username = "${GNMI_USER}"
  password = "${GNMI_PASS}"
  encoding = "json_ietf"
  enable_tls = true
  tls_ca = "/etc/pki/net-ca.pem"

  [[inputs.gnmi.subscription]]
    name = "interface_counters"
    origin = "openconfig-interfaces"
    path = "/interfaces/interface/state/counters"
    subscription_mode = "sample"
    sample_interval = "15s"

  [[inputs.gnmi.subscription]]
    name = "bgp_state"
    origin = "openconfig-network-instance"
    path = "/network-instances/network-instance/protocols/protocol/bgp/neighbors/neighbor/state/session-state"
    subscription_mode = "on_change"

[[outputs.prometheus_client]]
  listen = ":9273"
  metric_version = 2
```

## Verification & Troubleshooting

### Vendor Operational Verification Commands

| Platform | Verification Commands | Healthy Output Indicator |
|---|---|---|
| **Cisco IOS-XE (17.x)** | `show platform software yang-management process`<br>`show netconf-yang sessions`<br>`show gnxi state` | `confd`, `nesd`, `syncfd`, `ndbmand`, `gnxi` all `Running`; `gnxi` secure server `Up` on port `9339`. |
| **Arista EOS (4.27+)** | `show management api gnmi`<br>`show management api netconf` | `Server: running`, `SSL Profile: GNMI-TLS-PROFILE`, `Port: 6030`, active client count > 0. |
| **Juniper Junos (21.x+)** | `show system connections \| match "830\|32767"`<br>`show system users`<br>`show system processes extensive \| match jsd` | `LISTEN` sockets on `830` (NETCONF) and `32767` (gRPC/gNMI); `jsd` process active. |
| **Cisco IOS-XR (7.x)** | `show netconf-yang clients`<br>`show grpc status`<br>`show telemetry model-driven subscription` | gRPC `Operational Status: Up`, `Transport: TLS`, `Port: 57400`; subscriptions `Active`. |
| **Cisco NX-OS (10.x)** | `show feature \| include "netconf\|restconf\|grpc"`<br>`show telemetry transport all` | `netconf`, `restconf`, `grpc` all `enabled`; active gRPC transport sessions `Connected`. |
| **Collector / CLI** | `gnmic -a 192.0.2.11:6030 --tls-ca /etc/pki/net-ca.pem capabilities`<br>`pyang -f tree openconfig-interfaces.yang` | Lists supported OpenConfig models, `JSON_IETF` encoding, and gNMI version (e.g., `0.7.0`+). |

### Troubleshooting Matrix

| Symptom | Likely Cause | Check | Fix |
|---|---|---|---|
| `ncclient` raises `CapabilityError` or `RPCError: lock-denied` | Another session holds the `candidate` lock, or device lacks `:candidate` | `show netconf-yang sessions` (IOS-XE) / `show system users` (Junos) | Clear stale session or serialize CI pipelines per device; verify `<hello>` capabilities. |
| RESTCONF `404 Not Found` on interface path | Unencoded `/` in interface name (e.g., `GigabitEthernet1/0/1`) | Inspect request URL and `ietf-interfaces` list key | Percent-encode `/` as `%2F` (`GigabitEthernet1%2F0%2F1`). |
| `gnmic` fails with `x509: certificate signed by unknown authority` | Missing CA bundle or SAN mismatch on device cert | `openssl s_client -connect 192.0.2.11:6030 -showcerts` | Pass `--tls-ca /etc/pki/net-ca.pem` and reissue device cert with IP/FQDN SAN. |
| `gnmic subscribe` returns `Unimplemented` / `InvalidArgument` | Path does not support `ON_CHANGE` on target OS, or wrong origin | Test path with `gnmic get` and `gnmic capabilities` | Switch subscription to `SAMPLE` or `TARGET_DEFINED`, or add explicit origin (`openconfig:`). |
| Prometheus metrics disappear between scrapes | `gnmic` output `expiration` shorter than `sample-interval` or `heartbeat-interval` | Check `gnmic.yaml` `outputs.<name>.expiration` | Set `expiration` ≥ 3× `sample-interval` (and ≥ 2× `heartbeat-interval`). |
| Jinja2 renders empty CLI lines (`router bgp `) | Default Jinja2 `Undefined` silently renders missing SoT keys as `""` | Inspect template environment constructor | Enforce `undefined=StrictUndefined` and validate SoT JSON schema before render. |

## Common Pitfalls

- **Unfiltered NETCONF `<get>` in production**: Dumping the full operational datastore on a core router can spike control-plane CPU and time out the session. Always apply a subtree or XPath filter.
- **Overwriting OOB management interfaces via templates**: Failing to exclude `mgmt_only: true` interfaces (or VRF `MGMT` routes) locks automation out of the device mid-change.
- **Using RESTCONF `PUT` when you meant `PATCH`**: `PUT` replaces the entire target container/list entry and deletes omitted sibling leaves; use `PATCH` for partial updates.
- **N+1 REST queries against NetBox**: Fetching interfaces and IPs inside a per-device loop turns 500 devices into 1,500+ HTTP calls. Use GraphQL or batch `device_id` filters.
- **Streaming full BGP RIB/AFT into Prometheus**: Prefix-level labels create millions of time series and crash Prometheus. Route RIB/AFT streams to Kafka or ClickHouse.
- **Assuming uniform OpenConfig support across vendors**: Always check vendor deviation modules (`pyang --deviation-module=...`) and `gnmic capabilities` on the exact target OS release.

## Output Format

When completing a network programmability or telemetry task, return:

1. **Design Summary**: Target platforms/OS versions, SoT data model changes, chosen protocol(s) (NETCONF/RESTCONF/gNMI), and YANG model family (OpenConfig vs. native).
2. **SoT Schema / Inventory Payload**: Required NetBox/Nautobot fields, config context JSON, or GraphQL/REST query.
3. **Rendered Configs or RPC Payloads**: Per-device Jinja2 output, NETCONF XML, RESTCONF JSON, or `gnmic`/`telegraf` collector configuration (using RFC 5737/3849 addresses for examples, with secrets referenced via env vars).
4. **Pre-Check List**: Exact read-only commands/RPCs to baseline state before change.
5. **Verification List**: Exact post-change `show`, `gnmic`, and collector/Prometheus checks with expected healthy output.
6. **Rollback Block**: Exact rollback procedure (`cancel-commit` / `confirmed-commit` expiry, `configure replace`, or `gnmic set` inverse payload).

## Helper Scripts

### `scripts/netbox_inventory_exporter.py`

A Python 3.9+ stdlib-only (`urllib`) NetBox REST API exporter that pulls devices, interfaces, and assigned IP addresses into a normalized JSON inventory (reading `NETBOX_TOKEN` from the environment), includes an offline `--demo` mode with RFC 5737/3849 sample data, and provides an optional Jinja2 rendering step that degrades gracefully with an install hint if `jinja2` is not installed.

```bash
# Inspect all CLI flags and environment variables
python scripts/netbox_inventory_exporter.py --help

# Run offline demo and emit normalized JSON inventory to stdout
python scripts/netbox_inventory_exporter.py --demo

# Run offline demo and render configs using the built-in Jinja2 template
python scripts/netbox_inventory_exporter.py --demo --demo-render

# Export active leaf devices at site iad-dc1 from a live NetBox instance
export NETBOX_URL="https://netbox.example.internal"
export NETBOX_TOKEN="<read-only-api-token>"
python scripts/netbox_inventory_exporter.py --site iad-dc1 --role leaf --status active -o inventory.json
```

## References

- **Local Deep-Dive Guides**:
  - [NetBox / Nautobot Source-of-Truth Modeling & Jinja2 Config Generation](references/netbox-sot-and-jinja2.md)
  - [YANG, NETCONF, and RESTCONF Deep-Dive](references/netconf-restconf-yang.md)
  - [gNMI, gNOI, and OpenConfig Streaming Telemetry Pipelines](references/gnmi-gnoi-telemetry-pipeline.md)
- **Standards & Specifications**:
  - RFC 6241 — Network Configuration Protocol (NETCONF)
  - RFC 6242 — Using the NETCONF Protocol over Secure Shell (SSH)
  - RFC 7950 — The YANG 1.1 Data Modeling Language
  - RFC 7951 — JSON Encoding of Data Modeled with YANG
  - RFC 8040 — RESTCONF Protocol
  - RFC 8342 — Network Management Datastore Architecture (NMDA)
  - RFC 5737 / RFC 3849 — IPv4 and IPv6 Address Blocks Reserved for Documentation
  - OpenConfig gNMI Specification & gNOI Service Definitions
- **Vendor & Tool Documentation**:
  - NetBox Documentation (REST API, GraphQL API, Event Rules, Config Contexts) & Nautobot Documentation (Golden Config)
  - Cisco IOS-XE / IOS-XR / NX-OS Programmability Configuration Guides
  - Arista EOS OpenConfig & gNMI Configuration Guide
  - Juniper Junos NETCONF XML Management Protocol & Junos Telemetry Interface (JTI) Guides
  - `ncclient`, `pynetbox`, `pyang`, `gnmic`, and InfluxData Telegraf `inputs.gnmi` Documentation
