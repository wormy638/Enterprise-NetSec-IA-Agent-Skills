# gNMI, gNOI, and OpenConfig Streaming Telemetry Pipelines

## 1. gNMI Protocol Architecture

gNMI (gRPC Network Management Interface) runs over HTTP/2 + Protocol Buffers + TLS and defines exactly **four RPCs**:

| RPC | Purpose | Notes |
|---|---|---|
| `Capabilities` | Discover supported YANG models, encodings (`JSON_IETF`, `JSON`, `PROTO`, `ASCII`), and gNMI version. | Always run first against a new platform/OS release. |
| `Get` | Unary read of config (`CONFIG`), operational state (`STATE`), `OPERATIONAL`, or `ALL` data types. | Good for on-demand validation; do not poll `Get` at high frequency (use `Subscribe`). |
| `Set` | Atomic transactional write combining `delete`, `replace`, and `update` operations in one RPC. | Executed in order: `delete` → `replace` → `update`, rolled back as a unit on error. |
| `Subscribe` | Bidirectional streaming telemetry (`STREAM`, `ONCE`, or `POLL` subscription modes). | Primary mechanism for high-frequency, low-overhead operational state collection. |

### Subscription Modes (`STREAM`)

Inside a `STREAM` subscription, each path selects a streaming mode:
- **`SAMPLE`**: Device emits the subtree on a fixed `sample-interval` (e.g., `10s`, `30s`, `60s`). Best for counters, optical DOM power, CPU/memory, and queue drops. Optionally combine with `suppress-redundant: true` and `heartbeat-interval: 300s` to reduce wire volume on quiet links.
- **`ON_CHANGE`**: Device emits an initial sync (`sync_response: true`) and then pushes updates immediately when a leaf changes. Best for link oper-status, BGP session state, LLDP neighbors, and hardware alarms.
- **`TARGET_DEFINED`**: Device chooses `SAMPLE` or `ON_CHANGE` per leaf based on platform capability. Useful when subscribing to a mixed parent container where some leaves do not support `ON_CHANGE`.

> **Platform caution**: Not all vendors support `ON_CHANGE` on every OpenConfig path (especially counters or deep RIB subtrees). Test with `gnmic subscribe` first; if a target returns `Unimplemented` or `InvalidArgument`, switch that path to `SAMPLE` or `TARGET_DEFINED`.

### Path Syntax, Origins, and Keys

gNMI paths are structured lists of `PathElem` messages represented in CLI strings as XPath-like expressions:
- **Origin prefix**: Explicit origin disambiguates OpenConfig from vendor-native trees:
  - `openconfig:/interfaces/interface[name=Ethernet1]/state/counters`
  - `Cisco-IOS-XE-interfaces-oper:/interfaces/interface[name=GigabitEthernet1]`
  - `eos_native:/Sysdb/interface/counter/eth/lag` (Arista EOS `provider eos-native`)
- **Wildcards**: `[name=*]` or omitted key selects all list entries (e.g., `/interfaces/interface/state/counters`).
- **Encodings**: Prefer `json_ietf` (RFC 7951 JSON with module-prefixed identities) for OpenConfig; `proto` is compact for high-rate telemetry when supported by both device and collector.

### Transport Security (TLS / mTLS)

- **Never** run `--insecure` (cleartext) or `--skip-verify` in production — gNMI carries credentials and device configuration.
- Use `--tls-ca /etc/pki/net-ca.pem` so collectors verify the device certificate CN/SAN against your internal PKI.
- For high-security environments, enable **mTLS** (`--tls-cert` + `--tls-key` on collector, and client-CA verification on the device trustpoint/SSL profile).
- Default ports vary by vendor: Cisco IOS-XE `9339`, Cisco IOS-XR `57400`, Cisco NX-OS `50051`, Arista EOS `6030`, Juniper Junos `32767`.

---

## 2. gNOI (gRPC Network Operations Interface)

While gNMI manages config and state, **gNOI** provides operational RPCs over the same gRPC/TLS transport:

| gNOI Service | Common RPCs | Typical Use Case |
|---|---|---|
| `gnoi.system.System` | `Ping`, `Traceroute`, `Time`, `Reboot`, `RebootStatus`, `CancelReboot`, `SwitchControlProcessor` | Automated pre/post-change reachability tests, controlled reboots, RP failover. |
| `gnoi.cert.CertificateManagement` | `Install`, `Rotate`, `RevokeCertificates`, `GetCertificates`, `CanGenerateCSR` | Zero-touch TLS/mTLS certificate lifecycle rotation for gNMI/RESTCONF. |
| `gnoi.file.File` | `Put`, `Get`, `Stat`, `Remove` | Pushing OS images or retrieving core dumps without SCP/FTP. |
| `gnoi.os.OS` | `Install`, `Activate`, `Verify` | Declarative OS upgrades across Arista EOS, SONiC, and Junos/IOS-XR (check platform support). |
| `gnoi.bgp.BGP` | `ClearBGPNeighbor` | Graceful/soft BGP neighbor clear during remediation. |

> **Support check**: gNOI service coverage varies significantly across OS versions. Always verify which gNOI services a platform implements (via gRPC server reflection or vendor release notes) before building an operational runbook around it.

---

## 3. Essential `gnmic` CLI Workflows

`gnmic` (OpenConfig CNCF/community CLI & collector) works both as an interactive diagnostic tool and as a production streaming telemetry collector.

```bash
# 1. Discover device capabilities & supported YANG models
gnmic -a 192.0.2.10:6030 -u "$GNMI_USER" -p "$GNMI_PASS" \
  --tls-ca /etc/pki/net-ca.pem capabilities

# 2. Unary Get of interface operational state (JSON_IETF)
gnmic -a 192.0.2.10:6030 -u "$GNMI_USER" -p "$GNMI_PASS" \
  --tls-ca /etc/pki/net-ca.pem \
  get --type state --encoding json_ietf \
  --path "/interfaces/interface[name=Ethernet1]/state"

# 3. Transactional Set (update interface description)
gnmic -a 192.0.2.10:6030 -u "$GNMI_USER" -p "$GNMI_PASS" \
  --tls-ca /etc/pki/net-ca.pem \
  set --update-path "/interfaces/interface[name=Loopback0]/config/description" \
      --update-value "GNMI-MANAGED-LOOPBACK"

# 4. Stream ON_CHANGE BGP neighbor state updates interactively
gnmic -a 192.0.2.10:6030 -u "$GNMI_USER" -p "$GNMI_PASS" \
  --tls-ca /etc/pki/net-ca.pem \
  subscribe --mode stream --stream-mode on_change \
  --path "/network-instances/network-instance[name=default]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor/state/session-state"

# 5. Stream SAMPLE interface counters every 15s
gnmic -a 192.0.2.10:6030 -u "$GNMI_USER" -p "$GNMI_PASS" \
  --tls-ca /etc/pki/net-ca.pem \
  subscribe --mode stream --stream-mode sample --sample-interval 15s \
  --path "/interfaces/interface/state/counters"
```

---

## 4. OpenConfig Streaming Telemetry Pipelines

### Reference Architecture

```text
[Network Devices: IOS-XE / EOS / Junos / IOS-XR / NX-OS]
        │  gNMI Subscribe (dial-in over TLS/HTTP2)
        ▼
[Collector Tier: gnmic (clustered) OR Telegraf inputs.gnmi]
   ├──► Prometheus (scrape endpoint / remote_write) ──► Grafana & Alertmanager (TSDB & alerting)
   ├──► InfluxDB v2 / VictoriaMetrics               ──► High-cardinality counter retention
   └──► Apache Kafka (topic: net.telemetry.oc)      ──► Real-time anomaly detection / SIEM / lakehouse
```

### `gnmic` Multi-Output Collector Configuration (`gnmic.yaml`)

```yaml
username: ${GNMI_USER}
password: ${GNMI_PASS}
encoding: json_ietf
tls-ca: /etc/pki/net-ca.pem
timeout: 10s

targets:
  "leaf-01.iad:6030":
    address: 192.0.2.11:6030
    tags: ["site=iad-dc1", "role=leaf", "vendor=arista"]
  "spine-01.iad:57400":
    address: 192.0.2.12:57400
    tags: ["site=iad-dc1", "role=spine", "vendor=iosxr"]

subscriptions:
  if-counters:
    paths:
      - "/interfaces/interface/state/counters"
    stream-mode: sample
    sample-interval: 15s
    outputs: ["prom-out", "influx-out"]

  bgp-and-link-events:
    paths:
      - "/interfaces/interface/state/oper-status"
      - "/network-instances/network-instance/protocols/protocol/bgp/neighbors/neighbor/state/session-state"
    stream-mode: on_change
    heartbeat-interval: 300s
    outputs: ["prom-out", "kafka-out"]

outputs:
  prom-out:
    type: prometheus
    listen: ":9804"
    path: /metrics
    metric-prefix: gnmi
    expiration: 120s
    export-timestamps: true
    event-processors: ["drop-non-numeric"]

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
    sasl:
      user: ${KAFKA_USER}
      password: ${KAFKA_PASS}
      mechanism: SCRAM-SHA-512

processors:
  drop-non-numeric:
    event-allow:
      value-names:
        - ".*counters.*"
```

### Telegraf `[[inputs.gnmi]]` Alternative

When an organization already standardizes on Telegraf for host and network metrics, use the built-in `inputs.gnmi` plugin:

```toml
[[inputs.gnmi]]
  addresses = ["192.0.2.11:6030", "192.0.2.12:57400"]
  username = "${GNMI_USER}"
  password = "${GNMI_PASS}"
  encoding = "json_ietf"
  redial = "10s"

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

### Cardinality & Pipeline Sizing Guidelines

1. **Avoid subscribing to `/network-instances/.../afts` (full RIB/FIB) into Prometheus**: High-churn prefix labels explode Prometheus series cardinality and OOM the server. Route RIB/BMP/AFT streams to Kafka or ClickHouse, not Prometheus.
2. **Match `expiration` to `sample-interval`**: In `gnmic`'s Prometheus output, set `expiration` ≥ 3× `sample-interval` (and ≥ 2× `heartbeat-interval` for `ON_CHANGE` metrics) so series do not flap between scrapes.
3. **Horizontal scaling**: Use `gnmic` clustering (Consul/Etcd locker) to shard hundreds of targets across stateless collector replicas with automatic failover.
