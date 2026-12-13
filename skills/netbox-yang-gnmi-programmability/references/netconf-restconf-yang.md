# YANG, NETCONF, and RESTCONF Deep-Dive

## 1. YANG Data Modeling (RFC 7950)

YANG defines the schema (structure, data types, constraints, RPCs, notifications) for configuration (`rw`) and operational state (`ro`) data exchanged over NETCONF, RESTCONF, and gNMI.

### Model Families: Native vs. OpenConfig vs. IETF

| Model Family | Examples | Pros | Cons / Trade-offs |
|---|---|---|---|
| **Vendor Native** | `Cisco-IOS-XE-native`, `Cisco-IOS-XR-ifmgr-cfg`, `junos-conf-root` | 100% feature parity with CLI; supports vendor-specific knobs immediately. | Tightly coupled to OS & release; requires per-vendor translation logic. |
| **OpenConfig** | `openconfig-interfaces`, `openconfig-network-instance`, `openconfig-bgp`, `openconfig-system` | Multi-vendor consistency; strong streaming telemetry coverage; clean `config`/`state` leaf separation. | Vendor coverage varies by feature & release; may require vendor-specific deviations or fallback to native for advanced features (e.g., proprietary QoS, EVPN edge knobs). |
| **IETF Standard** | `ietf-interfaces` (RFC 8343), `ietf-ip` (RFC 8344), `ietf-routing` (RFC 8349), `ietf-yang-library` (RFC 8525) | Standards-track, widely supported for base interfaces and NETCONF/RESTCONF plumbing. | Slower evolution than OpenConfig; sparse telemetry adoption compared to OpenConfig. |

**Practical hybrid strategy**: Use **OpenConfig** for streaming telemetry and common constructs (interfaces, BGP, LLDP, system), and fall back to **vendor-native YANG** (or CLI templates) where OpenConfig lacks a required knob or vendor deviation blocks a leaf.

### Inspecting Models with `pyang`

Install `pyang` (`pip install pyang`) and pull exact vendor models matching your target OS version from the `YangModels/yang` GitHub repository or directly from the device via NETCONF `<get-schema>`.

```bash
# Render a concise ASCII tree of a YANG module
pyang -f tree -p ./openconfig/release/models openconfig-interfaces.yang

# Limit tree depth for large modules (e.g., openconfig-network-instance)
pyang -f tree --tree-depth 4 -p ./models openconfig-network-instance.yang

# Show only a specific subtree path
pyang -f tree --tree-path /interfaces/interface/subinterfaces -p ./models openconfig-interfaces.yang

# Validate syntax and vendor deviations against a base model
pyang --strict --deviation-module=cisco-xr-openconfig-interfaces-deviations.yang \
  -p ./models openconfig-interfaces.yang

# Generate sample XML payload skeleton for NETCONF
pyang -f sample-xml-skeleton -p ./models ietf-interfaces.yang
```

Reading `pyang -f tree` symbols:
- `+--rw`: read-write configuration node
- `+--ro`: read-only operational state node
- `* [name]`: YANG `list` keyed by `name`
- `?`: optional leaf or presence container
- `-> /path`: `leafref` pointing to another node

---

## 2. NETCONF (RFC 6241)

NETCONF runs over SSH (default TCP port `830`, subsystem `netconf`) using XML-encoded RPCs framed with `]]>]]>` (NETCONF 1.0) or chunked framing `##` (NETCONF 1.1, RFC 6242).

### Datastores & Capabilities

On session startup, client and server exchange `<hello>` messages advertising capabilities:
- `:candidate:1.0` — supports an isolated `candidate` datastore (edit → validate → commit).
- `:writable-running:1.0` — allows direct edits to `running` (avoid when `:candidate` is available).
- `:confirmed-commit:1.1` — supports automatic rollback if a confirming `<commit/>` is not received before `<confirm-timeout>` expires (default 600s).
- `:validate:1.1` — allows `<validate>` on `candidate` before committing.
- `:xpath:1.0` — allows XPath filters in `<get>` and `<get-config>`.
- `:rollback-on-error:1.0` — atomic rollback of a failed `<edit-config>` operation.

> **Platform nuance**:
> - **Cisco IOS-XE**: Supports `:candidate:1.0` and `:confirmed-commit:1.1` on modern 17.x releases, *and* also supports `:writable-running:1.0`. Always target `candidate` explicitly when `:candidate` is advertised.
> - **Juniper Junos**: Native candidate datastore with `<commit-configuration><confirmed/><confirm-timeout>...</confirm-timeout></commit-configuration>` (handled transparently by `ncclient` `commit(confirmed=True, timeout=...)`).
> - **Cisco IOS-XR / Arista EOS**: Candidate datastore supported; check `<hello>` capabilities before assuming `:confirmed-commit:1.1` on a specific minor release.

### Subtree vs. XPath Filters

Always filter `<get>` and `<get-config>` calls — unfiltered `<get>` on a core router can dump tens of megabytes of RIB/ARP/interface state and stall the management plane.

- **Subtree filter** (universal, supported by all NETCONF servers):
```xml
<filter type="subtree">
  <interfaces xmlns="http://openconfig.net/yang/interfaces">
    <interface>
      <name>Loopback0</name>
    </interface>
  </interfaces>
</filter>
```
- **XPath filter** (requires `:xpath:1.0` capability; cleaner for attribute/value predicates):
```python
filter_spec = (
    "xpath",
    (
        {"oc-if": "http://openconfig.net/yang/interfaces"},
        "/oc-if:interfaces/oc-if:interface[oc-if:name='Loopback0']/oc-if:state",
    ),
)
```

### Safe `ncclient` Transactional Change Pattern (`confirmed-commit`)

```python
import os
from ncclient import manager
from ncclient.operations import RPCError

EDIT_PAYLOAD = """
<config>
  <interfaces xmlns="http://openconfig.net/yang/interfaces">
    <interface>
      <name>Loopback0</name>
      <config>
        <name>Loopback0</name>
        <description>NETCONF-MANAGED-LOOPBACK</description>
      </config>
    </interface>
  </interfaces>
</config>
"""

def push_with_confirmed_commit(host: str, confirm_timeout: str = "180") -> None:
    with manager.connect(
        host=host,
        port=830,
        username=os.environ["NETCONF_USER"],
        password=os.environ["NETCONF_PASS"],
        hostkey_verify=True,
        device_params={"name": "default"},  # Use "iosxe", "iosxr", "junos", "nexus" when appropriate
        timeout=30,
    ) as m:
        caps = set(m.server_capabilities)
        has_candidate = any(":candidate:" in c for c in caps)
        has_confirmed = any(":confirmed-commit:" in c for c in caps)
        if not has_candidate:
            raise RuntimeError(f"{host} does not advertise :candidate capability")

        with m.locked("candidate"):
            try:
                m.discard_changes()
                m.edit_config(
                    target="candidate",
                    config=EDIT_PAYLOAD,
                    default_operation="merge",
                    error_option="rollback-on-error",
                )
                if any(":validate:" in c for c in caps):
                    m.validate(source="candidate")

                if has_confirmed:
                    # Auto-rolls back after confirm_timeout seconds unless confirmed
                    m.commit(confirmed=True, timeout=confirm_timeout)
                    # Run post-change reachability/BGP/interface checks here before confirming
                    m.commit()  # Confirm commit
                else:
                    raise RuntimeError(f"{host} lacks :confirmed-commit; aborting unattended push")
            except RPCError:
                m.discard_changes()
                raise
```

### `<edit-config>` Operation Attributes

Inside `<config>`, set `nc:operation` (`xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0"`) explicitly when modifying or removing nodes:
- `merge` (default): Merges provided nodes into existing config.
- `replace`: Replaces the entire subtree at the tagged node (ideal for declarative interface or ACL replacement without deleting unrelated config).
- `create`: Fails if the node already exists (strict idempotency check).
- `delete`: Removes the node; fails if it does not exist.
- `remove`: Removes the node if present; succeeds silently if absent (preferred for idempotent cleanup).

---

## 3. RESTCONF (RFC 8040)

RESTCONF exposes YANG datastores over HTTPS (`TCP/443`) using JSON (`application/yang-data+json`, RFC 7951) or XML (`application/yang-data+xml`).

### Root Discovery & Resource Paths

1. Discover API root via `GET https://<host>/.well-known/host-meta` (typically `/restconf`).
2. Standard sub-resources:
   - `/restconf/data` — unified config + state datastore (RFC 8040).
   - `/restconf/ds/ietf-datastores:running` or `/restconf/ds/ietf-datastores:operational` — NMDA-aware endpoints (RFC 8527, where supported).
   - `/restconf/operations` — YANG RPCs (invoked with `POST`).
   - `/restconf/yang-library-version` — YANG library revision.
3. **List key encoding**: List keys use `=value` syntax, and slashes inside interface names MUST be percent-encoded (`GigabitEthernet1/0/1` → `GigabitEthernet1%2F0%2F1`).

### HTTP Method Semantics

| HTTP Method | NETCONF Equivalent | Behavior |
|---|---|---|
| `GET` | `<get>` / `<get-config>` | Read data; append `?content=config` or `?content=nonconfig` (operational state only). |
| `POST` | `<edit-config>` (`create`) or `<rpc>` | Create a new child resource (fails `409 Conflict` if exists) or invoke an RPC under `/operations`. |
| `PUT` | `<edit-config>` (`replace`) | Create or **completely replace** target resource (omitted sibling leaves under that resource are deleted). |
| `PATCH` | `<edit-config>` (`merge`) | Partial merge update; preserves untouched sibling leaves. |
| `DELETE` | `<edit-config>` (`delete`) | Delete target resource. |

### Example `curl` Operations (Cisco IOS-XE)

```bash
# Read interface operational state (read-only)
curl --cacert /etc/pki/net-ca.pem -u "$NET_USER:$NET_PASS" \
  -H "Accept: application/yang-data+json" \
  "https://192.0.2.10/restconf/data/ietf-interfaces:interfaces-state/interface=GigabitEthernet1"

# Merge description change on Loopback0 using PATCH
curl --cacert /etc/pki/net-ca.pem -u "$NET_USER:$NET_PASS" \
  -X PATCH \
  -H "Content-Type: application/yang-data+json" \
  -H "Accept: application/yang-data+json" \
  -d '{"ietf-interfaces:interface":{"name":"Loopback0","description":"RESTCONF-MANAGED"}}' \
  "https://192.0.2.10/restconf/data/ietf-interfaces:interfaces/interface=Loopback0"
```

> **RESTCONF operational caveat**: Standard RFC 8040 RESTCONF is stateless and commits immediately to `running` without a `confirmed-commit` timer. For risky routing/management-plane edits, prefer NETCONF `:confirmed-commit:1.1` or stage changes via a platform-specific candidate/checkpoint mechanism.
