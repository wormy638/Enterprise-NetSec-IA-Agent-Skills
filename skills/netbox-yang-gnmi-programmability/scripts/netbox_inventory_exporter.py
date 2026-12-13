#!/usr/bin/env python3
"""NetBox REST API Inventory Exporter & Optional Jinja2 Config Renderer.

Exports devices, interfaces, and assigned IP addresses from a NetBox REST API
into a normalized JSON inventory suitable for Nornir, Ansible, or Jinja2
configuration pipelines. Uses Python 3.9+ standard library only (`urllib`) for
API access and inventory generation.

Optional dependency:
    - `jinja2` (only required when `--render-template` or `--demo-render` is
      passed). If not installed, the script degrades gracefully and prints an
      installation hint (`pip install jinja2`).

Environment variables:
    NETBOX_URL        Base URL of the NetBox instance (e.g. https://netbox.example.internal)
    NETBOX_TOKEN      API token (never passed via CLI flags to avoid ps exposure)
    NETBOX_CA_BUNDLE  Optional path to custom PEM CA bundle for TLS verification

Examples:
    # Run offline demo and print normalized JSON inventory
    python netbox_inventory_exporter.py --demo

    # Run offline demo and attempt Jinja2 rendering with built-in template
    python netbox_inventory_exporter.py --demo --demo-render

    # Export active leaf devices at site iad-dc1 from a live NetBox server
    export NETBOX_URL="https://netbox.example.internal"
    export NETBOX_TOKEN="<token>"
    python netbox_inventory_exporter.py --site iad-dc1 --role leaf --status active -o inventory.json
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional


DEMO_BUILT_IN_TEMPLATE = """! Generated from NetBox SoT inventory for {{ device.name }}
! Platform: {{ device.platform }} | Site: {{ device.site }} | Role: {{ device.role }}
hostname {{ device.name }}
!
{% for ntp_srv in device.config_context.get('ntp_servers', []) %}
ntp server {{ ntp_srv }}
{% endfor %}
!
{% for iface in device.interfaces %}
interface {{ iface.name }}
{% if iface.description %}
 description {{ iface.description }}
{% endif %}
{% if iface.mtu %}
 mtu {{ iface.mtu }}
{% endif %}
{% for ip in iface.ip_addresses %}
{% if ip.family == 4 %}
 ip address {{ ip.host }} {{ ip.netmask }}
{% else %}
 ipv6 address {{ ip.address }}
{% endif %}
{% endfor %}
{% if iface.enabled %}
 no shutdown
{% else %}
 shutdown
{% endif %}
!
{% endfor %}
{% if device.custom_fields.get('bgp_asn') %}
router bgp {{ device.custom_fields.bgp_asn }}
 router-id {{ device.primary_ip4_host }}
!
{% endif %}
"""


def _parse_ip_entry(cidr: str, vrf: Optional[str] = None) -> Dict[str, Any]:
    """Normalize a CIDR string into host, netmask, prefixlen, and family."""
    iface = ipaddress.ip_interface(cidr)
    return {
        "address": str(iface),
        "host": str(iface.ip),
        "netmask": str(iface.netmask),
        "prefixlen": iface.network.prefixlen,
        "family": iface.version,
        "vrf": vrf,
    }


def build_demo_inventory() -> Dict[str, Any]:
    """Return an offline RFC 5737/3849 sample inventory matching NetBox export schema."""
    return {
        "source": "demo-offline",
        "device_count": 2,
        "devices": [
            {
                "id": 101,
                "name": "leaf-01.iad",
                "site": "iad-dc1",
                "role": "leaf",
                "platform": "arista_eos",
                "status": "active",
                "primary_ip4": "192.0.2.11/32",
                "primary_ip4_host": "192.0.2.11",
                "tags": ["golden-config-managed", "gnmi-enabled"],
                "custom_fields": {
                    "bgp_asn": 64501,
                    "deployment_ring": "canary",
                },
                "config_context": {
                    "ntp_servers": ["198.51.100.10", "198.51.100.11"],
                    "syslog_servers": ["198.51.100.20"],
                    "gnmi_port": 6030,
                },
                "interfaces": [
                    {
                        "id": 1001,
                        "name": "Management1",
                        "enabled": True,
                        "mgmt_only": True,
                        "mtu": 1500,
                        "description": "OOB Management",
                        "mode": None,
                        "ip_addresses": [
                            _parse_ip_entry("192.0.2.11/24", vrf="MGMT"),
                        ],
                    },
                    {
                        "id": 1002,
                        "name": "Loopback0",
                        "enabled": True,
                        "mgmt_only": False,
                        "mtu": None,
                        "description": "Underlay Router-ID & VTEP",
                        "mode": None,
                        "ip_addresses": [
                            _parse_ip_entry("203.0.113.11/32", vrf="default"),
                            _parse_ip_entry("2001:db8:1::11/128", vrf="default"),
                        ],
                    },
                    {
                        "id": 1003,
                        "name": "Ethernet1",
                        "enabled": True,
                        "mgmt_only": False,
                        "mtu": 9214,
                        "description": "Uplink to spine-01.iad Ethernet1",
                        "mode": None,
                        "ip_addresses": [
                            _parse_ip_entry("198.51.100.1/31", vrf="default"),
                        ],
                    },
                ],
            },
            {
                "id": 102,
                "name": "wan-edge-01.iad",
                "site": "iad-dc1",
                "role": "wan-edge",
                "platform": "cisco_iosxe",
                "status": "active",
                "primary_ip4": "192.0.2.21/32",
                "primary_ip4_host": "192.0.2.21",
                "tags": ["golden-config-managed", "netconf-enabled"],
                "custom_fields": {
                    "bgp_asn": 64500,
                    "deployment_ring": "prod",
                },
                "config_context": {
                    "ntp_servers": ["198.51.100.10", "198.51.100.11"],
                    "syslog_servers": ["198.51.100.20"],
                    "gnmi_port": 9339,
                },
                "interfaces": [
                    {
                        "id": 2001,
                        "name": "GigabitEthernet0/0",
                        "enabled": True,
                        "mgmt_only": True,
                        "mtu": 1500,
                        "description": "OOB Management",
                        "mode": None,
                        "ip_addresses": [
                            _parse_ip_entry("192.0.2.21/24", vrf="Mgmt-intf"),
                        ],
                    },
                    {
                        "id": 2002,
                        "name": "Loopback0",
                        "enabled": True,
                        "mgmt_only": False,
                        "mtu": None,
                        "description": "Core Loopback",
                        "mode": None,
                        "ip_addresses": [
                            _parse_ip_entry("203.0.113.21/32", vrf="global"),
                        ],
                    },
                ],
            },
        ],
    }


class NetBoxClient:
    """Minimal stdlib-only NetBox REST API client with pagination support."""

    def __init__(
        self,
        base_url: str,
        token: str,
        timeout: int = 30,
        ca_bundle: Optional[str] = None,
        auth_scheme: str = "auto",
    ) -> None:
        parsed_base = urllib.parse.urlparse(base_url.strip())
        if parsed_base.scheme not in ("https", "http") or not parsed_base.netloc:
            raise ValueError(
                f"Invalid NetBox URL '{base_url}': must use https:// or http:// with a valid host."
            )
        if parsed_base.scheme == "http":
            print(
                "WARNING: NetBox URL uses plaintext http://; use https:// in production.",
                file=sys.stderr,
            )
        self.base_url = base_url.strip().rstrip("/")
        self._origin = (parsed_base.scheme, parsed_base.netloc)
        self.token = token
        self.timeout = timeout
        if auth_scheme == "auto":
            # NetBox v4.5+ v2 tokens begin with 'nbt_' and use Bearer; v1 uses Token
            self.auth_header = (
                f"Bearer {token}" if token.startswith("nbt_") else f"Token {token}"
            )
        else:
            self.auth_header = f"{auth_scheme} {token}"

        if ca_bundle:
            self.ssl_context = ssl.create_default_context(cafile=ca_bundle)
        else:
            self.ssl_context = ssl.create_default_context()

    def get_paginated(
        self, endpoint: str, params: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Fetch all pages from a NetBox REST list endpoint."""
        query = urllib.parse.urlencode(
            {k: v for k, v in (params or {}).items() if v is not None},
            doseq=True,
        )
        url: Optional[str] = f"{self.base_url}{endpoint}"
        if query:
            url = f"{url}?{query}"

        results: List[Dict[str, Any]] = []
        while url:
            req = urllib.request.Request(
                url,
                headers={
                    "Authorization": self.auth_header,
                    "Accept": "application/json",
                    "User-Agent": "netbox-inventory-exporter/1.0",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(
                    req, timeout=self.timeout, context=self.ssl_context
                ) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")[:300]
                raise RuntimeError(
                    f"NetBox API HTTP {exc.code} on {url}: {body}"
                ) from exc
            except urllib.error.URLError as exc:
                raise RuntimeError(f"NetBox connection error on {url}: {exc}") from exc

            if isinstance(payload, dict) and "results" in payload:
                results.extend(payload["results"])
                next_url = payload.get("next")
                if next_url:
                    parsed_next = urllib.parse.urlparse(str(next_url))
                    if (parsed_next.scheme, parsed_next.netloc) != self._origin:
                        raise RuntimeError(
                            f"Refusing to follow cross-origin pagination URL '{next_url}' "
                            f"(expected origin {self._origin[0]}://{self._origin[1]})."
                        )
                url = next_url
            else:
                raise RuntimeError(f"Unexpected NetBox response structure from {url}")

        return results


def _slug_or_val(obj: Any) -> Optional[str]:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get("slug") or obj.get("value") or obj.get("name")
    return str(obj)


def export_live_inventory(args: argparse.Namespace) -> Dict[str, Any]:
    """Pull devices, interfaces, and IPs from a live NetBox REST API."""
    base_url = args.url or os.environ.get("NETBOX_URL")
    token = os.environ.get("NETBOX_TOKEN")
    if not base_url:
        raise SystemExit("Error: Set --url or NETBOX_URL environment variable (or use --demo).")
    if not token:
        raise SystemExit("Error: Set NETBOX_TOKEN environment variable (or use --demo).")

    ca_bundle = args.ca_bundle or os.environ.get("NETBOX_CA_BUNDLE")
    client = NetBoxClient(
        base_url=base_url,
        token=token,
        timeout=args.timeout,
        ca_bundle=ca_bundle,
        auth_scheme=args.auth_scheme,
    )

    device_params: Dict[str, Any] = {
        "limit": args.page_size,
        "site": args.site,
        "role": args.role,
        "status": args.status,
        "tag": args.tag,
    }
    raw_devices = client.get_paginated("/api/dcim/devices/", device_params)
    if not raw_devices:
        return {"source": base_url, "device_count": 0, "devices": []}

    device_ids = [d["id"] for d in raw_devices]

    # Batch-fetch interfaces and IP addresses to avoid N+1 API calls
    raw_interfaces = client.get_paginated(
        "/api/dcim/interfaces/",
        {"limit": args.page_size, "device_id": device_ids},
    )
    raw_ips = client.get_paginated(
        "/api/ipam/ip-addresses/",
        {"limit": args.page_size, "device_id": device_ids},
    )

    ips_by_iface: Dict[int, List[Dict[str, Any]]] = {}
    for ip_obj in raw_ips:
        if ip_obj.get("assigned_object_type") != "dcim.interface":
            continue
        iface_id = ip_obj.get("assigned_object_id")
        if iface_id is None:
            continue
        vrf_name = ip_obj["vrf"]["name"] if ip_obj.get("vrf") else None
        ips_by_iface.setdefault(iface_id, []).append(
            _parse_ip_entry(ip_obj["address"], vrf=vrf_name)
        )

    ifaces_by_device: Dict[int, List[Dict[str, Any]]] = {}
    for iface in raw_interfaces:
        dev_ref = iface.get("device") or {}
        dev_id = dev_ref.get("id")
        if dev_id is None:
            continue
        ifaces_by_device.setdefault(dev_id, []).append(
            {
                "id": iface["id"],
                "name": iface["name"],
                "enabled": iface.get("enabled", True),
                "mgmt_only": iface.get("mgmt_only", False),
                "mtu": iface.get("mtu"),
                "description": iface.get("description") or "",
                "mode": _slug_or_val(iface.get("mode")),
                "ip_addresses": ips_by_iface.get(iface["id"], []),
            }
        )

    normalized_devices: List[Dict[str, Any]] = []
    for dev in raw_devices:
        primary_ip4 = (dev.get("primary_ip4") or {}).get("address")
        primary_ip4_host = (
            str(ipaddress.ip_interface(primary_ip4).ip) if primary_ip4 else None
        )
        normalized_devices.append(
            {
                "id": dev["id"],
                "name": dev["name"],
                "site": _slug_or_val(dev.get("site")),
                "role": _slug_or_val(dev.get("role") or dev.get("device_role")),
                "platform": _slug_or_val(dev.get("platform")),
                "status": _slug_or_val(dev.get("status")),
                "primary_ip4": primary_ip4,
                "primary_ip4_host": primary_ip4_host,
                "tags": [t.get("slug") for t in dev.get("tags", []) if isinstance(t, dict)],
                "custom_fields": dev.get("custom_fields") or {},
                "config_context": dev.get("config_context") or {},
                "interfaces": sorted(
                    ifaces_by_device.get(dev["id"], []),
                    key=lambda x: x["name"],
                ),
            }
        )

    return {
        "source": base_url,
        "device_count": len(normalized_devices),
        "devices": sorted(normalized_devices, key=lambda d: d["name"]),
    }


def render_configs(
    inventory: Dict[str, Any],
    template_path: Optional[str],
    use_demo_template: bool,
    render_dir: Optional[str],
) -> int:
    """Optionally render per-device configs with Jinja2; degrade gracefully if missing."""
    try:
        from jinja2 import Environment, FileSystemLoader, StrictUndefined
    except ImportError:
        print(
            "NOTICE: Optional dependency 'jinja2' is not installed; skipping config rendering.\n"
            "Install it with: pip install jinja2",
            file=sys.stderr,
        )
        return 0

    if use_demo_template:
        env = Environment(
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
            keep_trailing_newline=True,
        )
        template = env.from_string(DEMO_BUILT_IN_TEMPLATE)
    elif template_path:
        tpl_file = Path(template_path).resolve()
        if not tpl_file.is_file():
            raise SystemExit(f"Error: Template file not found: {tpl_file}")
        env = Environment(
            loader=FileSystemLoader(str(tpl_file.parent)),
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
            keep_trailing_newline=True,
        )
        template = env.get_template(tpl_file.name)
    else:
        return 0

    out_dir = Path(render_dir).resolve() if render_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    rendered_count = 0
    for device in inventory.get("devices", []):
        rendered = template.render(device=device)
        if out_dir:
            raw_name = str(device.get("name", ""))
            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", raw_name).strip(".")
            if not safe_name or safe_name in (".", ".."):
                raise ValueError(f"Unsafe device name for file output: {raw_name!r}")
            target = (out_dir / f"{safe_name}.cfg").resolve()
            if not target.is_relative_to(out_dir):
                raise ValueError(
                    f"Refusing to write rendered config outside render-dir: {target}"
                )
            target.write_text(rendered, encoding="utf-8")
            print(f"Rendered {target}", file=sys.stderr)
        else:
            print(f"===== {device['name']} =====")
            print(rendered.rstrip())
        rendered_count += 1

    return rendered_count


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Export NetBox devices, interfaces, and IPs into a JSON inventory "
            "using stdlib urllib, with optional Jinja2 config rendering."
        )
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline using built-in RFC 5737/3849 sample NetBox inventory.",
    )
    parser.add_argument(
        "--url",
        help="NetBox base URL (or set NETBOX_URL env var).",
    )
    parser.add_argument(
        "--site",
        help="Filter devices by site slug (e.g., iad-dc1).",
    )
    parser.add_argument(
        "--role",
        help="Filter devices by role slug (e.g., leaf).",
    )
    parser.add_argument(
        "--status",
        default="active",
        help="Filter devices by status (default: active).",
    )
    parser.add_argument(
        "--tag",
        help="Filter devices by tag slug (e.g., golden-config-managed).",
    )
    parser.add_argument(
        "--page-size",
        type=int,
        default=100,
        help="REST API pagination limit per request (default: 100).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="HTTP request timeout in seconds (default: 30).",
    )
    parser.add_argument(
        "--ca-bundle",
        help="Path to PEM CA bundle for TLS verification (or set NETBOX_CA_BUNDLE).",
    )
    parser.add_argument(
        "--auth-scheme",
        choices=["auto", "Token", "Bearer"],
        default="auto",
        help="Authorization header scheme (default: auto; Bearer for nbt_* else Token).",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write normalized JSON inventory to this file path (defaults to stdout).",
    )
    parser.add_argument(
        "--render-template",
        help="Optional Jinja2 template file to render per device (requires jinja2).",
    )
    parser.add_argument(
        "--demo-render",
        action="store_true",
        help="Render configs using the built-in sample Jinja2 template (requires jinja2).",
    )
    parser.add_argument(
        "--render-dir",
        help="Directory to write rendered <device>.cfg files (defaults to stdout).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    inventory = build_demo_inventory() if args.demo else export_live_inventory(args)

    json_text = json.dumps(inventory, indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json_text + "\n", encoding="utf-8")
        print(
            f"Wrote {inventory['device_count']} device(s) to {out_path}",
            file=sys.stderr,
        )
    elif not (args.render_template or args.demo_render):
        print(json_text)

    if args.render_template or args.demo_render:
        render_configs(
            inventory=inventory,
            template_path=args.render_template,
            use_demo_template=args.demo_render,
            render_dir=args.render_dir,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
