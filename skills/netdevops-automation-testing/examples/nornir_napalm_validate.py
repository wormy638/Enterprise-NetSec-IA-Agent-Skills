#!/usr/bin/env python3
"""Nornir + NAPALM concurrent state collection and dry-run config diff example.

Requires:
    pip install nornir nornir-napalm nornir-utils napalm

Usage:
    python examples/nornir_napalm_validate.py --config config.yaml --role leaf --dry-run
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict

try:
    from nornir import InitNornir
    from nornir.core.filter import F
    from nornir.core.task import Result, Task
    from nornir_napalm.plugins.tasks import napalm_configure, napalm_get
except ImportError as exc:
    print(
        f"Missing dependency: {exc}. Install with: "
        "pip install nornir nornir-napalm nornir-utils napalm",
        file=sys.stderr,
    )
    sys.exit(2)


def collect_operational_state(task: Task) -> Result:
    """Gather normalized facts, BGP neighbors, and interface IPs via NAPALM getters."""
    getters = task.run(
        task=napalm_get,
        getters=["facts", "bgp_neighbors", "interfaces_ip"],
    )
    data = getters.result
    global_peers = data.get("bgp_neighbors", {}).get("global", {}).get("peers", {})
    down_peers = [
        peer_ip
        for peer_ip, state in global_peers.items()
        if not state.get("is_up", False)
    ]
    summary = {
        "hostname": data.get("facts", {}).get("hostname", task.host.name),
        "os_version": data.get("facts", {}).get("os_version", "unknown"),
        "bgp_total": len(global_peers),
        "bgp_down": down_peers,
    }
    return Result(host=task.host, result=summary, failed=bool(down_peers))


def deploy_candidate_config(
    task: Task,
    candidate_dir: Path,
    replace: bool = False,
    dry_run: bool = True,
) -> Result:
    """Load a rendered candidate config, compute diff, and optionally commit."""
    resolved_dir = candidate_dir.resolve()
    cfg_file = (resolved_dir / f"{task.host.name}.cfg").resolve()
    if not cfg_file.is_relative_to(resolved_dir):
        return Result(
            host=task.host,
            failed=True,
            result=f"Refusing to read candidate config outside candidate-dir: {cfg_file}",
        )
    if not cfg_file.is_file():
        return Result(
            host=task.host,
            failed=True,
            result=f"Candidate config not found: {cfg_file}",
        )

    res = task.run(
        task=napalm_configure,
        filename=str(cfg_file),
        replace=replace,
        dry_run=dry_run,
    )
    return Result(
        host=task.host,
        changed=res.changed,
        diff=res.diff,
        result={"dry_run": dry_run, "replace": replace, "changed": res.changed},
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Nornir + NAPALM validation and diff runner.")
    parser.add_argument("--config", default="config.yaml", help="Path to Nornir config.yaml.")
    parser.add_argument("--role", default=None, help="Optional inventory host data.role filter.")
    parser.add_argument("--candidate-dir", type=Path, default=None, help="Directory of rendered configs.")
    parser.add_argument("--replace", action="store_true", help="Use full config replace instead of merge.")
    parser.add_argument(
        "--commit",
        action="store_true",
        help="Commit changes (default is dry-run diff only).",
    )
    args = parser.parse_args()

    nr = InitNornir(config_file=args.config)
    targets = nr.filter(F(role=args.role)) if args.role else nr

    pre_results = targets.run(task=collect_operational_state)
    report: Dict[str, Any] = {
        "pre_check": {
            host: {"failed": multi.failed, "summary": multi[0].result}
            for host, multi in pre_results.items()
        }
    }

    if args.candidate_dir:
        if pre_results.failed_hosts:
            report["deploy"] = {
                "skipped": True,
                "reason": "Pre-check failed on one or more hosts; aborting deployment.",
                "failed_hosts": sorted(pre_results.failed_hosts.keys()),
            }
            print(json.dumps(report, indent=2))
            return 1
        deploy_results = targets.run(
            task=deploy_candidate_config,
            candidate_dir=args.candidate_dir,
            replace=args.replace,
            dry_run=not args.commit,
        )
        report["deploy"] = {
            host: {
                "failed": multi.failed,
                "changed": multi[0].changed,
                "diff": multi[0].diff,
            }
            for host, multi in deploy_results.items()
        }

    print(json.dumps(report, indent=2))
    any_failed = bool(pre_results.failed_hosts) or (
        bool(args.candidate_dir) and bool(deploy_results.failed_hosts)
    )
    return 1 if any_failed else 0


if __name__ == "__main__":
    sys.exit(main())
