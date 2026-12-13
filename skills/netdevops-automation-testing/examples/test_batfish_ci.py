#!/usr/bin/env python3
"""Pytest suite for Batfish offline network verification in CI.

Validates:
    1. BGP session compatibility (no half-open or misconfigured peers)
    2. ACL / filter policy enforcement (permit expected traffic, deny prohibited)
    3. End-to-end reachability for critical service flows
    4. Differential reachability against a baseline reference snapshot

Requires:
    pip install pytest pybatfish
    docker run -d --name batfish -p 9997:9997 -p 9996:9996 batfish/allinone

Usage:
    BATFISH_HOST=localhost \
    BF_CANDIDATE_SNAPSHOT=./snapshots/candidate \
    BF_REFERENCE_SNAPSHOT=./snapshots/baseline \
    pytest -v examples/test_batfish_ci.py
"""

from __future__ import annotations

import os
from typing import Generator

import pytest

try:
    from pybatfish.client.session import Session
    from pybatfish.datamodel.flow import HeaderConstraints
except ImportError as exc:
    pytest.skip(f"pybatfish not installed: {exc}", allow_module_level=True)


@pytest.fixture(scope="module")
def bf_session() -> Generator[Session, None, None]:
    """Initialize Batfish session and load candidate (+ optional reference) snapshot."""
    bf_host = os.getenv("BATFISH_HOST", "localhost")
    candidate_dir = os.getenv("BF_CANDIDATE_SNAPSHOT", "snapshots/candidate")
    reference_dir = os.getenv("BF_REFERENCE_SNAPSHOT", "")

    bf = Session(host=bf_host)
    bf.set_network("enterprise-ci-network")
    bf.init_snapshot(candidate_dir, name="candidate", overwrite=True)
    if reference_dir:
        bf.init_snapshot(reference_dir, name="baseline", overwrite=True)
    yield bf


def test_no_parse_warnings_or_incompatible_bgp(bf_session: Session) -> None:
    """All configured BGP sessions must be UNIQUE_MATCH (compatible on both ends)."""
    df = bf_session.q.bgpSessionCompatibility().answer(snapshot="candidate").frame()
    incompatible = df[df["Configured_Status"] != "UNIQUE_MATCH"]
    assert incompatible.empty, (
        "Incompatible BGP sessions found:\n"
        f"{incompatible[['Node', 'Remote_Node', 'Local_IP', 'Remote_IP', 'Configured_Status']]}"
    )


def test_edge_acl_blocks_telnet_and_permits_https(bf_session: Session) -> None:
    """Verify edge ingress ACL denies TCP/23 and permits TCP/443 to RFC 5737 app VIP."""
    deny_check = (
        bf_session.q.testFilters(
            nodes="edge1",
            filters="EDGE_INGRESS_ACL",
            headers=HeaderConstraints(
                srcIps="203.0.113.10",
                dstIps="198.51.100.50",
                ipProtocols=["TCP"],
                dstPorts="23",
            ),
        )
        .answer(snapshot="candidate")
        .frame()
    )
    assert not deny_check.empty, "EDGE_INGRESS_ACL not found on edge1"
    assert (deny_check["Action"] == "DENY").all(), f"Telnet not denied:\n{deny_check}"

    permit_check = (
        bf_session.q.testFilters(
            nodes="edge1",
            filters="EDGE_INGRESS_ACL",
            headers=HeaderConstraints(
                srcIps="203.0.113.10",
                dstIps="198.51.100.50",
                ipProtocols=["TCP"],
                dstPorts="443",
            ),
        )
        .answer(snapshot="candidate")
        .frame()
    )
    assert (permit_check["Action"] == "PERMIT").all(), f"HTTPS not permitted:\n{permit_check}"


def test_core_to_app_reachability(bf_session: Session) -> None:
    """Confirm critical management/app flow has no dropped or looped paths."""
    failures = (
        bf_session.q.reachability(
            pathConstraints={"startLocation": "core-rtr1"},
            headers=HeaderConstraints(
                srcIps="192.0.2.1",
                dstIps="198.51.100.50",
                ipProtocols=["TCP"],
                dstPorts="443",
            ),
            actions="FAILURE",
        )
        .answer(snapshot="candidate")
        .frame()
    )
    assert failures.empty, f"Unexpected failure paths:\n{failures[['Flow', 'Traces']]}"


def test_differential_reachability_no_regressions(bf_session: Session) -> None:
    """Ensure candidate snapshot does not drop flows that succeeded in baseline."""
    if not os.getenv("BF_REFERENCE_SNAPSHOT"):
        pytest.skip("BF_REFERENCE_SNAPSHOT not set; skipping differential analysis.")

    diff_df = (
        bf_session.q.differentialReachability(
            headers=HeaderConstraints(
                srcIps="192.0.2.0/24",
                dstIps="198.51.100.0/24",
            )
        )
        .answer(snapshot="candidate", reference_snapshot="baseline")
        .frame()
    )
    regressions = diff_df[
        diff_df["Reference_Traces"].apply(lambda t: any(x.disposition == "ACCEPTED" for x in t))
        & diff_df["Snapshot_Traces"].apply(lambda t: not any(x.disposition == "ACCEPTED" for x in t))
    ]
    assert regressions.empty, f"Reachability regressions detected:\n{regressions[['Flow']]}"
