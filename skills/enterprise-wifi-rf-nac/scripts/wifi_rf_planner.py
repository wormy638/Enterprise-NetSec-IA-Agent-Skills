#!/usr/bin/env python3
"""Wi-Fi Link Budget, Free-Space Path Loss, and Airtime Capacity Estimator.

Python 3.9+ standard library only.

Subcommands:
  link-budget  Compute FSPL, wall/obstacle attenuation, received RSSI, SNR,
               1st Fresnel zone radius, fade margin, and estimated Wi-Fi 6/6E/7
               PHY rate / MCS tier.
  capacity     Estimate AP count and airtime utilization for a target client
               population across 2.4 / 5 / 6 GHz and 802.11ax/be.

Use --demo to run built-in enterprise design scenarios offline.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple


# Approximate minimum SNR (dB) thresholds for 20 MHz 802.11ax/be MCS (1-2 SS, 0.8 us GI)
# Values are conservative enterprise planning targets (not lab-conducted limits).
MCS_TABLE: List[Tuple[int, str, float, float]] = [
    # (mcs, modulation_coding, min_snr_db, phy_rate_20mhz_1ss_mbps)
    (13, "4096-QAM 5/6 (Wi-Fi 7)", 41.0, 172.1),
    (12, "4096-QAM 3/4 (Wi-Fi 7)", 38.0, 154.9),
    (11, "1024-QAM 5/6 (Wi-Fi 6/7)", 34.0, 143.4),
    (10, "1024-QAM 3/4 (Wi-Fi 6/7)", 31.0, 129.0),
    (9, "256-QAM 5/6", 28.0, 114.7),
    (8, "256-QAM 3/4", 25.0, 103.2),
    (7, "64-QAM 5/6", 22.0, 86.0),
    (6, "64-QAM 3/4", 20.0, 77.4),
    (5, "64-QAM 2/3", 18.0, 68.8),
    (4, "16-QAM 3/4", 15.0, 51.6),
    (3, "16-QAM 1/2", 12.0, 34.4),
    (2, "QPSK 3/4", 10.0, 25.8),
    (1, "QPSK 1/2", 7.0, 17.2),
    (0, "BPSK 1/2", 4.0, 8.6),
]

BAND_WIDTH_MULTIPLIER: Dict[int, float] = {
    20: 1.0,
    40: 2.0,
    80: 4.2,
    160: 8.4,
    320: 16.8,
}

# Standard enterprise wall/obstacle attenuation defaults (dB) at 5/6 GHz
OBSTACLE_LOSS_DB: Dict[str, float] = {
    "drywall": 3.0,
    "glass": 2.5,
    "cubicle": 2.0,
    "wood_door": 4.0,
    "brick": 8.0,
    "concrete": 12.0,
    "elevator": 28.0,
}


@dataclass
class LinkBudgetResult:
    frequency_ghz: float
    distance_m: float
    channel_width_mhz: int
    tx_power_dbm: float
    tx_antenna_gain_dbi: float
    rx_antenna_gain_dbi: float
    eirp_dbm: float
    fspl_db: float
    obstacle_loss_db: float
    total_path_loss_db: float
    rx_rssi_dbm: float
    noise_floor_dbm: float
    snr_db: float
    fresnel_r1_m: float
    target_rssi_dbm: float
    rssi_margin_db: float
    estimated_mcs: Optional[int]
    modulation: str
    est_phy_rate_mbps: float
    est_tcp_throughput_mbps: float
    status: str


@dataclass
class CapacityResult:
    total_devices: int
    concurrency_ratio: float
    active_devices: int
    per_device_mbps: float
    aggregate_demand_mbps: float
    band: str
    channel_width_mhz: int
    spatial_streams: int
    standard: str
    avg_mcs: int
    effective_phy_mbps: float
    mac_efficiency: float
    max_channel_goodput_mbps: float
    max_airtime_utilization: float
    usable_goodput_per_ap_mbps: float
    aps_by_throughput: int
    aps_by_client_limit: int
    recommended_aps: int
    est_airtime_util_per_ap_pct: float


def compute_fspl_db(distance_m: float, frequency_ghz: float) -> float:
    """Free-space path loss in dB: 20*log10(d_m) + 20*log10(f_GHz) + 32.44."""
    if distance_m <= 0:
        raise ValueError("distance_m must be > 0")
    if frequency_ghz <= 0:
        raise ValueError("frequency_ghz must be > 0")
    return 20.0 * math.log10(distance_m) + 20.0 * math.log10(frequency_ghz) + 32.44


def compute_thermal_noise_dbm(channel_width_mhz: int, noise_figure_db: float = 5.0) -> float:
    """Thermal noise floor in dBm: -174 + 10*log10(BW_Hz) + NF."""
    bw_hz = channel_width_mhz * 1e6
    return -174.0 + 10.0 * math.log10(bw_hz) + noise_figure_db


def compute_fresnel_r1_m(distance_m: float, frequency_ghz: float) -> float:
    """1st Fresnel zone midpoint radius in meters: 8.656 * sqrt(D_km / f_GHz)."""
    return 8.656 * math.sqrt((distance_m / 1000.0) / frequency_ghz)


def estimate_mcs(
    snr_db: float,
    channel_width_mhz: int,
    spatial_streams: int,
    wifi7: bool = False,
) -> Tuple[Optional[int], str, float]:
    """Return (mcs, modulation_label, est_phy_rate_mbps) for given SNR."""
    # Wider channels incur 3 dB noise penalty per doubling already reflected in noise floor,
    # so SNR directly maps to per-subcarrier MCS threshold.
    bw_mult = BAND_WIDTH_MULTIPLIER.get(channel_width_mhz, channel_width_mhz / 20.0)
    for mcs, label, min_snr, base_phy in MCS_TABLE:
        if mcs >= 12 and not wifi7:
            continue
        if snr_db >= min_snr:
            return mcs, label, round(base_phy * bw_mult * spatial_streams, 1)
    return None, "Below MCS 0 (no reliable link)", 0.0


def calculate_link_budget(
    frequency_ghz: float,
    distance_m: float,
    tx_power_dbm: float = 14.0,
    tx_antenna_gain_dbi: float = 4.0,
    rx_antenna_gain_dbi: float = 0.0,
    cable_loss_db: float = 0.0,
    obstacle_loss_db: float = 6.0,
    channel_width_mhz: int = 40,
    spatial_streams: int = 2,
    noise_floor_override_dbm: Optional[float] = None,
    target_rssi_dbm: float = -65.0,
    wifi7: bool = False,
) -> LinkBudgetResult:
    eirp = tx_power_dbm + tx_antenna_gain_dbi - cable_loss_db
    fspl = compute_fspl_db(distance_m, frequency_ghz)
    total_loss = fspl + obstacle_loss_db
    rx_rssi = eirp - total_loss + rx_antenna_gain_dbi
    noise_floor = (
        noise_floor_override_dbm
        if noise_floor_override_dbm is not None
        else compute_thermal_noise_dbm(channel_width_mhz)
    )
    snr = rx_rssi - noise_floor
    fresnel_r1 = compute_fresnel_r1_m(distance_m, frequency_ghz)
    mcs, mod_label, phy_mbps = estimate_mcs(snr, channel_width_mhz, spatial_streams, wifi7=wifi7)
    # Typical enterprise 802.11ax/be single-client TCP goodput is ~55-65% of PHY
    tcp_mbps = round(phy_mbps * 0.60, 1)
    margin = rx_rssi - target_rssi_dbm

    if rx_rssi >= target_rssi_dbm and snr >= 25.0:
        status = "PASS (voice/high-density grade)"
    elif rx_rssi >= target_rssi_dbm - 2.0 and snr >= 20.0:
        status = "MARGINAL (data grade only)"
    else:
        status = "FAIL (insufficient RSSI or SNR)"

    return LinkBudgetResult(
        frequency_ghz=frequency_ghz,
        distance_m=distance_m,
        channel_width_mhz=channel_width_mhz,
        tx_power_dbm=tx_power_dbm,
        tx_antenna_gain_dbi=tx_antenna_gain_dbi,
        rx_antenna_gain_dbi=rx_antenna_gain_dbi,
        eirp_dbm=round(eirp, 2),
        fspl_db=round(fspl, 2),
        obstacle_loss_db=round(obstacle_loss_db, 2),
        total_path_loss_db=round(total_loss, 2),
        rx_rssi_dbm=round(rx_rssi, 2),
        noise_floor_dbm=round(noise_floor, 2),
        snr_db=round(snr, 2),
        fresnel_r1_m=round(fresnel_r1, 2),
        target_rssi_dbm=target_rssi_dbm,
        rssi_margin_db=round(margin, 2),
        estimated_mcs=mcs,
        modulation=mod_label,
        est_phy_rate_mbps=phy_mbps,
        est_tcp_throughput_mbps=tcp_mbps,
        status=status,
    )


def calculate_capacity(
    total_devices: int,
    concurrency_ratio: float = 0.7,
    per_device_mbps: float = 4.0,
    band: str = "5ghz",
    channel_width_mhz: int = 40,
    spatial_streams: int = 2,
    standard: str = "wifi6",
    avg_mcs: int = 7,
    max_clients_per_radio: int = 35,
    max_airtime_utilization: float = 0.65,
) -> CapacityResult:
    if total_devices <= 0:
        raise ValueError("total_devices must be > 0")
    if not (0.0 < concurrency_ratio <= 1.0):
        raise ValueError("concurrency_ratio must be in (0, 1]")
    if not (0.1 <= max_airtime_utilization <= 0.9):
        raise ValueError("max_airtime_utilization must be in [0.1, 0.9]")

    active_devices = max(1, math.ceil(total_devices * concurrency_ratio))
    aggregate_demand = round(active_devices * per_device_mbps, 2)

    base_phy = 86.0
    for mcs, _label, _min_snr, phy in MCS_TABLE:
        if mcs == avg_mcs:
            base_phy = phy
            break
    bw_mult = BAND_WIDTH_MULTIPLIER.get(channel_width_mhz, channel_width_mhz / 20.0)
    effective_phy = round(base_phy * bw_mult * spatial_streams, 1)

    # MAC/protocol efficiency varies with OFDMA/standard and contention
    mac_eff = 0.58 if standard in ("wifi6", "wifi6e") else (0.62 if standard == "wifi7" else 0.48)
    if band == "2.4ghz":
        mac_eff -= 0.10  # Higher legacy/management overhead on 2.4 GHz

    max_goodput = round(effective_phy * mac_eff, 1)
    usable_goodput_per_ap = round(max_goodput * max_airtime_utilization, 1)

    aps_by_throughput = max(1, math.ceil(aggregate_demand / max(usable_goodput_per_ap, 1.0)))
    aps_by_clients = max(1, math.ceil(active_devices / max(max_clients_per_radio, 1)))
    recommended_aps = max(aps_by_throughput, aps_by_clients)

    est_util_pct = round(
        min(100.0, (aggregate_demand / (recommended_aps * max(max_goodput, 1.0))) * 100.0),
        1,
    )

    return CapacityResult(
        total_devices=total_devices,
        concurrency_ratio=concurrency_ratio,
        active_devices=active_devices,
        per_device_mbps=per_device_mbps,
        aggregate_demand_mbps=aggregate_demand,
        band=band,
        channel_width_mhz=channel_width_mhz,
        spatial_streams=spatial_streams,
        standard=standard,
        avg_mcs=avg_mcs,
        effective_phy_mbps=effective_phy,
        mac_efficiency=round(mac_eff, 2),
        max_channel_goodput_mbps=max_goodput,
        max_airtime_utilization=max_airtime_utilization,
        usable_goodput_per_ap_mbps=usable_goodput_per_ap,
        aps_by_throughput=aps_by_throughput,
        aps_by_client_limit=aps_by_clients,
        recommended_aps=recommended_aps,
        est_airtime_util_per_ap_pct=est_util_pct,
    )


def parse_obstacles(spec: Optional[str]) -> float:
    """Parse obstacle spec like 'drywall:2,glass:1' into total dB loss."""
    if not spec:
        return 0.0
    total = 0.0
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" in item:
            name, count_str = item.split(":", 1)
            count = float(count_str)
        else:
            name, count = item, 1.0
        key = name.strip().lower()
        if key not in OBSTACLE_LOSS_DB:
            valid = ", ".join(sorted(OBSTACLE_LOSS_DB))
            raise ValueError(f"Unknown obstacle '{key}'. Valid types: {valid}")
        total += OBSTACLE_LOSS_DB[key] * count
    return total


def print_link_budget(res: LinkBudgetResult, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(asdict(res), indent=2))
        return
    print("=== Wi-Fi Link Budget & FSPL Estimate ===")
    print(f"Frequency / Width : {res.frequency_ghz:.3f} GHz / {res.channel_width_mhz} MHz")
    print(f"Distance          : {res.distance_m:.1f} m (1st Fresnel R1 = {res.fresnel_r1_m:.2f} m)")
    print(f"Tx Power + Ant    : {res.tx_power_dbm:.1f} dBm + {res.tx_antenna_gain_dbi:.1f} dBi -> EIRP {res.eirp_dbm:.1f} dBm")
    print(f"Path Loss         : FSPL {res.fspl_db:.2f} dB + Obstacles {res.obstacle_loss_db:.1f} dB = {res.total_path_loss_db:.2f} dB")
    print(f"Received RSSI     : {res.rx_rssi_dbm:.2f} dBm (target {res.target_rssi_dbm:.1f} dBm, margin {res.rssi_margin_db:+.2f} dB)")
    print(f"Noise Floor / SNR : {res.noise_floor_dbm:.2f} dBm / SNR {res.snr_db:.2f} dB")
    print(f"Est. MCS / Rate   : MCS {res.estimated_mcs} ({res.modulation}) -> PHY {res.est_phy_rate_mbps} Mbps (~{res.est_tcp_throughput_mbps} Mbps TCP)")
    print(f"Assessment        : {res.status}")


def print_capacity(res: CapacityResult, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(asdict(res), indent=2))
        return
    print("=== Wi-Fi Airtime & AP Capacity Estimate ===")
    print(f"Devices           : {res.total_devices} total x {res.concurrency_ratio:.0%} concurrency = {res.active_devices} active")
    print(f"Aggregate Demand  : {res.active_devices} x {res.per_device_mbps} Mbps = {res.aggregate_demand_mbps} Mbps")
    print(f"Radio Profile     : {res.standard.upper()} | {res.band} | {res.channel_width_mhz} MHz | {res.spatial_streams}SS | Avg MCS {res.avg_mcs}")
    print(f"Channel Goodput   : PHY {res.effective_phy_mbps} Mbps x {res.mac_efficiency:.0%} MAC eff = {res.max_channel_goodput_mbps} Mbps max")
    print(f"Usable / AP Radio : {res.usable_goodput_per_ap_mbps} Mbps (at {res.max_airtime_utilization:.0%} airtime ceiling)")
    print(f"AP Count Sizing   : {res.aps_by_throughput} (throughput) vs {res.aps_by_client_limit} (client limit) -> Recommend {res.recommended_aps} APs")
    print(f"Est. Airtime/AP   : {res.est_airtime_util_per_ap_pct:.1f}% per AP radio")


def run_demo(as_json: bool = False) -> None:
    lb_5g = calculate_link_budget(
        frequency_ghz=5.50,
        distance_m=15.0,
        tx_power_dbm=14.0,
        tx_antenna_gain_dbi=4.0,
        obstacle_loss_db=parse_obstacles("drywall:2"),
        channel_width_mhz=40,
        spatial_streams=2,
        target_rssi_dbm=-65.0,
    )
    lb_6g = calculate_link_budget(
        frequency_ghz=6.175,
        distance_m=15.0,
        tx_power_dbm=14.0,
        tx_antenna_gain_dbi=4.0,
        obstacle_loss_db=parse_obstacles("drywall:2"),
        channel_width_mhz=80,
        spatial_streams=2,
        target_rssi_dbm=-65.0,
        wifi7=True,
    )
    cap_auditorium = calculate_capacity(
        total_devices=250,
        concurrency_ratio=0.80,
        per_device_mbps=3.5,
        band="5ghz",
        channel_width_mhz=20,
        spatial_streams=2,
        standard="wifi6",
        avg_mcs=7,
        max_clients_per_radio=35,
        max_airtime_utilization=0.65,
    )
    if as_json:
        print(
            json.dumps(
                {
                    "demo_link_budget_5ghz": asdict(lb_5g),
                    "demo_link_budget_6ghz_wifi7": asdict(lb_6g),
                    "demo_capacity_auditorium": asdict(cap_auditorium),
                },
                indent=2,
            )
        )
        return

    print("[Demo 1] Enterprise Office Cell Edge — 5 GHz (40 MHz, 15 m, 2x drywall)")
    print_link_budget(lb_5g)
    print()
    print("[Demo 2] Enterprise Office Cell Edge — 6 GHz Wi-Fi 7 (80 MHz, 15 m, 2x drywall)")
    print_link_budget(lb_6g)
    print()
    print("[Demo 3] High-Density Auditorium — 250 Devices on 5 GHz (20 MHz, Wi-Fi 6)")
    print_capacity(cap_auditorium)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Wi-Fi link budget (FSPL/SNR/MCS) and airtime capacity estimator."
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in enterprise RF design demo scenarios.")
    parser.add_argument("--json", action="store_true", help="Output results as JSON.")
    sub = parser.add_subparsers(dest="command")

    p_lb = sub.add_parser("link-budget", help="Calculate FSPL, RSSI, SNR, Fresnel zone, and MCS.")
    p_lb.add_argument("--freq-ghz", type=float, default=5.5, help="Center frequency in GHz (e.g., 2.437, 5.5, 6.175).")
    p_lb.add_argument("--distance-m", type=float, required=True, help="AP-to-client distance in meters.")
    p_lb.add_argument("--tx-power", type=float, default=14.0, help="AP transmit power in dBm (default: 14).")
    p_lb.add_argument("--tx-gain", type=float, default=4.0, help="AP antenna gain in dBi (default: 4).")
    p_lb.add_argument("--rx-gain", type=float, default=0.0, help="Client antenna gain in dBi (default: 0).")
    p_lb.add_argument("--cable-loss", type=float, default=0.0, help="Connector/cable loss in dB (default: 0).")
    p_lb.add_argument(
        "--obstacles",
        type=str,
        default="",
        help="Comma-separated obstacles e.g. 'drywall:2,glass:1' (valid: "
        + ", ".join(sorted(OBSTACLE_LOSS_DB))
        + ").",
    )
    p_lb.add_argument("--extra-loss-db", type=float, default=0.0, help="Additional attenuation in dB.")
    p_lb.add_argument("--width", type=int, default=40, choices=[20, 40, 80, 160, 320], help="Channel width in MHz.")
    p_lb.add_argument("--ss", type=int, default=2, choices=[1, 2, 3, 4], help="Client spatial streams (default: 2).")
    p_lb.add_argument("--target-rssi", type=float, default=-65.0, help="Target cell-edge RSSI in dBm (default: -65).")
    p_lb.add_argument("--noise-floor", type=float, default=None, help="Override noise floor in dBm.")
    p_lb.add_argument("--wifi7", action="store_true", help="Allow Wi-Fi 7 MCS 12/13 (4096-QAM).")

    p_cap = sub.add_parser("capacity", help="Estimate AP count and airtime utilization.")
    p_cap.add_argument("--devices", type=int, required=True, help="Total client devices in coverage area.")
    p_cap.add_argument("--concurrency", type=float, default=0.7, help="Fraction simultaneously active (default: 0.7).")
    p_cap.add_argument("--mbps-per-device", type=float, default=4.0, help="Average required Mbps per active device.")
    p_cap.add_argument("--band", choices=["2.4ghz", "5ghz", "6ghz"], default="5ghz", help="RF band (default: 5ghz).")
    p_cap.add_argument("--width", type=int, default=40, choices=[20, 40, 80, 160, 320], help="Channel width in MHz.")
    p_cap.add_argument("--ss", type=int, default=2, choices=[1, 2, 3, 4], help="Typical client spatial streams.")
    p_cap.add_argument("--standard", choices=["wifi5", "wifi6", "wifi6e", "wifi7"], default="wifi6", help="Wi-Fi generation.")
    p_cap.add_argument("--avg-mcs", type=int, default=7, choices=list(range(0, 14)), help="Expected average MCS index.")
    p_cap.add_argument("--max-clients-per-radio", type=int, default=35, help="Design cap for active clients per radio.")
    p_cap.add_argument("--max-airtime", type=float, default=0.65, help="Max target airtime utilization (default: 0.65).")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        run_demo(as_json=args.json)
        return 0

    if args.command == "link-budget":
        obs_loss = parse_obstacles(args.obstacles) + args.extra_loss_db
        res = calculate_link_budget(
            frequency_ghz=args.freq_ghz,
            distance_m=args.distance_m,
            tx_power_dbm=args.tx_power,
            tx_antenna_gain_dbi=args.tx_gain,
            rx_antenna_gain_dbi=args.rx_gain,
            cable_loss_db=args.cable_loss,
            obstacle_loss_db=obs_loss,
            channel_width_mhz=args.width,
            spatial_streams=args.ss,
            noise_floor_override_dbm=args.noise_floor,
            target_rssi_dbm=args.target_rssi,
            wifi7=args.wifi7,
        )
        print_link_budget(res, as_json=args.json)
        return 0

    if args.command == "capacity":
        res = calculate_capacity(
            total_devices=args.devices,
            concurrency_ratio=args.concurrency,
            per_device_mbps=args.mbps_per_device,
            band=args.band,
            channel_width_mhz=args.width,
            spatial_streams=args.ss,
            standard=args.standard,
            avg_mcs=args.avg_mcs,
            max_clients_per_radio=args.max_clients_per_radio,
            max_airtime_utilization=args.max_airtime,
        )
        print_capacity(res, as_json=args.json)
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
