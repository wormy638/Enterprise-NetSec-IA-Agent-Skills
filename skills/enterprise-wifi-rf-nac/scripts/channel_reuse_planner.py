#!/usr/bin/env python3
"""5 GHz and 6 GHz Enterprise Wi-Fi Channel Reuse Planner.

Python 3.9+ standard library only.

Generates non-overlapping channel pools for 5 GHz (UNII-1/2A/2C/3, with optional
DFS and TDWR weather-radar exclusions) and 6 GHz (UNII-5/6/7/8, PSC-only mode,
and AFC Standard Power band filtering), then assigns channels across a 2D AP
grid using greedy graph coloring to minimize co-channel interference (CCI).

Use --demo to run built-in 5 GHz and 6 GHz floor-plan channel assignments.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple


# 5 GHz FCC/US 20 MHz channels grouped by UNII band
CH_5GHZ_UNII1 = [36, 40, 44, 48]
CH_5GHZ_UNII2A = [52, 56, 60, 64]  # DFS
CH_5GHZ_UNII2C = [100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144]  # DFS
CH_5GHZ_TDWR = {120, 124, 128}
CH_5GHZ_UNII3 = [149, 153, 157, 161, 165]

# Valid bonded channel blocks for 5 GHz (each tuple = constituent 20 MHz channels)
BLOCKS_5GHZ: Dict[int, List[Tuple[int, ...]]] = {
    20: [(c,) for c in (CH_5GHZ_UNII1 + CH_5GHZ_UNII2A + CH_5GHZ_UNII2C + CH_5GHZ_UNII3)],
    40: [
        (36, 40), (44, 48),
        (52, 56), (60, 64),
        (100, 104), (108, 112), (116, 120), (124, 128), (132, 136), (140, 144),
        (149, 153), (157, 161),
    ],
    80: [
        (36, 40, 44, 48),
        (52, 56, 60, 64),
        (100, 104, 108, 112),
        (116, 120, 124, 128),
        (132, 136, 140, 144),
        (149, 153, 157, 161),
    ],
    160: [
        (36, 40, 44, 48, 52, 56, 60, 64),
        (100, 104, 108, 112, 116, 120, 124, 128),
    ],
}

# 6 GHz channels (FCC 5925-7125 MHz: channels 1..233 step 4, 59 x 20 MHz channels)
# UNII-5: ch 1..93 (5925-6425 MHz)   -> AFC Standard Power eligible
# UNII-6: ch 97..113 (6425-6525 MHz) -> LPI only
# UNII-7: ch 117..185 (6525-6875 MHz)-> AFC Standard Power eligible
# UNII-8: ch 189..233 (6875-7125 MHz)-> LPI only
# PSC (Preferred Scanning Channels): 5, 21, 37, ..., 229 (16*n + 5)
PSC_6GHZ = [5 + 16 * i for i in range(15)]  # 15 PSCs across FCC 6 GHz


@dataclass
class ChannelBlock:
    primary_channel: int
    width_mhz: int
    channels: List[int]
    band_label: str
    is_dfs: bool
    is_psc: bool


@dataclass
class GridAssignment:
    band: str
    region: str
    width_mhz: int
    rows: int
    cols: int
    available_blocks: int
    reuse_factor: int
    adjacent_conflicts: int
    grid: List[List[int]]
    blocks: List[ChannelBlock]


def build_5ghz_pool(
    width_mhz: int,
    allow_dfs: bool = True,
    exclude_tdwr: bool = True,
    include_ch144: bool = True,
    include_ch165: bool = True,
) -> List[ChannelBlock]:
    if width_mhz not in BLOCKS_5GHZ:
        raise ValueError(f"Unsupported 5 GHz width: {width_mhz} MHz (choose 20, 40, 80, 160)")

    dfs_set = set(CH_5GHZ_UNII2A + CH_5GHZ_UNII2C)
    pool: List[ChannelBlock] = []
    for grp in BLOCKS_5GHZ[width_mhz]:
        is_dfs = any(c in dfs_set for c in grp)
        if is_dfs and not allow_dfs:
            continue
        if exclude_tdwr and any(c in CH_5GHZ_TDWR for c in grp):
            continue
        if not include_ch144 and 144 in grp:
            continue
        if not include_ch165 and 165 in grp:
            continue

        if grp[0] in CH_5GHZ_UNII1:
            label = "UNII-1"
        elif grp[0] in CH_5GHZ_UNII2A:
            label = "UNII-2A (DFS)"
        elif grp[0] in CH_5GHZ_UNII2C:
            label = "UNII-2C (DFS)"
        else:
            label = "UNII-3"

        pool.append(
            ChannelBlock(
                primary_channel=grp[0],
                width_mhz=width_mhz,
                channels=list(grp),
                band_label=label,
                is_dfs=is_dfs,
                is_psc=False,
            )
        )
    return pool


def _unii_6ghz_label(ch: int) -> str:
    if ch <= 93:
        return "UNII-5"
    if ch <= 113:
        return "UNII-6"
    if ch <= 185:
        return "UNII-7"
    return "UNII-8"


def build_6ghz_pool(
    width_mhz: int,
    region: str = "fcc",
    psc_only: bool = True,
    afc_sp_only: bool = False,
) -> List[ChannelBlock]:
    if width_mhz not in (20, 40, 80, 160, 320):
        raise ValueError(f"Unsupported 6 GHz width: {width_mhz} MHz (choose 20, 40, 80, 160, 320)")

    # ETSI (Europe) currently allows UNII-5 only (ch 1..93, 5945-6425 MHz)
    max_ch = 93 if region == "etsi" else 233
    all_20 = [c for c in range(1, max_ch + 1, 4)]

    # Group size in 20 MHz increments
    step = width_mhz // 20
    pool: List[ChannelBlock] = []

    for idx in range(0, len(all_20), step):
        grp = all_20[idx : idx + step]
        if len(grp) < step:
            continue

        if afc_sp_only:
            # AFC Standard Power operates in UNII-5 (1..93) and UNII-7 (117..185)
            if not all((1 <= c <= 93) or (117 <= c <= 185) for c in grp):
                continue

        # Determine primary channel: prefer a PSC channel inside the block if present
        psc_in_grp = [c for c in grp if c in PSC_6GHZ]
        if psc_only and not psc_in_grp:
            continue
        primary = psc_in_grp[0] if psc_in_grp else grp[0]

        labels = sorted({_unii_6ghz_label(c) for c in grp})
        pool.append(
            ChannelBlock(
                primary_channel=primary,
                width_mhz=width_mhz,
                channels=grp,
                band_label="/".join(labels),
                is_dfs=False,
                is_psc=bool(psc_in_grp),
            )
        )
    return pool


def assign_grid_channels(
    blocks: List[ChannelBlock],
    rows: int,
    cols: int,
    band: str,
    region: str,
    width_mhz: int,
) -> GridAssignment:
    if rows <= 0 or cols <= 0:
        raise ValueError("rows and cols must be > 0")
    if not blocks:
        raise ValueError("No valid channels available for the selected constraints.")

    primaries = [b.primary_channel for b in blocks]
    grid: List[List[int]] = [[0] * cols for _ in range(rows)]
    usage_counts: Dict[int, int] = {ch: 0 for ch in primaries}

    # Greedy graph coloring over 8-connected neighbors (orthogonal + diagonal)
    # plus 2-hop orthogonal penalty to maximize spatial reuse distance.
    for r in range(rows):
        for c in range(cols):
            direct_neighbors = set()
            two_hop_neighbors = set()
            for dr in (-1, 0, 1):
                for dc in (-1, 0, 1):
                    if dr == 0 and dc == 0:
                        continue
                    nr, nc = r + dr, c + dc
                    if 0 <= nr < rows and 0 <= nc < cols and grid[nr][nc] != 0:
                        direct_neighbors.add(grid[nr][nc])
            for dr, dc in ((-2, 0), (2, 0), (0, -2), (0, 2)):
                nr, nc = r + dr, c + dc
                if 0 <= nr < rows and 0 <= nc < cols and grid[nr][nc] != 0:
                    two_hop_neighbors.add(grid[nr][nc])

            def score(ch: int) -> Tuple[int, int, int]:
                in_direct = 1 if ch in direct_neighbors else 0
                in_two_hop = 1 if ch in two_hop_neighbors else 0
                return (in_direct, in_two_hop, usage_counts[ch])

            best_ch = min(primaries, key=score)
            grid[r][c] = best_ch
            usage_counts[best_ch] += 1

    # Count any unavoidable adjacent (8-neighbor) co-channel conflicts
    conflicts = 0
    for r in range(rows):
        for c in range(cols):
            for dr, dc in ((0, 1), (1, 0), (1, 1), (1, -1)):
                nr, nc = r + dr, c + dc
                if 0 <= nr < rows and 0 <= nc < cols:
                    if grid[r][c] == grid[nr][nc]:
                        conflicts += 1

    used_unique = len({grid[r][c] for r in range(rows) for c in range(cols)})
    return GridAssignment(
        band=band,
        region=region,
        width_mhz=width_mhz,
        rows=rows,
        cols=cols,
        available_blocks=len(blocks),
        reuse_factor=used_unique,
        adjacent_conflicts=conflicts,
        grid=grid,
        blocks=blocks,
    )


def print_assignment(plan: GridAssignment, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(asdict(plan), indent=2))
        return
    print(f"=== {plan.band.upper()} Channel Reuse Plan ({plan.region.upper()}, {plan.width_mhz} MHz) ===")
    print(f"Available Non-Overlapping Channels : {plan.available_blocks}")
    print(f"Grid Size / Unique Channels Used   : {plan.rows}x{plan.cols} ({plan.rows * plan.cols} APs) / {plan.reuse_factor} channels")
    print(f"Adjacent (8-neighbor) CCI Conflicts: {plan.adjacent_conflicts}")
    ch_list = ", ".join(str(b.primary_channel) for b in plan.blocks)
    print(f"Primary Channel Pool               : [{ch_list}]")
    print("AP Grid (primary channel per AP):")
    for r_idx, row in enumerate(plan.grid, start=1):
        formatted = "  ".join(f"AP{r_idx}-{c_idx}:ch{ch:<3d}" for c_idx, ch in enumerate(row, start=1))
        print(f"  {formatted}")


def run_demo(as_json: bool = False) -> None:
    pool_5g = build_5ghz_pool(width_mhz=40, allow_dfs=True, exclude_tdwr=True)
    plan_5g = assign_grid_channels(pool_5g, rows=3, cols=4, band="5ghz", region="fcc", width_mhz=40)

    pool_6g = build_6ghz_pool(width_mhz=80, region="fcc", psc_only=True, afc_sp_only=False)
    plan_6g = assign_grid_channels(pool_6g, rows=3, cols=4, band="6ghz", region="fcc", width_mhz=80)

    if as_json:
        print(json.dumps({"demo_5ghz_40mhz_dfs": asdict(plan_5g), "demo_6ghz_80mhz_psc": asdict(plan_6g)}, indent=2))
        return

    print("[Demo 1] Enterprise 5 GHz (40 MHz, DFS enabled, TDWR ch 120-128 excluded) — 3x4 Floor Grid")
    print_assignment(plan_5g)
    print()
    print("[Demo 2] Enterprise 6 GHz (80 MHz, FCC, PSC primary channels, LPI) — 3x4 Floor Grid")
    print_assignment(plan_6g)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="5 GHz and 6 GHz enterprise Wi-Fi non-overlapping channel reuse planner."
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in 5 GHz and 6 GHz channel plan demos.")
    parser.add_argument("--json", action="store_true", help="Output plan as JSON.")
    parser.add_argument("--band", choices=["5ghz", "6ghz"], default="5ghz", help="RF band (default: 5ghz).")
    parser.add_argument("--width", type=int, default=40, choices=[20, 40, 80, 160, 320], help="Channel width in MHz.")
    parser.add_argument("--region", choices=["fcc", "etsi"], default="fcc", help="Regulatory domain (default: fcc).")
    parser.add_argument("--rows", type=int, default=3, help="AP grid rows (default: 3).")
    parser.add_argument("--cols", type=int, default=4, help="AP grid columns (default: 4).")
    parser.add_argument("--no-dfs", action="store_true", help="5 GHz: exclude UNII-2A/2C DFS channels.")
    parser.add_argument("--include-tdwr", action="store_true", help="5 GHz: allow TDWR weather-radar channels (120-128).")
    parser.add_argument("--no-psc-only", action="store_true", help="6 GHz: allow non-PSC primary channels (20/40 MHz).")
    parser.add_argument("--afc-sp", action="store_true", help="6 GHz: restrict to AFC Standard Power bands (UNII-5 & UNII-7).")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        run_demo(as_json=args.json)
        return 0

    if args.band == "5ghz":
        pool = build_5ghz_pool(
            width_mhz=args.width,
            allow_dfs=not args.no_dfs,
            exclude_tdwr=not args.include_tdwr,
        )
    else:
        pool = build_6ghz_pool(
            width_mhz=args.width,
            region=args.region,
            psc_only=not args.no_psc_only,
            afc_sp_only=args.afc_sp,
        )

    plan = assign_grid_channels(
        blocks=pool,
        rows=args.rows,
        cols=args.cols,
        band=args.band,
        region=args.region,
        width_mhz=args.width,
    )
    print_assignment(plan, as_json=args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
