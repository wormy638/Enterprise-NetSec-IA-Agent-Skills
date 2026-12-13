#!/usr/bin/env python3
"""NIST SP 800-88 Rev. 1 Media Sanitization Decision Engine & Certificate Generator.

Stdlib-only Python 3.9+ helper that maps media type, data classification/impact
level, and disposition to a NIST SP 800-88 Rev. 1 sanitization category
(Clear, Purge, or Destroy), concrete technical methods, verification steps, and
a structured Certificate of Sanitization (JSON or formatted text).

Examples:
    python sanitization_advisor.py --demo
    python sanitization_advisor.py --media nvme --classification cui --disposition disposal --format json
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Dict, List, Optional, Tuple
import uuid


MEDIA_TYPES = (
    "hdd",
    "ssd-sata",
    "nvme",
    "usb-flash",
    "optical",
    "paper",
    "magnetic-tape",
    "mobile-device",
    "cloud-kms",
)

CLASSIFICATIONS = (
    "public",
    "internal",
    "confidential",
    "restricted",
    "cui",
    "pii",
    "phi",
    "pci",
    "low",
    "moderate",
    "high",
)

DISPOSITIONS = (
    "reuse-internal",
    "reuse-external",
    "disposal",
)

# Map enterprise / regulatory classifications to FIPS 199 impact levels
IMPACT_MAP: Dict[str, str] = {
    "public": "low",
    "internal": "low",
    "low": "low",
    "confidential": "moderate",
    "pii": "moderate",
    "moderate": "moderate",
    "restricted": "high",
    "cui": "high",
    "phi": "high",
    "pci": "high",
    "high": "high",
}

# Media-specific methods per NIST SP 800-88 Rev. 1
MEDIA_METHODS: Dict[str, Dict[str, Tuple[str, List[str]]]] = {
    "hdd": {
        "Clear": (
            "Overwrite all user-addressable sectors with a single pass of fixed/random data.",
            [
                "Verify HPA/DCO hidden areas are removed before overwrite.",
                "Read back representative sectors (start, middle, end, random offsets) to confirm overwrite pattern.",
            ],
        ),
        "Purge": (
            "Execute ATA Secure Erase (Enhanced) / ATA Sanitize, verified SED Cryptographic Erase, or degauss with NSA/CSS-evaluated degausser.",
            [
                "Confirm controller/tool completion status with zero errors.",
                "For logical Purge, perform full or random-sector readback to confirm zero residual data.",
                "For degaussing, record degausser model, coercivity rating, and calibration date.",
            ],
        ),
        "Destroy": (
            "Shred, disintegrate, pulverize, melt, or incinerate magnetic platters.",
            [
                "Visually inspect destroyed fragments to confirm compliance with policy particle size.",
                "Obtain dual-witness sign-off and chain-of-custody receipt.",
            ],
        ),
    },
    "ssd-sata": {
        "Clear": (
            "Logical overwrite of user-addressable sectors (acceptable only for Low-impact internal reuse).",
            [
                "Verify completion status and sample user-addressable blocks.",
                "Note: Software overwrite does not reach over-provisioned NAND blocks.",
            ],
        ),
        "Purge": (
            "Execute ATA Sanitize (Block Erase or Crypto Scramble) or verified TCG Opal Cryptographic Erase.",
            [
                "Inspect ATA Sanitize log to confirm successful completion.",
                "Sample raw blocks to confirm zero residual Target Data.",
            ],
        ),
        "Destroy": (
            "Physically shred (<= 2 mm particle size recommended for NAND flash), disintegrate, pulverize, or incinerate.",
            [
                "Visually verify flash die particle size meets organizational/CUI standard.",
                "Obtain dual-witness sign-off.",
            ],
        ),
    },
    "nvme": {
        "Clear": (
            "Logical overwrite of active namespace (acceptable only for Low-impact internal reuse).",
            [
                "Confirm namespace overwrite completion and sample blocks.",
            ],
        ),
        "Purge": (
            "Execute NVMe Sanitize (Crypto Erase or Block Erase via `nvme sanitize`) or `nvme format --ses=1|2`.",
            [
                "Verify `nvme sanitize-log` reports successful completion (`sstat` = completed).",
                "Sample raw namespace blocks to confirm zero residual Target Data.",
            ],
        ),
        "Destroy": (
            "Physically shred (<= 2 mm particle size recommended for NAND flash), disintegrate, pulverize, or incinerate.",
            [
                "Visually verify NVMe NAND packages are reduced to policy particle size.",
                "Obtain dual-witness sign-off.",
            ],
        ),
    },
    "usb-flash": {
        "Clear": (
            "Overwrite all user-addressable sectors with fixed/random data.",
            [
                "Read back sampled blocks to confirm overwrite pattern.",
            ],
        ),
        "Purge": (
            "Verified hardware Cryptographic Erase (only if FIPS-validated hardware-encrypted USB); otherwise escalate to Destroy.",
            [
                "Confirm hardware key zeroization log; if unsupported, physically destroy.",
            ],
        ),
        "Destroy": (
            "Physically shred, disintegrate, pulverize, or incinerate the flash memory chip.",
            [
                "Visually verify flash die destruction and record witness sign-off.",
            ],
        ),
    },
    "optical": {
        "Clear": (
            "Not applicable for optical media; escalate to Destroy.",
            ["Optical media cannot be reliably Cleared; proceed to Destroy."],
        ),
        "Purge": (
            "Not applicable for optical media; escalate to Destroy.",
            ["Optical media cannot be reliably Purged; proceed to Destroy."],
        ),
        "Destroy": (
            "Cross-cut shred, pulverize, incinerate, or remove/destroy the optical data layer.",
            [
                "Visually inspect residue to confirm particle size meets policy.",
                "Record witness sign-off.",
            ],
        ),
    },
    "paper": {
        "Clear": (
            "Not applicable for paper; escalate to Destroy.",
            ["Paper cannot be Cleared; proceed to Destroy."],
        ),
        "Purge": (
            "Not applicable for paper; escalate to Destroy.",
            ["Paper cannot be Purged; proceed to Destroy."],
        ),
        "Destroy": (
            "Cross-cut shred (DIN 66399 P-4/P-5; NSA/CSS EPL <= 1 mm x 5 mm for high-sensitivity/CUI), pulp, or incinerate.",
            [
                "Verify shredder particle size compliance and maintain locked bin chain-of-custody.",
                "Record witness sign-off or certified destruction vendor manifest.",
            ],
        ),
    },
    "magnetic-tape": {
        "Clear": (
            "Overwrite entire tape media from BOT to EOT.",
            ["Verify write completion across full tape length."],
        ),
        "Purge": (
            "Degauss with NSA/CSS-evaluated degausser rated for tape coercivity, or execute verified Cryptographic Erase (LTO-4+ AES-256 key destruction).",
            [
                "Record degausser model/coercivity rating or KMS key destruction audit log.",
            ],
        ),
        "Destroy": (
            "Shred, pulverize, or incinerate tape reel/cartridge.",
            [
                "Visually confirm physical destruction and record witness sign-off.",
            ],
        ),
    },
    "mobile-device": {
        "Clear": (
            "Execute OS factory reset (Erase All Content and Settings).",
            [
                "Verify device boots to initial setup screen with no residual user profiles.",
                "Confirm SIM and removable microSD cards are removed.",
            ],
        ),
        "Purge": (
            "Execute OS factory reset with verified full-disk/file-based encryption key destruction (Cryptographic Erase) + MDM wipe confirmation.",
            [
                "Confirm encryption was enabled prior to data storage.",
                "Archive MDM remote-wipe completion log and verify initial setup screen.",
            ],
        ),
        "Destroy": (
            "Remove battery safely, then shred, disintegrate, or incinerate logic board/flash storage.",
            [
                "Visually verify flash storage destruction and record witness sign-off.",
            ],
        ),
    },
    "cloud-kms": {
        "Clear": (
            "Delete cloud storage objects/volumes and associated snapshots.",
            [
                "Verify API deletion confirmation for all primary volumes, replicas, and backups.",
            ],
        ),
        "Purge": (
            "Cryptographic Erase: schedule and verify destruction of Customer-Managed Keys (CMK) in KMS/HSM, plus delete all snapshots/replicas.",
            [
                "Confirm KMS key state is Deleted (after mandatory waiting period).",
                "Verify no unencrypted snapshots or cross-region replicas remain.",
            ],
        ),
        "Destroy": (
            "Not directly applicable to multi-tenant cloud hardware; apply Cryptographic Erase (Purge) and retain cloud provider physical destruction attestation (SOC 2 / FedRAMP).",
            [
                "Confirm KMS CMK destruction log.",
                "Archive cloud provider compliance attestation for underlying hardware disposal.",
            ],
        ),
    },
}


@dataclass
class SanitizationDecision:
    certificate_id: str
    generated_utc: str
    standard: str
    media_type: str
    classification: str
    fips_199_impact: str
    disposition: str
    recommended_category: str
    technical_method: str
    verification_level: str
    verification_steps: List[str]
    witness_required: bool
    legal_hold_check: str
    asset_metadata: Dict[str, str]
    notes: List[str]


def decide_category(media_type: str, impact: str, disposition: str) -> Tuple[str, List[str]]:
    """Return NIST SP 800-88 Rev. 1 category (Clear, Purge, Destroy) and rationale notes."""
    notes: List[str] = []

    if media_type in ("optical", "paper"):
        notes.append(f"Media type '{media_type}' does not support logical Clear or Purge; Destroy is required.")
        return "Destroy", notes

    if media_type == "cloud-kms":
        if impact == "low" and disposition == "reuse-internal":
            notes.append("Low-impact cloud storage deletion is acceptable; Cryptographic Erase (Purge) is preferred if CMK-encrypted.")
            return "Clear", notes
        notes.append("Cloud/virtualized storage relies on Cryptographic Erase (Purge) via KMS/HSM key destruction.")
        return "Purge", notes

    if disposition == "disposal":
        if impact == "high":
            notes.append("High-impact/regulated media leaving organizational control for disposal requires Destroy.")
            return "Destroy", notes
        if media_type in ("usb-flash", "ssd-sata", "nvme"):
            notes.append("Flash media at end-of-life is recommended for Destroy to eliminate wear-leveling recovery risk.")
            return "Destroy", notes
        notes.append("Moderate/Low magnetic media for disposal requires at least Purge (or Destroy if non-functional).")
        return "Purge", notes

    if disposition == "reuse-external":
        if impact == "high":
            notes.append("High-impact/regulated media should not leave organizational control intact; Destroy is recommended.")
            return "Destroy", notes
        if media_type == "usb-flash":
            notes.append("Standard USB flash drives rarely support verifiable Purge; Destroy is recommended before external release.")
            return "Destroy", notes
        notes.append("Media leaving organizational control for reuse requires Purge.")
        return "Purge", notes

    # disposition == "reuse-internal"
    if impact == "high":
        if media_type == "usb-flash":
            notes.append("High-impact data on standard USB flash should be Destroyed unless FIPS hardware Crypto Erase is verified.")
            return "Destroy", notes
        notes.append("High-impact media reused internally requires Purge.")
        return "Purge", notes

    if impact == "moderate":
        if media_type in ("ssd-sata", "nvme"):
            notes.append("Moderate-impact flash media reused internally should use hardware-native Purge rather than software overwrite.")
            return "Purge", notes
        notes.append("Moderate-impact media reused within organizational control may be Cleared (Purge if moving to a lower-trust enclave).")
        return "Clear", notes

    # impact == "low"
    notes.append("Low-impact media reused within organizational control may be Cleared.")
    return "Clear", notes


def evaluate_sanitization(
    media_type: str,
    classification: str,
    disposition: str,
    asset_id: str = "UNSPECIFIED",
    serial: str = "UNSPECIFIED",
    model: str = "UNSPECIFIED",
    custodian: str = "UNSPECIFIED",
    verifier: str = "UNSPECIFIED",
    org: str = "UNSPECIFIED",
) -> SanitizationDecision:
    """Compute sanitization recommendation and build Certificate of Sanitization record."""
    impact = IMPACT_MAP[classification]
    category, notes = decide_category(media_type, impact, disposition)
    method, ver_steps = MEDIA_METHODS[media_type][category]

    verification_level = "Full (100%)" if (impact == "high" or category == "Destroy") else "Representative Sample (min 10% or 1 unit)"
    witness_required = impact == "high" or category == "Destroy"

    return SanitizationDecision(
        certificate_id=f"COS-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}",
        generated_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        standard="NIST SP 800-88 Rev. 1",
        media_type=media_type,
        classification=classification.upper(),
        fips_199_impact=impact.capitalize(),
        disposition=disposition,
        recommended_category=category,
        technical_method=method,
        verification_level=verification_level,
        verification_steps=ver_steps,
        witness_required=witness_required,
        legal_hold_check="PENDING_CONFIRMATION (Must confirm no active legal hold or IR investigation before execution)",
        asset_metadata={
            "organization": org,
            "asset_id": asset_id,
            "model": model,
            "serial_number": serial,
            "custodian_performer": custodian,
            "independent_verifier": verifier,
        },
        notes=notes,
    )


def format_certificate_text(decision: SanitizationDecision) -> str:
    """Render a human-readable Certificate of Sanitization."""
    lines = [
        "=" * 72,
        "CERTIFICATE OF MEDIA SANITIZATION (NIST SP 800-88 Rev. 1)",
        "=" * 72,
        f"Certificate ID    : {decision.certificate_id}",
        f"Generated (UTC)   : {decision.generated_utc}",
        f"Organization      : {decision.asset_metadata['organization']}",
        f"Asset ID          : {decision.asset_metadata['asset_id']}",
        f"Model / Serial    : {decision.asset_metadata['model']} / {decision.asset_metadata['serial_number']}",
        "-" * 72,
        f"Media Type        : {decision.media_type}",
        f"Classification    : {decision.classification} (FIPS 199 Impact: {decision.fips_199_impact})",
        f"Disposition       : {decision.disposition}",
        f"Recommended Action: {decision.recommended_category.upper()}",
        f"Technical Method  : {decision.technical_method}",
        f"Verification Level: {decision.verification_level}",
        f"Witness Required  : {'Yes' if decision.witness_required else 'No'}",
        f"Legal Hold Check  : {decision.legal_hold_check}",
        "-" * 72,
        "Verification Steps:",
    ]
    for idx, step in enumerate(decision.verification_steps, start=1):
        lines.append(f"  {idx}. {step}")
    if decision.notes:
        lines.append("Rationale / Notes:")
        for note in decision.notes:
            lines.append(f"  - {note}")
    lines.extend([
        "-" * 72,
        f"Performer / Custodian : {decision.asset_metadata['custodian_performer']}   Signature: ________________  Date: ________",
        f"Independent Verifier  : {decision.asset_metadata['independent_verifier']}   Signature: ________________  Date: ________",
        "=" * 72,
    ])
    return "\n".join(lines)


def validate_safe_output_path(output_str: str) -> Path:
    """Validate that the output path does not traverse outside the current working directory."""
    if "\x00" in output_str:
        raise ValueError("Output path contains null byte.")
    raw = Path(output_str)
    if ".." in raw.parts:
        raise ValueError("Path traversal ('..') is not allowed in --output.")
    cwd = Path.cwd().resolve()
    resolved = (cwd / raw).resolve() if not raw.is_absolute() else raw.resolve()
    try:
        resolved.relative_to(cwd)
    except ValueError as exc:
        raise ValueError(
            f"Output path '{resolved}' must reside within the current working directory '{cwd}'."
        ) from exc
    return resolved


def run_demo(output_format: str) -> int:
    """Run representative offline demo scenarios."""
    scenarios = [
        {
            "media_type": "nvme",
            "classification": "cui",
            "disposition": "disposal",
            "asset_id": "ASSET-4421",
            "serial": "S4EMNX0N123456",
            "model": "Enterprise NVMe 1.92TB",
            "custodian": "J. Rivera",
            "verifier": "A. Chen",
            "org": "Contoso Defense Systems",
        },
        {
            "media_type": "hdd",
            "classification": "confidential",
            "disposition": "reuse-internal",
            "asset_id": "ASSET-1098",
            "serial": "WD-WCC7K098765",
            "model": "Enterprise SAS HDD 4TB",
            "custodian": "M. Patel",
            "verifier": "L. Kim",
            "org": "Contoso Corp",
        },
        {
            "media_type": "cloud-kms",
            "classification": "phi",
            "disposition": "disposal",
            "asset_id": "VOL-EBS-0A1B2C3D",
            "serial": "KMS-KEY-9981",
            "model": "Cloud Block Volume (CMK-Encrypted)",
            "custodian": "S. Okafor",
            "verifier": "R. Diaz",
            "org": "Contoso Health",
        },
    ]
    results = [evaluate_sanitization(**sc) for sc in scenarios]
    if output_format == "json":
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for res in results:
            print(format_certificate_text(res))
            print()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="NIST SP 800-88 Rev. 1 Media Sanitization Decision Engine & Certificate Generator."
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run built-in offline demo scenarios and print sample Certificates of Sanitization.",
    )
    parser.add_argument("--media", choices=MEDIA_TYPES, help="Target storage media type.")
    parser.add_argument(
        "--classification",
        choices=CLASSIFICATIONS,
        help="Highest data classification or FIPS 199 impact level stored on the media.",
    )
    parser.add_argument(
        "--disposition",
        choices=DISPOSITIONS,
        default="disposal",
        help="Planned media disposition (default: disposal).",
    )
    parser.add_argument("--asset-id", default="UNSPECIFIED", help="Asset tag or identifier.")
    parser.add_argument("--serial", default="UNSPECIFIED", help="Media serial number or KMS key ID.")
    parser.add_argument("--model", default="UNSPECIFIED", help="Media manufacturer and model.")
    parser.add_argument("--custodian", default="UNSPECIFIED", help="Performer / media custodian name.")
    parser.add_argument("--verifier", default="UNSPECIFIED", help="Independent verifier / witness name.")
    parser.add_argument("--org", default="UNSPECIFIED", help="Organization name.")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--output",
        help="Optional relative output file path (validated against path traversal within CWD).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        return run_demo(args.format)

    if not args.media or not args.classification:
        parser.error("--media and --classification are required unless --demo is specified.")

    decision = evaluate_sanitization(
        media_type=args.media,
        classification=args.classification,
        disposition=args.disposition,
        asset_id=args.asset_id,
        serial=args.serial,
        model=args.model,
        custodian=args.custodian,
        verifier=args.verifier,
        org=args.org,
    )

    rendered = (
        json.dumps(asdict(decision), indent=2)
        if args.format == "json"
        else format_certificate_text(decision)
    )

    if args.output:
        try:
            out_path = validate_safe_output_path(args.output)
        except ValueError as err:
            print(f"Error: {err}", file=sys.stderr)
            return 2
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Certificate written to {out_path}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
