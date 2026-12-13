#!/usr/bin/env python3
"""Air-gap transfer manifest generator and provenance/integrity verifier.

Generates deterministic SHA-256 and SHA-512 manifests for air-gap transfer
bundles, enforces file-type allowlists (extension + magic-byte inspection) and
size bounds, rejects symlinks and path traversal, and detects tampering or
policy violations on high-side ingestion.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

SCHEMA_VERSION = "1.0.0"

DEFAULT_ALLOWED_EXTENSIONS: Tuple[str, ...] = (
    ".json",
    ".txt",
    ".md",
    ".tar",
    ".gz",
    ".tgz",
    ".zip",
    ".whl",
    ".rpm",
    ".deb",
    ".sig",
    ".asc",
    ".pem",
    ".crt",
    ".sbom",
)

# Known binary magic-byte prefixes for mismatch detection.
MAGIC_SIGNATURES: Dict[str, Tuple[bytes, ...]] = {
    ".gz": (b"\x1f\x8b",),
    ".tgz": (b"\x1f\x8b",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
    ".whl": (b"PK\x03\x04", b"PK\x05\x06"),
    ".rpm": (b"\xed\xab\xee\xdb",),
    ".deb": (b"!<arch>\n",),
    ".pdf": (b"%PDF-",),
}

# Disallowed executable magic headers even if renamed to an allowed extension.
DISALLOWED_EXECUTABLE_MAGICS: Tuple[Tuple[bytes, str], ...] = (
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/COFF executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit executable"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O/Java class binary"),
)

DEFAULT_MAX_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB
DEFAULT_MAX_TOTAL_BYTES = 1024 * 1024 * 1024  # 1 GiB
CHUNK_SIZE = 65536


def validate_safe_output_path(output_path: Path, allowed_root: Optional[Path] = None) -> Path:
    """Validate that an output path contains no traversal components and stays within allowed_root."""
    if ".." in output_path.parts:
        raise ValueError(f"Unsafe output path contains parent traversal: {output_path}")
    resolved = output_path.resolve()
    if allowed_root is not None:
        root_resolved = allowed_root.resolve()
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise ValueError(
                f"Output path {resolved} escapes allowed root {root_resolved}"
            ) from exc
    return resolved


def validate_relative_manifest_path(rel_path: str) -> Path:
    """Validate a manifest relative path against absolute paths and traversal."""
    if not rel_path or rel_path.startswith("/") or rel_path.startswith("\\"):
        raise ValueError(f"Absolute path not permitted in manifest: {rel_path!r}")
    if ":" in rel_path.split("/")[0]:
        raise ValueError(f"Drive-qualified path not permitted in manifest: {rel_path!r}")
    parts = rel_path.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Invalid or traversal path segment in manifest: {rel_path!r}")
    return Path(*parts)


def compute_hashes(file_path: Path) -> Tuple[str, str, int]:
    """Return (sha256_hex, sha512_hex, byte_size) for a regular file."""
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    total = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
            sha512.update(chunk)
            total += len(chunk)
    return sha256.hexdigest(), sha512.hexdigest(), total


def inspect_magic(file_path: Path, ext: str) -> Optional[str]:
    """Check file header against disallowed executable magics and expected format signatures.

    Returns an error string if a violation is detected, or None if clean.
    """
    with file_path.open("rb") as handle:
        header = handle.read(16)

    for magic, label in DISALLOWED_EXECUTABLE_MAGICS:
        if header.startswith(magic):
            return f"Disallowed executable header detected ({label}) in {file_path.name}"

    expected = MAGIC_SIGNATURES.get(ext)
    if expected is not None and not any(header.startswith(sig) for sig in expected):
        return (
            f"Magic-byte mismatch for extension {ext!r}: "
            f"header={header[:8].hex()!r}"
        )

    if ext == ".json":
        try:
            with file_path.open("r", encoding="utf-8") as handle:
                json.load(handle)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return f"Invalid JSON syntax in {file_path.name}: {exc}"

    return None


def collect_bundle_files(
    bundle_dir: Path,
    manifest_name: str,
    allowed_extensions: Set[str],
    max_file_bytes: int,
    max_total_bytes: int,
) -> Tuple[List[Dict[str, object]], List[str]]:
    """Walk bundle_dir, enforce policy bounds, and return (entries, violations)."""
    entries: List[Dict[str, object]] = []
    violations: List[str] = []
    total_bytes = 0
    root_resolved = bundle_dir.resolve()

    for current_root, dirs, files in os.walk(root_resolved, followlinks=False):
        dirs.sort()
        files.sort()
        current_path = Path(current_root)

        # Reject symlinked directories
        for dname in list(dirs):
            dpath = current_path / dname
            if dpath.is_symlink():
                violations.append(f"Symlinked directory rejected: {dpath.relative_to(root_resolved).as_posix()}")
                dirs.remove(dname)

        for fname in files:
            fpath = current_path / fname
            rel_posix = fpath.relative_to(root_resolved).as_posix()
            if rel_posix == manifest_name:
                continue

            if fpath.is_symlink():
                violations.append(f"Symlink rejected: {rel_posix}")
                continue

            if not fpath.is_file():
                violations.append(f"Non-regular file rejected: {rel_posix}")
                continue

            ext = fpath.suffix.lower()
            if ext not in allowed_extensions:
                violations.append(f"Disallowed file extension {ext!r}: {rel_posix}")
                continue

            size_bytes = fpath.stat().st_size
            if size_bytes > max_file_bytes:
                violations.append(
                    f"File exceeds max_file_bytes ({size_bytes} > {max_file_bytes}): {rel_posix}"
                )
                continue

            magic_err = inspect_magic(fpath, ext)
            if magic_err is not None:
                violations.append(f"{magic_err} ({rel_posix})")
                continue

            sha256_hex, sha512_hex, hashed_size = compute_hashes(fpath)
            total_bytes += hashed_size
            entries.append(
                {
                    "path": rel_posix,
                    "size_bytes": hashed_size,
                    "extension": ext,
                    "sha256": sha256_hex,
                    "sha512": sha512_hex,
                }
            )

    if total_bytes > max_total_bytes:
        violations.append(
            f"Total bundle size exceeds max_total_bytes ({total_bytes} > {max_total_bytes})"
        )

    return entries, violations


def generate_manifest(
    bundle_dir: Path,
    output_path: Path,
    allowed_extensions: Sequence[str],
    max_file_bytes: int,
    max_total_bytes: int,
    source_domain: str = "low-staging",
    target_domain: str = "high-enclave",
) -> Tuple[int, Dict[str, object], List[str]]:
    """Generate a transfer manifest JSON for bundle_dir."""
    if not bundle_dir.is_dir():
        return 2, {}, [f"Bundle directory does not exist: {bundle_dir}"]

    allowed_set = {e.lower() if e.startswith(".") else f".{e.lower()}" for e in allowed_extensions}
    safe_out = validate_safe_output_path(output_path)

    manifest_rel_name = ""
    try:
        manifest_rel_name = safe_out.relative_to(bundle_dir.resolve()).as_posix()
    except ValueError:
        manifest_rel_name = ""

    entries, violations = collect_bundle_files(
        bundle_dir=bundle_dir,
        manifest_name=manifest_rel_name,
        allowed_extensions=allowed_set,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )

    if violations:
        return 1, {}, violations

    manifest: Dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_domain": source_domain,
        "target_domain": target_domain,
        "policy": {
            "allowed_extensions": sorted(allowed_set),
            "max_file_bytes": max_file_bytes,
            "max_total_bytes": max_total_bytes,
        },
        "file_count": len(entries),
        "total_bytes": sum(int(item["size_bytes"]) for item in entries),
        "files": entries,
    }

    safe_out.parent.mkdir(parents=True, exist_ok=True)
    with safe_out.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=False)
        handle.write("\n")

    return 0, manifest, []


def verify_manifest(
    bundle_dir: Path,
    manifest_path: Path,
    allowed_extensions: Optional[Sequence[str]] = None,
    max_file_bytes: Optional[int] = None,
    max_total_bytes: Optional[int] = None,
) -> Tuple[int, List[str]]:
    """Verify bundle_dir against manifest_path and high-side policy constraints."""
    findings: List[str] = []

    if not bundle_dir.is_dir():
        return 2, [f"Bundle directory does not exist: {bundle_dir}"]
    if not manifest_path.is_file():
        return 2, [f"Manifest file does not exist: {manifest_path}"]

    try:
        with manifest_path.open("r", encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return 2, [f"Failed to parse manifest JSON: {exc}"]

    if not isinstance(manifest, dict) or "files" not in manifest:
        return 2, ["Manifest missing required top-level 'files' list"]

    policy = manifest.get("policy", {})
    eff_allowed = (
        {e.lower() if e.startswith(".") else f".{e.lower()}" for e in allowed_extensions}
        if allowed_extensions is not None
        else set(policy.get("allowed_extensions", DEFAULT_ALLOWED_EXTENSIONS))
    )
    eff_max_file = (
        max_file_bytes
        if max_file_bytes is not None
        else int(policy.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES))
    )
    eff_max_total = (
        max_total_bytes
        if max_total_bytes is not None
        else int(policy.get("max_total_bytes", DEFAULT_MAX_TOTAL_BYTES))
    )

    root_resolved = bundle_dir.resolve()
    manifest_resolved = manifest_path.resolve()
    manifest_rel_name = ""
    try:
        manifest_rel_name = manifest_resolved.relative_to(root_resolved).as_posix()
    except ValueError:
        manifest_rel_name = ""

    expected_files: Dict[str, Dict[str, object]] = {}
    for entry in manifest["files"]:
        rel_str = str(entry.get("path", ""))
        try:
            validate_relative_manifest_path(rel_str)
        except ValueError as exc:
            findings.append(f"POLICY VIOLATION: {exc}")
            continue
        expected_files[rel_str] = entry

    # Discover all files currently on disk in bundle_dir
    observed_files: Set[str] = set()
    total_bytes = 0
    for current_root, dirs, files in os.walk(root_resolved, followlinks=False):
        dirs.sort()
        files.sort()
        current_path = Path(current_root)
        for dname in list(dirs):
            dpath = current_path / dname
            if dpath.is_symlink():
                findings.append(
                    f"POLICY VIOLATION: Symlinked directory {dpath.relative_to(root_resolved).as_posix()}"
                )
                dirs.remove(dname)
        for fname in files:
            fpath = current_path / fname
            rel_posix = fpath.relative_to(root_resolved).as_posix()
            if rel_posix == manifest_rel_name:
                continue
            observed_files.add(rel_posix)

    # Check for unexpected extra files
    for extra in sorted(observed_files - set(expected_files.keys())):
        findings.append(f"TAMPERING DETECTED: Unexpected file not in manifest: {extra}")

    # Check each expected file
    for rel_posix, entry in sorted(expected_files.items()):
        fpath = root_resolved / Path(rel_posix)
        if not fpath.exists():
            findings.append(f"TAMPERING DETECTED: Missing file listed in manifest: {rel_posix}")
            continue
        if fpath.is_symlink():
            findings.append(f"POLICY VIOLATION: Symlink not permitted: {rel_posix}")
            continue

        ext = fpath.suffix.lower()
        if ext not in eff_allowed:
            findings.append(f"POLICY VIOLATION: Disallowed extension {ext!r}: {rel_posix}")

        size_bytes = fpath.stat().st_size
        total_bytes += size_bytes
        if size_bytes > eff_max_file:
            findings.append(
                f"POLICY VIOLATION: File exceeds max_file_bytes ({size_bytes} > {eff_max_file}): {rel_posix}"
            )

        magic_err = inspect_magic(fpath, ext)
        if magic_err is not None:
            findings.append(f"POLICY VIOLATION: {magic_err} ({rel_posix})")

        sha256_hex, sha512_hex, hashed_size = compute_hashes(fpath)
        if hashed_size != entry.get("size_bytes"):
            findings.append(
                f"TAMPERING DETECTED: Size mismatch for {rel_posix} "
                f"(expected {entry.get('size_bytes')}, got {hashed_size})"
            )
        if sha256_hex != entry.get("sha256"):
            findings.append(f"TAMPERING DETECTED: SHA-256 mismatch for {rel_posix}")
        if sha512_hex != entry.get("sha512"):
            findings.append(f"TAMPERING DETECTED: SHA-512 mismatch for {rel_posix}")

    if total_bytes > eff_max_total:
        findings.append(
            f"POLICY VIOLATION: Total bundle size exceeds max_total_bytes ({total_bytes} > {eff_max_total})"
        )

    return (0 if not findings else 1), findings


def run_demo() -> int:
    """Exercise manifest generation, clean verification, and tamper/policy detection offline."""
    print("=== Air-Gap Transfer Manifest & Provenance Verifier Demo ===")
    with tempfile.TemporaryDirectory(prefix="airgap_demo_") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        bundle_dir.mkdir()
        manifest_path = bundle_dir / "manifest.json"

        # 1. Create clean sample artifacts
        (bundle_dir / "provenance.json").write_text(
            json.dumps({"slsa_version": "1.0", "builder": "ci-low-01"}, indent=2),
            encoding="utf-8",
        )
        (bundle_dir / "release-notes.txt").write_text(
            "Air-gap release bundle v2.4.1\n", encoding="utf-8"
        )
        (bundle_dir / "package.sig").write_text(
            "-----BEGIN PGP SIGNATURE-----\nDEMO\n-----END PGP SIGNATURE-----\n",
            encoding="utf-8",
        )

        # 2. Generate manifest
        rc, manifest, errors = generate_manifest(
            bundle_dir=bundle_dir,
            output_path=manifest_path,
            allowed_extensions=DEFAULT_ALLOWED_EXTENSIONS,
            max_file_bytes=DEFAULT_MAX_FILE_BYTES,
            max_total_bytes=DEFAULT_MAX_TOTAL_BYTES,
        )
        if rc != 0:
            print(f"[FAIL] Demo manifest generation failed: {errors}")
            return 1
        print(
            f"[PASS] Generated manifest for {manifest['file_count']} files "
            f"({manifest['total_bytes']} bytes)."
        )

        # 3. Verify clean bundle
        rc, findings = verify_manifest(bundle_dir=bundle_dir, manifest_path=manifest_path)
        if rc != 0:
            print(f"[FAIL] Clean bundle verification unexpectedly failed: {findings}")
            return 1
        print("[PASS] Clean bundle verification succeeded (0 findings).")

        # 4. Simulate tampering + policy violation (modified file + disguised ELF binary)
        (bundle_dir / "release-notes.txt").write_text(
            "Air-gap release bundle v2.4.1 (TAMPERED)\n", encoding="utf-8"
        )
        (bundle_dir / "sneaky.txt").write_bytes(b"\x7fELF\x02\x01\x01\x00")

        rc, findings = verify_manifest(bundle_dir=bundle_dir, manifest_path=manifest_path)
        if rc == 0:
            print("[FAIL] Verifier failed to detect simulated tampering!")
            return 1
        print(f"[PASS] Tampering & policy violations detected ({len(findings)} findings):")
        for item in findings:
            print(f"  - {item}")

    print("=== Demo completed successfully ===")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate and verify SHA-256/SHA-512 air-gap transfer manifests with policy checks."
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run an offline self-test demonstrating generation, verification, and tamper detection.",
    )
    subparsers = parser.add_subparsers(dest="command")

    gen = subparsers.add_parser("generate", help="Generate a transfer manifest for a bundle directory.")
    gen.add_argument("--bundle-dir", required=True, type=Path, help="Directory containing transfer files.")
    gen.add_argument("--output", required=True, type=Path, help="Output manifest JSON file path.")
    gen.add_argument(
        "--allow-ext",
        nargs="+",
        default=list(DEFAULT_ALLOWED_EXTENSIONS),
        help="Allowed file extensions (e.g., .json .tar .gz .sig).",
    )
    gen.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help="Maximum allowed size per file in bytes.",
    )
    gen.add_argument(
        "--max-total-bytes",
        type=int,
        default=DEFAULT_MAX_TOTAL_BYTES,
        help="Maximum allowed total bundle size in bytes.",
    )
    gen.add_argument("--source-domain", default="low-staging", help="Source security domain label.")
    gen.add_argument("--target-domain", default="high-enclave", help="Target security domain label.")

    ver = subparsers.add_parser("verify", help="Verify a bundle directory against a transfer manifest.")
    ver.add_argument("--bundle-dir", required=True, type=Path, help="Directory containing transferred files.")
    ver.add_argument("--manifest", required=True, type=Path, help="Path to manifest JSON file.")
    ver.add_argument(
        "--allow-ext",
        nargs="+",
        default=None,
        help="Override allowed extensions policy on the high side.",
    )
    ver.add_argument("--max-file-bytes", type=int, default=None, help="Override max file size in bytes.")
    ver.add_argument("--max-total-bytes", type=int, default=None, help="Override max total size in bytes.")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.demo:
        return run_demo()

    if args.command == "generate":
        try:
            rc, manifest, errors = generate_manifest(
                bundle_dir=args.bundle_dir,
                output_path=args.output,
                allowed_extensions=args.allow_ext,
                max_file_bytes=args.max_file_bytes,
                max_total_bytes=args.max_total_bytes,
                source_domain=args.source_domain,
                target_domain=args.target_domain,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

        if rc != 0:
            for err in errors:
                print(f"POLICY VIOLATION: {err}", file=sys.stderr)
            return rc

        print(
            f"Manifest written to {args.output} "
            f"({manifest['file_count']} files, {manifest['total_bytes']} bytes)."
        )
        return 0

    if args.command == "verify":
        rc, findings = verify_manifest(
            bundle_dir=args.bundle_dir,
            manifest_path=args.manifest,
            allowed_extensions=args.allow_ext,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
        )
        if rc != 0:
            for finding in findings:
                print(finding, file=sys.stderr)
            return rc

        print(f"VERIFIED: Bundle {args.bundle_dir} matches {args.manifest} with 0 policy violations.")
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
