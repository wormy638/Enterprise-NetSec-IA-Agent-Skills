---
name: cross-domain-airgap-architecture
description: "Designs, hardens, and verifies NCDSMO Raise-the-Bar cross-domain solutions, optical unidirectional data diodes, CDR sanitization pipelines, and air-gapped software factories. Use when architecting Low-to-High or High-to-Low guards, IT/OT Purdue Level 3.5 diode gateways, deep content inspection pipelines, or offline OCI/APT/RPM/PyPI artifact mirroring with Sigstore/GPG/SLSA provenance verification."
category: security
risk: safe
source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/tree/main/skills/cross-domain-airgap-architecture
source_repo: wormy638/Enterprise-NetSec-IA-Agent-Skills
source_type: community
author: wormy638
license: MIT
license_source: https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills/blob/main/LICENSE
tags: [cross-domain, air-gap, ncdsmo-rtb, data-diode, cdr, provenance, slsa, sigstore, high-assurance, purdue-model]
date_added: "2026-12-13"
plugin: aas-information-assurance-high-assurance-systems
---

# Cross-Domain & Air-Gap Architecture

Design, operate, and validate high-assurance boundary architectures that mediate data and software movement across classification levels, trust zones, or physically air-gapped enclaves. This skill covers NCDSMO Raise-the-Bar (RTB) Cross-Domain Solution (CDS) guard principles, optical unidirectional data diodes for IT/OT and Low-to-High transfers, Content Disarm & Reconstruction (CDR) sanitization pipelines, and air-gapped software factory mirroring with cryptographic provenance verification.

## When to Use

- Designing or reviewing a **Transfer CDS (Guard)** or **Access CDS** architecture aligned with NCDSMO Raise-the-Bar (RTB) principles (protocol break, redundant/diverse inspection, dual-person integrity, tamper-evident audit).
- Architecting **optical unidirectional data diodes** in an IT/OT Purdue Level 3.5 Industrial DMZ (IDMZ) or Low-to-High enclave boundary, including UDP/syslog/file-proxy replication and ACK-less reliability (FEC, carousel, pacing).
- Building **Content Disarm & Reconstruction (CDR)** and deep content inspection (DCI) pipelines for documents, images, structured XML/JSON, and archives.
- Standing up an **air-gapped software factory** to mirror OCI container images, APT/RPM OS repositories, and PyPI/language dependencies across a physical gap with offline Sigstore/cosign, GPG, and SLSA provenance verification.
- Generating or auditing deterministic SHA-256/SHA-512 transfer manifests and enforcing file-type allowlists, magic-byte inspection, and size bounds prior to high-side ingestion.

## When Not to Use

- Standard enterprise L3/L4 firewalling, DMZ routing, or IPsec/WireGuard VPNs between same-trust networks where no physical unidirectional or CDS guard boundary is required.
- Routine cloud CI/CD pipelines with direct internet access to public container registries and online Rekor/Fulcio transparency logs.
- Purely cryptographic key management (HSM/KMS lifecycle) or host OS hardening (STIG/CIS) outside of cross-domain boundary mediation.

## Operating Rules

1. **Read-only discovery first**: Inventory existing domain boundaries, classification/trust levels, data types, transfer directions, throughput SLAs, and accreditation requirements (SSP, ICD 503 / NIST SP 800-53 / IEC 62443) before proposing guard or diode changes.
2. **Fail-closed by default**: Every guard filter, CDR parser, diode proxy, and provenance verifier must default-deny on unknown file types, parser errors, timeouts, encrypted/uninspectable containers, signature failures, or audit-log exhaustion.
3. **Never bridge domains with a single bidirectional socket**: Terminate all L2–L7 protocols at the ingress proxy, strip transport/application headers, and enforce physical unidirectionality for each transfer direction.
4. **Preserve change safety and dual-person integrity**: Never push guard filter rules, CDR policies, or trust-root updates directly to production without staging, cryptographic hashing, dual-person review/approval, a maintenance window, and a documented rollback to the last known-good policy bundle.
5. **Redact secrets and sensitive enclave details**: Never embed real private keys, internal classified hostnames, or production IP addresses in manifests or configs; use RFC 5737 documentation prefixes (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and placeholder domain labels.
6. **State platform and version assumptions explicitly**: Clearly note whether commands target Linux (`skopeo`, `cosign`, `gpg`, `reposync`, `sysctl`), specific diode proxy appliances, or generic RTB guard patterns; do not invent vendor-specific CLI knobs.

## Core Concepts

### 1. NCDSMO Raise-the-Bar (RTB) CDS Guard Principles
- **Transfer CDS vs. Access CDS**:
  - **Transfer CDS (Guard)** moves validated and sanitized data objects (files, messages, telemetry, XML/JSON) across a domain boundary. Low-to-High risks malicious payload injection; High-to-Low risks covert channels, data exfiltration, and classification spillage.
  - **Access CDS** isolates presentation sessions (NIAP-compliant KVM switches, Trusted Thin Clients, non-persistent VDI) so a single workstation views multiple security domains without transferring data or peripherals between them.
- **Hardware-Enforced Unidirectionality & Full Protocol Break**: Separate Low-to-High and High-to-Low into physically independent transfer paths. Terminate Ethernet, IP, TCP, TLS, HTTP, and SMB on the ingress proxy; strip transport headers, timestamps, and filesystem metadata (MAC times, extended attributes); serialize into a minimal internal transfer envelope; pass across the hardware unidirectional boundary; and reconstruct a new session on egress.

```text
[Low / IT Domain: 192.0.2.0/24]
          │  (TLS/SFTP/HTTPS)
          ▼
┌─────────────────────────────────────────┐
│  Ingress Protocol Break & Format Gate   │  Strip L2-L7 headers; check magic bytes & size
└────────────────────┬────────────────────┘
                     ▼
┌─────────────────────────────────────────┐
│  Redundant / Diverse Inspection + CDR   │  Engine A (AV) + Engine B (YARA/Schema) + CDR
└────────────────────┬────────────────────┘
                     ▼
┌─────────────────────────────────────────┐
│  Optical Data Diode (Physical Layer 1)  │  TX LED/Laser ──── simplex fiber ────► RX Photodiode
└────────────────────┬────────────────────┘
                     ▼
┌─────────────────────────────────────────┐
│  Egress Reconstruction & Audit Commit   │  Verify hash/manifest; re-encapsulate; log to SIEM
└────────────────────┬────────────────────┘
                     ▼
[High / OT Domain: 198.51.100.0/24]
```

- **Redundant & Diverse Inspection Engines**: Run at least two independent inspection/filtering engines from distinct vendors or distinct implementation codebases (e.g., two separate AV/YARA engines, or a deterministic parser paired with a strict schema validator) in a fail-closed voting topology. An object advances only when *all* required stages return an explicit `ALLOW`/`CLEAN` verdict.
- **Execution Isolation**: Isolate ingress proxy, inspection engines, policy enforcement point (PEP), and egress proxy on separate hardware blades or a high-assurance separation kernel / type-1 hypervisor with IOMMU enforcement, read-only root filesystems, and mandatory access control (SELinux MLS/MCS).
- **Dual-Person Integrity (DPI)**: Require two distinct authenticated officers (e.g., PIV/CAC smartcards) to co-sign guard policy updates, High-to-Low release approvals, quarantine releases, and trust-root updates.
- **Tamper-Evident Audit Logging**: Record UTC timestamp, transfer UUID, source/target domain, submitting identity, pre-CDR and post-CDR SHA-256/SHA-512 digests, inspection engine verdicts, and policy version hash. Stream logs unidirectionally to a dedicated append-only audit enclave and **halt transfers** on audit storage exhaustion or logging failure.

### 2. Optical Unidirectional Data Diodes & ACK-Less Reliability
- **OSI Layer 1 Enforcement**: A true optical data diode has an LED/laser transmitter only on the TX side and a photodiode receiver only on the RX side, connected by a single simplex fiber strand. Because there is no physical return path, TCP (`SYN`/`SYN-ACK`/`ACK`), TLS handshakes, and SMB/HTTP cannot traverse the diode directly.
- **IT/OT Purdue Level 3.5 Industrial DMZ (IDMZ)**:
  - **OT → IT (Outbound Telemetry)**: Replicate OPC UA, Modbus/DNP3 historian feeds, syslog, and SNMP traps from Level 3 through Level 3.5 to Level 4/5 without exposing OT control networks to inbound IT attacks.
  - **IT → OT (Inbound Patching / Staging)**: Use a physically separate diode (or dual-person-controlled offline media workflow) to move signed vendor patches, AV definitions, and software bundles into Level 3.5 quarantine for CDR and signature verification before Level 3 ingestion.

| Purdue Level | Zone Function | Permitted Diode / Guard Interface | Prohibited Patterns |
|---|---|---|---|
| **Level 4–5 (Enterprise IT)** | Corporate ERP, BI, cloud SIEM, internet-connected patch harvesters | RX side of OT→IT telemetry diode; TX staging feed to IT→OT diode | Direct routing or VPN tunnels into Level 0–3 |
| **Level 3.5 (Industrial DMZ)** | Historian replicas, jump hosts, CDR/AV quarantine, diode TX/RX proxies | Hosts TX/RX proxy appliances and protocol-break staging enclaves | Dual-homed hosts bypassing the diode; shared management VLAN across TX/RX |
| **Level 3 (Site Operations)** | SCADA servers, site historians, engineering workstations | TX side of OT→IT diode; RX side of IT→OT patch diode | Direct internet egress or unverified USB/media insertion |
| **Level 0–2 (Control / Field)** | PLCs, RTUs, safety instrumented systems (SIS), HMIs | Never directly terminated on a cross-domain diode | Direct IT-to-PLC connections |
- **ACK-Less Reliability Engineering**:
  - **Forward Error Correction (FEC)**: Apply Reed-Solomon or RaptorQ erasure coding (typically 15%–25% parity overhead) so the RX proxy reconstructs lost UDP frames without retransmission.
  - **Carousel Retransmission**: Transmit critical small-to-medium files $N$ times (e.g., 2–3 passes) at a paced bitrate; RX deduplicates by transfer UUID and SHA-256 hash.
  - **UDP TX Pacing & RX Buffer Sizing**: Pace TX UDP bursts below RX NIC/kernel socket buffer capacity (`net.core.rmem_max`) to prevent silent ring-buffer drops.
  - **Sequence Numbering & Chunk Framing**: Embed monotonic sequence numbers, chunk indices, and full-file SHA-256/SHA-512 digests in diode framing headers so RX detects and alerts on any unrecoverable gap.

### 3. Content Disarm & Reconstruction (CDR) & Deep Content Inspection
- **True File-Type Identification**: Inspect magic bytes and internal file structures rather than trusting extensions or MIME headers. Reject polyglot files and disguised executables (`\x7fELF`, `MZ`, Mach-O) renamed to allowed extensions.
- **Deconstruct, Strip, Reconstruct**:

| File Category | Primary Threats | CDR Sanitization Action | Fail-Closed Reject Conditions |
|---|---|---|---|
| **PDF / OOXML** (`.pdf`, `.docx`, `.xlsx`) | VBA macros, JavaScript, XFA forms, embedded OLE, DDE formulas, launch actions | Parse in ephemeral sandbox; strip all active content, scripts, links, and author metadata; rebuild clean document | Encrypted/password-protected file, malformed cross-reference table, parser timeout |
| **Raster Images** (`.png`, `.jpg`, `.tiff`) | EXIF/XMP exploits, malformed ICC profiles, steganography / trailing payloads | Decode to raw pixel buffer and re-encode with clean encoder; drop all metadata chunks | Corrupt header, decompression bomb (excessive pixel dimensions) |
| **Structured Data** (`.xml`, `.json`, `.csv`) | XXE/DTD entity expansion, prototype pollution, CSV formula injection (`=`, `+`, `-`, `@`) | Validate against allowlisted XSD / JSON Schema; disable DTDs; quote or reject formula prefixes | Schema violation, unknown fields, invalid UTF-8 |
| **Archives** (`.zip`, `.tar`, `.gz`) | Zip/tar slip (`../`), symlinks, nested zip bombs, hidden binaries | Extract to depth ≤ 2 with ratio cap ≤ 20:1; sanitize each inner file; repackage cleanly | Symlinks, path traversal, password-protected archive, ratio/depth exceeded |
| **Signed Artifacts** (`.oci.tar`, `.rpm`, `.deb`, `.whl`) | Supply-chain tampering, unsigned or untrusted publisher | **Bypass destructive CDR**; verify signature offline against pinned trust roots + diverse AV/YARA | Missing/invalid signature, untrusted key/issuer, hash mismatch |

- **Signed-Artifact Exception**: Destructive CDR invalidates digital signatures. Route signed software packages, OCI bundles, and attestations through a dedicated signed-artifact channel that verifies signatures against pinned trust roots and runs diverse AV/YARA scans without mutating signed bytes.

### 4. Air-Gapped Software Factory & Offline Provenance
- **Two-Stage Mirroring**: Harvest digest-pinned upstream artifacts on a low-side staging runner, bundle with cryptographic signatures and a deterministic manifest, transfer across the CDS/diode boundary into a high-side quarantine enclave, verify offline, and promote to internal registries.
- **Artifact Mirroring Standards**:
  - **OCI Images**: Pin by immutable `@sha256:...` digest (never `:latest`), prune to target architecture (`linux/amd64`), and export via `skopeo copy`, `crane pull`, or `oras cp` to OCI Image Layout tarballs.
  - **APT / RPM Repos**: Mirror with signed repository metadata (`InRelease`/`Release.gpg` for APT; `repodata/repomd.xml.asc` via `reposync --download-metadata --gpgcheck` for RPM).
  - **PyPI / Language Dependencies**: Download binary wheels only (`pip download --only-binary=:all: --require-hashes`) to prevent untrusted `setup.py` execution on the high side.
- **Offline Provenance Verification**:
  - **Sigstore / Cosign**: Pre-stage pinned TUF `trusted_root.json` (or private Fulcio/Rekor roots) on the high side; bundle `.sigstore.json` with Rekor inclusion proofs and verify using `cosign verify --offline`.
  - **GPG**: Maintain an offline keyring of out-of-band-verified vendor public key fingerprints and verify detached `.asc`/`.sig` signatures.
  - **SLSA v1.0**: Verify DSSE envelope signatures offline and assert that `subject[].digest.sha256` matches the transferred artifact and `runDetails.builder.id` is on the high-side allowlist.

## Workflows

### Workflow 1: Architect an NCDSMO RTB Cross-Domain Transfer Pipeline
1. **Define the Boundary & Data Flow**: Document source domain, target domain, direction (Low→High or High→Low), allowed data formats, maximum file size, throughput SLA, and classification/handling caveats.
2. **Design the Protocol Break**: Place an ingress proxy on the source enclave to terminate L2–L7 protocols (TLS/TCP/SFTP/HTTPS), strip transport and filesystem metadata, and assign a unique transfer UUID.
3. **Configure Redundant & Diverse Inspection + CDR**:
   - Stage 1 (Ingress Gate): Magic-byte verification, extension allowlist, per-file and total size bounds, archive depth/ratio limits, and rejection of encrypted/password-protected containers.
   - Stage 2 (Diverse Engines): Route through Engine A (AV/YARA) and Engine B (independent AV or strict XSD/JSON schema validator). For unstructured documents/images, run sandboxed CDR reconstruction.
   - Stage 3 (Policy & DPI Gate): For High→Low transfers, enforce classification-label validation, dirty-word scanning, and dual-person release approval.
4. **Enforce Hardware Unidirectionality**: Pass the validated internal transfer envelope across an optical data diode or RTB-compliant hardware bus to the egress reconstruction proxy.
5. **Configure Fail-Closed Audit & Negative Testing**: Stream structured JSON audit logs (pre/post SHA-256/SHA-512, verdicts, policy hash) to a dedicated audit enclave. Verify fail-closed behavior with negative tests (EICAR, polyglot PDF, zip bomb, disguised ELF, audit-sink disconnect).

### Workflow 2: Deploy an Optical Data Diode for IT/OT or Low-to-High Replication
1. **Verify Physical Layer & Cabling**: Confirm simplex fiber cabling (TX optical port → RX optical port only), optical power levels within transceiver spec, and zero copper/management-plane bypass paths between enclaves.
2. **Tune TX/RX Proxy Buffers & Pacing**:
   - Increase RX Linux kernel UDP receive buffers (`net.core.rmem_max`, `net.core.rmem_default`, `net.core.netdev_max_backlog`) above peak burst size.
   - Configure TX UDP pacing bitrate below the RX proxy's sustained ingestion rate.
3. **Configure ACK-Less Reliability**:
   - For file replication: enable FEC (15%–25% parity), fixed-size chunk framing, and per-file SHA-256/SHA-512 manifest verification on RX.
   - For syslog/OPC UA/historian streams: enable monotonic sequence numbers on TX and gap-detection alerting on RX.
4. **Validate End-to-End Integrity**: Transmit a test corpus (small text, structured JSON, large binary up to max size) and confirm 100% hash match and zero RX packet drops (`UdpRcvbufErrors == 0`).

### Workflow 3: Mirror and Verify Artifacts for an Air-Gapped Software Factory
1. **Low-Side Harvest**: Pull digest-pinned OCI images (`skopeo copy`), signed OS repos (`reposync --gpgcheck`), or hashed Python wheels (`pip download --only-binary=:all: --require-hashes`) together with their Sigstore bundles, GPG `.asc` signatures, and SLSA provenance JSON.
2. **Generate Transfer Manifest**: Run `scripts/airgap_manifest_verifier.py generate` on the low-side staging directory to produce `manifest.json` with SHA-256/SHA-512 digests and policy constraints.
3. **Transfer Across the Boundary**: Move the bundle via the approved CDS guard, optical diode file proxy, or dual-person-controlled read-only media.
4. **High-Side Quarantine & Verification**:
   - Run `scripts/airgap_manifest_verifier.py verify` with high-side allowlist and size overrides to detect tampering, missing/extra files, symlinks, or disguised executables.
   - Verify offline signatures (`cosign verify --offline --trusted-root ...`, `gpg --verify`) and SLSA provenance (`subject[].digest.sha256` + allowlisted `builder.id`).
   - Run diverse AV/YARA scans and record dual-person release sign-off.
5. **Publish to Internal Registries**: Push verified OCI archives to the high-side registry (Harbor/Zot) and publish packages to internal APT/RPM/PyPI mirrors.

### Workflow 4: Execute Dual-Person Integrity (DPI) Policy or Quarantine Release
1. **Stage & Hash (Officer A)**: Stage the proposed guard policy bundle, updated TUF `trusted_root.json`, or quarantined transfer object in the staging partition and compute its SHA-256 and SHA-512 digests.
2. **Independent Review (Officer B)**: Using a separate authenticated session (distinct PIV/CAC identity), inspect the diff against the active baseline, verify the cryptographic digests out-of-band, and confirm no fail-closed controls or allowlists were weakened.
3. **Co-Sign & Commit**: Both officers cryptographically co-sign the approval record. The guard validates both signatures before activating the new policy or releasing the quarantined object.
4. **Post-Commit Verification & Rollback Readiness**: Confirm the new `policy_version` hash appears in the tamper-evident audit stream and retain the prior known-good policy bundle on read-only storage for immediate rollback if regressions occur.

### Workflow 5: High-Side Registry Promotion & Guard Policy Rollback
1. **Promote Verified OCI Images**: After `airgap_manifest_verifier.py verify`, offline `cosign verify`, and diverse AV/YARA scans pass, import the OCI archive into the high-side registry (`skopeo copy oci-archive:./bundle/api-v2.4.1.oci.tar docker://registry.internal.local/platform/api:v2.4.1`) and verify the pushed manifest digest matches the pinned `@sha256:...` digest.
2. **Publish OS & Language Mirrors**: Move verified RPMs/DEBs or `.whl` files into a versioned snapshot directory on the internal mirror, regenerate internal repository metadata signed with the high-side enclave key, and atomically swap the live symlink.
3. **Rollback on Regression**:
   - **Guard Policy Rollback**: If a newly committed guard policy causes false-positive rejections or unexpected halts, invoke DPI to restore the previous known-good policy bundle from read-only storage, verify its SHA-256 baseline hash, and re-run the negative testing matrix.
   - **Artifact Rollback**: If a promoted artifact exhibits a vulnerability or defect post-ingestion, revoke its tag/pointer in the internal registry, quarantine the bundle in the high-side archive, and revert consumers to the prior pinned `@sha256:...` digest.

## Configuration Examples

### Example 1: Linux RX Diode Proxy UDP Buffer Tuning (`/etc/sysctl.d/99-diode-rx.conf`)
```ini
# Increase UDP receive buffers on the RX diode proxy to prevent ACK-less drops
net.core.rmem_max = 67108864
net.core.rmem_default = 16777216
net.core.netdev_max_backlog = 50000
```
Apply and verify on the RX Linux host:
```bash
sudo sysctl --system
sysctl net.core.rmem_max net.core.rmem_default net.core.netdev_max_backlog
```

### Example 2: Declarative RTB Guard Policy Specification
```yaml
policy_version: "2026.12.1"
direction: "low-to-high"
source_enclave: "unclass-dmz-192.0.2.0/24"
target_enclave: "high-enclave-198.51.100.0/24"
fail_closed: true
audit_failure_action: "halt_transfers"
dual_person_integrity:
  policy_updates: true
  quarantine_release: true
inspection_pipeline:
  max_file_bytes: 104857600
  max_total_bundle_bytes: 1073741824
  max_archive_depth: 2
  max_decompression_ratio: 20
  reject_encrypted_containers: true
  reject_symlinks: true
  allowed_extensions: [".json", ".txt", ".tar", ".gz", ".whl", ".rpm", ".deb", ".sig", ".asc"]
  engines:
    - name: "engine-a-av"
      vendor_class: "signature-heuristic"
      required_verdict: "CLEAN"
      timeout_seconds: 30
    - name: "engine-b-yara-dci"
      vendor_class: "deterministic-parser-yara"
      required_verdict: "CLEAN"
      timeout_seconds: 30
  cdr_profiles:
    images: "decode_reencode_strip_exif"
    documents: "flatten_strip_macros_js_ole"
    structured_data: "strict_schema_validate_strip_dtd"
    signed_artifacts: "bypass_cdr_require_offline_sig_verify"
```

### Example 3: Low-Side OCI/PyPI Harvest & High-Side Offline Verification
```bash
# 1. Low-side: export digest-pinned OCI image to OCI archive tar
skopeo copy \
  docker://registry.example.org/platform/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  oci-archive:./bundle/api-v2.4.1.oci.tar

# 2. Low-side: download binary-only, hash-verified Python wheels
pip download \
  --only-binary=:all: \
  --require-hashes \
  --platform manylinux2014_x86_64 \
  --python-version 3.11 \
  -r requirements.lock \
  -d ./bundle/wheels

# 3. High-side: verify Sigstore bundle offline against pinned TUF root
cosign verify \
  --offline \
  --trusted-root /etc/airgap/sigstore/trusted_root.json \
  --bundle ./bundle/api-v2.4.1.sigstore.json \
  --certificate-identity "https://github.com/example-org/api/.github/workflows/release.yml@refs/tags/v2.4.1" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  registry.internal.local/platform/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

# 4. High-side: verify detached GPG signature against pinned offline keyring
gpg --no-default-keyring \
  --keyring /etc/airgap/gpg/trusted-vendors.gpg \
  --verify ./bundle/repomd.xml.asc ./bundle/repomd.xml
```

### Example 4: Structured Audit Record Schema (JSON)
```json
{
  "timestamp_utc": "2026-12-13T14:22:05Z",
  "transfer_uuid": "8c2f9c14-4d3b-4a91-9e1a-7b3d1e6c9012",
  "direction": "low-to-high",
  "source_domain": "unclass-dmz",
  "target_domain": "high-enclave",
  "policy_version": "2026.12.1",
  "artifact_path": "api-v2.4.1.oci.tar",
  "pre_cdr_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "post_cdr_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "cdr_mode": "bypass_cdr_require_offline_sig_verify",
  "engine_verdicts": {
    "engine-a-av": "CLEAN",
    "engine-b-yara-dci": "CLEAN",
    "offline-cosign": "VERIFIED"
  },
  "final_decision": "ALLOW"
}
```

### Example 5: Offline APT/RPM Repository Sync & High-Side SLSA Provenance Check
```bash
# Low-side staging: mirror signed RPM repo with GPG metadata
reposync --repoid=appstream --download-metadata --gpgcheck -p ./bundle/rpm-mirror

# Low-side staging: verify APT Release signature before bundling
gpg --no-default-keyring \
  --keyring /etc/airgap/gpg/debian-archive-keyring.gpg \
  --verify ./bundle/apt-mirror/dists/bookworm/Release.gpg \
           ./bundle/apt-mirror/dists/bookworm/Release

# High-side quarantine: verify every RPM signature against pinned offline RPM DB
rpm --checksig ./bundle/rpm-mirror/appstream/Packages/*.rpm

# High-side quarantine: verify SLSA v1.0 provenance attestation offline via cosign
cosign verify-attestation \
  --offline \
  --trusted-root /etc/airgap/sigstore/trusted_root.json \
  --type slsaprovenance1 \
  --bundle ./bundle/api-v2.4.1.provenance.sigstore.json \
  --certificate-identity "https://github.com/example-org/api/.github/workflows/release.yml@refs/tags/v2.4.1" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  registry.internal.local/platform/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

### Example 6: Diode Syslog / UDP Relay Framing Checklist
When configuring a unidirectional syslog or telemetry proxy across an optical diode:
1. **Ingress (TX Proxy)**: Terminate TLS/TCP syslog (`6514/tcp`) on the source enclave; strip source-domain internal IPs if required by policy; encapsulate each message with a monotonic 64-bit sequence number and CRC32/SHA-256 frame trailer.
2. **Diode Link**: Transmit paced UDP datagrams (`5140/udp` or vendor-assigned port) over simplex fiber to a static ARP entry on the TX interface (because ARP replies cannot cross the diode back to TX).
3. **Egress (RX Proxy)**: Bind to the RX UDP port with `SO_RCVBUF` sized to `net.core.rmem_max`; validate sequence numbers; emit a `DIODE_SEQ_GAP` alert if any sequence jump occurs; forward validated events over a fresh TLS/TCP session to the destination SIEM.

### Example 7: Negative Testing Matrix for Guard Accreditation
Before promoting any guard policy or diode proxy to production, execute and log these mandatory fail-closed negative tests:

| Test Case | Payload | Expected Guard Behavior |
|---|---|---|
| **Disguised Executable** | ELF binary (`\x7fELF...`) renamed to `report.txt` | Rejected at Stage 1 magic-byte gate; quarantined; high-severity alert logged |
| **Known Malware String** | Standard EICAR test string inside `.txt` and `.zip` | Rejected by both diverse AV/YARA engines; quarantined |
| **Nested Zip Bomb** | 3-level nested archive exceeding 20:1 ratio | Rejected at archive depth/ratio limit before full extraction |
| **Tampered Manifest** | 1-byte modification in transferred file after manifest generation | Rejected by `airgap_manifest_verifier.py verify` with SHA-256/SHA-512 mismatch |
| **Audit Sink Outage** | Disconnect unidirectional audit collector during transfer | Guard halts all pending transfers (fail-closed) and raises operator alarm |

### Example 8: Static ARP & Unidirectional Interface Hardening on Diode TX Proxy (Linux)
Because ARP replies cannot travel backward across an optical data diode, configure a permanent static ARP entry on the TX proxy pointing to the RX proxy's MAC address and disable unnecessary protocols on the diode-facing NIC:
```bash
# Assign TX diode-facing interface (RFC 5737 documentation subnet)
sudo ip addr add 203.0.113.1/30 dev eth1
sudo ip link set dev eth1 up

# Add permanent static ARP entry for RX diode proxy (no ARP reply path exists)
sudo ip neigh replace 203.0.113.2 lladdr 02:00:5e:10:00:02 dev eth1 nud permanent

# Verify static neighbor entry state is PERMANENT
ip neigh show dev eth1
```

## Verification & Troubleshooting

### Operational Verification Commands
- **Diode RX UDP drops (Linux)**: `nstat -az UdpInErrors UdpRcvbufErrors` or `netstat -su` — healthy output shows `0` increments during transfer.
- **NIC ring-buffer drops (Linux)**: `ethtool -S eth0 | grep -i drop` — healthy output shows `0` increments during transfer.
- **Static ARP state on TX proxy (Linux)**: `ip neigh show dev eth1` — healthy output shows `PERMANENT` for the RX proxy IP/MAC.
- **Manifest & policy integrity**: `python scripts/airgap_manifest_verifier.py verify --bundle-dir ./bundle --manifest ./bundle/manifest.json` — healthy output prints `VERIFIED` and exits `0`.
- **RPM package signature check (high side)**: `rpm --checksig ./bundle/*.rpm` — healthy output shows `digests signatures OK` for every package.
- **GPG offline verification**: `gpg --no-default-keyring --keyring /etc/airgap/gpg/trusted-vendors.gpg --verify artifact.tar.gz.asc artifact.tar.gz` — healthy output reports `Good signature` from a trusted fingerprint.

### Pre-Transfer & Continuous Monitoring Checklist
1. **Physical Isolation Audit**: Confirm simplex fiber continuity (TX→RX only), verify no shared out-of-band management VLAN or IPMI network bridges TX and RX proxies, and confirm optical transceiver power levels are within spec.
2. **Baseline Hash Verification**: Confirm guard OS images, filter rule packs, YARA signatures, and XSD/JSON schemas match the approved baseline SHA-256 digests recorded in the SSP.
3. **Trust-Root & Revocation Freshness**: Verify offline Sigstore TUF `trusted_root.json`, private Fulcio/Rekor roots, and vendor GPG keyrings are within validity windows and include the latest CRL/revocation updates.
4. **Audit Enclave Capacity**: Verify the append-only audit sink has sufficient free storage and that the unidirectional audit stream is actively receiving heartbeat events before starting bulk transfers.
5. **Dual-Person Sign-Off**: Confirm two distinct officer identities are recorded for any policy change, High-to-Low release, or quarantine override.

### Troubleshooting Matrix

| Symptom | Likely Cause | Check | Fix |
|---|---|---|---|
| High-side file hash mismatch across optical diode | RX UDP ring-buffer overflow or bursty TX pacing | Check `UdpRcvbufErrors` (`nstat`) and NIC `rx_dropped` (`ethtool -S`) | Increase `net.core.rmem_max`, lower TX pacing bitrate, or increase FEC parity overhead |
| `cosign verify --offline` fails with TUF/Rekor error | Stale or missing `trusted_root.json`, or bundle lacks Rekor inclusion proof | Inspect `.sigstore.json` for `tlogEntries` and verify `trusted_root.json` expiry | Re-export Sigstore bundle with inclusion proof; transfer updated TUF root via approved channel |
| CDR pipeline rejects valid `.pdf` or `.docx` | Embedded macro, XFA form, password protection, or malformed internal structure | Check guard quarantine log for parser stage and exact rule ID | Strip macros/passwords on low side or route signed PDFs through the signed-artifact verification channel |
| Transfer halts with `AUDIT_SINK_UNAVAILABLE` | Audit enclave storage full or unidirectional syslog link down | Verify audit collector disk space and RX interface link state | Free/archive audit storage, restore audit link, and execute documented fail-closed resume procedure |
| Manifest verifier flags `Magic-byte mismatch` | Renamed binary, truncated download, or HTML error page saved as `.tar.gz`/`.json` | Inspect first 16 bytes of the flagged file | Re-harvest the artifact from upstream; investigate potential tampering if unexpected |
| High-side `pip install --no-index` fails on sdist | Source distribution (`.tar.gz`) pulled instead of platform wheel (`.whl`) | Check `bundle/wheels` for `.tar.gz` files | Re-harvest on low side with `pip download --only-binary=:all:` matching high-side OS/Python ABI |

## Common Pitfalls

- **Treating a firewall as a data diode**: Bidirectional hardware with software rules can be misconfigured or exploited; use physical optical diodes where Layer 1 unidirectionality is required.
- **Running destructive CDR on signed binaries/packages**: Modifying a signed `.rpm`, `.deb`, `.whl`, or `.oci.tar` invalidates its cryptographic signature. Separate unstructured document CDR from signed-artifact verification.
- **Using mutable tags (`:latest`) in air-gap mirrors**: Mutable tags break reproducibility and enable tag-confusion attacks; pin every OCI image and dependency by SHA-256 digest.
- **Allowing symlinks or relative `..` paths in transfer archives**: Tar/zip slip or symlink attacks can escape quarantine directories during extraction; reject symlinks and validate every path before unpacking.
- **Ignoring audit-log failure modes**: Allowing a guard to keep transferring when audit logging fails violates high-assurance non-repudiation requirements.
- **Forgetting management-plane isolation**: Connecting both the TX and RX sides of a data diode to the same out-of-band management VLAN/IPMI network creates a bidirectional bridge that defeats the physical air gap.

## Output Format

When completing a cross-domain or air-gap architecture task, return:
1. **Architecture Summary**: Domains, direction(s), trust boundaries, and RTB/Purdue controls applied.
2. **Component & Pipeline Specification**: Ingress/egress proxies, diverse inspection engines, CDR profiles, diode reliability parameters (FEC/carousel/pacing), and offline trust roots.
3. **Configuration / Policy Artifacts**: Validated config snippets, manifest policies, or offline verification commands.
4. **Pre-Check & Verification Plan**: Exact commands/checks to validate physical unidirectionality, zero UDP drops, fail-closed negative tests, and hash/signature integrity.
5. **Rollback & Contingency Plan**: Steps to revert guard policy bundles or quarantine suspect transfers safely under dual-person control.

## Helper Scripts

- [`scripts/airgap_manifest_verifier.py`](scripts/airgap_manifest_verifier.py): Python 3.9+ stdlib-only manifest generator and integrity/policy verifier. Computes SHA-256 and SHA-512 digests, enforces extension allowlists, performs magic-byte inspection (blocking disguised ELF/PE/Mach-O executables), enforces per-file and total size bounds, and rejects symlinks and path traversal.

```bash
# Run offline self-test (generates manifest, verifies clean bundle, detects simulated tampering)
python scripts/airgap_manifest_verifier.py --demo

# Generate a manifest on the low-side staging host
python scripts/airgap_manifest_verifier.py generate \
  --bundle-dir ./staging-bundle \
  --output ./staging-bundle/manifest.json \
  --source-domain low-staging \
  --target-domain high-enclave

# Verify the bundle on the high-side quarantine host
python scripts/airgap_manifest_verifier.py verify \
  --bundle-dir ./quarantine-bundle \
  --manifest ./quarantine-bundle/manifest.json

# Verify with stricter high-side policy overrides (restrict extensions and max file size)
python scripts/airgap_manifest_verifier.py verify \
  --bundle-dir ./quarantine-bundle \
  --manifest ./quarantine-bundle/manifest.json \
  --allow-ext .json .tar .gz .sig \
  --max-file-bytes 52428800
```

**Exit Codes (`airgap_manifest_verifier.py`)**:
- `0`: Manifest generated cleanly, or bundle verified with zero tampering and zero policy violations.
- `1`: Policy violation (disallowed extension, magic-byte mismatch, disguised executable, symlink, size bound exceeded) or tampering detected (hash/size mismatch, missing or unexpected file).
- `2`: Invalid CLI arguments, unsafe output path traversal, missing input path, or malformed manifest JSON.

## References

- [NCDSMO Raise-the-Bar (RTB) CDS Guard Architecture](references/ncdsmo-rtb-guard-architecture.md)
- [Optical Unidirectional Data Diodes & CDR Sanitization Pipelines](references/data-diodes-and-cdr-pipelines.md)
- [Air-Gapped Software Factory & Offline Artifact Provenance](references/airgap-software-factory-provenance.md)
- NCDSMO Raise-the-Bar (RTB) Cross Domain Solution Design & Implementation Requirements
- NIST SP 800-53 Rev. 5 (AC-4 Information Flow Enforcement, SC-7 Boundary Protection, AU-5 Response to Audit Processing Failures)
- NIST SP 800-82 Rev. 3 (Guide to Operational Technology (OT) Security — Purdue Model / Level 3.5 IDMZ)
- ISA/IEC 62443 (Industrial Automation and Control Systems Security — Zones and Conduits)
- SLSA v1.0 Specification (Supply-chain Levels for Software Artifacts) & Sigstore Offline Verification Documentation
