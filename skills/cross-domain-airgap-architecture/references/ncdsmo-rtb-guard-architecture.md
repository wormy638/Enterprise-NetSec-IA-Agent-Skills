# NCDSMO Raise-the-Bar (RTB) Cross-Domain Solution (CDS) Guard Architecture

## 1. Cross-Domain Solution Categories

Cross-Domain Solutions (CDS) mediate information flow between security domains of different classification levels, trust levels, or operational enclaves (e.g., Unclassified/Low to Secret/High, or Corporate IT to OT/ICS). Under National Cross Domain Strategy and Management Office (NCDSMO) Raise-the-Bar (RTB) baseline principles, solutions fall into two primary architectural classes:

| Dimension | Transfer CDS (Guard) | Access CDS |
|---|---|---|
| **Primary Function** | Moves data objects (files, messages, telemetry, XML/JSON) across a domain boundary after inspection and sanitization. | Allows a single user workstation to view or interact with multiple security domains without transferring data directly between them. |
| **Data Flow** | Unidirectional (Low-to-High or High-to-Low) or mediated bidirectional via separate unidirectional paths. | Presentation-layer isolation (pixel/display streaming, KVM switching, or isolated virtual desktop sessions). |
| **Core Risk** | Malicious payload injection (Low-to-High), covert channel / data exfiltration / spillage (High-to-Low). | Screen/clipboard leakage, peripheral (USB/audio) cross-talk, hypervisor or display-protocol escape. |
| **Typical Controls** | Protocol break, deep content inspection (DCI), CDR, schema validation, dirty-word/classification label checks, dual-person release. | Hardware-enforced session isolation, non-persistent VDI, disabled clipboard/drive redirection, Trusted Thin Client / KVM NIAP PP compliance. |

## 2. Raise-the-Bar (RTB) Architectural Principles

The NCDSMO Raise-the-Bar (RTB) initiative shifts CDS design away from monolithic, general-purpose operating systems running single-vendor filters toward hardware-enforced, defense-in-depth, and verifiable transfer pipelines.

### 2.1 Hardware-Enforced Unidirectional Flow & Protocol Break
- **Physical separation of directions**: Never reuse a single bidirectional network socket across a domain boundary. Even when bidirectional business workflows exist (e.g., request/response), implement them as two physically independent unidirectional transfer channels (one Low-to-High, one High-to-Low) with distinct security policies.
- **Full protocol break**: Terminate all L2–L7 protocols (Ethernet, IP, TCP, TLS, HTTP, SMB) on the ingress proxy. Extract only the raw payload and validated metadata, serialize into a minimal internal transfer format, pass across the hardware boundary (e.g., optical diode or hardware-enforced bus), and reconstruct a brand-new protocol session on the egress side.
- **Eliminate covert timing/storage channels**: Strip TCP sequence numbers, IP IDs, HTTP headers, timestamps, and file-system metadata (MAC times, extended attributes, ADS) at the protocol break.

### 2.2 Redundant and Diverse Inspection Engines
A single inspection engine is a single point of failure for zero-day parser exploits or signature misses. RTB guard pipelines enforce:
- **Engine diversity**: Run at least two independent inspection/filtering engines from distinct vendors or distinct implementation codebases (e.g., two different AV/malware engines, or a deterministic parser + a schema validator) in series or parallel-voting topology.
- **Fail-closed (default-deny) gating**: An object only advances to the egress boundary if *all* required inspection stages return an explicit `ALLOW` / `CLEAN` verdict. Any timeout, parser crash, unhandled format, encrypted/opaque container, or engine disagreement routes the object to quarantine and generates a high-severity alert.
- **Strict format allowlisting**: Reject unknown MIME types, polyglot files, nested archives beyond a configured depth (typically depth 1–2), and password-protected/encrypted payloads that cannot be inspected.

### 2.3 Security-Enhanced Execution Isolation
- **Hardware/separation-kernel isolation**: Run ingress proxy, inspection engines, policy enforcement point (PEP), and egress proxy on physically separate hardware blades or a high-assurance separation kernel / type-1 hypervisor with hardware IOMMU enforcement.
- **Least privilege & immutable runtime**: Read-only root filesystems, no interactive shells in production, stripped binaries, and mandatory access control (SELinux MLS/MCS or equivalent) confining each filter stage to its own memory and IPC channel.
- **Non-bypassable data path**: Physical cabling and hardware-enforced routing ensure that no packet or file can bypass the inspection pipeline to reach the egress interface.

### 2.4 Dual-Person Integrity (DPI) & Two-Person Control
For high-assurance operations—especially High-to-Low transfers, guard policy updates, cryptographic key loading, and quarantine release:
- **Separation of duties**: No single administrator or operator can modify filter rules, approve a High-to-Low release, and clear audit logs.
- **Technical enforcement**: Require two distinct authenticated identities (e.g., smartcard/PIV/CAC MFA) to co-sign policy bundles or release approvals before the guard commits a change or transmits a held object.
- **Out-of-band verification**: Policy changes are staged, hashed, reviewed by a second authorized officer, and cryptographically verified by the guard before activation.

### 2.5 Tamper-Evident Audit Logging
- **Complete transfer lineage**: Log every transfer attempt (allowed, sanitized, quarantined, rejected) with: UTC timestamp (from a trusted stratum source), unique transfer UUID, source/destination domain identifiers, submitting identity, original SHA-256/SHA-512 digest, post-CDR SHA-256/SHA-512 digest, inspection engine verdicts, and policy version hash.
- **Non-repudiation and protection**: Stream audit logs unidirectionally to a dedicated, write-once or append-only SIEM / audit enclave. On audit storage exhaustion or logging failure, high-assurance guards must **halt transfers** (fail-closed) rather than operate blind.

## 3. Guard Pipeline Reference Topology

```text
[Low Domain]
    │  (TCP/TLS/SFTP/HTTPS)
    ▼
┌────────────────────────────┐
│  Ingress Protocol Break    │  Terminate L2-L7; strip headers; hash payload
└─────────────┬──────────────┘
              ▼
┌────────────────────────────┐
│  Stage 1: Format & Policy  │  Magic-byte check, size bounds, allowlist, depth
└─────────────┬──────────────┘
              ▼
┌────────────────────────────┐
│  Stage 2: Diverse Engines  │  Engine A (AV/YARA) + Engine B (Schema/DCI)
│  + CDR Sanitization        │  Flatten/reconstruct docs/images; re-hash
└─────────────┬──────────────┘
              ▼
┌────────────────────────────┐
│  Hardware Unidirectional   │  Optical Data Diode (TX LED ──► RX Photodiode)
│  Boundary (Physical Gap)   │  No physical return path
└─────────────┬──────────────┘
              ▼
┌────────────────────────────┐
│  Egress Reconstruction     │  Verify internal manifest/hash; re-encapsulate
└─────────────┬──────────────┘
              ▼
[High Domain]
```

## 4. Accreditation & Continuous Monitoring Checklist

1. **System Security Plan (SSP) & Data Flow Diagram (DFD)**: Document every data type, maximum file size, transfer rate, direction, and inspection rule.
2. **Baseline Verification**: Maintain cryptographic hashes of all guard OS images, filter rules, YARA/AV signature packs, and XML/JSON schemas.
3. **Negative Testing**: Regularly test the guard with EICAR strings, polyglot PDFs, nested zip bombs, invalid UTF-8, oversized payloads, and spoofed extensions to prove fail-closed behavior.
4. **Key & Signature Lifecycle**: Define offline update procedures for AV signatures, CDR engine patches, and trust roots across the air gap.
