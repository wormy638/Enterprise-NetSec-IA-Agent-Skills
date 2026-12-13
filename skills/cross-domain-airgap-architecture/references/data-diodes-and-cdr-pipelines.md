# Optical Unidirectional Data Diodes & CDR Sanitization Pipelines

## 1. Optical Unidirectional Data Diodes

An optical data diode enforces unidirectional data flow at the physical layer (OSI Layer 1). Unlike a firewall—which is a software/firmware policy engine on bidirectional hardware—a true data diode physically lacks a return path.

### 1.1 Physical Architecture
- **Transmit (TX) side**: Contains an LED or laser transmitter only; no optical receiver is installed.
- **Receive (RX) side**: Contains a photodiode receiver only; no optical transmitter is installed.
- **Fiber link**: A single simplex fiber strand connects TX to RX. Because there is no return fiber and no RX laser, TCP three-way handshakes (`SYN` / `SYN-ACK` / `ACK`), TLS handshakes, and SMB/HTTP request-response protocols cannot traverse the diode directly.

### 1.2 IT/OT Purdue Model Placement (Level 3.5 DMZ)
In industrial control systems (ICS/SCADA) following the Purdue Enterprise Reference Architecture (ISA-95 / IEC 62443):
- **Level 0–3 (OT / Manufacturing Operations)**: PLCs, RTUs, HMIs, SCADA historians, and site operations.
- **Level 3.5 (Industrial DMZ / IDMZ)**: Hosts the data diode proxies, jump hosts, patch staging servers, and historian replicas.
- **Level 4–5 (Enterprise IT)**: Corporate ERP, BI analytics, SIEM, and cloud connectors.

**Common Diode Directions in OT/IT**:
- **OT → IT (Outbound Telemetry)**: Replicate OPC UA, Modbus/DNP3 historian feeds, syslog, and SNMP traps from Level 3 to Level 4/5 without exposing OT to inbound IT network attacks.
- **IT → OT (Inbound Patching / Staging)**: Physically separate diode (or offline sneakernet transfer) moving signed vendor patches, AV definitions, and software bundles into the Level 3.5 staging enclave, where they undergo CDR and signature verification before Level 3 ingestion.

### 1.3 ACK-Less Reliability Engineering
Because the TX proxy receives no acknowledgment from the RX proxy, packet loss on the simplex link will silently corrupt files or streams unless compensated at the proxy layer:

| Technique | Mechanism | Best Use Case |
|---|---|---|
| **Forward Error Correction (FEC)** | Reed-Solomon or RaptorQ erasure coding adds redundant parity blocks (e.g., 10%–30% overhead) so the RX proxy reconstructs lost frames without retransmission. | Large binary/file transfers, OCI image bundles, historian snapshots. |
| **Carousel / Repeated Transmission** | TX proxy transmits each file or state table $N$ times (e.g., 2–3 passes) at a paced bitrate; RX deduplicates by transfer UUID and SHA-256 hash. | Small-to-medium critical config files, CRLs, threat intel feeds. |
| **UDP Pacing & Buffer Sizing** | Rate-limit TX UDP bursts below the RX NIC/kernel socket buffer capacity (`net.core.rmem_max`), preventing RX ring-buffer drops. | Continuous syslog, NetFlow, OPC UA telemetry streams. |
| **Sequence Numbering & Gap Detection** | Embed monotonic sequence numbers and per-chunk CRC/SHA-256 digests in the diode framing header; RX logs and alerts on unrecoverable gaps. | All diode protocols (mandatory for auditability). |
| **Manifest + Chunk Framing** | Split files into fixed-size chunks (e.g., 1–4 KB) with a header/footer manifest containing total chunks, file size, and full-file SHA-256/SHA-512. | File-proxy replication across diodes. |

## 2. Content Disarm & Reconstruction (CDR) Pipelines

Traditional antivirus (AV) and sandboxing rely on *detecting* known-bad signatures or behavioral heuristics. CDR assumes every incoming file may contain unknown active content and **rebuilds a clean equivalent from scratch**.

### 2.1 CDR Processing Stages
1. **True File-Type Identification (Magic Bytes)**: Ignore file extensions and HTTP `Content-Type` headers. Inspect file signatures (magic bytes) and structural headers. Reject mismatches (e.g., an ELF/PE binary renamed `.pdf`) and polyglot files.
2. **Deconstruction / Parsing**: Parse the file into its constituent elements using a memory-safe or heavily sandboxed parser (e.g., text, raster pixels, vector paths, table cells).
3. **Sanitization / Stripping**: Discard all active or non-essential elements:
   - **Documents (PDF, DOCX, XLSX, PPTX)**: Strip VBA macros, JavaScript, embedded OLE objects, external links/DDE formulas, launch actions, XFA forms, annotations, and author metadata.
   - **Images (PNG, JPEG, TIFF, BMP)**: Decode to raw pixel bitmap and re-encode with a clean encoder, stripping EXIF/XMP/IPTC metadata, trailing bytes (steganography/appended payloads), and malformed ICC profiles.
   - **Structured Data (XML, JSON, CSV)**: Validate strictly against an allowlisted XSD / JSON Schema; reject unexpected fields, DTD/XXE declarations, external entities, and CSV formula injection prefixes (`=`, `+`, `-`, `@`).
   - **Archives (ZIP, TAR, GZ)**: Extract recursively up to a strict depth limit (e.g., max depth 2), enforce decompressed size ratio limits (zip-bomb protection, e.g., max 20:1 ratio or absolute byte cap), sanitize each inner file individually, and repackage into a fresh archive.
4. **Reconstruction**: Generate a brand-new output file containing only the validated safe elements.
5. **Post-CDR Verification**: Re-hash the reconstructed file, verify it opens cleanly in a validator, and attach the pre-CDR and post-CDR hashes to the audit record.

### 2.2 Limitations & Operational Trade-offs
- **Digital signatures break**: Modifying a signed PDF or Office document invalidates its embedded signature. For signed artifacts (software packages, binaries, SBOMs), **do not run destructive CDR**; instead, verify the cryptographic signature against a pinned trust root *before* transfer, scan with diverse AV/YARA engines, and pass the verified binary untouched through a dedicated signed-artifact channel.
- **Complex formatting loss**: Complex spreadsheets (macros, pivot tables) or interactive PDFs may lose functionality after CDR. Document acceptable fidelity loss per file type in the guard policy.
- **Parser attack surface**: CDR parsers themselves process untrusted input. Isolate each parser in an ephemeral, unprivileged container/microVM with strict CPU, memory, and syscall (seccomp) limits, and destroy the instance after each file.
