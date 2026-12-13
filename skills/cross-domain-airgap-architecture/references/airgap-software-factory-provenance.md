# Air-Gapped Software Factory & Offline Artifact Provenance

Operating a modern software factory inside an air-gapped or high-assurance enclave requires moving container images, OS packages, language dependencies, and build tools across the boundary without introducing supply-chain compromises.

## 1. Two-Stage Mirroring Architecture

```text
[Internet / Upstream]
        │
        ▼
┌────────────────────────────────────────┐
│  Low-Side Staging / Harvester          │  1. Pull pinned digests (never :latest)
│  (Connected or DMZ Build Runner)       │  2. Verify upstream signatures (cosign/GPG)
│                                        │  3. Generate SBOM + SHA-256/512 manifest
│                                        │  4. Package into deterministic bundle
└───────────────────┬────────────────────┘
                    │  (CDS Guard / Optical Diode / Approved Media)
                    ▼
┌────────────────────────────────────────┐
│  High-Side Ingestion & Quarantine      │  5. Verify bundle manifest & policy bounds
│  (Isolated Verification Enclave)       │  6. Re-verify signatures offline (pinned roots)
│                                        │  7. Run diverse malware/YARA + CVE scan
│                                        │  8. Dual-person approval for release
└───────────────────┬────────────────────┘
                    │
                    ▼
┌────────────────────────────────────────┐
│  High-Side Internal Registries         │  OCI Registry (Harbor/Zot/Registry)
│  (Air-Gapped Production / Dev)         │  APT/RPM/PyPI/npm internal mirrors
└────────────────────────────────────────┘
```

## 2. Offline Artifact Mirroring Patterns

### 2.1 OCI Container Images
- **Digest pinning**: Always reference images by immutable SHA-256 digest (`registry/repo@sha256:...`), never mutable tags like `:latest` or `:1.2`.
- **OCI Image Layout bundles**: Export images into an OCI Image Layout directory or tar archive using tools such as `skopeo copy`, `crane pull`, `oras cp`, or `zarf package create`.
  - Example (low-side export): `skopeo copy docker://registry.example.org/app@sha256:<digest> oci-archive:app-v1.2.3.oci.tar`
  - Example (high-side import): `skopeo copy oci-archive:app-v1.2.3.oci.tar docker://registry.internal.local/app:v1.2.3`
- **Multi-arch pruning**: Export only the target CPU architecture (e.g., `linux/amd64`) to reduce bundle size and attack surface.

### 2.2 OS Package Repositories (APT / RPM)
- **APT (Debian/Ubuntu)**: Mirror specific suites/components (`apt-mirror` or `debmirror`), preserving `InRelease` / `Release.gpg` files. On the high side, verify `InRelease` against the pinned distro GPG keyring before serving via internal `aptly` or static HTTPS.
- **RPM (RHEL/Rocky/Alma)**: Use `reposync --download-metadata --gpgcheck` to pull signed RPMs and `repodata/repomd.xml.asc`. Verify every RPM signature (`rpm --checksig`) on the high side before publishing to internal Pulp/Nexus/Artifactory.

### 2.3 Language Ecosystems (PyPI / npm / Go / Cargo)
- **PyPI (Python)**: Download wheel files (`.whl`) only (`pip download --only-binary=:all: --require-hashes -r requirements.lock`) to avoid executing untrusted `setup.py` scripts during high-side builds. Serve via `devpi`, `pypiserver`, or a simple PEP 503 static index.
- **npm / Go / Cargo**: Mirror lockfile-pinned tarballs/modules (`go mod vendor` or Athens proxy; `cargo vendor`) and verify lockfile checksums (`package-lock.json` integrity SRI hashes, `go.sum`, `Cargo.lock`) on the high side.

## 3. Cryptographic Provenance Verification Across the Air Gap

Online verification tools often try to contact public transparency logs (Rekor), Fulcio CA, or keyservers—all of which fail in an air gap. You must pre-stage trust roots and verification bundles.

### 3.1 Sigstore / Cosign Offline Verification
- **What to pre-stage on the high side**:
  - Pinned Sigstore TUF `trusted_root.json` (or private enterprise Fulcio/Rekor root certificates if running a private Sigstore instance).
- **What to bundle with each artifact**:
  - The Sigstore bundle (`.sigstore.json` or OCI-attached signature + Rekor inclusion proof + signed entry timestamp).
- **Offline verification command pattern**:
  - `cosign verify --offline --trusted-root trusted_root.json --certificate-identity <expected-identity> --certificate-oidc-issuer <expected-issuer> <artifact-or-digest>`
  - For key-based signing (no OIDC/Fulcio): `cosign verify --key cosign.pub --offline --insecure-ignore-tlog=false <image>` (with local Rekor bundle) or private key verification without public tlog if policy permits.

### 3.2 GPG Detached Signatures
- Maintain an offline, air-gapped keyring containing only approved vendor/maintainer public keys (verified out-of-band by full 40-hex-character fingerprint).
- Verify detached signatures: `gpg --no-default-keyring --keyring /etc/airgap/trusted.gpg --verify artifact.tar.gz.asc artifact.tar.gz`.
- Reject expired or revoked keys; periodically transfer updated CRLs / revocation certificates across the boundary.

### 3.3 SLSA Provenance Attestations
- **SLSA v1.0 provenance** (`https://slsa.dev/provenance/v1`) binds the artifact's SHA-256 digest to:
  1. `buildDefinition.buildType` and `externalParameters` (source repo URI, commit SHA, build config).
  2. `runDetails.builder.id` (trusted CI/CD builder identity).
- **High-side policy check**: Verify the DSSE envelope signature offline, then assert that the `subject[].digest.sha256` matches the transferred artifact, the `builder.id` is on the high-side allowlist, and the source repository/branch matches approved upstream sources.

## 4. Transfer Manifest Discipline

Every air-gap transfer bundle should include a deterministic manifest (`manifest.json`) listing:
- Schema version and UTC generation timestamp
- Policy constraints applied (allowed extensions, max file size, max total size)
- Per-file relative path (POSIX normalized, no `..`, no symlinks), byte size, detected file type, SHA-256, and SHA-512
- Optional detached signature over `manifest.json` itself, verified before any payload file is unpacked on the high side.
