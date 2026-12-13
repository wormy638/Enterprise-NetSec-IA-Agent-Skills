# 🛡️ Enterprise NetSec & IA Agent Skills

> Production-grade agentic skills engineered to close critical operational gaps in modern cyber defense, enterprise/hybrid network infrastructure, and high-assurance federal/defense Information Assurance—domains where existing AI coding-agent skill ecosystems overwhelmingly skew toward web application development and ad-hoc offensive checklists rather than deterministic infrastructure engineering, change safety, and regulatory assurance.  
> **17 Skills** · **2 Specialized Plugins** · **45+ Reference Deep-Dives** · **20 Python 3.9+ Stdlib Helper Scripts** · Authored to [AUTHORING_SPEC.md](AUTHORING_SPEC.md)

Every skill bundles:
- 📄 **`SKILL.md`** — Operating rules, change-safety & atomic rollback primitives, multi-vendor configurations, verification matrices, and troubleshooting playbooks.
- 📚 **`references/*.md`** — 2–3 deep-dive technical reference guides per skill (zero docs-only stubs).
- 🐍 **`scripts/*.py`** — Security-reviewed, Python 3.9+ standard-library helper scripts supporting `--help` and offline `--demo` modes.

---

## 🚀 How to Use

### Option 1: Use Standalone (Any AI Coding Agent or CLI)

Each skill directory under `skills/<skill-name>/` is completely self-contained (`SKILL.md` + `references/` + `scripts/`) and works independently with any agent that supports the `SKILL.md` standard (Google Antigravity, Claude Code, Codex, Cursor, Gemini CLI, etc.).

1. **Clone this repository:**
   ```bash
   git clone https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills.git
   cd Enterprise-NetSec-IA-Agent-Skills
   ```

2. **Install one or all skills into your agent's skills directory:**
   - **Google Antigravity (global):** copy `skills/<skill-name>` into `~/.gemini/config/skills/`
   - **Claude Code (global / project):** copy `skills/<skill-name>` into `~/.claude/skills/` or `.claude/skills/`
   - **Cursor / Codex / Gemini CLI:** copy `skills/<skill-name>` into your workspace's `.cursor/skills/` or `.agents/skills/` folder

   ```bash
   # Example: install a single skill globally for Antigravity
   cp -r skills/routing-protocols-bgp-ospf-isis ~/.gemini/config/skills/

   # Example: install all 17 skills globally
   cp -r skills/* ~/.gemini/config/skills/
   ```

3. **Run any Python helper script directly (no `pip install` required):**
   Every helper script uses Python 3.9+ standard library only and includes an offline `--demo` mode:
   ```bash
   python3 skills/routing-protocols-bgp-ospf-isis/scripts/rib_fib_diff.py --demo
   python3 skills/disa-stig-scap-hardening/scripts/stig_analyzer.py --demo
   python3 skills/cmmc-nist-800-171-cui/scripts/sprs_gap_analyzer.py --demo
   ```

---

### Option 2: Use as a Plugin for `sickn33/agentic-awesome-skills`

These skills and plugin manifests follow the structure and metadata conventions of [`sickn33/agentic-awesome-skills`](https://github.com/sickn33/agentic-awesome-skills.git) (`skills/<skill-name>/SKILL.md` + `plugins/<plugin-id>/plugin.json`).

1. **Clone both repositories side by side:**
   ```bash
   git clone https://github.com/sickn33/agentic-awesome-skills.git
   git clone https://github.com/wormy638/Enterprise-NetSec-IA-Agent-Skills.git
   ```

2. **Copy the skills and plugin manifests into `agentic-awesome-skills`:**
   ```bash
   # Copy all skills (or copy only Batch 1 / Batch 2 folders)
   cp -r Enterprise-NetSec-IA-Agent-Skills/skills/* agentic-awesome-skills/skills/

   # Copy the specialized plugin manifests
   mkdir -p agentic-awesome-skills/plugins
   cp -r Enterprise-NetSec-IA-Agent-Skills/plugins/* agentic-awesome-skills/plugins/
   ```

3. **Rebuild the catalog index (if using `agentic-awesome-skills` indexing scripts):**
   ```bash
   cd agentic-awesome-skills
   # Re-index skills_index.json using the repo's index generator (if present)
   npm run build-index 2>/dev/null || python3 scripts/generate_index.py 2>/dev/null || true
   ```

4. **Load by plugin or individual skill:**
   - **Plugin 1 (`aas-enterprise-hybrid-network-engineer`):** loads all 10 Batch 1 Network Engineering skills as one bundle via [`plugins/aas-enterprise-hybrid-network-engineer/plugin.json`](plugins/aas-enterprise-hybrid-network-engineer/plugin.json).
   - **Plugin 2 (`aas-information-assurance-high-assurance-systems`):** loads all 7 Batch 2 Information Assurance skills as one bundle via [`plugins/aas-information-assurance-high-assurance-systems/plugin.json`](plugins/aas-information-assurance-high-assurance-systems/plugin.json).

---

## 🌐 Batch 1 — `AAS Enterprise & Hybrid Network Engineer` (10 Skills)

📦 **Plugin Manifest:** [plugins/aas-enterprise-hybrid-network-engineer/plugin.json](plugins/aas-enterprise-hybrid-network-engineer/plugin.json)

| # | Skill | Platforms / Standards | What It Covers | Helper Scripts |
| :-: | :--- | :--- | :--- | :--- |
| 1 | 🔀 **[routing-protocols-bgp-ospf-isis](skills/routing-protocols-bgp-ospf-isis/SKILL.md)** | Cisco IOS-XE / IOS-XR / NX-OS, Junos, Arista EOS | Production eBGP/iBGP (route reflectors, best-path tuning, communities, max-prefix, Add-Path, Graceful Restart), OSPFv2/v3 multi-area/NSSA, IS-IS L2 wide-metrics/MT, BFD tuning, intra-AS community traffic control, and RIB-vs-FIB/CEF/TCAM troubleshooting. | `rib_fib_diff.py`<br>`bgp_bestpath_explainer.py` |
| 2 | 🏗️ **[datacenter-evpn-vxlan-fabric](skills/datacenter-evpn-vxlan-fabric/SKILL.md)** | Cisco NX-OS, Arista EOS, Junos QFX, SONiC/FRR | Spine-leaf Clos oversubscription & ASN design, BGP EVPN Route Types 1–5, Symmetric IRB & Distributed Anycast Gateways, ARP suppression, MLAG/vPC vs. EVPN-MH ESI, Multi-Site DCI, DC QoS/RoCEv2 (ECN/PFC), and multicast/TRM. | `fabric_plan_generator.py` |
| 3 | 🖥️ **[multivendor-nos-operations](skills/multivendor-nos-operations/SKILL.md)** | IOS-XE, NX-OS, IOS-XR, Junos, EOS, Nokia SR OS, FRR | Side-by-side CLI translation, datastore & commit models (`commit confirmed`, `configure session`, `configure replace`, `checkpoint`), `show` output parsing, maintenance-window MOPs, canary sequencing, and pre/post state regression diffing. | `nos_snapshot_diff.py` |
| 4 | 🔥 **[enterprise-ngfw-engineering](skills/enterprise-ngfw-engineering/SKILL.md)** | Palo Alto PAN-OS / Panorama, Fortinet FortiOS, Cisco ASA / FTD | Zone-based security policies, App-ID/User-ID/Content-ID, SSL decryption & pinned-app exceptions, NAT & U-turn NAT, PBF, VDOMs, multi-vendor IKEv2/IPsec site-to-site VPNs (MTU/MSS clamping), dataplane packet tracing, and rulebase hygiene audits. | `ngfw_rule_hygiene.py` |
| 5 | ⚙️ **[netdevops-automation-testing](skills/netdevops-automation-testing/SKILL.md)** | Ansible Network, Nornir, NAPALM, Scrapli, Netmiko, pyATS, ANTA, Batfish, Containerlab | Declarative Ansible resource modules (`network_cli`/`netconf`/`httpapi`), concurrent Python automation, pyATS/Genie & ANTA operational validation, Batfish offline formal verification, Containerlab digital-twin labs, and 6-stage gated CI/CD pipelines. | `config_compliance.py`<br>*(+ 5 runnable examples)* |
| 6 | 📡 **[netbox-yang-gnmi-programmability](skills/netbox-yang-gnmi-programmability/SKILL.md)** | NetBox, Nautobot, Jinja2, NETCONF, RESTCONF, YANG, gNMI/gNOI, `gnmic`, Telegraf | Source-of-Truth DCIM/IPAM modeling (custom fields, config contexts, GraphQL/`pynetbox`), `StrictUndefined` Jinja2 config generation, golden-config drift remediation, `confirmed-commit` NETCONF, OpenConfig YANG, and streaming telemetry to Prometheus/InfluxDB/Kafka. | `netbox_inventory_exporter.py` |
| 7 | 🌍 **[enterprise-ddi-ipv6-rpki](skills/enterprise-ddi-ipv6-rpki/SKILL.md)** | IPv6, ISC Kea, Infoblox, BIND 9, Unbound, IOS-XE/XR, Junos, EOS | Nibble-aligned IPv6 addressing (`/48`/`/64`/`/127`), SLAAC vs. DHCPv6, NAT64/DNS64/464XLAT, Kea HA & Option 82, split-horizon DNS & DNSSEC, First-Hop Security (DHCP Snooping, DAI, IPSG, RA Guard, ND Inspection), RPKI ROV/RTR, `bgpq4` IRR filtering, MANRS, RTBH, and FlowSpec. | `ipv6_plan_generator.py`<br>`rpki_rov_validator.py` |
| 8 | 📶 **[enterprise-wifi-rf-nac](skills/enterprise-wifi-rf-nac/SKILL.md)** | Wi-Fi 6/6E/7 (802.11ax/be), Catalyst 9800, Meraki, Aruba, Mist, ISE, ClearPass, FreeRADIUS | Capacity-first 5/6 GHz RF design (PSC, AFC, DFS/TDWR, Ekahau surveys), 802.11k/v/r roaming, WPA3-Enterprise (incl. 192-bit), phased 802.1X EAP-TLS/MAB/IBNS 2.0 NAC rollouts, RADIUS CoA & Blast-RADIUS mitigation, TACACS+, and 802.1AE MACsec. | `wifi_rf_planner.py`<br>`channel_reuse_planner.py` |
| 9 | ☁️ **[sdwan-sase-architecture](skills/sdwan-sase-architecture/SKILL.md)** | Cisco Catalyst SD-WAN, Fortinet Secure SD-WAN, Prisma, EdgeConnect, VeloCloud, Zscaler, Netskope | Overlay/underlay TLOC & ADVPN design, application-aware SLA path steering, DIA vs. regional hub vs. SSE breakout, DC BGP/OSPF loop prevention & MPLS migration, dual-POP GRE/IPsec SSE tunnels, ZTNA app segments, and BFD/asymmetric-routing triage. | `sdwan_sla_simulator.py` |
| 10 | 🔬 **[network-telemetry-pcap-diagnostics](skills/network-telemetry-pcap-diagnostics/SKILL.md)** | NetFlow v9, IPFIX, sFlow, SNMPv3, BMP, TWAMP, IP SLA, `tshark`, `tcpdump`, `editcap` | Sampled flow exporters & collectors (Akvorado, ElastiFlow, pmacct, nfdump), hardened SNMPv3 & 64-bit HC counters, BMP, active probes, SPAN/ERSPAN/EPC captures, and wire-level RCA for TCP retransmissions, zero-window stalls, PMTUD blackholes, microbursts, ECN, TLS, and DNS. | `pcap_tcp_analyzer.py` |

---

## 🔒 Batch 2 — `AAS Information Assurance & High-Assurance Systems` (7 Skills)

📦 **Plugin Manifest:** [plugins/aas-information-assurance-high-assurance-systems/plugin.json](plugins/aas-information-assurance-high-assurance-systems/plugin.json)

| # | Skill | Frameworks / Platforms | What It Covers | Helper Scripts |
| :-: | :--- | :--- | :--- | :--- |
| 1 | 📋 **[nist-rmf-ato-engineering](skills/nist-rmf-ato-engineering/SKILL.md)** | NIST SP 800-37 Rev 2, FIPS 199, SP 800-60, CNSSI 1253, eMASS / Xacta | End-to-end 7-step RMF lifecycle (Prepare through Monitor), high-watermark security categorization & overlays, SSP/SAP/SAR authoring, POA&M SLA governance & risk-acceptance memos, ATO/IATT/DATO/ConMon packages, and ISA/MOU interconnections. | `rmf_readiness_validator.py` |
| 2 | 🛡️ **[disa-stig-scap-hardening](skills/disa-stig-scap-hardening/SKILL.md)** | DISA STIG/SRG, OpenSCAP, Evaluate-STIG, SCC, Ansible Lockdown, PowerShell DSC | CAT I/II/III severity triage, XCCDF/OVAL/SCAP scanning, STIG Viewer CKL/CKLB checklist workflows, automated hardening across RHEL 8/9, Ubuntu, Windows Server 2022, Kubernetes, PostgreSQL, NGINX, and Cisco IOS-XE, plus formal deviation/waiver justification packages. | `stig_analyzer.py` |
| 3 | 🏛️ **[cmmc-nist-800-171-cui](skills/cmmc-nist-800-171-cui/SKILL.md)** | CMMC 2.0 (L1–3), NIST SP 800-171 Rev 2/3 & 800-171A, SP 800-172, DFARS 252.204-7012 | 14 control families & assessment objectives (Examine/Interview/Test), DoD Assessment Methodology SPRS scoring (`+110` down to `-203` with 5/3/1 weights and POA&M eligibility rules), 72-hour DIBNet incident reporting, and CUI enclave boundary scoping (VDI/GCC High/FedRAMP). | `sprs_gap_analyzer.py` |
| 4 | 🔐 **[cryptographic-assurance-fips-cnsa](skills/cryptographic-assurance-fips-cnsa/SKILL.md)** | FIPS 140-3 CMVP, NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, LMS/XMSS), PKCS#11, SP 800-63-4 | FIPS 140-3 module boundaries & OS FIPS mode verification (RHEL/Ubuntu/Windows), CNSA 2.0 post-quantum transition milestones, offline Root PKI key ceremonies (dual-control/M-of-N), HSM/PKCS#11 operations (CloudHSM, Thales Luna, SoftHSM2), and PIV/CAC AAL3 authentication. | `crypto_readiness_auditor.py` |
| 5 | 🚧 **[cross-domain-airgap-architecture](skills/cross-domain-airgap-architecture/SKILL.md)** | NCDSMO Raise-the-Bar (RTB), Optical Data Diodes, CDR, Sigstore/Cosign, SLSA | Cross-Domain Solution (CDS) transfer/access guard principles, unidirectional hardware data diodes (IT/OT Purdue L3.5 DMZ & Low-to-High), Content Disarm & Reconstruction (CDR) pipelines, and air-gapped software factory mirroring (OCI/APT/RPM/PyPI) with offline cryptographic provenance verification. | `airgap_manifest_verifier.py` |
| 6 | 🗂️ **[data-classification-dlp-sanitization](skills/data-classification-dlp-sanitization/SKILL.md)** | Microsoft Purview MIP/DLP, Symantec/Forcepoint, NIST SP 800-88 Rev 1 | Enterprise sensitivity taxonomy (Public/Internal/Confidential/Restricted/CUI/PII/PHI), MIP labeling & IRM encryption, phased DLP rollout (Audit → Soft-Block → Hard-Block) across endpoint/network/email/SaaS, and NIST 800-88 Clear/Purge/Destroy media sanitization with Certificate of Sanitization generation. | `sanitization_advisor.py` |
| 7 | 🧬 **[system-integrity-mac-attestation](skills/system-integrity-mac-attestation/SKILL.md)** | SELinux, AppArmor, AIDE, Wazuh, IMA/EVM, UEFI Secure Boot, TPM 2.0, Keylime, SEV-SNP/TDX | Custom SELinux `.te` policy authoring & least-privilege AVC triage, AppArmor complain-to-enforce workflows, File Integrity Monitoring (AIDE/IMA/EVM), UEFI Secure Boot & TPM 2.0 measured-boot PCR remote attestation (Keylime), and Confidential Computing (AMD SEV-SNP, Intel TDX, AWS Nitro Enclaves). | `mac_integrity_triage.py` |

---

## ✅ Security & Quality Assurance

- **Zero unsafe execution patterns** across all 20 Python helper scripts (no `eval`/`exec`, `subprocess`/`shell=True`, `pickle`, or hardcoded credentials).
- **Hardened file & network handling:** Output path-traversal guards (`is_relative_to`), strict HTTPS origin validation on paginated API calls, and XML `DOCTYPE`/`ENTITY` rejection against entity-expansion DoS.
- **Offline verification:** Every script compiles cleanly (`python -m py_compile`) and runs offline via `--help` and `--demo`.
