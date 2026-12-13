# `sickn33/agentic-awesome-skills` — Comprehensive Audit & Gap Analysis
**Target Domains:** Cybersecurity · Information Assurance (IA) · Governance, Risk & Compliance (GRC) · Network Engineering  
**Repository Audited:** `https://github.com/sickn33/agentic-awesome-skills.git` (`v22.2.0`, commit head on `main`)  
**Catalog Size Verified:** **3,475 `SKILL.md` files** on disk (100% 1-to-1 match with `skills_index.json`), **21 Specialized Plugins**, **32 Curated Bundles**

---

## 1. Executive Summary

An exhaustive programmatic and primary-source review of all **3,475 skills** in `agentic-awesome-skills` shows that the catalog is overwhelmingly oriented toward **application development, web/SaaS product engineering, AI/LLM app building, and growth/SEO (~89% of all skills)**.

Across the four requested domains, coverage is **highly uneven**—ranging from deep offensive web/bug-bounty coverage to near-zero enterprise Network Engineering and Information Assurance:

```mermaid
xychart-beta
    title "Primary Dedicated Skills Out of 3,475 Total Catalog Entries"
    x-axis ["Offensive Web & RE", "AppSec & AI Sec", "Cloud/DevOps Net", "Compliance Checklists", "Blue Team / SOC", "Info Assurance (IA)", "Enterprise NetEng"]
    y-axis "Number of Dedicated Skills" 0 --> 140
    bar [132, 68, 22, 24, 14, 10, 0]
```

| Domain | Maturity Rating | Existing Relevant Skills | Core Strengths | Critical Blind Spots |
| :--- | :--- | :---: | :--- | :--- |
| **1. Cybersecurity** | **Asymmetric (Moderate–High Offensive / Low Defensive)** | ~330 total (`281` in `security` + ~49 cross-category) | Web/API bug bounty (`hunt-*`, 66 skills), Binary/APK/Firmware RE (35 skills), SAST/Semgrep, AI/MCP prompt-injection & supply-chain security | **SIEM engineering** (Splunk/Sentinel/Chronicle), **EDR/XDR ops**, **Network IDS/NSM** (Zeek/Suricata = 0), **Purple Teaming/BAS** (0), **PAM/IGA & AD Hardening**, **Vuln Mgmt (KEV/EPSS)** |
| **2. Information Assurance (IA)** | **Critical Gap (Near-Zero Federal/High-Assurance IA)** | ~10 dedicated (`fedramp-compliance`, 5 CIS/OS hardening, 4 BCP/DR/backup) | Introductory CIS benchmark scanning (`OpenSCAP`/`Lynis`), Linux/Windows/K8s baseline hardening, AWS/DB backup & DR checklists | **DISA STIGs/SRGs (0)**, **NIST RMF / SP 800-37 ATO packages (0)**, **CMMC 2.0 / NIST 800-171 / CUI (0)**, **DLP & NIST 800-88 Sanitization (0)**, **Cross-Domain Solutions / Air-Gap (0)**, **FIPS 140-3 / CNSA 2.0 / COMSEC / TEMPEST (0)** |
| **3. GRC** | **Moderate–Low (Checklist-Heavy, Missing Modern GRC)** | ~24 dedicated security/privacy GRC skills (+9 general legal/tax) | YAML readiness guides for `soc2-compliance`, `iso27001-compliance`, `hipaa-compliance`, `gdpr-compliance`, `pci-dss-compliance`, `vendor-management`, `policy-as-code` (OPA/Kyverno) | **NIST CSF 2.0 (0)**, **ISO/IEC 42001 & NIST AI RMF (0)**, **EU NIS2 / DORA / CRA (0)**, **OSCAL / GRC-as-Code (0)**, **Quantitative Risk / FAIR (0)**, **Multi-Framework Control Crosswalks (0)**, **HITRUST / SOX ITGC / NERC CIP (0)** |
| **4. Network Engineering** | **Severe Gap (Cloud/K8s Only; Zero Physical/Enterprise NetEng)** | ~22 cloud, proxy, VPN & K8s service-mesh skills (**0** enterprise R&S/NOS skills) | Cloud VPC/VNet (`aws-vpc`, `azure-networking`, `gcp-networking`), K8s Service Mesh (`Istio`/`Linkerd`/`Cilium` eBPF), Linux `iptables`/`nftables`, Route53/Cloudflare DNS, WireGuard | **Enterprise Routing & Switching (BGP/OSPF/IS-IS/MPLS/EVPN-VXLAN = 0)**, **Cisco/Juniper/Arista CLI (0)**, **Enterprise NGFW PAN-OS/FortiOS/ASA (0)**, **NetDevOps Netmiko/Nornir/pyATS/Batfish/NetBox/gNMI/YANG (0)**, **Enterprise Wi-Fi/RF & 802.1X/NAC (0)**, **IPv6/IPAM/RPKI (0)** |

> [!IMPORTANT]
> **Audit Methodology & Boundaries:** Every one of the 3,475 indexed skills in `skills_index.json` and `skills/*/SKILL.md` was scanned across both frontmatter metadata (`id`, `name`, `category`, `risk`, `source`, `description`, `tags`) and full `SKILL.md` body text, followed by manual inspection of primary domain playbooks. Counts distinguish **dedicated domain skills** from incidental body mentions (e.g., `seo-audit` or `ui-a11y` matching the word "audit", or `networkx` matching "network").

---

## 2. Cross-Cutting Structural & Quality Findings

Inspecting the actual `SKILL.md` implementations reveals five structural weaknesses that make the practical gaps **larger** than raw skill counts suggest:

1. **Extreme Upstream Source Concentration (89.7% from 4 Cohorts):**
   Within the 281 `security` category skills:
   - `86` are general `community` AppSec/pentest playbooks.
   - `82` come from `elementalsouls/Claude-BugHunter` (almost exclusively external bug-bounty web/API exploitation `hunt-*` playbooks).
   - `54` come from `BagelHole/DevOps-Security-Agent-Skills` (cloud/Linux DevOps & compliance YAML checklists).
   - `31` come from `zhaoxuya520/reverse-skill` (binary/APK/firmware reverse engineering + brief blue-team/OT stubs).
2. **"Docs-Only" Stripped Imports & Missing Companion Files:**
   All 54 `BagelHole/DevOps-Security-Agent-Skills` entries carry the disclaimer *"Docs-only import: helper scripts and templates not bundled."* Other skills explicitly warn of missing upstream files—for example, `hybrid-cloud-networking` states `<support-root>/references/vpn-setup.md` is unavailable in the catalog copy.
3. **Unbundled Upstream Routers & Language Barriers in Sole Defensive/OT Skills:**
   Critical singleton skills—including `threat-hunting` (94 lines), `digital-forensics` (93 lines), `threat-intelligence` (180 lines), and `ot-ics` (117 lines)—are short Mandarin Chinese (`中文`) outlines imported from `zhaoxuya520/reverse-skill`. They reference unbundled `MASTER R25/R27/R28/R44` dispatchers and missing `skills/scripts/bootstrap-reverse.*` scripts. Worse, `threat-intelligence` is built around an X/Twitter scraping connector (`Xquik MCP`) rather than enterprise CTI standards (STIX/TAXII, MISP, OpenCTI).
4. **High-Level Persona Stubs Masked as Engineering Skills:**
   `skills/network-engineer/SKILL.md` (173 lines, `category: devops`) contains **zero** router/switch CLI commands, **zero** protocol configurations, and **zero** diagnostic output parsers—it is solely a bulleted list of cloud load-balancing and DNS topics.
5. **Specialized Plugin Packaging Omissions:**
   Out of the repository's **21 Specialized Plugins**, none serve Network Engineers, SOC/DFIR Analysts, Information Assurance / RMF Assessors, or Enterprise GRC Auditors (`AAS Privacy & Compliance Engineering` contains just 5–6 app-privacy skills).

---

## 3. Domain 1: Cybersecurity — Review & Gap Analysis

### What Exists Today
Cybersecurity is the best-represented of the four domains (`281` skills in `security`, `17` `offensive` skills in other categories, plus ~35 DevSecOps/IAM/crypto skills in `devops`/`cloud`/`development`):
- **Web, API & Cloud Offensive Security (~115 skills):** Comprehensive bug-bounty coverage across 50+ `hunt-*` playbooks (`hunt-idor`, `hunt-oauth`, `hunt-http-smuggling`, `hunt-graphql`, `hunt-grpc`, `hunt-race-condition`, `hunt-ssrf`, `hunt-sqli`, `hunt-xss`, `hunt-xxe`, `hunt-saml`, `hunt-k8s`), plus `burp-suite-testing`, `ffuf-web-fuzzing`, `ethical-hacking-methodology`, `pentest-tools` (107 subfiles), `cloud-iam-deep`, `aws-penetration-testing`, `cloud-penetration-testing`, `m365-entra-attack`, `okta-attack`, `vmware-vcenter-attack`, `enterprise-vpn-attack`, `active-directory-attacks`, and `windows-ad`.
- **Reverse Engineering, Binary & Firmware Exploitation (~35 skills):** Strong coverage via `ida-reverse`, `ghidra-reverse`, `radare2`, `binary-analysis-patterns`, `binary-diff`, `patch-diff-exploit`, `pwn-chain`, `apk-reverse`, `ios-redteam-pipeline`, `dotnet-reverse`, `js-reverse`, `firmware-pentest`, `firmware-analyst`, `hardware-security`, `constant-time-analysis`, and `zeroize-audit`.
- **AppSec, DevSecOps & Software Supply Chain (~45 skills):** `sast-scanning`, `sast-configuration`, `semgrep-rule-creator`, `semgrep-rule-variant-creator`, `dast-scanning`, `dependency-scanning`, `sbom-supply-chain`, `supply-chain-security`, `supply-chain-attack-response`, `npm-supply-chain-check`, `gha-security-review`, `agentic-actions-auditor`, `backend-security-coder`, `frontend-security-coder`, `mobile-security-coder`, `sharp-edges`.
- **AI, LLM & Agent/MCP Security (~15 skills):** A standout modern strength—`ai-agent-security`, `ai-coding-agent-guardrails`, `ai-red-teaming`, `ai-security-hardening`, `llm-app-security`, `llm-security`, `prompt-injection-defense`, `model-supply-chain-security`, `mcp-server-security`, `mcp-config-guard`, `mcp-dependency-drift-audit`, `skill-security-audit`, `skill-scanner`, `llm-api-purity-check`.
- **Secrets, TLS & Post-Quantum Crypto (~20 skills):** `hashicorp-vault`, `aws-secrets-manager`, `aws-secrets-rotation`, `azure-keyvault` (+ language SDK skills), `gcp-secret-manager`, `sops-encryption`, `ssl-tls-management`, `mtls-configuration`, `post-quantum-crypto-audit`, `post-quantum-crypto-research`.

### Cybersecurity Gap Matrix

| Sub-Discipline | Status | Existing Coverage | Specific Gaps to Fill |
| :--- | :---: | :--- | :--- |
| **SIEM Engineering & Log Pipeline Architecture** | 🔴 **Major Gap** | `audit-logging` (rsyslog/Fluent Bit basics), `aws-cloudtrail`, `azure-monitor-audit`, `gcp-audit-logs` | **Zero** platform-specific SIEM engineering skills for **Microsoft Sentinel (KQL, Analytic Rules, ASIM)**, **Splunk Enterprise Security (SPL, CIM, tstats)**, **Google SecOps / Chronicle (YARA-L)**, **Elastic Security / Wazuh**, or **OCSF** normalization pipelines. |
| **Detection Engineering & SOAR Playbooks** | 🟠 **Shallow** | `threat-hunting` (94L Chinese stub), `malware-analysis` (YARA/Sigma intro), `security-automation` (141L) | No full **Detection-as-Code** lifecycle skill (Sigma rule authoring/testing, CI validation, false-positive tuning, ATT&CK navigator coverage mapping) and no **SOAR** playbook engineering (Cortex XSOAR, Tines, Shuffle, Sentinel Logic Apps). |
| **EDR / XDR & Endpoint Telemetry Engineering** | 🔴 **Major Gap** | `edr-bypass-re` (57L offensive review), `mdm-device-management` | **Zero** defensive endpoint skills for **Sysmon** config engineering, **osquery / FleetDM** SQL packs, **Velociraptor** VQL artifact collection, **CrowdStrike Falcon / Defender for Endpoint** hunting queries, or Linux `auditd`/eBPF (`Falco`/`Tetragon`) runtime security rules. |
| **Network Security Monitoring (NSM) & IDS/IPS** | 🔴 **Missing (0)** | None (`0` body hits for Zeek, Suricata, or Snort across 3,475 skills) | **Complete absence** of **Suricata / Snort** rule authoring, **Zeek** scripting & log analysis, **RITA** beaconing detection, full-packet capture ring buffers (Arkime/Stenographer), and NDR encrypted traffic analysis (JA3/JA4). |
| **DFIR (Disk, Cloud, SaaS & Enterprise IR)** | 🟠 **Partial / Stub** | `memory-forensics` (499L), `digital-forensics` (93L Chinese stub), `incident-response` (304L) | Missing deep **Windows EVTX / Registry / NTFS artifact forensics** (KAPE, Hayabusa, Chainsaw, Eric Zimmerman tools), **Linux/macOS endpoint forensics**, **Cloud/SaaS DFIR** (AWS/Entra ID/M365 Unified Audit Log BEC forensics, Google Workspace), and **Ransomware containment/negotiation/recovery** runbooks. |
| **Cyber Threat Intelligence (CTI)** | 🔴 **Major Gap** | `threat-intelligence` (180L Chinese X/Twitter OSINT workflow) | Missing **STIX 2.1 / TAXII**, **MISP & OpenCTI** operations, **ACH / Diamond Model / Kill Chain / ATT&CK** structured tradecraft attribution, dark-web/ransomware leak-site monitoring ethics, and executive/tactical CTI report generation. |
| **Purple Teaming & Adversary Emulation** | 🔴 **Missing (0)** | Only a 1-line mention of Atomic Red Team inside `threat-hunting` | No skills for **Purple Team exercise orchestration**, **Atomic Red Team**, **MITRE Caldera**, **Vectr** test tracking, or **Breach & Attack Simulation (BAS)** control validation. |
| **Enterprise IAM, PAM, IGA & AD Defense** | 🟠 **Offense-Skewed** | Offensive: `active-directory-attacks`, `windows-ad`, `okta-attack`, `m365-entra-attack`. Defensive: `identity-access-management` (startup SSO/SCIM), `aws-iam` | Missing **Active Directory & Entra ID Defensive Hardening** (Tier 0/1/2 admin architecture, AD CS PKI hardening, BloodHound defensive remediation, PingCastle/PurpleKnight), **PAM** (CyberArk, BeyondTrust, Teleport, JIT break-glass), **IGA** (SailPoint/Saviynt), and **Passkey/WebAuthn/FIDO2** enterprise rollout. |
| **Cloud Security Posture (Multi-Cloud Parity)** | 🟠 **AWS-Skewed** | `aws-security-audit`, `aws-compliance-checker`, `aws-iam-best-practices` | **No Azure Security Audit** or **GCP Security Audit** equivalents! Missing open-source **CSPM/CNAPP** tooling (`Prowler`, `ScoutSuite`, `Steampipe`, `CloudQuery`), **Kubernetes runtime defense** (`Falco`), and **Serverless/Mesh security posture**. |
| **Vulnerability Management Lifecycle** | 🔴 **Major Gap** | `vulnerability-scanning`, `vulnerability-scanner` | **Zero** operational skills for risk-based vulnerability prioritization using **CISA KEV**, **FIRST EPSS**, and **CISA SSVC** decision trees, VEX (Vulnerability Exploitability eXchange), SLA exception governance, or enterprise patch orchestration. |
| **OT / ICS / CPS / Embedded Defenses** | 🟠 **Shallow** | `ot-ics` (117L Chinese passive-recon stub), `firmware-pentest` | Missing **ISA/IEC 62443** security zones & conduits engineering, **NIST SP 800-82**, industrial protocol deep defense (**Modbus TCP, DNP3, IEC 61850, OPC UA, BACnet, Profinet**), **Safety Instrumented Systems (SIS)** protection, and automotive (**ISO/SAE 21434 / CAN bus**) / maritime / medical IoT security. |

---

## 4. Domain 2: Information Assurance (IA) — Review & Gap Analysis

### What Exists Today
Information Assurance—focused on **high-assurance system integrity, accreditation/authorization lifecycles, mandatory baselines, cryptographic assurance, data lifecycle protection, and mission continuity**—is the **least developed domain relative to federal, defense, and regulated enterprise needs** (~10 relevant skills total):
- **Baseline Hardening (5 skills):** `cis-benchmarks` (157L overview of `oscap`, `lynis`, `inspec`, `kube-bench`), `linux-hardening` (165L basic SSH/sysctl/UFW/auditd), `windows-hardening` (467L GPO/SMB/LAPS/Defender), `container-hardening`, `container-security-hardening`, and `kubernetes-hardening`.
- **Federal Cloud Authorization (1 skill):** `fedramp-compliance` (475L illustrative Rev 5 / 20x transition overview covering high-level NIST 800-53 families, SSP sections, POA&M YAML, ConMon cadence, and basic FIPS check commands).
- **Resilience & Continuity (4 skills):** `business-continuity` (466L), `disaster-recovery` (322L), `backup-recovery` (393L), and `database-backups` (440L).

*(Note: In our automated scan, `hunt-ato` matched "ATO", `design-thinking` matched "cross-domain", and `smart-contract-formal-verification` matched "formal-verification"—confirming zero actual IA skills exist in those categories.)*

### Information Assurance Gap Matrix

| IA Sub-Discipline | Status | Existing Coverage | Specific Gaps to Fill |
| :--- | :---: | :--- | :--- |
| **NIST RMF Lifecycle & ATO Engineering (SP 800-37 Rev 2)** | 🔴 **Missing (0)** | Only cloud-provider `fedramp-compliance` | **Zero** skills covering the 7-step **NIST Risk Management Framework** (Prepare, Categorize, Select, Implement, Assess, Authorize, Monitor) for on-prem, hybrid, or DoD/IC systems: **FIPS 199 / CNSSI 1253** categorization, **eMASS / Xacta** artifact workflows, **Security Assessment Plans (SAP)**, **SAR**, **ATO / IATT / DATO** packages, and **ISA/MOU** drafting. |
| **DISA STIGs, SRGs & Automated Hardening** | 🔴 **Missing (0)** | `0` mentions of `DISA STIG` across all 3,475 skills | **Complete absence** of **DISA STIG / SRG** assessment and remediation playbooks: XCCDF/CKL/CKLB checklists, **STIG Viewer / Evaluate-STIG**, **Ansible Lockdown / DoD STIG Ansible roles** (RHEL 8/9, Windows Server 2022, Ubuntu, PostgreSQL, NGINX, Kubernetes, Cisco IOS-XE), and STIG waiver/cat-I/II/III severity justification. |
| **CMMC 2.0, NIST SP 800-171 Rev 3 & CUI Protection** | 🔴 **Missing (0)** | `0` mentions of `CMMC`, `800-171`, `DFARS`, or `SPRS` across all 3,475 skills | **Critical Defense Industrial Base (DIB) gap**: No skills for **CMMC Level 1/2/3**, **NIST SP 800-171A** assessment objectives, **NIST SP 800-172** enhanced requirements, **DFARS 252.204-7012** cyber incident reporting, **SPRS** score calculation, or **CUI enclave boundary scoping** (VDI/GCC High). |
| **Cryptographic Assurance (FIPS 140-3, CNSA 2.0, PKI/HSM)** | 🔴 **Major Gap** | 25-line FIPS note in `fedramp-compliance`; `post-quantum-crypto-audit` | Missing dedicated **FIPS 140-3 CMVP** module boundary validation, **NSA CNSA 2.0** migration engineering (ML-KEM-1024, ML-DSA-87, LMS/XMSS firmware signing), **Enterprise two/three-tier offline Root PKI ceremonies**, **PKCS#11 / CloudHSM / Thales Luna** operations, **PIV/CAC smartcard (NIST SP 800-63-4 AAL3)** auth, and key escrow/split-knowledge procedures. |
| **Cross-Domain Solutions (CDS), Data Diodes & Air-Gapped Enclaves** | 🔴 **Missing (0)** | Brief mention of air-gapped install in `ollama-stack` | No skills for **NCDSMO Raise-the-Bar (RTB)** cross-domain guard architectures, **optical data diodes / unidirectional gateways** (IT/OT or Low-to-High transfers), deep content inspection/CDR sanitization pipelines, or **air-gapped software factory / offline repository mirroring & signature verification**. |
| **Data Classification, DLP & Media Sanitization (NIST 800-88)** | 🔴 **Missing (0)** | `privacy-mask` (image redaction only) | **Zero** enterprise **Data Loss Prevention (DLP)** engineering skills (Microsoft Purview DLP, Symantec/Forcepoint, endpoint/network/SaaS egress rules, sensitivity labels/MIP), **Information Rights Management (IRM)**, or **NIST SP 800-88 Rev 1** cryptographic erase/clear/purge/destroy verification certificates. |
| **Mandatory Access Control, System Integrity & Hardware Root of Trust** | 🟠 **Very Shallow** | 1-line "Enable SELinux/AppArmor" bullet in `linux-hardening`; container seccomp in `container-security-hardening` | Missing dedicated **SELinux policy authoring & troubleshooting** (`semanage`, `audit2allow`, custom `.te` modules, MLS/MCS labels), **AppArmor profile authoring**, **File Integrity Monitoring (FIM)** (`AIDE`, `OSSEC/Wazuh`, Linux `IMA/EVM`), **UEFI Secure Boot / TPM 2.0 / Measured Boot remote attestation** (`Keylime`), and **Confidential Computing** (`AMD SEV-SNP`, `Intel TDX`, `Nitro Enclaves`). |
| **COMSEC, TEMPEST / EMSEC & Physical/Facility IA** | 🔴 **Missing (0)** | `osint-recon-opsec` (social/metadata OPSEC only) | No skills for **COMSEC** accounting/key material handling, **TEMPEST / EMSEC** emanation risk & facility shielding/red-black separation, **SCIF / Restricted Area** technical security (ICD 705 concepts for unclassified/classified facilities), or **Out-of-Band management plane assurance**. |
| **Common Criteria (ISO/IEC 15408) & High-Assurance Engineering** | 🔴 **Missing (0)** | `smart-contract-formal-verification` (Web3 only) | No skills for **NIAP Protection Profiles**, **Security Targets (ST)**, **Common Criteria EAL** assurance evidence, or formal methods (`TLA+`, `Alloy`, `CBMC`, `Kani`) for high-assurance systems software and protocols. |

---

## 5. Domain 3: GRC (Governance, Risk & Compliance) — Review & Gap Analysis

### What Exists Today
GRC has a solid foundation of **introductory single-framework YAML playbooks** (mostly authored via `BagelHole/DevOps-Security-Agent-Skills` plus lightweight Markdown register templates in `category: business`):
- **Core Frameworks (~10 skills):** `iso27001-compliance` (470L PDCA, qualitative 5×5 matrix, sample SoA), `soc2-compliance` (430L TSC checklist + AWS/GitHub bash evidence script), `fedramp-compliance` (475L), `hipaa-compliance` (428L), `pci-dss-compliance` (457L), `pci-compliance` (43L), `gdpr-compliance` (459L), `gdpr-data-handling` (44L), `fsi-compliance-checker` (130L mapping code diffs to **PCI-DSS v4.0.1** and **Singapore MAS TRM**—one of the best code-to-control skills in the repo!), and `security-compliance-compliance-check` (64L).
- **Governance, Registers & Policy-as-Code (~14 skills):** `policy-as-code` (411L OPA/Rego, Kyverno, Checkov), `protect-mcp-governance` (Cedar policies for MCP), `model-registry-governance` (469L), `vendor-management` (466L tiering, questionnaire, weighted risk score), `access-review` (209L), `change-management` (387L), `asset-inventory` (429L), `itil-expert` (95L), and lightweight schema registers (`policy-library`, `legal-compliance-vault`, `data-privacy-controls`, `audit-log`, `board-governance`).

### GRC Gap Matrix

| GRC Sub-Discipline | Status | Existing Coverage | Specific Gaps to Fill |
| :--- | :---: | :--- | :--- |
| **NIST Cybersecurity Framework (CSF 2.0)** | 🔴 **Missing (0)** | 1 incidental mention in `it-manager-hospital` | **Zero** skills for **NIST CSF 2.0** (including the new **Govern (`GV`)** function alongside `ID`, `PR`, `DE`, `RS`, `RC`), Current vs. Target Organizational Profiles, Tier 1–4 maturity scoring, and CSF-to-800-53/ISO crosswalks. |
| **AI Governance Standards (ISO/IEC 42001, NIST AI RMF, EU AI Act)** | 🔴 **Major Gap** | `model-registry-governance` (MLOps focus), `akf-trust-metadata` (file stamping) | **Zero** dedicated audit/implementation skills for **ISO/IEC 42001 (AIMS)** certification, **NIST AI RMF 1.0 + Generative AI Profile (NIST AI 600-1)** (`Govern`, `Map`, `Measure`, `Manage`), or **EU AI Act** risk-tier classification (Prohibited, High-Risk Annex III conformity assessment, GPAI systemic risk, FRIA, technical documentation). |
| **EU Cyber Resilience & Financial Regulations (NIS2, DORA, CRA)** | 🔴 **Missing (0)** | `0` hits across all 3,475 skills (`dora` only matched DevOps DORA metrics!) | **Critical European regulatory blind spot**: No skills for **DORA** (ICT risk management, 4-hour/72-hour major ICT incident reporting, TLPT threat-led pentesting, ICT third-party concentration risk & register of information), **NIS2 Directive** (essential/important entities, 24h early warning, supply-chain duty of care, management liability), or **EU Cyber Resilience Act (CRA)** (CE marking, mandatory vulnerability handling & SBOM for products with digital elements). |
| **OSCAL & GRC-as-Code / Continuous Control Monitoring (CCM)** | 🔴 **Major Gap** | `policy-as-code` covers IaC OPA/Kyverno, but `0` hits for `OSCAL` | **Zero** skills for **NIST OSCAL** (Catalog, Profile, Component Definition, SSP, Assessment Plan, SAR, POA&M JSON/YAML generation and `trestle` / `lula` automation), **Continuous Control Monitoring (CCM)** pipelines feeding GRC platforms (Vanta, Drata, Secureframe, Anecdotes, ServiceNow GRC, Archer), or **Compliance-as-Code** unit testing of controls. |
| **Quantitative Cyber Risk Management (FAIR, Monte Carlo, NIST 800-30)** | 🔴 **Missing (0)** | Only ordinal 5×5 heatmaps (`Likelihood × Impact`) in `iso27001-compliance` | **Zero** skills for **FAIR (Factor Analysis of Information Risk)**—Loss Event Frequency (`TEF × Vulnerability`), Loss Magnitude (Primary/Secondary), calibrated range estimation, **Monte Carlo loss exceedance curves (ALE / VaR)** in Python, **ISO 31000**, **NIST SP 800-30 Rev 1** threat-source/event modeling, or **Key Risk Indicators (KRIs)** & risk appetite statements. |
| **Multi-Framework Control Crosswalks & Harmonization** | 🔴 **Missing (0)** | Single-framework siloed checklists only | **Zero** skills for **Unified Control Mapping / Crosswalking** (e.g., **Secure Controls Framework [SCF]**, AICPA-to-ISO-27001:2022-to-NIST-800-53-to-PCI-DSS-v4.0-to-HIPAA) so organizations implement **one common control** and collect **one evidence artifact** to satisfy 5+ audits ("test once, comply many"). |
| **Sectoral & Regional Frameworks (HITRUST, SOX ITGC, NERC CIP, TISAX, IRAP, StateRAMP, Cyber Essentials)** | 🔴 **Missing (0)** | PCI-DSS, HIPAA, MAS TRM (`fsi-compliance-checker`), FDA SaMD (`fda-medtech-compliance-auditor`) | Missing **SOX 404 IT General Controls (ITGC)** (Logical Access, Change Mgmt, IT Operations, IPE/completeness & accuracy of reports, Segregation of Duties matrices), **HITRUST CSF (e1/i1/r2)**, **NERC CIP** (bulk electric system), **TISAX** (automotive), **Australia ISM / IRAP & Essential Eight**, **UK Cyber Essentials Plus**, **GovRAMP/StateRAMP**, and **GLBA / NYDFS 23 NYCRR 500**. |
| **Operational Privacy Engineering & Global Privacy Laws** | 🟠 **Partial** | `gdpr-compliance`, `privacy-by-design`, `eu-web-compliance`, `data-privacy-controls` | Missing dedicated **ISO/IEC 27701 (PIMS)**, **CCPA/CPRA + US State Privacy patchwork**, **Brazil LGPD / India DPDP / China PIPL / Canada Law 25**, executable **Data Protection Impact Assessment (DPIA) & Transfer Impact Assessment (TIA)** workflows, and automated **DSAR / Right-to-Erasure cascade verification** across microservices & backups. |
| **Enterprise Internal Audit, SEC Disclosures & TPRM Depth** | 🟠 **Partial** | `vendor-management` (strong tiering/questionnaire starter), `board-governance` | Missing **SEC Cybersecurity Disclosure Rules (Form 8-K Item 1.05 materiality determination within 4 business days & Form 10-K Item 106)**, **IIA Three Lines Model / Internal Audit sampling & workpaper standards**, **Fourth-Party / Nth-Party concentration risk**, and **Cloud Shared Responsibility / CSA CAIQ & SOC 2 Complementary User Entity Controls (CUEC)** review playbooks. |

---

## 6. Domain 4: Network Engineering — Review & Gap Analysis

### What Exists Today
Network Engineering exhibits the **starkest disconnect between title and reality** in the entire 3,475-skill repository. Every existing networking skill operates at the **Public Cloud VPC, Linux Host, Application Reverse Proxy, or Kubernetes Service Mesh** layer (~22 skills):
- **Public Cloud & Hybrid IaC (4 skills):** `aws-vpc` (447L), `azure-networking` (470L), `gcp-networking` (298L), `hybrid-cloud-networking` (258L Terraform snippets for AWS VPN/DX, Azure VPN/ER, GCP VPN/Interconnect; missing its referenced `vpn-setup.md`).
- **Kubernetes Service Mesh & eBPF (7 skills):** `service-mesh`, `service-mesh-expert`, `service-mesh-observability`, `istio-traffic-management`, `linkerd-patterns`, `ai-inference-service-mesh`, `ebpf-observability` (Cilium/Tetragon/bpftrace), `k8s-security-policies`.
- **Host Firewalls, Proxies, DNS, CDN & VPNs (9 skills):** `firewall-config` (Linux `iptables`/`ufw`/`nftables` + AWS Security Groups), `load-balancing`, `reverse-proxy` (NGINX/Traefik), `cdn-setup`, `dns-management` (Route53/Cloudflare/BIND basics), `vpn-setup` (WireGuard/OpenVPN/cloud VPN), `cloudflare-zero-trust`, `mtls-configuration`, `zero-trust`.
- **Packet Analysis & Lab Services (2 skills):** `wireshark-analysis` (84L wrapper + reference guide), `network-101` (pentest lab HTTP/SNMP/SMB targets).
- **Generic Persona Overview (1 skill):** `network-engineer` (173L high-level prose with zero CLI configs or protocol syntax).

> [!WARNING]
> **Zero Physical, Campus, Data Center, WAN, or Carrier Network Engineering Skills:** Across all **3,475 `SKILL.md` files**, there are **0 skills** containing production `router bgp`, `router ospf`, `evpn`, `mpls`, Cisco IOS/IOS-XE/NX-OS/IOS-XR, Juniper Junos, Arista EOS, Palo Alto PAN-OS, or Fortinet FortiOS configurations, and **0 skills** for NetDevOps tools (`Netmiko`, `NAPALM`, `Nornir`, `pyATS`, `Batfish`, `Containerlab`, `NetBox`, `gNMI`/`YANG`).

### Network Engineering Gap Matrix

```mermaid
flowchart TD
    subgraph Covered["Covered in Repo Today (Cloud & App Layer)"]
        C1["Cloud VPC / VNet / Hybrid IaC (4 skills)"]
        C2["K8s CNI, Service Mesh & eBPF (8 skills)"]
        C3["NGINX / Traefik / CDN / Cloud DNS (5 skills)"]
        C4["Linux iptables/nftables & WireGuard (5 skills)"]
    end

    subgraph Missing["Completely Missing (0 Dedicated Skills)"]
        M1["Enterprise & SP Routing (BGP, OSPF, IS-IS, MPLS, SRv6)"]
        M2["Data Center Fabrics & Campus L2/L3 (EVPN-VXLAN, MLAG, STP, QoS, Multicast)"]
        M3["Multi-Vendor NOS CLI (Cisco IOS-XE/NX-OS/XR, Junos, Arista EOS)"]
        M4["Enterprise NGFW Appliances (Palo Alto PAN-OS, FortiOS, ASA/FTD, Check Point)"]
        M5["NetDevOps & Programmability (Ansible Net, Nornir, pyATS, Batfish, NetBox, YANG/gNMI)"]
        M6["Enterprise Wi-Fi / RF & NAC (802.11ax/be, 802.1X, RADIUS/TACACS+, ISE/ClearPass)"]
        M7["Enterprise DDI, IPv6 Architecture & Routing Security (Infoblox/Kea, Dual-Stack, RPKI)"]
        M8["SD-WAN / SASE Fabrics & Streaming Telemetry / NetFlow / Optical / VoIP"]
    end

    Covered -. "Gap Boundary: L2/L3 Hardware, Underlay & Enterprise Operations" .-> Missing
```

| Network Engineering Sub-Discipline | Status | Existing Coverage | Specific Gaps to Fill |
| :--- | :---: | :--- | :--- |
| **Enterprise & Service Provider Routing Protocols** | 🔴 **Missing (0)** | Only a 6-line pseudo-text ASN sketch in `hybrid-cloud-networking` | **Zero** skills for **eBGP/iBGP** architecture (route-maps/policies, prefix-lists, BGP communities, local-pref/MED/AS-path prepending, route reflectors, BFD, graceful restart), **OSPFv2/v3** multi-area/stub/NSSA design, **IS-IS**, **MPLS L3VPN/L2VPN**, and **Segment Routing (SR-MPLS / SRv6)** traffic engineering. |
| **Data Center Fabrics & Campus Switching Architecture** | 🔴 **Missing (0)** | None | **Zero** skills for **BGP EVPN / VXLAN** spine-leaf Clos fabrics (anycast gateway, Type 2/3/5 routes, symmetric/asymmetric IRB, multi-pod/multi-site), **MLAG / Cisco vPC / ESI-LAG**, **STP (RSTP/MST, BPDU Guard, Root Guard)**, **VRF-Lite**, **First-Hop Redundancy (HSRP/VRRP/VARP)**, **QoS (DSCP marking, queuing/shaping)**, and **IP Multicast (PIM-SM/SSM, IGMP snooping)**. |
| **Multi-Vendor Network OS (NOS) Operations & Change Safety** | 🔴 **Missing (0)** | None | **Zero** vendor-specific configuration, `show` output interpretation, and guarded maintenance-window change/rollback skills for **Cisco IOS-XE, NX-OS, IOS-XR**, **Juniper Junos**, **Arista EOS**, **Nokia SR OS**, **MikroTik RouterOS**, or **SONiC / FRRouting (FRR)**. |
| **Enterprise Next-Gen Firewalls (NGFW) & IPSec VPN Appliances** | 🔴 **Major Gap** | `firewall-config` covers only Linux `iptables`/`nftables` & AWS SGs | **Zero** skills for **Palo Alto PAN-OS / Panorama** (App-ID, User-ID, Threat Prevention, SSL Decryption, GlobalProtect, NAT/PBF, `test security-policy-match`), **Fortinet FortiGate / FortiManager**, **Cisco Secure Firewall (ASA/FTD)** (`packet-tracer`), or **Check Point**—plus multi-vendor **IKEv2/IPsec** phase-1/2, NAT-T, and MTU/MSS clamping diagnostics. |
| **Network Automation, NetDevOps & Digital Twin Validation** | 🔴 **Missing (0)** | 1 bullet line in `network-engineer` | **Zero** skills for **Ansible Network Automation** (`cisco.ios`, `arista.eos`, `junipernetworks.junos`), **Python NetDevOps** (`Nornir`, `Netmiko`, `NAPALM`, `Scrapli`), **Automated Network Testing** (`Cisco pyATS / Genie`, `ANTA`), **Offline Config & Forwarding Verification** (`Batfish`), and **Containerized Network Labs** (`Containerlab`, `vrnetlab`). |
| **Source of Truth (SoT) & Model-Driven Programmability** | 🔴 **Missing (0)** | `netconf` mentioned once in `ssh-penetration-testing` | **Zero** skills for **NetBox / Nautobot** data modeling (DCIM/IPAM, GraphQL/REST APIs, Jinja2 config rendering, webhooks, golden-config drift remediation) and **NETCONF / RESTCONF / YANG / gNMI / gNOI / OpenConfig** model-driven config & telemetry. |
| **Enterprise SD-WAN & SASE Architecture** | 🟠 **Very Narrow** | `cloudflare-zero-trust` & `zero-trust` (web IAP focus) | Missing **Enterprise SD-WAN** underlay/overlay engineering (**Cisco Catalyst SD-WAN / Viptela**, **Palo Alto Prisma SD-WAN**, **Fortinet Secure SD-WAN**, **Aruba EdgeConnect**, **VMware VeloCloud**—OMP, application-aware SLA path steering, DIA/regional hub breakout) and enterprise **SSE/SASE** (**Zscaler ZIA/ZPA**, **Netskope**, **Prisma Access**). |
| **Enterprise Wireless / RF Engineering & NAC (802.1X)** | 🔴 **Major Gap** | `wifi-wireless` (81L offensive WPA capture), `radio-sdr` (78L SDR stub) | **Zero** defensive/engineering skills for **Wi-Fi 6/6E/7 (802.11ax/be)** RF capacity & channel planning (**Ekahau** site surveys, SNR/CCI, 6 GHz AFC/PSC, fast roaming 802.11k/v/r), controller/cloud architectures (**Cisco Meraki / Catalyst 9800, Juniper Mist, Aruba Central**), and **Network Access Control (NAC)** (**IEEE 802.1X / EAP-TLS**, **RADIUS / FreeRADIUS**, **TACACS+**, **Cisco ISE / Aruba ClearPass**, MAB, dynamic VLAN/dACL/SGTs, **MACsec 802.1AE**). |
| **Enterprise DDI (DNS/DHCP/IPAM), IPv6 & Internet Routing Security** | 🔴 **Major Gap** | `dns-management` (public Route53/Cloudflare records only) | Missing **Enterprise DDI** (**Infoblox**, **BlueCat**, **ISC Kea DHCP**, split-horizon internal DNS, DHCP failover/option 82/relay, DHCP snooping, Dynamic ARP Inspection, IP Source Guard), **IPv6 Architecture & Dual-Stack / IPv6-Only Migration** (GUA/ULA allocation, SLAAC/DHCPv6-PD, RA Guard, NAT64/DNS64, 464XLAT), and **Internet Routing Security** (**RPKI ROA validation**, **IRR filtering**, **BGPsec**, **MANRS**, DDoS RTBH / **BGP FlowSpec**). |
| **Network Observability, Flow Analytics & Deep Packet Diagnostics** | 🟠 **Shallow** | `wireshark-analysis` (84L), `ebpf-observability` | Missing **SNMPv3** MIB polling & trap design, **NetFlow v9 / IPFIX / sFlow** collector pipelines (`ElastiFlow`, `Akvorado`, `pmacct`), **gNMI Streaming Telemetry** (`gnmic` + Prometheus/Telegraf) & **BGP Monitoring Protocol (BMP)**, active synthetic path monitoring (`perfSONAR`, `ThousandEyes`, `Smokeping`, `TWAMP`), and advanced **TCP/TLS wire-level troubleshooting** (`tshark` automation, window scaling, zero-window, microburst drops, ECN, PMTUD blackholes). |
| **Enterprise ADC, Optical/Transport, UC/VoIP & Precision Timing** | 🔴 **Missing (0)** | `load-balancing` & `reverse-proxy` cover basic NGINX/Traefik/ALB | Missing **Enterprise ADC** (**F5 BIG-IP** LTM/GTM/ASM/APM, iRules, **Citrix NetScaler**, **HAProxy** enterprise Stick-Tables/BGP anycast VIPs with `Keepalived`/`ExaBGP`/`Bird`), **Optical Transport** (DWDM/CWDM, optical power budgets, OTDR, ZR/ZR+ coherent pluggables), **VoIP/UC** (SIP trunking, SBCs, RTP jitter/MOS troubleshooting), and **Precision Timing** (**PTP IEEE 1588v2** / boundary clocks / **NTP** stratum design). |

---

## 7. Prioritized Roadmap: Closing the Gaps

To bring `agentic-awesome-skills` to enterprise parity across these four domains, we recommend **30 high-impact canonical skills** grouped into **4 new Specialized Plugins** (matching the repository's 6–12 skill plugin architecture in `data/specialized-plugin-candidates.json`):

### A. Proposed Plugin 1: `AAS Enterprise & Hybrid Network Engineer` (10 Skills)
1. `routing-protocols-bgp-ospf-isis` — Production eBGP/iBGP, OSPFv2/v3, IS-IS, BFD, route-policy/community design, and rib-vs-fib troubleshooting.
2. `datacenter-evpn-vxlan-fabric` — Spine-leaf Clos design, BGP EVPN control plane, VXLAN IRB, MLAG/vPC, QoS, and multicast.
3. `multivendor-nos-operations` — Cisco IOS-XE/NX-OS/IOS-XR, Juniper Junos, and Arista EOS CLI configs, `show` output parsers, pre-checks, and atomic rollback plans.
4. `enterprise-ngfw-engineering` — Palo Alto PAN-OS, Fortinet FortiOS, and Cisco ASA/FTD zone policy, App-ID, NAT, IKEv2/IPsec diagnostics, and rule hygiene audits.
5. `netdevops-automation-testing` — Ansible Network, Nornir/Netmiko/Scrapli, pyATS/ANTA state validation, Batfish offline verification, and Containerlab topologies.
6. `netbox-yang-gnmi-programmability` — NetBox/Nautobot Source-of-Truth modeling, Jinja2 config generation, NETCONF/RESTCONF/YANG, and gNMI/OpenConfig streaming telemetry.
7. `enterprise-ddi-ipv6-rpki` — Dual-stack/IPv6-only design, Kea/Infoblox DHCP & split-horizon DNS, First-Hop Security (RA Guard/DAI/DHCP Snooping), and RPKI/MANRS/FlowSpec.
8. `enterprise-wifi-rf-nac` — 802.11ax/be RF planning, roaming diagnostics, 802.1X EAP-TLS, RADIUS/TACACS+, Cisco ISE / ClearPass NAC, and MACsec.
9. `sdwan-sase-architecture` — Enterprise SD-WAN overlay/underlay SLA engineering and SSE/ZTNA integration.
10. `network-telemetry-pcap-diagnostics` — NetFlow/IPFIX/sFlow, SNMPv3, BMP, and advanced `tshark`/TCP/MTU wire-level root-cause analysis (upgrading `wireshark-analysis` and replacing the `network-engineer` prose stub).

### B. Proposed Plugin 2: `AAS Information Assurance & High-Assurance Systems` (7 Skills)
1. `nist-rmf-ato-engineering` — End-to-end NIST SP 800-37 Rev 2 lifecycle, FIPS 199 / CNSSI 1253 categorization, SSP/SAP/SAR/POA&M authoring, and eMASS/ATO readiness.
2. `disa-stig-scap-hardening` — DISA STIG/SRG assessment and automated Ansible/DSC remediation across RHEL, Ubuntu, Windows Server, K8s, databases, and network devices, with CKL/XCCDF handling.
3. `cmmc-nist-800-171-cui` — CMMC 2.0 Level 1–3, NIST SP 800-171 Rev 3 / 800-172, DFARS 252.204-7012, SPRS scoring, and CUI enclave boundary design.
4. `cryptographic-assurance-fips-cnsa` — FIPS 140-3 CMVP validation boundaries, NSA CNSA 2.0 post-quantum transition, HSM/PKCS#11 ceremonies, and PIV/CAC AAL3 authentication.
5. `cross-domain-airgap-architecture` — NCDSMO cross-domain guards, unidirectional data diodes, CDR pipelines, and air-gapped artifact mirroring/provenance verification.
6. `data-classification-dlp-sanitization` — Sensitivity taxonomy, Purview/enterprise DLP policy engineering, and NIST SP 800-88 Rev 1 media sanitization verification.
7. `system-integrity-mac-attestation` — Custom SELinux/AppArmor policy engineering, FIM (`AIDE`/`IMA`), UEFI Secure Boot, TPM 2.0 remote attestation, and Confidential Computing (`SEV-SNP`/`TDX`).

### C. Proposed Plugin 3: `AAS Enterprise GRC & Continuous Assurance` (7 Skills)
1. `nist-csf-2-program-builder` — NIST CSF 2.0 (`GV`/`ID`/`PR`/`DE`/`RS`/`RC`) maturity assessment, target profiles, and implementation roadmaps.
2. `ai-governance-iso42001-airmf-euaiact` — ISO/IEC 42001 AIMS, NIST AI RMF + GenAI Profile, and EU AI Act conformity & FRIA workflows.
3. `eu-cyber-regulations-nis2-dora-cra` — DORA ICT operational resilience & TLPT, NIS2 supply-chain/incident reporting, and Cyber Resilience Act product compliance.
4. `oscal-continuous-control-monitoring` — NIST OSCAL JSON/YAML authoring (`trestle`/`lula`), Compliance-as-Code control tests, and automated evidence pipelines.
5. `quantitative-cyber-risk-fair` — FAIR risk modeling, calibrated loss frequency/magnitude estimation, Python Monte Carlo ALE curves, KRIs, and board/SEC Item 1.05 materiality analysis.
6. `unified-control-crosswalk` — Multi-framework harmonization ("test once, comply many") across SOC 2, ISO 27001:2022, NIST 800-53 Rev 5, NIST CSF 2.0, PCI-DSS v4.0.1, HIPAA, and HITRUST.
7. `sox-itgc-internal-audit` — SOX 404 ITGCs, Segregation of Duties (SoD), IPE validation, population/sampling rigor, and IIA Three Lines audit workpapers.

### D. Proposed Plugin 4: `AAS Blue Team, SOC & Detection Engineering` (6 Skills + 4 Replacements)
1. `siem-engineering-sentinel-splunk-chronicle` — Production KQL, SPL, and YARA-L query engineering, OCSF/ASIM normalization, and log-cost/retention architecture.
2. `detection-as-code-sigma-soar` — Full English replacement/expansion of `threat-hunting`: Sigma/YARA CI pipelines, ATT&CK coverage mapping, false-positive tuning, and SOAR automated containment runbooks.
3. `edr-endpoint-telemetry-engineering` — Sysmon modular configs, osquery/Fleet packs, Velociraptor VQL triage, and Linux `Falco`/`Tetragon` runtime rules.
4. `network-ids-nsm-zeek-suricata` — Suricata rule authoring, Zeek scripting, JA4 fingerprinting, and NDR beacon hunting.
5. `enterprise-dfir-windows-cloud-linux` — Full English expansion of `digital-forensics`: Windows EVTX/KAPE/Hayabusa timelines, Entra ID/M365/AWS cloud forensics, and ransomware recovery.
6. `cti-stix-misp-opencti` & `purple-team-adversary-emulation` — Replace X-scraper `threat-intelligence` with STIX 2.1/MISP/OpenCTI + Diamond Model/ACH, and add Atomic Red Team / Caldera purple-team validation, alongside `vulnerability-management-kev-epss-ssvc`, `ad-entra-defensive-hardening-pam`, and an English `iec62443-ot-ics-defense` playbook.
