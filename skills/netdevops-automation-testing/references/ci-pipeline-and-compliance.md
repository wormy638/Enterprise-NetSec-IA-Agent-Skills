# NetDevOps CI/CD Pipeline & Compliance Rule Packs

Reference architecture for gated network automation pipelines (`lint -> render -> batfish -> lab -> deploy`) and offline compliance rule authoring.

## 1. End-to-End Pipeline Stages

| Stage | Goal | Tools | Gate / Failure Condition |
| --- | --- | --- | --- |
| **1. Lint & Static Checks** | Catch syntax, schema, secret leaks, and style defects early | `yamllint`, `ansible-lint`, `ruff`/`flake8`, `jsonschema`, `gitleaks` | Any syntax error, lint error, or detected credential fails PR immediately. |
| **2. Render & Compliance** | Generate candidate device configs from source-of-truth (Git/NetBox/Nautobot) + Jinja2 and run policy checks | Ansible `state: rendered` or Nornir + Jinja2; `scripts/config_compliance.py` | Missing template variable (`StrictUndefined`), render diff error, or any `critical`/`high`/`medium` compliance failure. |
| **3. Batfish Offline Verification** | Prove control-plane & data-plane correctness before touching hardware or lab | `pybatfish` + `pytest` (`examples/test_batfish_ci.py`) | Any parse failure, undefined reference, incompatible BGP session, ACL violation, or differential reachability regression. |
| **4. Digital-Twin Lab Validation** | Boot candidate configs in Containerlab and run real protocol & state tests | `containerlab`, `pyats learn/diff`, `anta nrfu` | Non-converged BGP/OSPF, failed ANTA catalog test, or unexpected pyATS diff. |
| **5. Production Dry-Run & Approval** | Compute live diff against production devices and require human CAB/peer approval | `ansible-playbook --check --diff` or Nornir `dry_run=True` | Unexpected drift between Git baseline and live running config; manual approval gate required before Stage 6. |
| **6. Controlled Deploy & Post-Check** | Apply change in maintenance window with rollback protection and automated verification | Ansible/Nornir + `commit confirmed` / `configure replace` + pyATS/ANTA post-check | Automatic rollback triggered if post-checks fail or management reachability drops. |

## 2. Example GitHub Actions / GitLab CI Skeleton

```yaml
# Conceptual GitHub Actions workflow showing the 6 gated stages
name: netdevops-ci-cd
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: yamllint .
      - run: ansible-lint examples/ansible_bgp_ospf.yml

  render-and-compliance:
    needs: lint
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/config_compliance.py --rules rules/baseline.json --config rendered/ --format json

  batfish-verify:
    needs: render-and-compliance
    runs-on: ubuntu-latest
    services:
      batfish:
        image: batfish/allinone:latest
        ports:
          - 9996:9996
          - 9997:9997
    steps:
      - uses: actions/checkout@v4
      - run: |
          BATFISH_HOST=localhost \
          BF_CANDIDATE_SNAPSHOT=snapshots/candidate \
          BF_REFERENCE_SNAPSHOT=snapshots/baseline \
          pytest -v examples/test_batfish_ci.py

  containerlab-test:
    needs: batfish-verify
    runs-on: [self-hosted, linux, containerlab]
    steps:
      - uses: actions/checkout@v4
      - run: sudo containerlab deploy -t examples/clab_evpn_lab.clab.yml
      - run: anta nrfu -u "$LAB_USER" -p "$LAB_PASS" -i lab/anta_inventory.yml -c examples/anta_eos_catalog.yml table
      - if: always()
        run: sudo containerlab destroy -t examples/clab_evpn_lab.clab.yml --cleanup

  deploy-prod:
    if: github.ref == 'refs/heads/main' && github.event_name == 'push'
    needs: containerlab-test
    environment: production-change-window   # requires manual reviewer approval
    runs-on: [self-hosted, linux, netops]
    steps:
      - uses: actions/checkout@v4
      - run: ansible-playbook -i prod/inventory.yml examples/ansible_bgp_ospf.yml --check --diff
      - run: ansible-playbook -i prod/inventory.yml examples/ansible_bgp_ospf.yml
```

## 3. Compliance Rule Pack Schema (`scripts/config_compliance.py`)

`scripts/config_compliance.py` evaluates JSON rule packs with the following structure:

```json
{
  "pack_name": "enterprise-baseline",
  "version": "1.0",
  "rules": [
    {
      "id": "SEC-SSH-001",
      "title": "SSHv2 must be enforced on Cisco IOS-XE",
      "vendor": "ios",
      "type": "must_match",
      "pattern": "^ip ssh version 2\\b",
      "severity": "critical",
      "remediation": "Configure 'ip ssh version 2' globally."
    },
    {
      "id": "OPS-INTF-001",
      "title": "Active L3 Ethernet interfaces must have a description",
      "vendor": "ios",
      "type": "must_match",
      "block_start": "^interface\\s+(GigabitEthernet|TenGigabitEthernet|Ethernet)\\S+",
      "block_exclude": "^\\s+shutdown\\b",
      "pattern": "^\\s+description\\s+\\S+",
      "severity": "low",
      "remediation": "Add a structured 'description <PEER>:<INTF>:<CIRCUIT>' line."
    }
  ]
}
```

### Rule Authoring Guidelines

- Anchor line-level patterns with `^` (multiline mode `m` is enabled by default) to avoid accidental substring matches inside banners or interface descriptions.
- Use `block_start` + `block_exclude` when auditing per-interface, per-VTY, or per-routing-process blocks on indented CLI platforms (IOS/IOS-XE, NX-OS, EOS).
- Reserve `critical` and `high` for security/outage invariants (SSHv2, no default SNMP, no plain HTTP eAPI, AAA/TACACS+ fallback); use `low`/`info` for hygiene checks (interface descriptions) unless running `--strict`.
- Never embed real secrets or production IPs in rule packs or unit test fixtures—use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and private ASNs (`64512–65534`).
