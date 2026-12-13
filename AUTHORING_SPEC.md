# Skill Authoring Spec — AAS Enterprise & Hybrid Network Engineer

Source: gap analysis report, Section 7.A (Plugin 1, 10 skills). Each skill closes a
"0 dedicated skills" gap. The report criticized existing catalog entries for being
docs-only stubs, prose personas with no CLI, and missing companion files. These skills
must not repeat those faults.

## Directory layout (per skill)

```
skills/<skill-name>/
  SKILL.md                 # required, 350-650 lines
  references/<topic>.md    # 1-3 deep-dive files, linked from SKILL.md with relative paths
  scripts/<tool>.py        # >=1 working helper script (Python 3.9+, stdlib only unless
                           # a dependency is essential; then declare it in the docstring
                           # and fail gracefully with an install hint)
```

Every file referenced from SKILL.md MUST exist. No placeholder or "TODO" content.

## SKILL.md frontmatter (exact keys)

```yaml
---
name: <skill-name>                    # must equal directory name
description: "<one sentence of what it does>. Use when <concrete triggers>."   # <= 1024 chars
category: network-engineering
risk: caution                         # skills that produce device configs; "safe" if read-only
source: community
tags: [networking, ...]               # 6-12 lowercase tags
date_added: "2026-12-12"
plugin: aas-enterprise-hybrid-network-engineer
---
```

## SKILL.md body sections (in this order)

1. `# <Title>` + 2-4 sentence overview.
2. `## When to Use` / `## When Not to Use` (point to sibling skills where relevant).
3. `## Operating Rules` — change safety: read-only discovery first; never push config to
   production without pre-checks, a rollback plan, and a maintenance window; prefer
   `commit confirmed` / `configure replace` / `rollback` primitives; redact secrets; state
   assumptions about platform/version.
4. `## Core Concepts` — concise, accurate, production-grade (not textbook filler).
5. `## Workflows` — numbered, step-by-step procedures for the main tasks.
6. `## Configuration Examples` — real, syntactically valid configs. Multi-vendor where the
   topic is multi-vendor: Cisco IOS-XE, NX-OS, IOS-XR, Juniper Junos, Arista EOS (and
   FRR / PAN-OS / FortiOS etc. when relevant). Use RFC 5737 / RFC 3849 documentation
   prefixes (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and private
   ASNs (64496-64511 doc range or 64512-65534).
7. `## Verification & Troubleshooting` — exact `show`/operational commands per vendor,
   what healthy output looks like, and a symptom -> cause -> check -> fix table or decision
   tree.
8. `## Common Pitfalls`
9. `## Output Format` — what the agent should hand back (e.g. design summary, config per
   device, pre-check list, verification list, rollback block).
10. `## Helper Scripts` — usage of each script with an example invocation.
11. `## References` — RFCs, vendor docs (titles; URLs only if confident they are correct),
    plus links to the local `references/` files.

## Quality bar

- Technically accurate; mark platform/version-specific behavior explicitly.
- No invented CLI. If unsure a knob exists on a platform, say so or omit it.
- English only. No marketing language.
- Scripts must pass `python -m py_compile` and run `--help` without error; include a
  `--demo` or sample-input path where feasible so they can be exercised offline.
