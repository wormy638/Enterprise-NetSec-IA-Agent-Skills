# Commit Models, Atomic Rollback Idioms, and MOP Template

This reference details the internal behavior, failure modes, and operational guardrails for each NOS's commit and rollback architecture, followed by a production-ready Method of Procedure (MOP) template.

## 1. Platform Commit & Rollback Deep Dive

### Cisco IOS-XE (`archive` + `configure terminal revert timer` + `configure replace`)

- **How it works:** IOS-XE applies CLI commands to `running-config` immediately. To gain safety, IOS-XE relies on the **Configuration Archive** subsystem (`archive`). When `configure terminal revert timer <1-120>` (minutes) is invoked, IOS-XE snapshots `running-config` to the archive path at session entry and starts a countdown timer. If `configure confirm` is not entered before expiry, IOS-XE runs an internal `configure replace` back to the pre-session snapshot.
- **Storage path caveat:** Catalyst 9000 switches typically use `flash:`; ISR 4000, ASR 1000, and Catalyst 8000 series typically use `bootflash:`. Verify with `dir` before configuring `archive`.
- **Failure modes & mitigations:**
  - *Archive not configured:* `configure terminal revert timer` immediately fails. Always verify `show archive` in pre-checks.
  - *`configure replace` partial failure:* Certain features (e.g., crypto PKI, Smart Licensing, dynamic EEM/interface ranges) can produce rollback diff noise. Always test with `show archive config differences <file> system:running-config` and use `configure replace <file> list revert trigger error` when replacing manually.
  - *Timer still running after logout:* The timer keeps running on the router; if you lose SSH due to an ACL or routing mistake, wait for the timer to expire and reconnect.

### Cisco NX-OS (`checkpoint` + `rollback running-config`)

- **How it works:** NX-OS stores binary/ASCII configuration checkpoints (`checkpoint <name>`). Up to 10 user checkpoints (platform-dependent) are retained alongside system checkpoints. Rollback computes a diff patch and applies it with one of three modes:
  - `atomic` (default, preferred): verifies the rollback patch first and aborts cleanly if any dependency fails.
  - `stop-at-first-failure`: applies sequentially and halts on first error.
  - `best-effort`: skips failing lines and continues (use only when `atomic` fails and you have inspected `show rollback log verify`).
- **No native CLI auto-revert timer:** Standard NX-OS CLI has no `commit confirmed` equivalent. For remote reachability changes:
  1. Confirm OOB console / management VRF (`vrf management`) is independent of the data-plane change.
  2. Optionally schedule a one-shot rollback via `feature scheduler` before the change, and remove the job once verified.
- **vPC caveat:** Never roll back a vPC peer-link or domain configuration simultaneously on both vPC peers. Roll back one peer, verify `show vpc brief` and `show vpc consistency-parameters global`, then proceed.

### Cisco IOS-XR (Two-Stage Candidate + `commit confirmed`)

- **How it works:** Edits are staged in a target configuration buffer. Nothing affects control or data planes until `commit`.
  - `configure exclusive` locks the configuration database so another operator cannot commit concurrently.
  - `commit confirmed <30-65535>` takes **seconds** by default (or `commit confirmed minutes <1-60>` on supporting releases). If a plain `commit` is not issued before timeout, IOS-XR rolls back the exact commit ID automatically.
- **Failure modes & mitigations:**
  - *Seconds vs. minutes mistake:* `commit confirmed 5` is **5 seconds** (or rejected as below minimum 30s on newer XR trains). Always write `commit confirmed 300` (5 minutes) explicitly.
  - *Semantic commit failure:* If `commit` fails, inspect `show configuration failed` to see the exact rejected lines; fix or `abort` to discard staged edits.
  - *Selective rollback:* `rollback configuration last 1` reverts the most recent commit. `rollback configuration to-exclude <commit-id>` removes a specific older commit without reverting later commits (use with caution if later commits depend on it).

### Juniper Junos (Two-Stage Candidate + `commit confirmed`)

- **How it works:** Junos maintains a candidate database (`juniper.conf+`) separate from active config (`juniper.conf.gz`) and keeps up to 50 rollback versions (`0` = active, `1..49` = history).
  - `configure exclusive`: global lock; rejects other writers.
  - `configure private`: private candidate per user; commits only your own changes (note: `rollback` is restricted inside `configure private`).
  - `commit check`: validates syntax and daemon semantics without activating.
  - `commit confirmed <1-65535>`: takes **minutes** (defaults to **10 minutes** if omitted). Confirm with `commit` (or `commit comment "..."`).
- **Dual-RE / Virtual Chassis caveat:** Use `commit synchronize` (or `set system commit synchronize` globally) so both Routing Engines stay in lockstep; otherwise an RE switchover reverts to stale config.

### Arista EOS (`configure session` + `commit timer`)

- **How it works:** `configure session <name>` isolates edits in a candidate session without touching `running-config`.
  - `show session-config diffs` displays unified diff against `running-config`.
  - `commit timer HH:MM:SS` (e.g., `commit timer 00:05:00`) activates the session atomically and starts an auto-revert countdown.
  - Confirming requires running `configure session <name> commit` from exec mode (or re-entering the session and running `commit`).
  - `abort` cancels an uncommitted session or reverts a pending timed session.
- **Persistence caveat:** Committing a session updates `running-config` only; you must still run `write memory` to update `startup-config`.
- **MLAG caveat:** Verify `show mlag` (`state: Active`, `config-sanity: consistent`) before and after changes on each MLAG peer.

### Nokia SR OS (MD-CLI) & FRR (Brief Operational Notes)

- **Nokia SR OS (MD-CLI):** `edit-config exclusive` opens an isolated candidate. `compare` diffs against running; `validate` checks schema/semantics; `commit confirmed timeout <seconds>` applies with auto-revert; `commit` confirms. Rollback checkpoints require `/configure system rollback rollback-location` to be configured in advance. **`admin save` is mandatory** to persist running config to startup (`cf3:`).
- **FRR (`vtysh`):** No candidate datastore in `vtysh`. Treat `/etc/frr/frr.conf` as the source of truth, back it up before changes, and use `frr-reload.py --test <file>` to preview diffs and `frr-reload.py --reload <file>` to apply or roll back without restarting `frr.service`. For remote safety on Linux hosts, schedule a timed rollback with `systemd-run --on-active=5m /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf.pre-chg` and cancel the transient timer unit after verification.

---

## 2. Production Method of Procedure (MOP) Template

```markdown
# Method of Procedure (MOP)

## Metadata
- **Change Ticket:** CHG-XXXXXXX
- **Title:** <Concise description of change>
- **Maintenance Window:** YYYY-MM-DD HH:MM – HH:MM UTC
- **Abort / No-New-Work Deadline (50% rule):** YYYY-MM-DD HH:MM UTC
- **Implementer / Peer Reviewer / Escalation:** <Names / Roles>
- **Target Devices:**
  | Hostname | Platform / NOS / Version | HA Role | OOB Console |
  |---|---|---|---|
  | edge-r1 | Cisco C8300 / IOS-XE 17.9.4a | Primary | ts01:2001 |
  | edge-r2 | Juniper MX204 / Junos 23.4R2 | Secondary | ts01:2002 |

## 1. Go / No-Go Pre-Flight Gate (T-15m)
- [ ] Approved change ticket and maintenance window active; NOC/monitoring notified.
- [ ] OOB console login verified on all target devices.
- [ ] Zero active critical alarms, unexpected interface flaps, or HA split-brain.
- [ ] Sufficient flash/storage space verified on all devices.
- [ ] Pre-change off-box config backups confirmed.

## 2. Quantitative Abort Triggers
Trigger immediate rollback if ANY of the following occur:
1. Unplanned interface state transition (`up/up` -> `down/down` or `err-disabled`).
2. Any previously `Established` BGP peer drops to `Idle`/`Active`/`Connect` for >60s.
3. Received BGP prefix count (`PfxRcd`) drops by >5% on any production peer without planned policy change.
4. Total RIB route count drops by >5% or canary data-plane probes show >0% packet loss.
5. Management/SSH reachability lost and not restored by auto-revert timer.
6. Root cause of an unexpected anomaly cannot be isolated within 10 minutes, or abort deadline is reached.

## 3. Pre-Change Baseline Capture (T+0m)
Run read-only commands with paging disabled and save to `pre_<hostname>.txt`:
- Interfaces, BGP summary, route summary, HA/vPC/MLAG state, last 50 syslog lines.
Create on-box recovery point:
- IOS-XE: `copy running-config bootflash:pre-<ticket>.cfg` (confirm `show archive`)
- NX-OS: `checkpoint pre-<ticket> description "<ticket>"`
- IOS-XR: record latest commit ID from `show configuration commit list`
- Junos: record latest commit ID from `show system commit`
- EOS: `copy running-config flash:pre-<ticket>.cfg`

## 4. Implementation Steps (Canary Node First)
### Step 4.1 — Drain / Shift Traffic (if redundant pair)
- Apply planned traffic shift (e.g., BGP AS-path prepend / Local-Pref / IS-IS overload / OSPF max-metric) and verify traffic drained.

### Step 4.2 — Apply Configuration (Timed Rollback Wrapper)
- Apply exact per-device CLI block using `commit confirmed` / `commit timer` / `configure terminal revert timer`.
- Inspect diff (`show | compare`, `show configuration`, `show session-config diffs`) before activating.

## 5. Post-Change Verification & Diff
1. Capture identical `show` commands to `post_<hostname>.txt`.
2. Run snapshot differ:
   `python scripts/nos_snapshot_diff.py --vendor <vendor> --pre pre_<hostname>.txt --post post_<hostname>.txt`
3. Verify zero regressions (exit code `0`) and confirm data-plane ping/traceroute across affected VRFs.
4. Confirm timed commit (`commit`, `configure confirm`, `configure session <name> commit`).
5. Persist to startup config where required (`write memory`, `copy running-config startup-config`, `admin save`).
6. Soak test 10 minutes before repeating on secondary peer.

## 6. Atomic Rollback Plan
- **Before confirmation:** Allow timer to expire or abort immediately (`configure revert now`, `configure session <name> abort`).
- **After confirmation:**
  - IOS-XE: `configure replace bootflash:pre-<ticket>.cfg force` -> `write memory`
  - NX-OS: `rollback running-config checkpoint pre-<ticket> atomic` -> `copy running-config startup-config`
  - IOS-XR: `rollback configuration last 1`
  - Junos: `configure exclusive` -> `rollback 1` -> `show | compare` -> `commit`
  - EOS: `configure replace flash:pre-<ticket>.cfg` -> `write memory`
- Re-run Step 5 verification commands after rollback to confirm full baseline restoration.
```
