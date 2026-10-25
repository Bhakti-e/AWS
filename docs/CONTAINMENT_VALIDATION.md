# Containment development: rehearsal first, unreleased

## Current boundary
backend/containment.py replaces the decision workflow conceptually, not the OS
adapter. The legacy backend/routers/actions.py is still unmounted and inaccessible
through the local API. Do not enable it: it sets isolation flags before verifying
enforcement and treats simulation results as success.

No production adapter is implemented or accepted by the new workflow.
MockAdapter exists only in tests. No browser or API can start these rehearsals.
No real firewall rules are changed, and no discovered home devices receive mock
records. A simulation never changes Device.quarantined, risk or heartbeat fields.

## Implemented
- Existing-device preview with exact IPv4 target, MAC snapshot, protected peers,
  analyst reason, five-minute expiry and unique confirmation ID.
- Explicit operator approval, duplicate-run rejection and changed-identity check.
- Persisted event sequence before adapter actions and after results.
- Baseline connectivity, rule readback and both-direction peer probe contracts.
- Monitoring-channel check, partial-failure rollback and restoration verification.
- Recovery-required outcome when rollback cannot be verified.
- Read-only isolation screen, opt-in page-local notification sound, evidence JSON.
- Evidence hashes cover canonical JSON, not authenticity or chain-of-custody proof.
- Legacy isolation flags are unverified; nonexistent backup paths are not invented.

The database adds containment_attempts through existing create_all. Back up the
local SQLite database before restarting the API. No secret or database belongs
in Git. Rehearsal functions are single-operator development helpers; concurrent
approval, crash recovery and privileged live adapters are not qualified.

## Research grounding
Reviewed the desktop old papers collection and relevant sections of the MCA
report repor_merged.pdf. The report's section 3.3.7 calls for blocking peer
communication; sections 7.2-7.3 describe success but do not provide sufficient
traffic-level evidence to reproduce it. Treat those outcomes as test targets.
The Temporal Isolation Forest paper concerns alert prioritization, not firewall
isolation. Multi-source forensics motivates event provenance and reconstruction.
Published detection metrics must not be reused as Avighna measurements.

## Next acceptance gate: isolated lab only
Identify the actual enforcement point before writing the live adapter:
- Endpoint agent with authorized administrator privileges on the target, OR
- Controlled switch/AP/router enforcing traffic at the target's attachment.

The observer laptop's host firewall is not evidence of whole-LAN containment.
A routing firewall must also address same-subnet traffic that may bypass it.
A cooperative agent is not sufficient against an attacker able to disable it.

Use harmless test traffic, a target VM/device, a protected peer, and independent
management access. No malware is needed. Record:
1. OS, adapter/version, interface inventory, addresses and controlled topology.
2. Successful bidirectional baseline connections on selected test services.
3. Exact proposed rule scope, actor approval, exemptions and rollback plan.
4. Rule application and readback of exact enabled filters/policy.
5. Independent blocked-traffic results both ways; test established and new flows.
6. IPv4 and IPv6, other NICs/VPNs, same-subnet paths and approved management traffic.
7. Timed verification result and accurate notification/report.
8. Rollback and successful restored connectivity, including partial-failure cases.

Do not claim all lateral movement is prevented from a limited probe matrix.
No verified-live state is enabled until this gate is implemented and passed.
Production adapters also need validated inputs, least privilege, ownership-tagged
rules, concurrency control, durable recovery after crashes, and expiring evidence.

## Manual checklist
1. Run .venv-offline/Scripts/python -X utf8 -B -m pytest -q.
2. Build and start the dashboard; open /isolation. It must state live containment
   is unavailable. Empty history must not say all devices are safe.
3. Old isolation records must be explicitly unverified.
4. Evidence export must exactly match stored records and its documented checksum.
5. Sound starts off; enable it manually. Only new notification events while the
   page is open should sound; initial historical records should be silent.
6. Rehearsal transitions are covered with mocks in temporary databases. Browser
   notification/sound/download acceptance needs manual interaction and remains pending.
7. Live enforcement and recovery need the authorized lab above and remain NOT RUN.
