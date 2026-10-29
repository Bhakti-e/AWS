# Real firewall verification in an isolated Linux lab

Status: one real Kali VM run returned LAB_VERIFIED; its saved evidence was
reviewed on 2026-10-30. This does not enable production device containment.

## Recorded lab result
Runner commit: f1bebad3c403f0af4539493a207e552cce9b8ade.
The user authenticated sudo locally; the runner executed real nftables commands.

- Baseline: 4/4 new TCP echo connections succeeded (both directions, IPv4/IPv6).
- Containment: 4/4 connection attempts timed out while listeners remained alive.
- Readback: inet input/output hooks had drop policies and explicit counted drops.
- Drop counters after probes: input 6 packets/424 bytes; output 9 packets/696 bytes.
  These are aggregate counters, not per-flow packet attribution.
- Rollback: lab table removed; 4/4 new TCP echo connections succeeded again.
- Cleanup: both owned namespaces deleted; final namespace list empty; no cleanup errors.
- Result: LAB_VERIFIED, cleanup_verified=true.
- Evidence canonical SHA-256:
  8f74cd05c8296d740490849c2fc675d8216b9658e75f11ec0a85902fc5c7519f.
  Independently recomputed from the copied JSON and matched; not an authenticity signature.
- Guest-recorded interval: 2026-10-29T19:14:39.756843+00:00 through
  2026-10-29T19:14:46.507487+00:00. Guest clock synchronization was not independently verified.
- Raw JSON remains local and untracked under
  .venv-offline/lab-results/avighna-lab-evidence-20261030-01.json.
  It is deliberately excluded from Git as execution evidence/log data.

The configured Python suite previously passed 151 tests with 8 dependency
deprecation warnings; the frontend API suite passed 5 tests. Those automated
checks and this real lab run establish different things. This result is NOT
evidence that an actual home device is isolated or that malware cannot spread.
Production adapter integration, established TCP, UDP, alternate interfaces,
management-channel survival and end-to-end user acceptance remain pending.

## Scope
scripts/containment_lab.py creates two fresh Linux network namespaces with a
veth pair between them. Neither namespace connects to a physical interface,
bridge, host interface or default route. nftables commands run only inside the
new target namespace. The script does not touch Windows or the VM's host firewall.

Checks:
1. New bidirectional IPv4 and IPv6 TCP echo connections succeed.
2. An inet table blocks target input and output except loopback.
3. Exact chain hooks/policies and counted drop rules are read back.
4. The four TCP probes fail while listeners remain running and inbound/outbound
   drop counters are nonzero.
5. The lab rule table is removed and its absence checked.
6. All four TCP probes succeed again.
7. Echo processes and owned namespaces are removed and cleanup is checked.

A report is LAB_VERIFIED only if all stages and cleanup succeed. Any command,
server, probe or readback failure produces FAILED; cleanup failure produces
RECOVERY_REQUIRED. The out-of-band namespace control check is not a production
agent heartbeat.

## Run on an authorized disposable Linux VM
Requires Python 3, iproute2 and nftables already installed, root privileges,
kernel network namespace support and IPv6. No automatic package installation.

Open a terminal in Kali after signing in locally. If the read-only VirtualBox
share AVIGHNA_LAB is mounted at /media/sf_AVIGHNA_LAB:

    sudo python3 /media/sf_AVIGHNA_LAB/containment_lab.py --approve-isolated-lab --output /tmp/avighna-lab-evidence.json

If Guest Additions automount is unavailable, copy scripts/containment_lab.py
into the VM using your normal file transfer method, then run the same command
with its actual path. The host transfer folder contains only this script and
these instructions, not credentials, the database or the full repository.

Choose a NEW output filename each run; existing files are never overwritten.
The output is restricted to its owner and includes timestamps, command results,
probe results, rule readback and a canonical JSON SHA-256 checksum.
The checksum detects changes; it is not a signature or authenticity guarantee.

No malware, exploit, port scan or home-network target is involved.
Expect approximately 15-45 seconds, depending on VM performance.
Do not run concurrent copies while diagnosing a failed result.

## On failure
Do not report isolation succeeded. Keep the JSON and read the failure events.
A normal failure still attempts complete teardown. If the process is forcibly
killed or the VM loses power, normal cleanup cannot be guaranteed. Inspect
ip netns list and compare only the exact random names in that run's evidence;
do not delete unrelated namespaces or flush any host firewall rules.

## Limits
This test covers NEW TCP connections over two veth interfaces, IPv4 and IPv6.
It does not yet test established connections, UDP, alternate NICs, VPNs, Layer-2
traffic, production management access or compromised privileged agents.
It does not establish ML accuracy or containment of an actual business device.
It is a qualification step toward a production adapter, not the adapter itself.

## Manual results to return
- Command and exit status.
- The evidence JSON (review before sharing; it contains lab details).
- Whether status is LAB_VERIFIED, FAILED or RECOVERY_REQUIRED.
- Whether cleanup_verified is true.
- Any error shown in the VM.

Official references:
- https://man7.org/linux/man-pages/man8/ip-netns.8.html
- https://man7.org/linux/man-pages/man4/veth.4.html
- https://netfilter.org/projects/nftables/manpage.html
