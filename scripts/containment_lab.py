"""Real nftables test, restricted to two newly-created Linux network namespaces.

No home devices, physical interfaces, host firewall or routing are changed.
Run in an authorized disposable Linux VM. Results cover NEW TCP connections
over the two lab interfaces only; they are not whole-network certification.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import uuid

TABLE = "avighna_lab"
RULES = """table inet avighna_lab {
 chain input {
  type filter hook input priority 0; policy drop;
  iifname "lo" accept
  counter drop comment "avighna-lab-drop"
 }
 chain output {
  type filter hook output priority 0; policy drop;
  oifname "lo" accept
  counter drop comment "avighna-lab-drop"
 }
}
"""
SERVER = """
import socket, threading, time
def serve(family, address):
    s = socket.socket(family)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((address, 45873))
    s.listen(16)
    def loop():
        while True:
            c, _ = s.accept()
            c.settimeout(2)
            try:
                c.sendall(c.recv(64))
            except OSError:
                pass
            finally:
                c.close()
    threading.Thread(target=loop, daemon=True).start()
serve(socket.AF_INET, "0.0.0.0")
serve(socket.AF_INET6, "::")
print("READY", flush=True)
while True:
    time.sleep(1)
"""
CLIENT = """
import socket, sys
family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(family)
s.settimeout(1.5)
try:
    s.connect((sys.argv[1], 45873))
    s.sendall(b"avighna-lab")
    ok = s.recv(64) == b"avighna-lab"
    print("echo_verified" if ok else "unexpected_reply")
    sys.exit(0 if ok else 3)
except OSError as error:
    print(type(error).__name__)
    sys.exit(2)
finally:
    s.close()
"""


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def validate_rules(snapshot, require_hits=False):
    """Require exact lab table hooks, policies and explicit counted drop rules."""
    objects = snapshot.get("nftables", []) if isinstance(snapshot, dict) else []
    for name in ("input", "output"):
        chains = [o["chain"] for o in objects if "chain" in o
                  and o["chain"].get("table") == TABLE and o["chain"].get("name") == name]
        if len(chains) != 1:
            return False
        c = chains[0]
        if any(c.get(k) != v for k, v in {
            "family": "inet", "type": "filter", "hook": name, "prio": 0, "policy": "drop"
        }.items()):
            return False
        rules = [o["rule"] for o in objects if "rule" in o
                 and o["rule"].get("table") == TABLE and o["rule"].get("chain") == name
                 and o["rule"].get("comment") == "avighna-lab-drop"]
        if len(rules) != 1:
            return False
        expr = rules[0].get("expr", [])
        counters = [e["counter"] for e in expr if "counter" in e]
        if not any("drop" in e for e in expr) or len(counters) != 1:
            return False
        if require_hits and counters[0].get("packets", 0) <= 0:
            return False
    return True


def bundle(evidence):
    encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return {"evidence": evidence, "sha256": hashlib.sha256(encoded).hexdigest(),
            "hash_scope": "Canonical JSON evidence; checksum is not an authenticity signature."}


class Lab:
    def __init__(self):
        suffix = uuid.uuid4().hex[:12]
        self.target, self.peer = "avgh-t-" + suffix, "avgh-p-" + suffix
        self.created = []
        self.servers = []
        self.evidence = {
            "schema_version": 1, "mode": "real_isolated_lab", "started_at": timestamp(),
            "status": "NOT_COMPLETED", "target_namespace": self.target,
            "peer_namespace": self.peer, "events": [], "cleanup_verified": False,
            "scope": "New bidirectional TCP echo connections, IPv4 and IPv6, in two disposable namespaces",
            "limitations": [
                "No real user device was isolated.",
                "Established flows, UDP, other interfaces, VLANs and production management channels are NOT tested.",
                "No detection accuracy, malware removal or data recovery is established.",
                "Verification applies only at the recorded times and to the recorded lab topology.",
            ],
        }

    def record(self, kind, **details):
        self.evidence["events"].append({"timestamp": timestamp(), "kind": kind, **details})

    def command(self, args, *, stdin=None, check=True):
        result = subprocess.run(args, input=stdin, capture_output=True, text=True,
                                timeout=12, shell=False)
        self.record("command", argv=args, returncode=result.returncode,
                    stdout=result.stdout[:16000], stderr=result.stderr[:4000])
        if check and result.returncode:
            raise RuntimeError("Lab command failed: " + args[0])
        return result

    def inside(self, namespace, args, **kwargs):
        if namespace not in self.created:
            raise ValueError("Refusing command outside this run's owned namespaces.")
        return self.command(["ip", "netns", "exec", namespace, *args], **kwargs)

    def setup(self):
        existing = self.command(["ip", "netns", "list"]).stdout
        if any(n in existing.split() for n in (self.target, self.peer)):
            raise RuntimeError("Namespace name collision; nothing may be reused.")
        for name in (self.target, self.peer):
            self.command(["ip", "netns", "add", name])
            self.created.append(name)
        self.inside(self.target, ["ip", "link", "add", "lab-t", "type", "veth",
                                  "peer", "name", "lab-p", "netns", self.peer])
        for ns, interface, address in ((self.target, "lab-t", 1), (self.peer, "lab-p", 2)):
            self.inside(ns, ["ip", "link", "set", "lo", "up"])
            self.inside(ns, ["ip", "addr", "add", "192.0.2." + str(address) + "/30", "dev", interface])
            self.inside(ns, ["ip", "-6", "addr", "add", "fd42:6176:6967::" + str(address) + "/64",
                             "dev", interface, "nodad"])
            self.inside(ns, ["ip", "link", "set", interface, "up"])
            links = json.loads(self.inside(ns, ["ip", "-j", "link", "show"]).stdout)
            if {link["ifname"] for link in links} != {"lo", interface}:
                raise RuntimeError("Unexpected interface in lab namespace.")
            for family in ("-4", "-6"):
                routes = json.loads(self.inside(ns, ["ip", family, "-j", "route", "show"]).stdout)
                if any(r.get("dst") == "default" for r in routes):
                    raise RuntimeError("Lab must have no default route.")
            process = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-u", "-c", SERVER],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, shell=False)
            self.servers.append(process)
            ready, _, _ = select.select([process.stdout], [], [], 8)
            if not ready or process.stdout.readline().strip() != "READY":
                raise RuntimeError("Lab echo server did not start.")
        self.record("topology_verified", external_connection=False)

    def probes(self, phase, blocked):
        if any(p.poll() is not None for p in self.servers):
            raise RuntimeError("Echo server exited; failure cannot establish blocking.")
        results = []
        for ns, destination, direction in (
            (self.target, "192.0.2.2", "target_to_peer"),
            (self.peer, "192.0.2.1", "peer_to_target"),
            (self.target, "fd42:6176:6967::2", "target_to_peer"),
            (self.peer, "fd42:6176:6967::1", "peer_to_target"),
        ):
            r = self.inside(ns, [sys.executable, "-c", CLIENT, destination], check=False)
            expected = r.returncode == (2 if blocked else 0)
            results.append({"direction": direction, "destination": destination,
                            "family": "IPv6" if ":" in destination else "IPv4",
                            "returncode": r.returncode, "detail": r.stdout.strip(),
                            "expectation_met": expected})
        self.record("traffic_probes", phase=phase, results=results)
        if not all(p["expectation_met"] for p in results):
            raise RuntimeError("Traffic test did not match expected " + phase + " behavior.")
        # Namespace control is independent of lab networking; not a production agent channel.
        self.inside(self.target, [sys.executable, "-c", "print('out_of_band_control_available')"])

    def execute(self):
        try:
            self.setup()
            self.probes("baseline", False)
            self.inside(self.target, ["nft", "-c", "-f", "-"], stdin=RULES)
            self.inside(self.target, ["nft", "-f", "-"], stdin=RULES)
            snapshot = json.loads(self.inside(self.target, ["nft", "-j", "list", "table", "inet", TABLE]).stdout)
            if not validate_rules(snapshot):
                raise RuntimeError("Firewall rule readback mismatch.")
            self.probes("blocked", True)
            snapshot = json.loads(self.inside(self.target, ["nft", "-j", "list", "table", "inet", TABLE]).stdout)
            if not validate_rules(snapshot, require_hits=True):
                raise RuntimeError("Missing inbound/outbound firewall drop counters.")
            self.record("lab_block_verified", rules=snapshot)
            self.inside(self.target, ["nft", "delete", "table", "inet", TABLE])
            remaining = json.loads(self.inside(self.target, ["nft", "-j", "list", "tables"]).stdout)
            if any(o.get("table", {}).get("name") == TABLE for o in remaining.get("nftables", [])):
                raise RuntimeError("Lab firewall table still exists.")
            self.probes("restored", False)
            self.evidence["status"] = "LAB_VERIFIED"
        except (Exception, KeyboardInterrupt) as error:
            self.evidence["status"] = "FAILED"
            self.record("failure", error_type=type(error).__name__, message=str(error)[:1000])
        finally:
            self.cleanup()
            self.evidence["finished_at"] = timestamp()
        return bundle(self.evidence)

    def cleanup(self):
        errors = []
        for process in self.servers:
            try:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=3)
            except Exception as error:
                errors.append(type(error).__name__)
        for name in reversed(self.created):
            try:
                self.command(["ip", "netns", "delete", name])
            except Exception as error:
                errors.append(name + ": " + type(error).__name__)
        try:
            remaining = self.command(["ip", "netns", "list"]).stdout.split()
            if any(name in remaining for name in self.created):
                errors.append("Owned namespace still exists")
        except Exception as error:
            errors.append(type(error).__name__)
        self.evidence["cleanup_verified"] = not errors
        self.record("cleanup", errors=errors)
        if errors:
            self.evidence["status"] = "RECOVERY_REQUIRED"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approve-isolated-lab", action="store_true")
    parser.add_argument("--output", required=True, help="New evidence JSON file; will not overwrite.")
    args = parser.parse_args()
    if not args.approve_isolated_lab:
        parser.error("Explicit --approve-isolated-lab is required.")
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("Run as root inside an authorized disposable Linux VM.")
    if not all(shutil.which(tool) for tool in ("ip", "nft")):
        parser.error("Missing iproute2 or nftables; no changes made.")
    # Reserve output before making changes; refuse existing files/symlinks.
    output = Path(args.output)
    with output.open("x", encoding="utf-8") as stream:
        os.chmod(output, 0o600)
        result = Lab().execute()
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(result["evidence"]["status"] + "; evidence saved to " + str(output))
    print("This result does not certify containment of any home-network device.")
    return 0 if result["evidence"]["status"] == "LAB_VERIFIED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
