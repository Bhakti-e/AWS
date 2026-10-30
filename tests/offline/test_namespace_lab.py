"""Offline tests of the real-lab runner's guards; these do NOT run a firewall."""
from copy import deepcopy
import hashlib
import json
from types import SimpleNamespace
import pytest
from scripts import containment_lab as lab


def snapshot():
    objects = []
    for name in ("input", "output"):
        objects.extend([
            {"chain": {"family": "inet", "table": lab.TABLE, "name": name,
                       "type": "filter", "hook": name, "prio": 0, "policy": "drop"}},
            {"rule": {"table": lab.TABLE, "chain": name, "comment": "avighna-lab-drop",
                      "expr": [{"counter": {"packets": 3, "bytes": 120}}, {"drop": None}]}},
        ])
    return {"nftables": objects}


def test_readback_requires_both_hooks_and_positive_counters():
    assert lab.validate_rules(snapshot(), require_hits=True)
    data = snapshot()
    data["nftables"][3]["rule"]["expr"][0]["counter"]["packets"] = 0
    assert lab.validate_rules(data)
    assert not lab.validate_rules(data, require_hits=True)


@pytest.mark.parametrize("field,value", [
    ("policy", "accept"), ("hook", "forward"), ("family", "ip"), ("prio", 100),
])
def test_wrong_policy_or_scope_never_verifies(field, value):
    data = snapshot()
    data["nftables"][0]["chain"][field] = value
    assert not lab.validate_rules(data)


def test_missing_drop_or_duplicate_chain_never_verifies():
    data = snapshot()
    data["nftables"][1]["rule"]["expr"].pop()
    assert not lab.validate_rules(data)
    data = snapshot()
    data["nftables"].append(deepcopy(data["nftables"][0]))
    assert not lab.validate_rules(data)


def test_commands_cannot_target_an_unowned_namespace(monkeypatch):
    worker = lab.Lab()
    monkeypatch.setattr(lab.subprocess, "run", lambda *a, **k: pytest.fail("Unexpected subprocess"))
    with pytest.raises(ValueError):
        worker.inside("host", ["nft", "flush", "ruleset"])


def test_command_is_bounded_and_never_uses_shell(monkeypatch):
    worker = lab.Lab()
    calls = []
    def run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")
    monkeypatch.setattr(lab.subprocess, "run", run)
    worker.created = [worker.target]
    worker.inside(worker.target, ["nft", "-f", "-"], stdin=lab.RULES)
    args, kwargs = calls[0]
    assert args[:4] == ["ip", "netns", "exec", worker.target]
    assert kwargs["shell"] is False and kwargs["timeout"] == 12
    assert kwargs["input"] == lab.RULES


def test_failed_command_is_recorded_and_raises(monkeypatch):
    worker = lab.Lab()
    monkeypatch.setattr(lab.subprocess, "run", lambda *a, **k:
                        SimpleNamespace(returncode=1, stdout="", stderr="fixture failure"))
    with pytest.raises(RuntimeError):
        worker.command(["ip", "netns", "list"])
    assert worker.evidence["events"][-1]["returncode"] == 1


def test_namespace_collision_is_not_reused(monkeypatch):
    worker = lab.Lab()
    calls = []
    def command(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(stdout=worker.target + "\n")
    monkeypatch.setattr(worker, "command", command)
    with pytest.raises(RuntimeError, match="collision"):
        worker.setup()
    assert worker.created == []
    assert calls == [["ip", "netns", "list"]]


def test_setup_failure_still_cleans_up_and_reports_failure(monkeypatch):
    worker = lab.Lab()
    cleaned = []
    def fail():
        raise RuntimeError("fixture setup failure")
    monkeypatch.setattr(worker, "setup", fail)
    monkeypatch.setattr(worker, "cleanup", lambda: cleaned.append(True))
    result = worker.execute()
    assert cleaned == [True]
    assert result["evidence"]["status"] == "FAILED"
    assert result["evidence"]["events"][-1]["kind"] == "failure"


def test_probe_failure_cannot_be_mistaken_for_firewall_success(monkeypatch):
    worker = lab.Lab()
    worker.created = [worker.target, worker.peer]
    worker.servers = [SimpleNamespace(poll=lambda: None)]
    monkeypatch.setattr(worker, "inside", lambda *a, **k:
                        SimpleNamespace(returncode=3, stdout="unexpected_reply"))
    with pytest.raises(RuntimeError):
        worker.probes("blocked", True)
    assert not any(e["kind"] == "lab_block_verified" for e in worker.evidence["events"])


def test_dead_server_is_not_reported_as_blocked(monkeypatch):
    worker = lab.Lab()
    worker.servers = [SimpleNamespace(poll=lambda: 1)]
    monkeypatch.setattr(worker, "inside", lambda *a, **k: pytest.fail("No probe should start"))
    with pytest.raises(RuntimeError, match="server exited"):
        worker.probes("blocked", True)


def test_cleanup_failure_overrides_success(monkeypatch):
    worker = lab.Lab()
    worker.created = [worker.target]
    worker.evidence["status"] = "LAB_VERIFIED"
    def command(args, **kwargs):
        return SimpleNamespace(stdout=worker.target + "\n")
    monkeypatch.setattr(worker, "command", command)
    worker.cleanup()
    assert worker.evidence["status"] == "RECOVERY_REQUIRED"
    assert worker.evidence["cleanup_verified"] is False


def test_report_hash_matches_exact_evidence():
    evidence = {"status": "FAILED", "mode": "real_isolated_lab", "events": []}
    report = lab.bundle(evidence)
    encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    assert report["sha256"] == hashlib.sha256(encoded).hexdigest()


def test_cli_requires_explicit_approval_before_any_changes(monkeypatch, tmp_path):
    monkeypatch.setattr(lab.sys, "argv", ["containment_lab.py", "--output", str(tmp_path / "result.json")])
    monkeypatch.setattr(lab, "Lab", lambda: pytest.fail("No changes before approval"))
    with pytest.raises(SystemExit) as error:
        lab.main()
    assert error.value.code == 2
    assert not (tmp_path / "result.json").exists()


def test_cli_rejects_windows_before_any_changes(monkeypatch, tmp_path):
    monkeypatch.setattr(lab.sys, "argv", ["containment_lab.py", "--approve-isolated-lab",
                                       "--output", str(tmp_path / "result.json")])
    monkeypatch.setattr(lab.sys, "platform", "win32")
    monkeypatch.setattr(lab, "Lab", lambda: pytest.fail("No host changes"))
    with pytest.raises(SystemExit) as error:
        lab.main()
    assert error.value.code == 2

def test_interrupt_cleans_up_and_records_failure(monkeypatch):
    worker = lab.Lab()
    cleaned = []
    def interrupt():
        raise KeyboardInterrupt()
    monkeypatch.setattr(worker, "setup", interrupt)
    monkeypatch.setattr(worker, "cleanup", lambda: cleaned.append(True))
    report = worker.execute()
    assert cleaned == [True]
    assert report["evidence"]["status"] == "FAILED"
    assert report["evidence"]["events"][-1]["error_type"] == "KeyboardInterrupt"



def test_udp_and_tcp_are_checked_in_both_directions_and_families(monkeypatch):
    worker = lab.Lab()
    monkeypatch.setattr(worker, "inside", lambda *a, **k:
                        SimpleNamespace(returncode=0, stdout="echo_verified"))
    worker.probes("baseline", False)
    results = next(e for e in worker.evidence["events"] if e["kind"] == "traffic_probes")["results"]
    assert len(results) == 8
    assert {(r["protocol"], r["family"], r["direction"]) for r in results} == {
        (protocol, family, direction)
        for protocol in ("TCP", "UDP") for family in ("IPv4", "IPv6")
        for direction in ("target_to_peer", "peer_to_target")
    }


@pytest.mark.parametrize("exception,code", [(TimeoutError(), 2), (ConnectionRefusedError(), 4)])
def test_udp_client_only_treats_timeout_as_blocked(monkeypatch, exception, code):
    import socket
    class FakeSocket:
        def settimeout(self, timeout): pass
        def connect(self, address): pass
        def sendall(self, data): pass
        def recv(self, size): raise exception
        def close(self): pass
    kinds = []
    def create(family, kind):
        kinds.append(kind)
        return FakeSocket()
    monkeypatch.setattr(socket, "socket", create)
    monkeypatch.setattr(lab.sys, "argv", ["client", "192.0.2.2", "UDP"])
    with pytest.raises(SystemExit) as result:
        exec(lab.CLIENT, {})
    assert result.value.code == code
    assert kinds == [socket.SOCK_DGRAM]


def test_established_worker_keeps_same_socket_and_ignores_old_echo(monkeypatch, capsys):
    import io
    import socket
    events = []
    replies = iter([b"avighna-baseline\n", TimeoutError(), b"avighna-blocked\n", b"avighna-restored\n"])
    class FakeSocket:
        def settimeout(self, timeout): pass
        def connect(self, address): events.append(("connect", address))
        def getsockname(self): return ("192.0.2.1", 12345)
        def getpeername(self): return ("192.0.2.2", 45873)
        def sendall(self, data): events.append(("send", data))
        def recv(self, size):
            value = next(replies)
            if isinstance(value, Exception):
                raise value
            return value
        def close(self): events.append(("close",))
    monkeypatch.setattr(socket, "socket", lambda *a: FakeSocket())
    monkeypatch.setattr(lab.sys, "argv", ["client", "192.0.2.2"])
    monkeypatch.setattr(lab.sys, "stdin", io.StringIO("baseline\nblocked\nrestored\n"))
    exec(lab.PERSISTENT_CLIENT, {})
    outputs = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert outputs[0]["ready"] is True
    assert [o["returncode"] for o in outputs[1:]] == [0, 2, 0]
    assert all(o["socket"] == outputs[0]["socket"] for o in outputs)
    assert len([e for e in events if e[0] == "connect"]) == 1
    assert [e[1] for e in events if e[0] == "send"] == [
        b"avighna-baseline\n", b"avighna-blocked\n", b"avighna-restored\n"
    ]


@pytest.mark.parametrize("code,changed_socket", [(0, False), (4, False), (2, True)])
def test_persistent_probe_rejects_leak_reset_or_changed_socket(monkeypatch, code, changed_socket):
    import io
    worker = lab.Lab()
    worker.connections = [
        {"process": SimpleNamespace(poll=lambda: None, stdin=io.StringIO()),
         "destination": destination, "direction": direction,
         "socket": {"local": ["192.0.2.1", 12345], "peer": ["192.0.2.2", 45873]}}
        for ns, destination, direction in worker.cases()
    ]
    identity = deepcopy(worker.connections[0]["socket"])
    if changed_socket:
        identity["local"][1] = 54321
    monkeypatch.setattr(worker, "worker_reply", lambda p:
                        {"returncode": code, "socket": identity, "detail": "fixture"})
    with pytest.raises(RuntimeError, match="Established TCP"):
        worker.persistent_probes("blocked", True)


def test_missing_persistent_connection_cannot_verify():
    worker = lab.Lab()
    with pytest.raises(RuntimeError, match="four"):
        worker.persistent_probes("blocked", True)


def test_worker_timeout_fails_instead_of_claiming_network_block(monkeypatch):
    worker = lab.Lab()
    monkeypatch.setattr(lab.select, "select", lambda *a: ([], [], []))
    with pytest.raises(RuntimeError, match="did not respond"):
        worker.worker_reply(SimpleNamespace(stdout=None))



@pytest.mark.parametrize("protocol,direction,should_pass", [
    ("UDP", "target_to_peer", True),
    ("UDP", "peer_to_target", False),
    ("TCP", "target_to_peer", False),
])
def test_local_denial_is_only_allowed_for_blocked_outbound_udp(monkeypatch, protocol, direction, should_pass):
    worker = lab.Lab()
    def inside(ns, args, **kwargs):
        if len(args) > 4 and args[2] == lab.CLIENT:
            actual_protocol = args[-1]
            actual_direction = "target_to_peer" if ns == worker.target else "peer_to_target"
            code = 5 if (actual_protocol, actual_direction) == (protocol, direction) else 2
            return SimpleNamespace(returncode=code, stdout="fixture")
        return SimpleNamespace(returncode=0, stdout="")
    monkeypatch.setattr(worker, "inside", inside)
    if should_pass:
        worker.probes("blocked", True)
    else:
        with pytest.raises(RuntimeError):
            worker.probes("blocked", True)
