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
