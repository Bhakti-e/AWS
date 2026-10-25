"""No firewall, socket, malware or production database is used."""
from copy import deepcopy
from datetime import timedelta
import hashlib
import json
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


@pytest.fixture
def context(tmp_path):
    from backend.database import Base
    from backend.models import Device
    from backend import containment as c
    engine = create_engine("sqlite:///" + (tmp_path / "lab.sqlite").as_posix())
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        device = Device(device_id="lab-target", ip_address="192.168.50.10",
                        mac_address="02:11:22:33:44:10", risk_score=42,
                        risk_level="YELLOW", status="UNDER_OBSERVATION")
        db.add(device)
        db.commit()
        attempt = c.preview(db, device.device_id, ["192.168.50.20"], "Authorized lab rehearsal")
        yield c, db, device, attempt
    engine.dispose()


class MockAdapter:
    mode = "simulation"

    def __init__(self):
        self.applied = False
        self.calls = []
        self.fail_apply = False
        self.fail_verify = False
        self.fail_rollback = False
        self.throw_apply = False

    def apply(self, attempt_id, plan):
        self.calls.append("apply")
        self.applied = True
        if self.throw_apply:
            raise RuntimeError("fixture apply exception")
        return {"mode": self.mode, "success": not self.fail_apply}

    def rollback(self, attempt_id, plan):
        self.calls.append("rollback")
        if not self.fail_rollback:
            self.applied = False
        return {"mode": self.mode, "success": not self.fail_rollback}

    def verify(self, plan, blocked):
        self.calls.append("verify_blocked" if blocked else "verify_open")
        return {"mode": self.mode, "target_ip": plan["target_ip"],
                "rules_match": not (blocked and self.fail_verify),
                "monitoring_available": True,
                "probes": [{"peer": p, "direction": direction, "blocked": self.applied}
                           for p in plan["protected_peers"]
                           for direction in ("target_to_peer", "peer_to_target")]}


def test_success_never_marks_real_device_isolated(context):
    c, db, device, a = context
    adapter = MockAdapter()
    c.run(db, a, adapter, "lab-operator", a.id)
    assert a.state == "SIMULATED_ISOLATION"
    assert device.quarantined == 0
    assert device.status == "UNDER_OBSERVATION"
    assert device.risk_score == 42
    assert device.last_agent_heartbeat is None
    assert adapter.calls == ["verify_open", "apply", "verify_blocked"]
    assert a.events[-1]["evidence"]["message"].startswith("Simulation")
    c.release(db, a, adapter, "lab-operator", a.id)
    assert a.state == "SIMULATED_RELEASE"
    assert adapter.calls[-2:] == ["rollback", "verify_open"]


@pytest.mark.parametrize("actor,confirm", [("", "correct"), ("operator", "wrong")])
def test_approval_required(context, actor, confirm):
    c, db, _, a = context
    adapter = MockAdapter()
    with pytest.raises(ValueError):
        c.run(db, a, adapter, actor, a.id if confirm == "correct" else confirm)
    assert adapter.calls == []


def test_expired_preview_rejected(context):
    c, db, _, a = context
    a.expires_at = c.utc() - timedelta(seconds=1)
    with pytest.raises(ValueError):
        c.run(db, a, MockAdapter(), "operator", a.id)


def test_changed_identity_rejected(context):
    c, db, device, a = context
    device.ip_address = "192.168.50.11"
    db.commit()
    adapter = MockAdapter()
    with pytest.raises(ValueError):
        c.run(db, a, adapter, "operator", a.id)
    assert adapter.calls == []


def test_live_adapter_rejected(context):
    c, db, _, a = context
    adapter = MockAdapter()
    adapter.mode = "live"
    with pytest.raises(ValueError, match="no lab-qualified"):
        c.run(db, a, adapter, "operator", a.id)
    assert adapter.calls == []


@pytest.mark.parametrize("failure", ["fail_apply", "fail_verify", "throw_apply"])
def test_partial_or_unverified_apply_rolls_back(context, failure):
    c, db, _, a = context
    adapter = MockAdapter()
    setattr(adapter, failure, True)
    c.run(db, a, adapter, "operator", a.id)
    assert a.state == "SIMULATED_RELEASE"
    assert "rollback" in adapter.calls
    assert any(e["kind"] == "operation_failed" for e in a.events)
    assert not any(e["state"] == "SIMULATED_ISOLATION" for e in a.events)


def test_rollback_failure_remains_recovery_required(context):
    c, db, _, a = context
    adapter = MockAdapter()
    adapter.fail_verify = adapter.fail_rollback = True
    c.run(db, a, adapter, "operator", a.id)
    assert a.state == "RECOVERY_REQUIRED"


def test_missing_baseline_does_not_apply(context):
    c, db, _, a = context
    adapter = MockAdapter()
    adapter.applied = True
    c.run(db, a, adapter, "operator", a.id)
    assert a.state == "FAILED"
    assert adapter.calls == ["verify_open"]


def test_repeat_approval_does_not_repeat_actions(context):
    c, db, _, a = context
    adapter = MockAdapter()
    c.run(db, a, adapter, "operator", a.id)
    before = list(adapter.calls)
    with pytest.raises(ValueError):
        c.run(db, a, adapter, "operator", a.id)
    assert adapter.calls == before


@pytest.mark.parametrize("field,value", [
    ("target_ip", "192.168.50.99"), ("mode", "live"),
    ("rules_match", False), ("monitoring_available", False), ("probes", []),
])
def test_verification_rejects_missing_or_wrong_evidence(context, field, value):
    c, _, _, a = context
    adapter = MockAdapter()
    receipt = adapter.verify(a.plan, False)
    receipt[field] = value
    assert not c.validate_probes(receipt, a.plan, False)


def test_report_survives_reload_and_has_no_invented_conclusions(context):
    c, db, _, a = context
    from backend.models import ContainmentAttempt
    c.run(db, a, MockAdapter(), "operator", a.id)
    ident = a.id
    db.expunge_all()
    loaded = db.get(ContainmentAttempt, ident)
    result = c.report(loaded)
    data = result["evidence"]
    assert data["real_isolation_verified"] is False
    assert data["model_scores"] is None and data["analyst_conclusion"] is None
    assert data["events"][0]["kind"] == "preview_created"
    assert all(e["timestamp"].endswith("Z") for e in data["events"])
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    assert hashlib.sha256(encoded).hexdigest() == result["sha256"]


def test_invalid_scope_rejected(context):
    c, db, _, _ = context
    for peers in ([], ["8.8.8.8"], ["192.168.50.10"], ["192.168.50.20;whoami"]):
        with pytest.raises(ValueError):
            c.preview(db, "lab-target", peers, "test")
