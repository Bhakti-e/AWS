"""Containment rehearsal state machine. No production enforcement adapter yet.

This module never imports firewall/shell code. Mock runs cannot mark a real
device isolated. The adapter boundary will require separate lab qualification
before live enforcement is implemented or mounted through HTTP.
"""
from copy import deepcopy
from datetime import datetime, timedelta
import hashlib
import ipaddress
import json
import uuid

from .models import ContainmentAttempt, Device

LIMITATIONS = [
    "Simulation only: no firewall action or real traffic test was performed.",
    "A command result or missing heartbeat does not prove network isolation.",
    "No malware verdict, attacker identity, location or data recovery is established.",
]


def utc():
    return datetime.utcnow()


def iso(value):
    return value.isoformat() + "Z"


def event(db, attempt, state, kind, evidence=None):
    attempt.state = state
    attempt.events = [*(attempt.events or []), {
        "timestamp": iso(utc()), "kind": kind, "state": state,
        "evidence": deepcopy(evidence or {}),
    }]
    db.commit()  # Persist intent before any adapter call.


def private_host(value):
    address = ipaddress.ip_address(value)
    networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if address.version != 4 or not any(address in ipaddress.ip_network(n) for n in networks):
        raise ValueError("Rehearsal requires an explicit RFC1918 IPv4 address.")
    return str(address)


def preview(db, device_id, protected_peers, reason):
    """Record a mock plan for an existing device; never infer infected status."""
    device = db.query(Device).filter_by(device_id=device_id).one_or_none()
    if device is None:
        raise ValueError("Unknown device.")
    if not reason or not reason.strip():
        raise ValueError("An analyst reason is required.")
    target = private_host(device.ip_address)
    peers = sorted(set(private_host(p) for p in protected_peers))
    if not peers or len(peers) > 16 or target in peers:
        raise ValueError("Specify 1..16 protected peers, excluding the target.")
    attempt = ContainmentAttempt(
        id=uuid.uuid4().hex, device_id=device_id, state="PREVIEW",
        mode="simulation", created_at=utc(), expires_at=utc() + timedelta(minutes=5),
        plan={"target_ip": target, "target_mac": device.mac_address,
              "protected_peers": peers, "reason": reason.strip()[:1000],
              "scope": "IPv4 connections between target and listed peers only",
              "limitations": LIMITATIONS}, events=[],
    )
    db.add(attempt)
    event(db, attempt, "PREVIEW", "preview_created")
    return attempt


def check_adapter(adapter):
    if getattr(adapter, "mode", None) != "simulation":
        raise ValueError("Live enforcement is unavailable: no lab-qualified adapter exists.")


def check_target(db, attempt):
    device = db.query(Device).filter_by(device_id=attempt.device_id).one()
    if (device.ip_address != attempt.plan["target_ip"]
            or device.mac_address != attempt.plan["target_mac"]):
        raise ValueError("Device address/identity changed; create a new preview.")


def validate_probes(receipt, plan, blocked):
    """Require rule readback plus both directions for every approved peer."""
    if not isinstance(receipt, dict) or receipt.get("mode") != "simulation":
        return False
    if receipt.get("target_ip") != plan["target_ip"]:
        return False
    if receipt.get("rules_match") is not True or receipt.get("monitoring_available") is not True:
        return False
    expected = {(peer, direction) for peer in plan["protected_peers"]
                for direction in ("target_to_peer", "peer_to_target")}
    probes = receipt.get("probes", [])
    if not isinstance(probes, list) or len(probes) != len(expected):
        return False
    try:
        actual = {(p["peer"], p["direction"]) for p in probes}
        return actual == expected and all(p.get("blocked") is blocked for p in probes)
    except (KeyError, TypeError):
        return False


def run(db, attempt, adapter, approved_by, confirmation):
    """Explicit approval applies only to this unexpired plan, once."""
    check_adapter(adapter)
    if attempt.state != "PREVIEW" or confirmation != attempt.id or not approved_by.strip():
        raise ValueError("Explicit approval of this unused preview is required.")
    if utc() >= attempt.expires_at:
        raise ValueError("Preview expired.")
    check_target(db, attempt)
    attempt.approved_by, attempt.approved_at = approved_by.strip()[:100], utc()
    event(db, attempt, "CHECKING_BASELINE", "approved", {"actor": attempt.approved_by})
    applied = False
    try:
        baseline = adapter.verify(deepcopy(attempt.plan), blocked=False)
        event(db, attempt, "CHECKING_BASELINE", "baseline", baseline)
        if not validate_probes(baseline, attempt.plan, False):
            event(db, attempt, "FAILED", "baseline_not_verified")
            return attempt
        check_target(db, attempt)
        event(db, attempt, "APPLYING", "apply_requested")
        applied = True  # Even a thrown apply may have partially changed rules.
        result = adapter.apply(attempt.id, deepcopy(attempt.plan))
        event(db, attempt, "VERIFYING", "apply_result", result)
        if not isinstance(result, dict) or result.get("mode") != "simulation" or result.get("success") is not True:
            raise ValueError("Apply did not report complete success.")
        check_target(db, attempt)
        receipt = adapter.verify(deepcopy(attempt.plan), blocked=True)
        event(db, attempt, "VERIFYING", "verification", receipt)
        if not validate_probes(receipt, attempt.plan, True):
            raise ValueError("Containment verification failed.")
        event(db, attempt, "SIMULATED_ISOLATION", "notification", {
            "message": "Simulation passed; device has NOT been isolated.",
        })
    except Exception as error:
        event(db, attempt, "UNVERIFIED", "operation_failed", {"error_type": type(error).__name__})
        if applied:
            _rollback(db, attempt, adapter, "automatic_failure_recovery")
    return attempt


def _rollback(db, attempt, adapter, actor):
    event(db, attempt, "ROLLING_BACK", "rollback_requested", {"actor": actor})
    try:
        result = adapter.rollback(attempt.id, deepcopy(attempt.plan))
        event(db, attempt, "ROLLING_BACK", "rollback_result", result)
        if not isinstance(result, dict) or result.get("mode") != "simulation" or result.get("success") is not True:
            raise ValueError("Rollback did not report complete success.")
        receipt = adapter.verify(deepcopy(attempt.plan), blocked=False)
        event(db, attempt, "ROLLING_BACK", "restoration_verification", receipt)
        if not validate_probes(receipt, attempt.plan, False):
            raise ValueError("Restoration could not be verified.")
        event(db, attempt, "SIMULATED_RELEASE", "notification", {
            "message": "Simulation rollback verified; no real device rules were changed.",
        })
    except Exception as error:
        event(db, attempt, "RECOVERY_REQUIRED", "notification", {
            "message": "Simulation rollback failed or is unverified; inspect the evidence.",
            "error_type": type(error).__name__,
        })


def release(db, attempt, adapter, approved_by, confirmation):
    check_adapter(adapter)
    if attempt.state != "SIMULATED_ISOLATION" or confirmation != attempt.id or not approved_by.strip():
        raise ValueError("Explicit rollback approval of a simulated isolation is required.")
    _rollback(db, attempt, adapter, approved_by.strip()[:100])
    return attempt


def report(attempt):
    """Export recorded evidence only. Hash detects changes, not authenticity."""
    payload = {
        "schema_version": 1, "attempt_id": attempt.id, "device_id": attempt.device_id,
        "mode": attempt.mode, "state": attempt.state, "created_at": iso(attempt.created_at),
        "approved_by": attempt.approved_by,
        "approved_at": iso(attempt.approved_at) if attempt.approved_at else None,
        "plan": deepcopy(attempt.plan), "events": deepcopy(attempt.events),
        "real_isolation_verified": False, "model_scores": None,
        "analyst_conclusion": None, "limitations": LIMITATIONS,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return {"evidence": payload, "sha256": hashlib.sha256(encoded).hexdigest(),
            "hash_scope": "Canonical JSON of evidence; not a signature or proof of authenticity."}
