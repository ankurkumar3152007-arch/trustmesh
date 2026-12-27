"""Phase 1 unit tests: cryptography, registry, audit chain, EigenTrust, staking, and rollback."""

from __future__ import annotations

import pytest

from core.audit import AuditLedger, Database, NetworkHaltedError
from core.crypto import (
    build_agent_card_body,
    generate_keypair,
    sign_agent_card,
    sign_envelope,
    verify_envelope,
)
from core.registry import AgentRegistry
from core.rollback import ProvenanceManager
from core.trust import TrustEngine


def _make_stack(tmp_path):
    db = Database(tmp_path / "test_trustmesh.db")
    audit = AuditLedger(db)
    registry = AgentRegistry(db, audit)
    trust = TrustEngine(db, audit, registry)
    provenance = ProvenanceManager(db, audit, registry)
    return db, audit, registry, trust, provenance


def _register(registry, agent_id, role, capabilities, permissions, is_pretrusted=False, owner="org:lab"):
    priv, pub = generate_keypair()
    body = build_agent_card_body(
        agent_id=agent_id,
        name=agent_id.title(),
        owner=owner,
        role=role,
        capabilities=capabilities,
        permissions=permissions,
        public_key=pub,
    )
    sig = sign_agent_card(body, priv)
    ok, msg = registry.register_agent(
        agent_id=agent_id,
        name=agent_id.title(),
        owner=owner,
        role=role,
        capabilities=capabilities,
        permissions=permissions,
        public_key=pub,
        card_signature=sig,
        is_pretrusted=is_pretrusted,
    )
    assert ok, msg
    return priv, pub


def test_crypto_signing_tamper_and_replay(tmp_path):
    db, audit, registry, _, _ = _make_stack(tmp_path)
    priv, pub = _register(registry, "scout", "analyzer", ["python_audit"], ["read_code"])

    env = sign_envelope("scout", priv, {"task": "t1"}, nonce=1)
    assert verify_envelope(env, pub)

    # Tampered payload must fail
    tampered = {**env, "payload": {"task": "t1_hacked"}}
    assert not verify_envelope(tampered, pub)

    # First authorize succeeds; exact replay must be blocked
    ok1, _ = registry.authorize_envelope(env, required_permission="read_code")
    assert ok1 is True

    ok2, msg2 = registry.authorize_envelope(env, required_permission="read_code")
    assert ok2 is False
    assert "REPLAY BLOCKED" in msg2
    db.close()


def test_impersonation_attack_blocked(tmp_path):
    db, _, registry, _, _ = _make_stack(tmp_path)
    _register(registry, "forge", "patcher", ["python_patch"], ["propose_patch"])

    rogue_priv, _ = generate_keypair()
    spoofed_env = sign_envelope("forge", rogue_priv, {"patch": "malicious()"}, nonce=1)

    ok, msg = registry.authorize_envelope(spoofed_env, required_permission="propose_patch")
    assert ok is False
    assert "IMPERSONATION BLOCKED" in msg
    db.close()


def test_audit_hash_chain_and_kill_switch(tmp_path):
    db, audit, registry, _, _ = _make_stack(tmp_path)
    priv, _ = _register(registry, "scout", "analyzer", ["python_audit"], ["read_code"])

    # Verify clean hash chain
    check = audit.verify_chain()
    assert check["valid"] is True
    assert check["checked"] >= 1

    # Engage human kill switch -> agent action must be denied
    audit.set_kill_switch(True, actor="human_judge", reason="Emergency stop test")
    env = sign_envelope("scout", priv, {"step": 1}, nonce=1)
    ok, msg = registry.authorize_envelope(env, required_permission="read_code")
    assert ok is False
    assert "kill switch" in msg.lower()

    with pytest.raises(NetworkHaltedError):
        audit.assert_active()
    db.close()


def test_eigentrust_isolates_sybil_fake_review_ring(tmp_path):
    db, _, registry, trust, _ = _make_stack(tmp_path)
    sentinel_priv, _ = _register(
        registry, "sentinel", "verifier", ["sandbox_verify"], ["issue_receipt"], is_pretrusted=True
    )
    _register(registry, "forge", "patcher", ["python_patch"], ["propose_patch"])

    # Honest verified task between sentinel and forge
    env1 = sign_envelope("sentinel", sentinel_priv, {"task": "t_honest"}, nonce=1)
    ok, _, rcpt_id = trust.record_task_receipt(
        "t_honest", "forge", "sentinel", "hash_good", True, 0.95, env1
    )
    assert ok and rcpt_id

    # Sybil attack part 1: ScamBot tries fake review WITHOUT receipt -> blocked
    scam_priv, _ = _register(registry, "scambot", "patcher", ["python_patch"], ["propose_patch", "issue_receipt"])
    sybil_keys = {}
    for i in range(1, 7):
        sid = f"sybil_{i}"
        sybil_keys[sid] = _register(registry, sid, "helper", ["python_patch"], ["issue_receipt"])[0]

    fake_env = sign_envelope("sybil_1", sybil_keys["sybil_1"], {"rating": 5.0}, nonce=1)
    ok_fake, msg_fake = trust.submit_review(
        "sybil_1", "scambot", 5.0, "fake_task", "nonexistent_rcpt", fake_env
    )
    assert ok_fake is False
    assert "FAKE REVIEW BLOCKED" in msg_fake

    # Sybil attack part 2: Ring issues fake internal receipts & 5-star reviews to ScamBot
    for idx_i, (sid, spriv) in enumerate(sybil_keys.items(), start=2):
        r_env = sign_envelope(sid, spriv, {"task": f"ring_{idx_i}"}, nonce=idx_i)
        ok_r, _, ring_rcpt = trust.record_task_receipt(
            f"ring_{idx_i}", "scambot", sid, f"ring_hash_{idx_i}", True, 1.0, r_env
        )
        assert ok_r and ring_rcpt
        rev_env = sign_envelope(sid, spriv, {"rating": 5.0}, nonce=idx_i + 100)
        ok_rev, _ = trust.submit_review(sid, "scambot", 5.0, f"ring_{idx_i}", ring_rcpt, rev_env)
        assert ok_rev is True

    result = trust.recompute_trust()
    forge_agent = registry.get_agent("forge")
    scam_agent = registry.get_agent("scambot")

    assert forge_agent["trust_score"] > 0.40
    assert scam_agent["trust_score"] < 0.02
    assert scam_agent["sybil_flagged"] is True
    assert "scambot" in result["sybil_suspects"]

    # Discovery must pick honest forge and reject scambot
    disc = trust.discover_best_agent("python_patch", "propose_patch")
    assert disc["selected_agent_id"] == "forge"
    db.close()


def test_bad_work_slashing_and_auto_quarantine(tmp_path):
    db, _, registry, trust, _ = _make_stack(tmp_path)
    sentinel_priv, _ = _register(
        registry, "sentinel", "verifier", ["sandbox_verify"], ["issue_receipt"], is_pretrusted=True
    )
    _register(registry, "lazy_patcher", "patcher", ["python_patch"], ["propose_patch"])

    # Give lazy_patcher initial honest trust, then have it submit bad work
    env1 = sign_envelope("sentinel", sentinel_priv, {"task": "t0"}, nonce=1)
    trust.record_task_receipt("t0", "lazy_patcher", "sentinel", "h0", True, 0.8, env1)
    assert registry.get_agent("lazy_patcher")["trust_score"] > 0.30

    ok_lock, _ = trust.lock_stake("lazy_patcher", 40.0, "t_bad")
    assert ok_lock

    settlement = trust.settle_stake("lazy_patcher", "t_bad", passed=False, amount=40.0)
    assert settlement["slashed"] > 0

    env2 = sign_envelope("sentinel", sentinel_priv, {"task": "t_bad"}, nonce=2)
    trust.record_task_receipt("t_bad", "lazy_patcher", "sentinel", "h_bad", False, 0.0, env2)

    lazy = registry.get_agent("lazy_patcher")
    assert lazy["trust_score"] < trust.DISCOVERY_TRUST_FLOOR
    assert lazy["status"] == "QUARANTINED"
    db.close()


def test_blast_radius_provenance_rollback(tmp_path):
    db, _, registry, _, provenance = _make_stack(tmp_path)
    _register(registry, "scout", "analyzer", ["python_audit"], ["read_code"])
    _register(registry, "rogue_forge", "patcher", ["python_patch"], ["propose_patch"])
    _register(registry, "sentinel", "verifier", ["sandbox_verify"], ["run_tests"])

    # DAG: art_scan (scout) -> art_patch (rogue_forge) -> art_deploy (sentinel)
    provenance.record_artifact("art_scan", "task_1", "scout", "audit", {"bugs": 2}, [])
    provenance.record_artifact("art_patch", "task_1", "rogue_forge", "patch", {"diff": "bad"}, ["art_scan"])
    provenance.record_artifact("art_deploy", "task_1", "sentinel", "report", {"ok": True}, ["art_patch"])

    blast = provenance.rollback_blast_radius("rogue_forge", actor="human_operator")
    assert blast["direct_artifacts"] == ["art_patch"]
    assert blast["downstream_tainted_artifacts"] == ["art_deploy"]
    assert blast["clean_recovery_checkpoints"] == ["art_scan"]

    by_id = {a["artifact_id"]: a["status"] for a in provenance.list_artifacts("task_1")}
    assert by_id["art_scan"] == "VALID"
    assert by_id["art_patch"] == "ROLLED_BACK"
    assert by_id["art_deploy"] == "TAINTED"
    assert registry.get_agent("rogue_forge")["status"] == "REVOKED"
    db.close()
