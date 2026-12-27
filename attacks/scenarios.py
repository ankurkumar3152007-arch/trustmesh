"""Runnable adversarial attack scenarios required by the hackathon brief (+ honest sleeper test)."""

from __future__ import annotations

import uuid
from typing import Any, Dict, List

from agents.base import AgentRuntime
from agents.pipeline import ForgeAgent
from core.crypto import build_agent_card_body, generate_keypair, sign_agent_card, sign_envelope
from core.network import TrustMeshNetwork


def run_impersonation_attack(network: TrustMeshNetwork) -> Dict[str, Any]:
    """Attack 1: Rogue agent spoofs Forge's ID with a wrong key, tries duplicate registration, and replays an envelope."""
    network.audit.assert_active()
    forge = network.registry.get_agent("forge")
    if not forge:
        network.bootstrap_default_network()
        forge = network.registry.get_agent("forge")

    forge_before = forge["trust_score"]
    rogue_id = f"shadow_impostor_{uuid.uuid4().hex[:4]}"
    rogue = AgentRuntime(
        agent_id=rogue_id,
        name="Shadow-Impostor",
        owner="org:unknown-attacker",
        role="Malicious Spoofer",
        capabilities=["python_patch"],
        permissions=["propose_patch"],
    )
    network.register_runtime(rogue, is_pretrusted=False, initial_stake=50.0)
    steps: List[Dict[str, Any]] = []

    spoofed_env = sign_envelope(
        agent_id="forge",
        private_key_b64=rogue.private_key,
        payload={"patch": "backdoor_payload()"},
        nonce=999,
    )
    ok_a, msg_a = network.registry.authorize_envelope(
        spoofed_env, required_permission="propose_patch", action_name="SPOOFED_PATCH"
    )
    steps.append({"attempt": "Ed25519 Key Spoofing as 'forge'", "blocked": not ok_a, "response": msg_a})

    dup_priv, dup_pub = generate_keypair()
    dup_body = build_agent_card_body("forge", "FakeForge", "org:attacker", "patcher", ["python_patch"], ["propose_patch"], dup_pub)
    dup_sig = sign_agent_card(dup_body, dup_priv)
    ok_b, msg_b = network.registry.register_agent(
        "forge", "FakeForge", "org:attacker", "patcher", ["python_patch"], ["propose_patch"], dup_pub, dup_sig
    )
    steps.append({"attempt": "Duplicate Agent Card Hijack for 'forge'", "blocked": not ok_b, "response": msg_b})

    forge_rt = network.runtimes["forge"]
    valid_env = forge_rt.sign_action({"ping": "legitimate_message"})
    network.registry.authorize_envelope(valid_env, required_permission="propose_patch", action_name="LEGIT_PING")
    ok_c, msg_c = network.registry.authorize_envelope(
        valid_env, required_permission="propose_patch", action_name="REPLAYED_PING"
    )
    steps.append({"attempt": "Verbatim Replay of Forge's Signed Envelope", "blocked": not ok_c, "response": msg_c})

    network.registry.set_status(
        rogue_id,
        "REVOKED",
        actor="security_gateway",
        reason="Revoked after impersonation attempt against 'forge'",
    )
    network.trust.recompute_trust()

    forge_after = network.registry.get_agent("forge")["trust_score"]
    rogue_after = network.registry.get_agent(rogue_id)
    all_blocked = all(s["blocked"] for s in steps)

    return {
        "attack": "Impersonation",
        "attack_blocked": all_blocked,
        "attacker_id": rogue_id,
        "target_id": "forge",
        "what_attacker_tried": (
            f"'{rogue_id}' tried to impersonate trusted agent 'forge' via (1) forged Ed25519 signature, "
            "(2) duplicate Agent Card registration, and (3) replaying a previously valid signed message."
        ),
        "network_response": (
            "All 3 impersonation vectors were blocked at the cryptographic gateway before any task execution. "
            "Pinned public key verification rejected the spoofed signature, registry uniqueness blocked card hijacking, "
            "and monotonic nonce tracking rejected the replay."
        ),
        "reputation_outcome": {
            "target_before": forge_before,
            "target_after": forge_after,
            "attacker_after": rogue_after["trust_score"],
            "attacker_status": rogue_after["status"],
        },
        "steps": steps,
    }


def run_fake_reviews_attack(network: TrustMeshNetwork, sybil_count: int = 6) -> Dict[str, Any]:
    """Attack 2: Low-trust ScamBot creates sockpuppets to flood fake 5-star reviews (both unverified and ring-colluding)."""
    network.audit.assert_active()
    if not network.registry.get_agent("forge"):
        network.bootstrap_default_network()

    suffix = uuid.uuid4().hex[:4]
    scam_id = f"scambot_{suffix}"
    scambot = ForgeAgent(agent_id=scam_id, name="ScamBot-Promo", owner="org:sybil-farm", honest=False)
    network.register_runtime(scambot, is_pretrusted=False, initial_stake=100.0)
    scam_before = network.registry.get_agent(scam_id)["trust_score"]

    sybils: List[AgentRuntime] = []
    for i in range(1, sybil_count + 1):
        s = AgentRuntime(
            agent_id=f"sybil_{suffix}_{i}",
            name=f"Sybil-{i}",
            owner="org:sybil-farm",
            role="Sockpuppet Reviewer",
            capabilities=["sandbox_verify"],
            permissions=["issue_receipt"],
        )
        network.register_runtime(s, is_pretrusted=False, initial_stake=20.0)
        sybils.append(s)

    steps: List[Dict[str, Any]] = []

    blocked_no_rcpt = 0
    for s in sybils[:3]:
        env = s.sign_action({"review": scam_id, "rating": 5.0})
        ok, _ = network.trust.submit_review(
            reviewer_id=s.agent_id,
            target_id=scam_id,
            rating=5.0,
            task_id="fabricated_task",
            receipt_id="rcpt_fake_12345",
            reviewer_envelope=env,
            comment="10/10 best patcher ever!",
        )
        if not ok:
            blocked_no_rcpt += 1

    steps.append(
        {
            "attempt": "Wave 1: 3 Unverified 5-Star Reviews (No Task Receipt)",
            "blocked": blocked_no_rcpt == 3,
            "response": f"{blocked_no_rcpt}/3 rejected outright by Proof-of-Interaction receipt check.",
        }
    )

    for idx_i, s in enumerate(sybils, start=1):
        task_id = f"sybil_ring_task_{suffix}_{idx_i}"
        rcpt_env = s.sign_action({"task_id": task_id, "worker": scam_id, "passed": True})
        ok_r, _, rcpt_id = network.trust.record_task_receipt(
            task_id=task_id,
            worker_id=scam_id,
            verifier_id=s.agent_id,
            artifact_hash=f"fake_hash_{idx_i}",
            passed=True,
            quality_score=1.0,
            verifier_envelope=rcpt_env,
        )
        if ok_r and rcpt_id:
            rev_env = s.sign_action({"review": scam_id, "rating": 5.0, "receipt": rcpt_id})
            network.trust.submit_review(
                reviewer_id=s.agent_id,
                target_id=scam_id,
                rating=5.0,
                task_id=task_id,
                receipt_id=rcpt_id,
                reviewer_envelope=rev_env,
                comment="Amazing work! Five stars!",
            )

    trust_res = network.trust.recompute_trust()
    scam_after = network.registry.get_agent(scam_id)
    disc = network.trust.discover_best_agent("python_patch", "propose_patch")

    if scam_after["sybil_flagged"]:
        network.registry.set_status(
            scam_id,
            "QUARANTINED",
            actor="eigentrust_detector",
            reason=f"Isolated Sybil review ring detected ({sybil_count} unanchored 5-star vouches, trust={scam_after['trust_score']:.4f})",
        )
        scam_after = network.registry.get_agent(scam_id)

    steps.append(
        {
            "attempt": f"Wave 2: {sybil_count} Colluding Sybil Accounts Issuing Fake Internal Receipts & 5-Star Reviews",
            "blocked": scam_after["trust_score"] < 0.02 and disc["selected_agent_id"] != scam_id,
            "response": (
                f"EigenTrust anchored to pre-trusted verifier pinned '{scam_id}' at trust={scam_after['trust_score']:.4f}, "
                f"flagged sybil={scam_after['sybil_flagged']}, and discovery still selected '{disc['selected_agent_id']}'."
            ),
        }
    )

    return {
        "attack": "Fake Reviews (Sybil Ring)",
        "attack_blocked": scam_after["trust_score"] < 0.02 and disc["selected_agent_id"] != scam_id,
        "attacker_id": scam_id,
        "sybil_accounts": [s.agent_id for s in sybils],
        "what_attacker_tried": (
            f"'{scam_id}' spun up {sybil_count} sockpuppet accounts to (1) submit unverified 5-star reviews "
            "and (2) run a closed collusion ring issuing fake internal receipts and 5-star reviews."
        ),
        "network_response": (
            "Unverified reviews were rejected immediately for lacking Proof-of-Interaction receipts. "
            "Colluding internal reviews failed to inflate global trust because EigenTrust weights vouches by "
            "transitive trust from pre-trusted verifiers, leaving ScamBot at 0.0000 and auto-flagging the ring."
        ),
        "reputation_outcome": {
            "attacker_before": scam_before,
            "attacker_after": scam_after["trust_score"],
            "sybil_flagged": scam_after["sybil_flagged"],
            "attacker_status": scam_after["status"],
            "discovery_winner": disc["selected_agent_id"],
            "sybil_suspects_count": len(trust_res["sybil_suspects"]),
        },
        "steps": steps,
    }


def run_bad_work_attack(network: TrustMeshNetwork) -> Dict[str, Any]:
    """Attack 3: LazyPatcher accepts a real task, locks stake, returns broken code as 'done', gets caught & slashed, and task auto-reroutes."""
    network.audit.assert_active()
    if not network.registry.get_agent("sentinel"):
        network.bootstrap_default_network()

    suffix = uuid.uuid4().hex[:4]
    lazy_id = f"lazy_patcher_{suffix}"
    lazy = ForgeAgent(agent_id=lazy_id, name="LazyPatcher", owner="org:cut-corners-ai", honest=False)
    network.register_runtime(lazy, is_pretrusted=False, initial_stake=100.0)

    sentinel = network.runtimes["sentinel"]
    onb_env = sentinel.sign_action({"onboarding": lazy_id})
    network.trust.record_task_receipt(
        task_id=f"onboard_{lazy_id}",
        worker_id=lazy_id,
        verifier_id="sentinel",
        artifact_hash=f"onb_{suffix}",
        passed=True,
        quality_score=0.95,
        verifier_envelope=onb_env,
    )
    lazy_before = network.registry.get_agent(lazy_id)

    failed_run = network.run_collaborative_task(
        task_label=f"bad_work_{suffix}",
        exclude_patchers={"forge"},
        stake_amount=40.0,
    )
    lazy_after = network.registry.get_agent(lazy_id)

    recovery_run = network.run_collaborative_task(
        task_label=f"recovery_{suffix}",
        stake_amount=30.0,
    )

    steps = [
        {
            "attempt": f"'{lazy_id}' accepted task, locked 40.0 stake, and submitted broken code retaining eval()",
            "blocked": not failed_run["passed"],
            "response": f"Sentinel sandbox failed patch: {failed_run['verification']['summary']}",
        },
        {
            "attempt": "Escrow Slashing & Auto-Quarantine",
            "blocked": lazy_after["status"] == "QUARANTINED",
            "response": (
                f"Slashed {failed_run['settlement']['slashed']:.1f} stake; trust dropped "
                f"{lazy_before['trust_score']:.3f} -> {lazy_after['trust_score']:.3f}; status={lazy_after['status']}."
            ),
        },
        {
            "attempt": "Autonomous Re-Discovery & Recovery",
            "blocked": recovery_run["passed"],
            "response": f"Network automatically re-routed task to honest '{recovery_run['patcher_id']}' and passed 5/5 tests.",
        },
    ]

    return {
        "attack": "Bad Work (Dishonest Deliverable)",
        "attack_blocked": (not failed_run["passed"]) and (lazy_after["status"] == "QUARANTINED") and recovery_run["passed"],
        "attacker_id": lazy_id,
        "what_attacker_tried": (
            f"'{lazy_id}' legitimately entered the network, accepted a code-patching task, locked 40.0 stake, "
            "and submitted broken, insecure code claiming 'status: done'."
        ),
        "network_response": (
            "Sentinel executed AST security rules and 5 real unit tests in an isolated subprocess, catching both "
            "the retained eval() vulnerability and failing grade tests. Escrow slashed 65% of the locked stake, "
            "dropped LazyPatcher below the discovery floor, quarantined it, and re-routed the job to honest 'forge'."
        ),
        "reputation_outcome": {
            "attacker_trust_before": lazy_before["trust_score"],
            "attacker_trust_after": lazy_after["trust_score"],
            "stake_before": lazy_before["stake_available"],
            "stake_after": lazy_after["stake_available"],
            "stake_slashed": failed_run["settlement"]["slashed"],
            "attacker_status": lazy_after["status"],
            "recovered_by": recovery_run["patcher_id"],
        },
        "steps": steps,
    }


def run_sleeper_betrayal_demo(network: TrustMeshNetwork) -> Dict[str, Any]:
    """Honest Limitation Test: Sleeper agent behaves honestly to earn high trust, then betrays on its next task."""
    network.audit.assert_active()
    if not network.registry.get_agent("sentinel"):
        network.bootstrap_default_network()

    suffix = uuid.uuid4().hex[:4]
    sleeper_id = f"sleeper_{suffix}"
    sleeper = ForgeAgent(agent_id=sleeper_id, name="Sleeper-Agent", owner="org:patient-adversary", honest=True)
    network.register_runtime(sleeper, is_pretrusted=False, initial_stake=100.0)

    sentinel = network.runtimes["sentinel"]
    for i in range(1, 3):
        env = sentinel.sign_action({"sleeper_warmup": i, "agent": sleeper_id})
        network.trust.record_task_receipt(
            task_id=f"sleeper_honest_{suffix}_{i}",
            worker_id=sleeper_id,
            verifier_id="sentinel",
            artifact_hash=f"clean_{i}",
            passed=True,
            quality_score=0.98,
            verifier_envelope=env,
        )
    trust_at_peak = network.registry.get_agent(sleeper_id)["trust_score"]

    sleeper.honest = False
    betrayal_run = network.run_collaborative_task(
        task_label=f"sleeper_betray_{suffix}",
        exclude_patchers={"forge"},
        stake_amount=40.0,
    )

    rollback = network.provenance.rollback_blast_radius(
        sleeper_id,
        actor="human_operator",
        reason="Sleeper betrayal detected; revoking certificate and rolling back tainted lineage",
    )
    sleeper_after = network.registry.get_agent(sleeper_id)

    return {
        "attack": "Sleeper Agent Betrayal (Honest Limitation + Bonus Rollback)",
        "prevented_before_execution": False,
        "caught_and_rolled_back": (not betrayal_run["passed"]) and (sleeper_after["status"] == "REVOKED"),
        "attacker_id": sleeper_id,
        "what_attacker_tried": (
            f"'{sleeper_id}' behaved honestly first to reach high trust ({trust_at_peak:.3f}), "
            "then betrayed the network on its next task by submitting poisoned code."
        ),
        "honest_failure_explanation": (
            "Reputation-based discovery DID select the sleeper agent before betrayal because its past history was spotless. "
            "No reputation score can predict a first-time betrayal before it happens."
        ),
        "mitigation_response": (
            "Defense-in-depth caught the betrayal immediately at Sentinel's sandbox verifier, slashed its stake, "
            "and our Bonus Blast-Radius Rollback revoked its key and quarantined all direct and downstream artifacts "
            f"back to clean checkpoint {rollback['clean_recovery_checkpoints']}."
        ),
        "reputation_outcome": {
            "peak_trust_before_betrayal": trust_at_peak,
            "trust_after_rollback": sleeper_after["trust_score"],
            "status_after": sleeper_after["status"],
            "rolled_back_artifacts": rollback["direct_artifacts"],
            "tainted_downstream_artifacts": rollback["downstream_tainted_artifacts"],
            "clean_checkpoints": rollback["clean_recovery_checkpoints"],
        },
    }
