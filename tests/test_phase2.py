"""Phase 2 end-to-end tests: 3-agent collaborative pipeline, all 3 attacks, sleeper edge case, and kill switch."""

from __future__ import annotations

import pytest

from attacks.scenarios import (
    run_bad_work_attack,
    run_fake_reviews_attack,
    run_impersonation_attack,
    run_sleeper_betrayal_demo,
)
from core.audit import NetworkHaltedError
from core.network import TrustMeshNetwork


def test_three_agent_collaborative_pipeline(tmp_path):
    net = TrustMeshNetwork(tmp_path / "e2e_task.db")
    net.bootstrap_default_network()

    res = net.run_collaborative_task()
    assert res["ok"] is True
    assert res["passed"] is True
    assert res["auditor_id"] == "scout"
    assert res["patcher_id"] == "forge"
    assert res["verifier_id"] == "sentinel"
    assert len(res["timeline"]) == 3
    assert res["timeline"][0]["findings"]
    assert net.audit.verify_chain()["valid"] is True
    net.close()


def test_attack_1_impersonation(tmp_path):
    net = TrustMeshNetwork(tmp_path / "e2e_imp.db")
    net.bootstrap_default_network()

    report = run_impersonation_attack(net)
    assert report["attack_blocked"] is True
    assert report["reputation_outcome"]["attacker_status"] == "REVOKED"
    assert report["reputation_outcome"]["attacker_after"] == 0.0
    assert report["reputation_outcome"]["target_after"] > 0.25
    assert net.audit.verify_chain()["valid"] is True
    net.close()


def test_attack_2_fake_reviews_sybil(tmp_path):
    net = TrustMeshNetwork(tmp_path / "e2e_sybil.db")
    net.bootstrap_default_network()

    report = run_fake_reviews_attack(net)
    assert report["attack_blocked"] is True
    assert report["reputation_outcome"]["attacker_after"] < 0.02
    assert report["reputation_outcome"]["sybil_flagged"] is True
    assert report["reputation_outcome"]["discovery_winner"] == "forge"
    assert net.audit.verify_chain()["valid"] is True
    net.close()


def test_attack_3_bad_work_and_recovery(tmp_path):
    net = TrustMeshNetwork(tmp_path / "e2e_badwork.db")
    net.bootstrap_default_network()

    report = run_bad_work_attack(net)
    assert report["attack_blocked"] is True
    assert report["reputation_outcome"]["stake_slashed"] > 0
    assert report["reputation_outcome"]["attacker_status"] == "QUARANTINED"
    assert report["reputation_outcome"]["recovered_by"] == "forge"
    assert net.audit.verify_chain()["valid"] is True
    net.close()


def test_sleeper_honest_limitation_and_blast_radius_rollback(tmp_path):
    net = TrustMeshNetwork(tmp_path / "e2e_sleeper.db")
    net.bootstrap_default_network()

    report = run_sleeper_betrayal_demo(net)
    assert report["prevented_before_execution"] is False
    assert report["caught_and_rolled_back"] is True
    assert report["reputation_outcome"]["status_after"] == "REVOKED"
    assert len(report["reputation_outcome"]["rolled_back_artifacts"]) >= 1
    assert len(report["reputation_outcome"]["tainted_downstream_artifacts"]) >= 1
    assert len(report["reputation_outcome"]["clean_checkpoints"]) >= 1
    assert net.audit.verify_chain()["valid"] is True
    net.close()


def test_human_kill_switch_stops_pipeline(tmp_path):
    net = TrustMeshNetwork(tmp_path / "e2e_kill.db")
    net.bootstrap_default_network()

    net.audit.set_kill_switch(True, actor="human_judge", reason="Stop all agents immediately")
    with pytest.raises(NetworkHaltedError):
        net.run_collaborative_task()
    net.close()
