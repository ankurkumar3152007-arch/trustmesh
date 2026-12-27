"""Phase 3 API integration tests using FastAPI TestClient."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app import create_app


def test_ui_and_snapshot_endpoints(tmp_path):
    client = TestClient(create_app(tmp_path / "api_ui.db"))

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "TrustMesh Mission Control" in r_home.text

    r_snap = client.get("/api/snapshot")
    assert r_snap.status_code == 200
    data = r_snap.json()
    assert data["chain_integrity"]["valid"] is True
    assert len(data["agents"]) == 3


def test_api_task_attacks_and_rollback(tmp_path):
    client = TestClient(create_app(tmp_path / "api_full.db"))

    # Run 3-agent collaborative task
    r_task = client.post("/api/task/run")
    assert r_task.status_code == 200
    assert r_task.json()["result"]["passed"] is True

    # Run all 3 required attacks + sleeper edge case
    for attack_name in ("impersonation", "fake-reviews", "bad-work"):
        r_atk = client.post(f"/api/attacks/{attack_name}")
        assert r_atk.status_code == 200
        assert r_atk.json()["report"]["attack_blocked"] is True

    r_sleep = client.post("/api/attacks/sleeper")
    assert r_sleep.status_code == 200
    assert r_sleep.json()["report"]["caught_and_rolled_back"] is True

    # Manual rollback endpoint on forge
    r_rb = client.post("/api/agents/forge/rollback")
    assert r_rb.status_code == 200
    assert r_rb.json()["ok"] is True

    # Chain stays cryptographically valid throughout
    r_chk = client.get("/api/audit/verify")
    assert r_chk.status_code == 200
    assert r_chk.json()["valid"] is True


def test_api_human_kill_switch_blocks_execution(tmp_path):
    client = TestClient(create_app(tmp_path / "api_kill.db"))

    r_on = client.post("/api/controls/kill-switch", json={"active": True, "reason": "Judge emergency stop"})
    assert r_on.status_code == 200
    assert r_on.json()["system_state"]["kill_switch"] is True

    # Task & attacks must be rejected with HTTP 423 Locked
    r_task = client.post("/api/task/run")
    assert r_task.status_code == 423

    r_atk = client.post("/api/attacks/impersonation")
    assert r_atk.status_code == 423

    # Clearing kill switch restores normal operation
    r_off = client.post("/api/controls/kill-switch", json={"active": False})
    assert r_off.status_code == 200
    assert client.post("/api/task/run").status_code == 200
