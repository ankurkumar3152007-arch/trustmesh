"""FastAPI server exposing TrustMesh Mission Control UI and REST APIs."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from attacks.scenarios import (
    run_bad_work_attack,
    run_fake_reviews_attack,
    run_impersonation_attack,
    run_sleeper_betrayal_demo,
)
from core.audit import NetworkHaltedError
from core.network import TrustMeshNetwork


class ToggleRequest(BaseModel):
    active: bool
    reason: str = ""


class StatusUpdateRequest(BaseModel):
    status: str
    reason: str = "Updated by human operator"


def create_app(db_path: str | Path = "trustmesh.db") -> FastAPI:
    """Application factory so both uvicorn and pytest get clean TrustMesh instances."""
    app = FastAPI(
        title="TrustMesh — Cryptographic Social Network for AI Agents",
        version="1.0.0",
    )
    network = TrustMeshNetwork(db_path=db_path)
    network.bootstrap_default_network()
    app.state.network = network

    static_index = Path(__file__).parent / "static" / "index.html"

    @app.get("/", include_in_schema=False)
    def serve_ui() -> FileResponse:
        if not static_index.exists():
            raise HTTPException(status_code=404, detail="UI static/index.html not found")
        return FileResponse(static_index)

    @app.get("/api/snapshot")
    def get_snapshot() -> Dict[str, Any]:
        return network.get_snapshot()

    @app.post("/api/reset")
    def reset_network() -> Dict[str, Any]:
        snapshot = network.bootstrap_default_network()
        return {"ok": True, "message": "Network reset to clean 3-agent genesis state", "snapshot": snapshot}

    @app.post("/api/task/run")
    def run_task() -> Dict[str, Any]:
        try:
            result = network.run_collaborative_task()
        except NetworkHaltedError as exc:
            raise HTTPException(status_code=423, detail=str(exc)) from exc
        return {"result": result, "snapshot": network.get_snapshot()}

    @app.post("/api/attacks/{attack_name}")
    def run_attack(attack_name: str) -> Dict[str, Any]:
        runners = {
            "impersonation": run_impersonation_attack,
            "fake-reviews": run_fake_reviews_attack,
            "bad-work": run_bad_work_attack,
            "sleeper": run_sleeper_betrayal_demo,
        }
        runner = runners.get(attack_name)
        if not runner:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown attack '{attack_name}'. Valid options: {list(runners.keys())}",
            )
        try:
            report = runner(network)
        except NetworkHaltedError as exc:
            raise HTTPException(status_code=423, detail=str(exc)) from exc
        return {"report": report, "snapshot": network.get_snapshot()}

    @app.post("/api/controls/kill-switch")
    def toggle_kill_switch(body: ToggleRequest) -> Dict[str, Any]:
        state = network.audit.set_kill_switch(
            active=body.active,
            actor="human_operator",
            reason=body.reason or ("Emergency kill switch engaged via UI" if body.active else "Kill switch cleared via UI"),
        )
        return {"system_state": state, "snapshot": network.get_snapshot()}

    @app.post("/api/controls/pause")
    def toggle_pause(body: ToggleRequest) -> Dict[str, Any]:
        state = network.audit.set_paused(
            paused=body.active,
            actor="human_operator",
            reason=body.reason or ("Network paused via UI" if body.active else "Network resumed via UI"),
        )
        return {"system_state": state, "snapshot": network.get_snapshot()}

    @app.post("/api/agents/{agent_id}/status")
    def update_agent_status(agent_id: str, body: StatusUpdateRequest) -> Dict[str, Any]:
        ok, msg = network.registry.set_status(
            agent_id=agent_id,
            status=body.status.upper(),
            actor="human_operator",
            reason=body.reason,
        )
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        return {"ok": True, "message": msg, "snapshot": network.get_snapshot()}

    @app.post("/api/agents/{agent_id}/rollback")
    def rollback_agent(agent_id: str) -> Dict[str, Any]:
        if not network.registry.get_agent(agent_id):
            raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found")
        blast = network.provenance.rollback_blast_radius(
            compromised_agent_id=agent_id,
            actor="human_operator",
            reason=f"Manual Blast-Radius Provenance Rollback triggered for '{agent_id}'",
        )
        return {"ok": True, "rollback": blast, "snapshot": network.get_snapshot()}

    @app.get("/api/audit/verify")
    def verify_audit_chain() -> Dict[str, Any]:
        return network.audit.verify_chain()

    return app


app = create_app(os.getenv("TRUSTMESH_DB", "trustmesh.db"))
