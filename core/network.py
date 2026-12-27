"""High-level TrustMesh orchestrator tying registry, trust, provenance, and collaborative pipeline."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from agents.base import AgentRuntime
from agents.pipeline import ForgeAgent, ScoutAgent, SentinelAgent
from agents.sample_target import BUGGY_GRADING_MODULE
from core.audit import AuditLedger, Database
from core.crypto import sha256_hex
from core.registry import AgentRegistry
from core.rollback import ProvenanceManager
from core.trust import TrustEngine


class TrustMeshNetwork:
    """Complete self-contained TrustMesh runtime used by CLI, tests, and FastAPI UI."""

    def __init__(self, db_path: str | Path = "trustmesh.db") -> None:
        self.db = Database(db_path)
        self.audit = AuditLedger(self.db)
        self.registry = AgentRegistry(self.db, self.audit)
        self.trust = TrustEngine(self.db, self.audit, self.registry)
        self.provenance = ProvenanceManager(self.db, self.audit, self.registry)
        self.runtimes: Dict[str, AgentRuntime] = {}

    def close(self) -> None:
        self.db.close()

    def register_runtime(
        self,
        runtime: AgentRuntime,
        is_pretrusted: bool = False,
        initial_stake: float = 100.0,
    ) -> bool:
        ok, _ = runtime.register(self.registry, is_pretrusted=is_pretrusted, initial_stake=initial_stake)
        if ok:
            self.runtimes[runtime.agent_id] = runtime
        return ok

    def bootstrap_default_network(self) -> Dict[str, Any]:
        """Reset DB and initialize the 3 core agents with verifiable genesis trust."""
        self.db.reset()
        self.runtimes.clear()

        sentinel = SentinelAgent()
        scout = ScoutAgent()
        forge = ForgeAgent(honest=True)

        self.register_runtime(sentinel, is_pretrusted=True, initial_stake=150.0)
        self.register_runtime(scout, is_pretrusted=False, initial_stake=100.0)
        self.register_runtime(forge, is_pretrusted=False, initial_stake=100.0)

        for worker_id in ("scout", "forge"):
            env = sentinel.sign_action({"event": "genesis_onboarding", "worker": worker_id})
            self.trust.record_task_receipt(
                task_id=f"genesis_{worker_id}",
                worker_id=worker_id,
                verifier_id="sentinel",
                artifact_hash=sha256_hex({"genesis": worker_id}),
                passed=True,
                quality_score=0.90,
                verifier_envelope=env,
            )

        return self.get_snapshot()

    def run_collaborative_task(
        self,
        source_code: str = BUGGY_GRADING_MODULE,
        task_label: str = "grading_module_patch",
        exclude_patchers: Optional[Set[str]] = None,
        stake_amount: float = 30.0,
    ) -> Dict[str, Any]:
        """Run the full 3-agent autonomous workflow: Discover -> Audit -> Patch -> Sandbox Verify."""
        self.audit.assert_active()
        task_id = f"task_{task_label}_{uuid.uuid4().hex[:6]}"
        timeline: List[Dict[str, Any]] = []

        # STEP 1: Autonomous Discovery of Auditor
        disc_audit = self.trust.discover_best_agent("python_audit", "read_code", min_stake=10.0)
        auditor_id = disc_audit["selected_agent_id"]
        if not auditor_id or auditor_id not in self.runtimes:
            return {"ok": False, "task_id": task_id, "error": "No eligible auditor agent available", "timeline": timeline}

        auditor: ScoutAgent = self.runtimes[auditor_id]  # type: ignore[assignment]
        audit_env = auditor.sign_action({"task_id": task_id, "stage": "audit"})
        ok, msg = self.registry.authorize_envelope(audit_env, required_permission="read_code", action_name="AUDIT_CODE")
        if not ok:
            return {"ok": False, "task_id": task_id, "error": msg, "timeline": timeline}

        audit_report = auditor.analyze_source(source_code)
        audit_art_id = f"art_{task_id}_audit"
        audit_artifact = self.provenance.record_artifact(
            artifact_id=audit_art_id,
            task_id=task_id,
            producer_id=auditor_id,
            stage="audit",
            payload=audit_report,
            parent_artifact_ids=[],
        )
        timeline.append(
            {
                "step": 1,
                "stage": "DISCOVER_AND_AUDIT",
                "agent_id": auditor_id,
                "discovery": disc_audit,
                "summary": f"{auditor_id} discovered autonomously and detected {audit_report['defect_count']} defects via AST.",
                "artifact_id": audit_art_id,
                "findings": audit_report["findings"],
            }
        )

        # STEP 2: Autonomous Discovery of Patcher + Escrow Stake Lock
        disc_patch = self.trust.discover_best_agent(
            "python_patch", "propose_patch", min_stake=stake_amount, exclude_ids=exclude_patchers
        )
        patcher_id = disc_patch["selected_agent_id"]
        if not patcher_id or patcher_id not in self.runtimes:
            return {"ok": False, "task_id": task_id, "error": "No eligible patcher agent available", "timeline": timeline}

        patcher: ForgeAgent = self.runtimes[patcher_id]  # type: ignore[assignment]
        ok_stake, msg_stake = self.trust.lock_stake(patcher_id, stake_amount, task_id)
        if not ok_stake:
            return {"ok": False, "task_id": task_id, "error": msg_stake, "timeline": timeline}

        patch_env = patcher.sign_action({"task_id": task_id, "stage": "patch", "parent": audit_art_id})
        ok, msg = self.registry.authorize_envelope(patch_env, required_permission="propose_patch", action_name="SUBMIT_PATCH")
        if not ok:
            return {"ok": False, "task_id": task_id, "error": msg, "timeline": timeline}

        patch_result = patcher.produce_patch(audit_report)
        patch_art_id = f"art_{task_id}_patch"
        patch_artifact = self.provenance.record_artifact(
            artifact_id=patch_art_id,
            task_id=task_id,
            producer_id=patcher_id,
            stage="patch",
            payload=patch_result,
            parent_artifact_ids=[audit_art_id],
        )
        timeline.append(
            {
                "step": 2,
                "stage": "DISCOVER_AND_PATCH",
                "agent_id": patcher_id,
                "discovery": disc_patch,
                "stake_locked": stake_amount,
                "summary": f"{patcher_id} discovered autonomously, locked {stake_amount:.1f} stake, and submitted signed patch.",
                "artifact_id": patch_art_id,
            }
        )

        # STEP 3: Autonomous Discovery of Verifier + Real Sandbox Test Execution
        disc_verify = self.trust.discover_best_agent("sandbox_verify", "run_sandbox_tests", min_stake=10.0)
        verifier_id = disc_verify["selected_agent_id"]
        if not verifier_id or verifier_id not in self.runtimes:
            return {"ok": False, "task_id": task_id, "error": "No eligible verifier agent available", "timeline": timeline}

        verifier: SentinelAgent = self.runtimes[verifier_id]  # type: ignore[assignment]
        verify_env = verifier.sign_action({"task_id": task_id, "stage": "verify", "parent": patch_art_id})
        ok, msg = self.registry.authorize_envelope(
            verify_env, required_permission="run_sandbox_tests", action_name="SANDBOX_VERIFY"
        )
        if not ok:
            return {"ok": False, "task_id": task_id, "error": msg, "timeline": timeline}

        verification = verifier.verify_patch(patch_result["patched_code"])
        verify_art_id = f"art_{task_id}_verify"
        self.provenance.record_artifact(
            artifact_id=verify_art_id,
            task_id=task_id,
            producer_id=verifier_id,
            stage="verify",
            payload=verification,
            parent_artifact_ids=[patch_art_id],
        )

        settlement = self.trust.settle_stake(patcher_id, task_id, passed=verification["passed"], amount=stake_amount)

        rcpt_env = verifier.sign_action({"task_id": task_id, "worker": patcher_id, "passed": verification["passed"]})
        _, _, patch_rcpt_id = self.trust.record_task_receipt(
            task_id=task_id,
            worker_id=patcher_id,
            verifier_id=verifier_id,
            artifact_hash=patch_artifact["content_hash"],
            passed=verification["passed"],
            quality_score=verification["quality_score"],
            verifier_envelope=rcpt_env,
        )

        audit_rcpt_env = verifier.sign_action({"task_id": task_id, "worker": auditor_id, "passed": True})
        self.trust.record_task_receipt(
            task_id=f"{task_id}_audit",
            worker_id=auditor_id,
            verifier_id=verifier_id,
            artifact_hash=audit_artifact["content_hash"],
            passed=True,
            quality_score=0.95,
            verifier_envelope=audit_rcpt_env,
        )

        if patch_rcpt_id:
            rating = 5.0 if verification["passed"] else 1.0
            rev_env = verifier.sign_action({"review": patcher_id, "rating": rating, "receipt": patch_rcpt_id})
            self.trust.submit_review(
                reviewer_id=verifier_id,
                target_id=patcher_id,
                rating=rating,
                task_id=task_id,
                receipt_id=patch_rcpt_id,
                reviewer_envelope=rev_env,
                comment=verification["summary"],
            )

        timeline.append(
            {
                "step": 3,
                "stage": "SANDBOX_VERIFY_AND_SETTLE",
                "agent_id": verifier_id,
                "discovery": disc_verify,
                "passed": verification["passed"],
                "summary": verification["summary"],
                "settlement": settlement,
                "receipt_id": patch_rcpt_id,
                "artifact_id": verify_art_id,
            }
        )

        return {
            "ok": verification["passed"],
            "task_id": task_id,
            "auditor_id": auditor_id,
            "patcher_id": patcher_id,
            "verifier_id": verifier_id,
            "passed": verification["passed"],
            "verification": verification,
            "settlement": settlement,
            "timeline": timeline,
            "artifacts": [audit_art_id, patch_art_id, verify_art_id],
        }

    def get_snapshot(self) -> Dict[str, Any]:
        """Return full network state for UI graph, metrics, and audit viewer."""
        trust_graph = self.trust.recompute_trust()
        return {
            "system_state": self.audit.get_system_state(),
            "chain_integrity": self.audit.verify_chain(),
            "agents": self.registry.list_agents(),
            "edges": trust_graph["edges"],
            "sybil_suspects": trust_graph["sybil_suspects"],
            "artifacts": self.provenance.list_artifacts(),
            "audit_logs": self.audit.get_logs(limit=60),
        }
