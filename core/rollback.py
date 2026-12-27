"""BONUS FEATURE: Artifact Provenance DAG & Blast-Radius Rollback."""

from __future__ import annotations

import json
import time
from collections import deque
from typing import Any, Dict, List, Optional, Set

from core.audit import AuditLedger, Database
from core.crypto import sha256_hex
from core.registry import AgentRegistry


class ProvenanceManager:
    """Tracks artifact lineage so revoking a bad agent rolls back all downstream tainted outputs."""

    def __init__(self, db: Database, audit: AuditLedger, registry: AgentRegistry) -> None:
        self.db = db
        self.audit = audit
        self.registry = registry

    def record_artifact(
        self,
        artifact_id: str,
        task_id: str,
        producer_id: str,
        stage: str,
        payload: Dict[str, Any],
        parent_artifact_ids: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Store an artifact with its SHA-256 hash and upstream parent lineage."""
        parents = parent_artifact_ids or []
        content_hash = sha256_hex(payload)
        ts = round(time.time(), 3)

        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT OR REPLACE INTO artifacts (
                    artifact_id, task_id, producer_id, stage,
                    content_hash, parent_artifact_ids_json, status, payload_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'VALID', ?, ?)
                """,
                (
                    artifact_id,
                    task_id,
                    producer_id,
                    stage,
                    content_hash,
                    json.dumps(parents),
                    json.dumps(payload, sort_keys=True),
                    ts,
                ),
            )
            self.db.conn.commit()

        self.audit.log(
            actor=producer_id,
            action="RECORD_ARTIFACT",
            target=artifact_id,
            decision="VALID",
            reason=f"Recorded stage='{stage}' artifact for task '{task_id}'",
            details={"content_hash": content_hash, "parents": parents},
        )
        return {
            "artifact_id": artifact_id,
            "task_id": task_id,
            "producer_id": producer_id,
            "stage": stage,
            "content_hash": content_hash,
            "parent_artifact_ids": parents,
            "status": "VALID",
            "payload": payload,
        }

    def list_artifacts(self, task_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.db.lock:
            if task_id:
                rows = self.db.conn.execute(
                    "SELECT * FROM artifacts WHERE task_id = ? ORDER BY created_at ASC",
                    (task_id,),
                ).fetchall()
            else:
                rows = self.db.conn.execute(
                    "SELECT * FROM artifacts ORDER BY created_at ASC"
                ).fetchall()
        return [
            {
                "artifact_id": r["artifact_id"],
                "task_id": r["task_id"],
                "producer_id": r["producer_id"],
                "stage": r["stage"],
                "content_hash": r["content_hash"],
                "parent_artifact_ids": json.loads(r["parent_artifact_ids_json"]),
                "status": r["status"],
                "payload": json.loads(r["payload_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def trace_blast_radius(self, compromised_agent_id: str) -> Dict[str, Any]:
        """Traverse the provenance DAG to find all direct and downstream artifacts."""
        artifacts = self.list_artifacts()
        children_map: Dict[str, List[str]] = {}
        by_id: Dict[str, Dict[str, Any]] = {}

        for art in artifacts:
            aid = art["artifact_id"]
            by_id[aid] = art
            for pid in art["parent_artifact_ids"]:
                children_map.setdefault(pid, []).append(aid)

        direct_ids: Set[str] = {
            art["artifact_id"]
            for art in artifacts
            if art["producer_id"] == compromised_agent_id
        }

        downstream_ids: Set[str] = set()
        queue = deque(direct_ids)
        visited = set(direct_ids)

        while queue:
            curr = queue.popleft()
            for child in children_map.get(curr, []):
                if child not in visited:
                    visited.add(child)
                    downstream_ids.add(child)
                    queue.append(child)

        clean_checkpoints: Set[str] = set()
        for did in direct_ids:
            for pid in by_id[did]["parent_artifact_ids"]:
                if pid not in direct_ids and pid not in downstream_ids:
                    clean_checkpoints.add(pid)

        return {
            "compromised_agent_id": compromised_agent_id,
            "direct_artifacts": sorted(direct_ids),
            "downstream_tainted_artifacts": sorted(downstream_ids),
            "clean_recovery_checkpoints": sorted(clean_checkpoints),
            "affected_tasks": sorted({by_id[x]["task_id"] for x in (direct_ids | downstream_ids)}),
        }

    def rollback_blast_radius(
        self,
        compromised_agent_id: str,
        actor: str = "human_operator",
        reason: str = "Compromised agent revoked and blast radius rolled back",
    ) -> Dict[str, Any]:
        """Revoke agent, roll back direct outputs, taint downstream outputs, and return recovery points."""
        blast = self.trace_blast_radius(compromised_agent_id)
        self.registry.set_status(compromised_agent_id, "REVOKED", actor=actor, reason=reason)

        with self.db.lock:
            for aid in blast["direct_artifacts"]:
                self.db.conn.execute(
                    "UPDATE artifacts SET status = 'ROLLED_BACK' WHERE artifact_id = ?",
                    (aid,),
                )
            for aid in blast["downstream_tainted_artifacts"]:
                self.db.conn.execute(
                    "UPDATE artifacts SET status = 'TAINTED' WHERE artifact_id = ?",
                    (aid,),
                )
            self.db.conn.commit()

        self.audit.log(
            actor=actor,
            action="BLAST_RADIUS_ROLLBACK",
            target=compromised_agent_id,
            decision="ROLLED_BACK",
            reason=reason,
            details=blast,
        )
        return blast
