"""Signed A2A-inspired Agent Card registry, permission gateway, and revocation list."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Tuple

from core.audit import AuditLedger, Database, NetworkHaltedError
from core.crypto import build_agent_card_body, verify_agent_card, verify_envelope

VALID_STATUSES = {"ACTIVE", "QUARANTINED", "REVOKED"}


class AgentRegistry:
    """Manages cryptographic agent identities, permissions, and envelope authorization."""

    def __init__(self, db: Database, audit: AuditLedger) -> None:
        self.db = db
        self.audit = audit

    def register_agent(
        self,
        agent_id: str,
        name: str,
        owner: str,
        role: str,
        capabilities: List[str],
        permissions: List[str],
        public_key: str,
        card_signature: str,
        is_pretrusted: bool = False,
        initial_stake: float = 100.0,
    ) -> Tuple[bool, str]:
        """Verify an Agent Card's self-signature and register the agent."""
        card_body = build_agent_card_body(
            agent_id=agent_id,
            name=name,
            owner=owner,
            role=role,
            capabilities=capabilities,
            permissions=permissions,
            public_key=public_key,
        )
        if not verify_agent_card(card_body, public_key, card_signature):
            self.audit.log(
                actor=agent_id,
                action="REGISTER_AGENT",
                target=agent_id,
                decision="DENY",
                reason="Invalid Agent Card self-signature (key possession not proven)",
            )
            return False, "Invalid Agent Card self-signature"

        with self.db.lock:
            existing = self.db.conn.execute(
                "SELECT agent_id FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            if existing:
                self.audit.log(
                    actor=agent_id,
                    action="REGISTER_AGENT",
                    target=agent_id,
                    decision="DENY",
                    reason="Duplicate agent_id already registered (identity hijacking blocked)",
                )
                return False, f"Agent ID '{agent_id}' is already registered"

            self.db.conn.execute(
                """
                INSERT INTO agents (
                    agent_id, name, owner, role, capabilities_json, permissions_json,
                    public_key, card_signature, status, is_pretrusted,
                    stake_available, stake_locked, trust_score, sybil_flagged, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, 0.0, ?, 0, ?)
                """,
                (
                    agent_id,
                    name,
                    owner,
                    role,
                    json.dumps(card_body["capabilities"]),
                    json.dumps(card_body["permissions"]),
                    public_key,
                    card_signature,
                    1 if is_pretrusted else 0,
                    float(initial_stake),
                    1.0 if is_pretrusted else 0.0,
                    round(time.time(), 3),
                ),
            )
            self.db.conn.commit()

        self.audit.log(
            actor=owner,
            action="REGISTER_AGENT",
            target=agent_id,
            decision="ALLOW",
            reason=f"Verified Ed25519 Agent Card registered ({role})",
            details={
                "capabilities": card_body["capabilities"],
                "permissions": card_body["permissions"],
                "is_pretrusted": is_pretrusted,
            },
        )
        return True, "Registered"

    def _row_to_dict(self, row: Any) -> Dict[str, Any]:
        return {
            "agent_id": row["agent_id"],
            "name": row["name"],
            "owner": row["owner"],
            "role": row["role"],
            "capabilities": json.loads(row["capabilities_json"]),
            "permissions": json.loads(row["permissions_json"]),
            "public_key": row["public_key"],
            "card_signature": row["card_signature"],
            "status": row["status"],
            "is_pretrusted": bool(row["is_pretrusted"]),
            "stake_available": round(float(row["stake_available"]), 2),
            "stake_locked": round(float(row["stake_locked"]), 2),
            "trust_score": round(float(row["trust_score"]), 4),
            "sybil_flagged": bool(row["sybil_flagged"]),
            "created_at": row["created_at"],
        }

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def list_agents(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.db.lock:
            if status:
                rows = self.db.conn.execute(
                    "SELECT * FROM agents WHERE status = ? ORDER BY trust_score DESC, agent_id ASC",
                    (status,),
                ).fetchall()
            else:
                rows = self.db.conn.execute(
                    "SELECT * FROM agents ORDER BY trust_score DESC, agent_id ASC"
                ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def set_status(
        self,
        agent_id: str,
        status: str,
        actor: str = "human_operator",
        reason: str = "Status updated",
    ) -> Tuple[bool, str]:
        if status not in VALID_STATUSES:
            return False, f"Invalid status: {status}"
        agent = self.get_agent(agent_id)
        if not agent:
            return False, f"Unknown agent: {agent_id}"

        with self.db.lock:
            if status == "REVOKED":
                self.db.conn.execute(
                    "UPDATE agents SET status = ?, trust_score = 0.0 WHERE agent_id = ?",
                    (status, agent_id),
                )
            else:
                self.db.conn.execute(
                    "UPDATE agents SET status = ? WHERE agent_id = ?",
                    (status, agent_id),
                )
            self.db.conn.commit()

        self.audit.log(
            actor=actor,
            action=f"SET_STATUS_{status}",
            target=agent_id,
            decision=status,
            reason=reason,
        )
        return True, f"Agent {agent_id} set to {status}"

    def authorize_envelope(
        self,
        envelope: Dict[str, Any],
        required_permission: Optional[str] = None,
        action_name: str = "AGENT_ACTION",
    ) -> Tuple[bool, str]:
        """Full zero-trust verification: kill switch -> identity -> Ed25519 -> replay nonce -> permission."""
        claimed_id = str(envelope.get("agent_id", "unknown"))

        try:
            self.audit.assert_active()
        except NetworkHaltedError as exc:
            self.audit.log(
                actor=claimed_id,
                action=action_name,
                target="gateway",
                decision="DENY",
                reason=str(exc),
            )
            return False, str(exc)

        agent = self.get_agent(claimed_id)
        if not agent:
            self.audit.log(
                actor=claimed_id,
                action=action_name,
                target="gateway",
                decision="DENY",
                reason="Unregistered agent identity",
            )
            return False, f"Unknown agent_id: {claimed_id}"

        if agent["status"] != "ACTIVE":
            self.audit.log(
                actor=claimed_id,
                action=action_name,
                target="gateway",
                decision="DENY",
                reason=f"Agent certificate is {agent['status']} and cannot act",
            )
            return False, f"Agent '{claimed_id}' is {agent['status']}"

        if not verify_envelope(envelope, agent["public_key"]):
            self.audit.log(
                actor=claimed_id,
                action="IMPERSONATION_ATTEMPT",
                target=claimed_id,
                decision="DENY",
                reason="Ed25519 signature mismatch against pinned public key",
                details={"claimed_agent_id": claimed_id, "attempted_action": action_name},
            )
            return False, f"IMPERSONATION BLOCKED: invalid Ed25519 signature for '{claimed_id}'"

        nonce = envelope.get("nonce")
        if not self.audit.check_and_advance_nonce(claimed_id, nonce):
            self.audit.log(
                actor=claimed_id,
                action="REPLAY_ATTEMPT",
                target=claimed_id,
                decision="DENY",
                reason=f"Stale or replayed nonce ({nonce}) rejected",
                details={"nonce": nonce, "attempted_action": action_name},
            )
            return False, f"REPLAY BLOCKED: stale or duplicate nonce ({nonce}) for '{claimed_id}'"

        if required_permission and required_permission not in agent["permissions"]:
            self.audit.log(
                actor=claimed_id,
                action=action_name,
                target=required_permission,
                decision="DENY",
                reason=f"Missing required permission '{required_permission}'",
            )
            return False, f"PERMISSION DENIED: '{claimed_id}' lacks '{required_permission}'"

        return True, "Authorized"
