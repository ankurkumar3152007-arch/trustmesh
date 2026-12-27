"""SQLite persistence, hash-chained tamper-evident audit log, replay guard, and human kill switch."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.crypto import sha256_hex

GENESIS_HASH = "0" * 64


class NetworkHaltedError(RuntimeError):
    """Raised when an agent attempts an action while paused or killed by a human."""


class Database:
    """Thread-safe SQLite wrapper using WAL mode."""

    def __init__(self, db_path: str | Path = "trustmesh.db") -> None:
        self.db_path = str(db_path)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS system_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    kill_switch INTEGER NOT NULL DEFAULT 0,
                    paused INTEGER NOT NULL DEFAULT 0,
                    updated_by TEXT NOT NULL DEFAULT 'system',
                    reason TEXT NOT NULL DEFAULT 'Initialized',
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    role TEXT NOT NULL,
                    capabilities_json TEXT NOT NULL,
                    permissions_json TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    card_signature TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    is_pretrusted INTEGER NOT NULL DEFAULT 0,
                    stake_available REAL NOT NULL DEFAULT 100.0,
                    stake_locked REAL NOT NULL DEFAULT 0.0,
                    trust_score REAL NOT NULL DEFAULT 0.0,
                    sybil_flagged INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS nonces (
                    agent_id TEXT PRIMARY KEY,
                    last_nonce INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS task_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    verifier_id TEXT NOT NULL,
                    artifact_hash TEXT NOT NULL,
                    passed INTEGER NOT NULL,
                    quality_score REAL NOT NULL,
                    verifier_signature TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS reviews (
                    review_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    reviewer_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    rating REAL NOT NULL,
                    task_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    comment TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS artifacts (
                    artifact_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    producer_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    parent_artifact_ids_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'VALID',
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )
            cur.execute(
                """
                INSERT OR IGNORE INTO system_state (id, kill_switch, paused, updated_by, reason, updated_at)
                VALUES (1, 0, 0, 'system', 'Network initialized', ?)
                """,
                (round(time.time(), 3),),
            )
            self.conn.commit()

    def reset(self) -> None:
        """Clear all tables cleanly for fresh demos or attack resets."""
        with self.lock:
            cur = self.conn.cursor()
            for table in ("audit_log", "agents", "nonces", "task_receipts", "reviews", "artifacts"):
                cur.execute(f"DELETE FROM {table}")
            cur.execute("DELETE FROM sqlite_sequence WHERE name IN ('audit_log', 'reviews')")
            cur.execute(
                """
                UPDATE system_state
                SET kill_switch = 0, paused = 0, updated_by = 'system',
                    reason = 'Network reset', updated_at = ?
                WHERE id = 1
                """,
                (round(time.time(), 3),),
            )
            self.conn.commit()

    def close(self) -> None:
        with self.lock:
            self.conn.close()


class AuditLedger:
    """Manages hash-chained audit logs, replay nonces, and human kill-switch controls."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def log(
        self,
        actor: str,
        action: str,
        target: str,
        decision: str,
        reason: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append a tamper-evident entry linked to the previous entry hash."""
        ts = round(time.time(), 3)
        details_obj = details or {}
        details_json = json.dumps(details_obj, sort_keys=True)

        with self.db.lock:
            cur = self.db.conn.cursor()
            row = cur.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row else GENESIS_HASH

            hash_material = {
                "timestamp": ts,
                "actor": actor,
                "action": action,
                "target": target,
                "decision": decision,
                "reason": reason,
                "details_json": details_json,
                "prev_hash": prev_hash,
            }
            entry_hash = sha256_hex(hash_material)

            cur.execute(
                """
                INSERT INTO audit_log
                (timestamp, actor, action, target, decision, reason, details_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, actor, action, target, decision, reason, details_json, prev_hash, entry_hash),
            )
            entry_id = cur.lastrowid
            self.db.conn.commit()

        return {
            "id": entry_id,
            "timestamp": ts,
            "actor": actor,
            "action": action,
            "target": target,
            "decision": decision,
            "reason": reason,
            "details": details_obj,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def get_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Return newest-first audit entries."""
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            results.append(
                {
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "actor": r["actor"],
                    "action": r["action"],
                    "target": r["target"],
                    "decision": r["decision"],
                    "reason": r["reason"],
                    "details": json.loads(r["details_json"]),
                    "prev_hash": r["prev_hash"],
                    "entry_hash": r["entry_hash"],
                }
            )
        return results

    def verify_chain(self) -> Dict[str, Any]:
        """Verify cryptographic continuity of the entire audit log."""
        with self.db.lock:
            rows = self.db.conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()

        expected_prev = GENESIS_HASH
        for r in rows:
            if r["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked": r["id"],
                    "error": f"Broken chain link at entry {r['id']}",
                }
            material = {
                "timestamp": r["timestamp"],
                "actor": r["actor"],
                "action": r["action"],
                "target": r["target"],
                "decision": r["decision"],
                "reason": r["reason"],
                "details_json": r["details_json"],
                "prev_hash": r["prev_hash"],
            }
            computed = sha256_hex(material)
            if computed != r["entry_hash"]:
                return {
                    "valid": False,
                    "checked": r["id"],
                    "error": f"Tampered payload detected at entry {r['id']}",
                }
            expected_prev = r["entry_hash"]

        return {"valid": True, "checked": len(rows), "error": None}

    def get_system_state(self) -> Dict[str, Any]:
        """Return current global kill-switch and pause state."""
        with self.db.lock:
            row = self.db.conn.execute("SELECT * FROM system_state WHERE id = 1").fetchone()
        return {
            "kill_switch": bool(row["kill_switch"]),
            "paused": bool(row["paused"]),
            "updated_by": row["updated_by"],
            "reason": row["reason"],
            "updated_at": row["updated_at"],
        }

    def set_kill_switch(self, active: bool, actor: str = "human_operator", reason: str = "") -> Dict[str, Any]:
        """Engage or disengage the emergency global kill switch."""
        msg = reason or ("Emergency kill switch engaged" if active else "Kill switch cleared")
        with self.db.lock:
            self.db.conn.execute(
                """
                UPDATE system_state
                SET kill_switch = ?, updated_by = ?, reason = ?, updated_at = ?
                WHERE id = 1
                """,
                (1 if active else 0, actor, msg, round(time.time(), 3)),
            )
            self.db.conn.commit()
        self.log(
            actor=actor,
            action="KILL_SWITCH",
            target="network",
            decision="HALTED" if active else "RESUMED",
            reason=msg,
        )
        return self.get_system_state()

    def set_paused(self, paused: bool, actor: str = "human_operator", reason: str = "") -> Dict[str, Any]:
        """Pause or resume agent operations."""
        msg = reason or ("Network paused by human" if paused else "Network resumed by human")
        with self.db.lock:
            self.db.conn.execute(
                """
                UPDATE system_state
                SET paused = ?, updated_by = ?, reason = ?, updated_at = ?
                WHERE id = 1
                """,
                (1 if paused else 0, actor, msg, round(time.time(), 3)),
            )
            self.db.conn.commit()
        self.log(
            actor=actor,
            action="PAUSE_NETWORK",
            target="network",
            decision="PAUSED" if paused else "RESUMED",
            reason=msg,
        )
        return self.get_system_state()

    def assert_active(self) -> None:
        """Raise NetworkHaltedError if a human has halted or paused the network."""
        state = self.get_system_state()
        if state["kill_switch"]:
            raise NetworkHaltedError(f"Global kill switch active: {state['reason']}")
        if state["paused"]:
            raise NetworkHaltedError(f"Network paused by human: {state['reason']}")

    def check_and_advance_nonce(self, agent_id: str, nonce: int) -> bool:
        """Enforce strictly increasing nonces per agent to block replay attacks."""
        if not isinstance(nonce, int) or nonce <= 0:
            return False
        with self.db.lock:
            cur = self.db.conn.cursor()
            row = cur.execute(
                "SELECT last_nonce FROM nonces WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            last_nonce = row["last_nonce"] if row else 0
            if nonce <= last_nonce:
                return False
            cur.execute(
                """
                INSERT INTO nonces (agent_id, last_nonce) VALUES (?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET last_nonce = excluded.last_nonce
                """,
                (agent_id, nonce),
            )
            self.db.conn.commit()
            return True
