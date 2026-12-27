"""EigenTrust reputation solver, Proof-of-Interaction receipts, staking/slashing, and discovery."""

from __future__ import annotations

import math
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from core.audit import AuditLedger, Database
from core.registry import AgentRegistry


class TrustEngine:
    """Computes tamper-resistant reputation and executes transparent agent discovery."""

    ALPHA = 0.20
    ITERATIONS = 35
    DISCOVERY_TRUST_FLOOR = 0.25
    MIN_STAKE_FLOOR = 15.0

    def __init__(self, db: Database, audit: AuditLedger, registry: AgentRegistry) -> None:
        self.db = db
        self.audit = audit
        self.registry = registry

    def lock_stake(self, agent_id: str, amount: float, task_id: str) -> Tuple[bool, str]:
        """Lock reputation stake in escrow before accepting a task."""
        if amount <= 0:
            return False, "Stake amount must be positive"
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT status, stake_available, stake_locked FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if not row:
                return False, f"Unknown agent: {agent_id}"
            if row["status"] != "ACTIVE":
                return False, f"Agent {agent_id} is {row['status']}"
            if float(row["stake_available"]) < amount:
                return False, f"Insufficient available stake ({row['stake_available']:.2f} < {amount:.2f})"

            self.db.conn.execute(
                """
                UPDATE agents
                SET stake_available = stake_available - ?, stake_locked = stake_locked + ?
                WHERE agent_id = ?
                """,
                (amount, amount, agent_id),
            )
            self.db.conn.commit()

        self.audit.log(
            actor=agent_id,
            action="STAKE_LOCKED",
            target=task_id,
            decision="ALLOW",
            reason=f"Locked {amount:.2f} reputation stake in escrow",
            details={"amount": amount, "task_id": task_id},
        )
        return True, f"Locked {amount:.2f} stake"

    def settle_stake(
        self,
        agent_id: str,
        task_id: str,
        passed: bool,
        amount: float,
        slash_ratio: float = 0.65,
    ) -> Dict[str, Any]:
        """Release + reward stake on verified work, or slash stake on bad work."""
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT stake_available, stake_locked FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if not row:
                return {"ok": False, "reason": "Unknown agent"}

            locked = min(float(row["stake_locked"]), amount)
            if passed:
                reward = 5.0
                new_avail = min(200.0, float(row["stake_available"]) + locked + reward)
                new_locked = max(0.0, float(row["stake_locked"]) - locked)
                self.db.conn.execute(
                    "UPDATE agents SET stake_available = ?, stake_locked = ? WHERE agent_id = ?",
                    (new_avail, new_locked, agent_id),
                )
                self.db.conn.commit()
                self.audit.log(
                    actor="trust_escrow",
                    action="STAKE_RELEASED",
                    target=agent_id,
                    decision="REWARD",
                    reason=f"Verified work on {task_id}: returned {locked:.2f} + {reward:.2f} reward",
                    details={"task_id": task_id, "returned": locked, "reward": reward},
                )
                return {"ok": True, "slashed": 0.0, "reward": reward, "stake_available": round(new_avail, 2)}

            slashed = round(locked * slash_ratio, 2)
            returned = round(locked - slashed, 2)
            new_avail = max(0.0, float(row["stake_available"]) + returned)
            new_locked = max(0.0, float(row["stake_locked"]) - locked)
            self.db.conn.execute(
                "UPDATE agents SET stake_available = ?, stake_locked = ? WHERE agent_id = ?",
                (new_avail, new_locked, agent_id),
            )
            self.db.conn.commit()

        self.audit.log(
            actor="trust_escrow",
            action="STAKE_SLASHED",
            target=agent_id,
            decision="SLASH",
            reason=f"Bad work verified on {task_id}: slashed {slashed:.2f} stake",
            details={"task_id": task_id, "slashed": slashed, "returned": returned},
        )
        return {"ok": True, "slashed": slashed, "reward": 0.0, "stake_available": round(new_avail, 2)}

    def record_task_receipt(
        self,
        task_id: str,
        worker_id: str,
        verifier_id: str,
        artifact_hash: str,
        passed: bool,
        quality_score: float,
        verifier_envelope: Dict[str, Any],
    ) -> Tuple[bool, str, Optional[str]]:
        """Record a cryptographically signed Task Receipt and update EigenTrust scores."""
        if verifier_envelope.get("agent_id") != verifier_id:
            return False, "Verifier ID mismatch in envelope", None

        ok, msg = self.registry.authorize_envelope(
            verifier_envelope,
            required_permission="issue_receipt",
            action_name="ISSUE_RECEIPT",
        )
        if not ok:
            return False, msg, None

        receipt_id = f"rcpt_{uuid.uuid4().hex[:10]}"
        clamped_quality = max(0.0, min(1.0, float(quality_score)))
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO task_receipts (
                    receipt_id, task_id, worker_id, verifier_id,
                    artifact_hash, passed, quality_score, verifier_signature, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_id,
                    task_id,
                    worker_id,
                    verifier_id,
                    artifact_hash,
                    1 if passed else 0,
                    clamped_quality,
                    str(verifier_envelope["signature"]),
                    round(time.time(), 3),
                ),
            )
            self.db.conn.commit()

        self.audit.log(
            actor=verifier_id,
            action="TASK_RECEIPT",
            target=worker_id,
            decision="PASS" if passed else "FAIL",
            reason=f"Signed task receipt {receipt_id} for {task_id} (quality={clamped_quality:.2f})",
            details={"receipt_id": receipt_id, "task_id": task_id, "artifact_hash": artifact_hash},
        )

        self.recompute_trust()

        if not passed:
            worker = self.registry.get_agent(worker_id)
            if worker and (
                worker["trust_score"] < self.DISCOVERY_TRUST_FLOOR
                or worker["stake_available"] < self.MIN_STAKE_FLOOR
            ):
                self.registry.set_status(
                    worker_id,
                    "QUARANTINED",
                    actor="trust_engine",
                    reason=f"Auto-quarantined after failed verification on {task_id} (trust={worker['trust_score']:.3f})",
                )
                self.recompute_trust()

        return True, "Receipt recorded", receipt_id

    def submit_review(
        self,
        reviewer_id: str,
        target_id: str,
        rating: float,
        task_id: str,
        receipt_id: str,
        reviewer_envelope: Dict[str, Any],
        comment: str = "",
    ) -> Tuple[bool, str]:
        """Accept a peer review ONLY with a valid Proof-of-Interaction receipt."""
        if reviewer_envelope.get("agent_id") != reviewer_id:
            return False, "Reviewer ID mismatch in envelope"

        ok, msg = self.registry.authorize_envelope(
            reviewer_envelope,
            required_permission=None,
            action_name="SUBMIT_REVIEW",
        )
        if not ok:
            return False, msg

        if reviewer_id == target_id:
            self.audit.log(
                actor=reviewer_id,
                action="SUBMIT_REVIEW",
                target=target_id,
                decision="DENY",
                reason="Self-review prohibited",
            )
            return False, "Self-reviews are not allowed"

        if not (1.0 <= float(rating) <= 5.0):
            return False, "Rating must be between 1.0 and 5.0"

        with self.db.lock:
            receipt = self.db.conn.execute(
                "SELECT * FROM task_receipts WHERE receipt_id = ? AND task_id = ?",
                (receipt_id, task_id),
            ).fetchone()
            if not receipt:
                self.audit.log(
                    actor=reviewer_id,
                    action="FAKE_REVIEW_BLOCKED",
                    target=target_id,
                    decision="DENY",
                    reason=f"No valid Proof-of-Interaction receipt '{receipt_id}' for task '{task_id}'",
                )
                return False, "FAKE REVIEW BLOCKED: missing valid signed Proof-of-Interaction receipt"

            participants = {receipt["worker_id"], receipt["verifier_id"]}
            if reviewer_id not in participants or target_id not in participants:
                self.audit.log(
                    actor=reviewer_id,
                    action="FAKE_REVIEW_BLOCKED",
                    target=target_id,
                    decision="DENY",
                    reason="Reviewer and target did not both participate in referenced task receipt",
                )
                return False, "FAKE REVIEW BLOCKED: reviewer did not interact with target on that receipt"

            duplicate = self.db.conn.execute(
                "SELECT 1 FROM reviews WHERE reviewer_id = ? AND target_id = ? AND receipt_id = ?",
                (reviewer_id, target_id, receipt_id),
            ).fetchone()
            if duplicate:
                self.audit.log(
                    actor=reviewer_id,
                    action="FAKE_REVIEW_BLOCKED",
                    target=target_id,
                    decision="DENY",
                    reason="Duplicate review for the same task receipt blocked",
                )
                return False, "FAKE REVIEW BLOCKED: duplicate review for the same receipt"

            self.db.conn.execute(
                """
                INSERT INTO reviews (reviewer_id, target_id, rating, task_id, receipt_id, comment, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (reviewer_id, target_id, float(rating), task_id, receipt_id, comment, round(time.time(), 3)),
            )
            self.db.conn.commit()

        self.audit.log(
            actor=reviewer_id,
            action="SUBMIT_REVIEW",
            target=target_id,
            decision="ALLOW",
            reason=f"Receipt-backed review recorded ({rating:.1f}/5.0)",
            details={"receipt_id": receipt_id, "task_id": task_id, "rating": rating},
        )
        self.recompute_trust()
        return True, "Review recorded"

    def recompute_trust(self) -> Dict[str, Any]:
        """Run pure-Python EigenTrust power iteration and isolate entire Sybil collusion rings."""
        with self.db.lock:
            agent_rows = self.db.conn.execute("SELECT * FROM agents ORDER BY agent_id ASC").fetchall()
            receipt_rows = self.db.conn.execute("SELECT * FROM task_receipts").fetchall()
            review_rows = self.db.conn.execute("SELECT * FROM reviews").fetchall()

        if not agent_rows:
            return {"scores": {}, "sybil_suspects": [], "edges": []}

        agent_ids = [r["agent_id"] for r in agent_rows]
        idx = {aid: i for i, aid in enumerate(agent_ids)}
        n = len(agent_ids)
        status_map = {r["agent_id"]: r["status"] for r in agent_rows}
        pretrusted_map = {r["agent_id"]: bool(r["is_pretrusted"]) for r in agent_rows}

        pretrusted_indices = [
            i for i, r in enumerate(agent_rows)
            if r["is_pretrusted"] and r["status"] != "REVOKED"
        ]
        p = [0.0] * n
        if pretrusted_indices:
            weight = 1.0 / len(pretrusted_indices)
            for i in pretrusted_indices:
                p[i] = weight
        else:
            for i in range(n):
                p[i] = 1.0 / n

        S = [[0.0] * n for _ in range(n)]
        failed_counts: Dict[str, int] = {aid: 0 for aid in agent_ids}

        for rcpt in receipt_rows:
            w, v = rcpt["worker_id"], rcpt["verifier_id"]
            if w not in idx or v not in idx:
                continue
            if status_map[v] == "REVOKED":
                continue
            if rcpt["passed"]:
                q = max(0.1, float(rcpt["quality_score"]))
                S[idx[v]][idx[w]] += q
                if status_map[w] == "ACTIVE":
                    S[idx[w]][idx[v]] += 0.25 * q
            else:
                failed_counts[w] += 1
                S[idx[v]][idx[w]] = max(0.0, S[idx[v]][idx[w]] - 2.0)
                S[idx[w]][idx[v]] = 0.0

        for rev in review_rows:
            r_id, t_id = rev["reviewer_id"], rev["target_id"]
            if r_id not in idx or t_id not in idx:
                continue
            if status_map[r_id] == "REVOKED":
                continue
            normalized_rating = (float(rev["rating"]) - 2.0) / 3.0
            if normalized_rating > 0:
                S[idx[r_id]][idx[t_id]] += normalized_rating
            else:
                S[idx[r_id]][idx[t_id]] = max(0.0, S[idx[r_id]][idx[t_id]] + normalized_rating)

        C = [[0.0] * n for _ in range(n)]
        raw_edges: List[Dict[str, Any]] = []
        for i in range(n):
            damped = [math.log1p(v) if v > 0 else 0.0 for v in S[i]]
            row_sum = sum(damped)
            if row_sum > 0:
                for j in range(n):
                    C[i][j] = damped[j] / row_sum
                    if damped[j] > 0:
                        raw_edges.append(
                            {
                                "source": agent_ids[i],
                                "target": agent_ids[j],
                                "weight": round(C[i][j], 3),
                            }
                        )
            else:
                C[i] = list(p)

        t = list(p)
        for _ in range(self.ITERATIONS):
            next_t = [0.0] * n
            for j in range(n):
                incoming = 0.0
                for i in range(n):
                    incoming += t[i] * C[i][j]
                next_t[j] = (1.0 - self.ALPHA) * incoming + self.ALPHA * p[j]
            t = next_t

        peer_masses = [
            t[i] for i, aid in enumerate(agent_ids)
            if not pretrusted_map[aid] and status_map[aid] != "REVOKED"
        ]
        peer_denom = max(max(peer_masses) if peer_masses else 0.0, 0.05)

        scores: Dict[str, float] = {}
        for i, aid in enumerate(agent_ids):
            if status_map[aid] == "REVOKED":
                scores[aid] = 0.0
                continue
            if pretrusted_map[aid]:
                raw_norm = 1.0
            else:
                raw_norm = min(0.95, 0.85 * (t[i] / peer_denom))
            penalty = 0.25 ** failed_counts[aid]
            scores[aid] = round(min(1.0, raw_norm * penalty), 4)

        incoming_vouch_counts: Dict[str, Set[str]] = {aid: set() for aid in agent_ids}
        for rev in review_rows:
            if float(rev["rating"]) >= 4.0 and rev["target_id"] in incoming_vouch_counts:
                incoming_vouch_counts[rev["target_id"]].add(rev["reviewer_id"])
        for rcpt in receipt_rows:
            if rcpt["passed"] and rcpt["worker_id"] in incoming_vouch_counts:
                incoming_vouch_counts[rcpt["worker_id"]].add(rcpt["verifier_id"])

        sybil_targets: Set[str] = set()
        for r in agent_rows:
            aid = r["agent_id"]
            if r["is_pretrusted"] or status_map[aid] == "REVOKED":
                continue
            if len(incoming_vouch_counts[aid]) >= 2 and scores[aid] < 0.02:
                sybil_targets.add(aid)

        sybil_ring: Set[str] = set(sybil_targets)
        for target_id in sybil_targets:
            for voucher_id in incoming_vouch_counts[target_id]:
                if scores.get(voucher_id, 0.0) < 0.02 and status_map.get(voucher_id) != "REVOKED":
                    sybil_ring.add(voucher_id)

        sybil_suspects = sorted(sybil_ring)

        edges: List[Dict[str, Any]] = []
        for e in raw_edges:
            src, dst = e["source"], e["target"]
            is_sybil_pair = (src in sybil_ring) and (dst in sybil_ring)
            if is_sybil_pair:
                edges.append({**e, "kind": "sybil"})
            elif status_map[src] == "ACTIVE" and status_map[dst] == "ACTIVE" and scores[src] >= 0.05 and scores[dst] >= 0.05:
                edges.append({**e, "kind": "trust"})

        with self.db.lock:
            for aid, score in scores.items():
                is_sybil = 1 if aid in sybil_ring else 0
                self.db.conn.execute(
                    "UPDATE agents SET trust_score = ?, sybil_flagged = ? WHERE agent_id = ?",
                    (score, is_sybil, aid),
                )
            self.db.conn.commit()

        return {
            "scores": scores,
            "sybil_suspects": sybil_suspects,
            "edges": edges,
        }

    def discover_best_agent(
        self,
        required_capability: str,
        required_permission: str,
        min_stake: float = 10.0,
        exclude_ids: Optional[Set[str]] = None,
    ) -> Dict[str, Any]:
        """Autonomously rank and select the best qualified partner with full transparency."""
        self.audit.assert_active()
        excluded = exclude_ids or set()
        agents = self.registry.list_agents()
        candidates: List[Dict[str, Any]] = []

        for a in agents:
            aid = a["agent_id"]
            reason = None
            if aid in excluded:
                reason = "Excluded from this dispatch"
            elif a["status"] != "ACTIVE":
                reason = f"Status is {a['status']}"
            elif a["sybil_flagged"]:
                reason = "Flagged as Sybil review ring suspect"
            elif required_capability not in a["capabilities"]:
                reason = f"Missing capability '{required_capability}'"
            elif required_permission not in a["permissions"]:
                reason = f"Missing permission '{required_permission}'"
            elif a["trust_score"] < self.DISCOVERY_TRUST_FLOOR:
                reason = f"Trust {a['trust_score']:.3f} below floor {self.DISCOVERY_TRUST_FLOOR:.2f}"
            elif a["stake_available"] < min_stake:
                reason = f"Available stake {a['stake_available']:.1f} below minimum {min_stake:.1f}"

            stake_ratio = min(1.0, a["stake_available"] / 100.0)
            cap_match = 1.0 if required_capability in a["capabilities"] else 0.0
            discovery_score = round(
                0.50 * a["trust_score"] + 0.30 * cap_match + 0.20 * stake_ratio,
                4,
            )

            candidates.append(
                {
                    "agent_id": aid,
                    "name": a["name"],
                    "trust_score": a["trust_score"],
                    "stake_available": a["stake_available"],
                    "discovery_score": discovery_score if reason is None else 0.0,
                    "eligible": reason is None,
                    "rejection_reason": reason,
                }
            )

        eligible = [c for c in candidates if c["eligible"]]
        eligible.sort(key=lambda x: (-x["discovery_score"], -x["trust_score"], x["agent_id"]))
        selected = eligible[0]["agent_id"] if eligible else None

        self.audit.log(
            actor="discovery_router",
            action="DISCOVER_AGENT",
            target=selected or "NONE",
            decision="SELECTED" if selected else "NO_MATCH",
            reason=(
                f"Selected '{selected}' for capability='{required_capability}' (score={eligible[0]['discovery_score']:.3f})"
                if selected
                else f"No eligible agent found for capability='{required_capability}'"
            ),
            details={
                "required_capability": required_capability,
                "required_permission": required_permission,
                "candidates": candidates,
            },
        )
        return {
            "selected_agent_id": selected,
            "required_capability": required_capability,
            "candidates": candidates,
        }
