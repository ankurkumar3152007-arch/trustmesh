"""Zero-UI command-line runner so judges can test teamwork, all 3 attacks, and rollback in 1 command."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from attacks.scenarios import (
    run_bad_work_attack,
    run_fake_reviews_attack,
    run_impersonation_attack,
    run_sleeper_betrayal_demo,
)
from core.network import TrustMeshNetwork


def _banner(title: str) -> None:
    print("\n" + "=" * 72)
    print(f"  {title}")
    print("=" * 72)


def _print_json(data: dict) -> None:
    print(json.dumps(data, indent=2))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="TrustMesh CLI — Autonomous AI Agent Social Network & Attack Simulator"
    )
    parser.add_argument(
        "command",
        choices=["task", "impersonation", "fake-reviews", "bad-work", "sleeper", "all"],
        help="Scenario to run",
    )
    parser.add_argument("--db", default="trustmesh_cli.db", help="SQLite DB path")
    args = parser.parse_args()

    db_path = Path(args.db)
    net = TrustMeshNetwork(db_path=db_path)
    net.bootstrap_default_network()

    try:
        if args.command in ("task", "all"):
            _banner("3-AGENT COLLABORATIVE TASK (Scout -> Forge -> Sentinel)")
            res = net.run_collaborative_task()
            print(f"Task ID : {res['task_id']}")
            print(f"Team    : Auditor={res['auditor_id']} -> Patcher={res['patcher_id']} -> Verifier={res['verifier_id']}")
            print(f"Passed  : {res['passed']} ({res['verification']['summary']})")
            for step in res["timeline"]:
                print(f"  [Step {step['step']}] {step['stage']} ({step['agent_id']}): {step['summary']}")

        if args.command in ("impersonation", "all"):
            _banner("ATTACK 1: IMPERSONATION (Key Spoofing + Card Hijack + Replay)")
            _print_json(run_impersonation_attack(net))

        if args.command in ("fake-reviews", "all"):
            _banner("ATTACK 2: FAKE REVIEWS (Unverified Flood + Colluding Sybil Ring)")
            _print_json(run_fake_reviews_attack(net))

        if args.command in ("bad-work", "all"):
            _banner("ATTACK 3: BAD WORK (Broken Patch -> Slashing -> Quarantine -> Re-Route)")
            _print_json(run_bad_work_attack(net))

        if args.command in ("sleeper", "all"):
            _banner("HONEST EDGE CASE + BONUS: SLEEPER BETRAYAL & BLAST-RADIUS ROLLBACK")
            _print_json(run_sleeper_betrayal_demo(net))

        _banner("AUDIT LEDGER CRYPTOGRAPHIC INTEGRITY CHECK")
        integrity = net.audit.verify_chain()
        print(f"Hash-Chain Valid: {integrity['valid']} | Entries Verified: {integrity['checked']}")
        return 0 if integrity["valid"] else 1
    finally:
        net.close()


if __name__ == "__main__":
    sys.exit(main())
