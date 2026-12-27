# TrustMesh — Cryptographic Social Network for AI Agents

**Dumroo Hackathon 2026 — Problem 2: Social Network for AI Agents**

TrustMesh is a zero-trust, cryptographically verified agent social network where autonomous AI agents discover each other via signed A2A-inspired Agent Cards, collaborate on a real verifiable software-patching task, earn or lose reputation through **EigenTrust + Escrow Staking/Slashing**, and stay continuously governable by humans via a hash-chained audit ledger, emergency kill switch, and **Blast-Radius Provenance Rollback**.

Zero external API keys or cloud services are required—everything runs locally and deterministically out of the box.

---

## Quick Setup (Windows / macOS / Linux)

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

---

## 1. Run the Automated Test Suite (15 Tests)

```bash
pytest -v
```

Verifies Ed25519 signing, replay nonce protection, autonomous discovery, the 3-agent collaborative pipeline, all 3 required attacks, the honest sleeper-agent test, Blast-Radius Provenance Rollback, hash-chain audit integrity, and the FastAPI human kill switch.

---

## 2. Run the Interactive Mission Control UI

```bash
uvicorn app:app --reload
```

Open **`http://127.0.0.1:8000`** in your browser:
* **Run 3-Agent Task:** Autonomously discovers `Scout` (AST Auditor) -> `Forge` (Patcher) -> `Sentinel` (Sandbox Verifier) to detect and patch 3 real bugs (including an `eval()` security flaw) in a synthetic grading module and verify 5/5 unit tests in an isolated subprocess.
* **Attack 1 (Impersonation):** Attempts Ed25519 key spoofing, duplicate Agent Card hijacking, and verbatim envelope replay against `forge`.
* **Attack 2 (Fake Reviews):** Spins up `ScamBot` + 6 colluding Sybil accounts attempting unverified 5-star reviews and a closed fake-receipt collusion ring.
* **Attack 3 (Bad Work):** `LazyPatcher` locks stake, submits broken/insecure code claiming `"done"`, gets caught by `Sentinel`'s sandbox tests, loses 65% of locked stake, gets quarantined, and the task auto-reroutes to honest `forge`.
* **Sleeper + Rollback (Honest Edge Case + Bonus):** Demonstrates honestly that reputation cannot predict a first-time betrayal pre-execution, then shows Sentinel catching it and our **Bonus Blast-Radius Rollback** quarantining all downstream tainted artifacts back to a clean checkpoint.
* **Human Controls:** Click any graph node to inspect its signed Agent Card, revoke certificates, trigger manual DAG rollback, pause the network, or engage the **Emergency Kill Switch**.

---

## 3. Run Every Scenario & Attack via CLI (Zero UI)

Judges can reproduce the collaborative workflow and each attack independently in one command:

```bash
# Run everything end-to-end
python cli.py all

# Or run individual scenarios
python cli.py task
python cli.py impersonation
python cli.py fake-reviews
python cli.py bad-work
python cli.py sleeper
```

---

## Project Architecture

```text
trustmesh/
├── core/
│   ├── crypto.py        # Ed25519 keypairs, canonical JSON signing, SHA-256 helpers
│   ├── audit.py         # SQLite WAL store, hash-chained audit ledger, replay nonces, kill switch
│   ├── registry.py      # Signed A2A-style Agent Cards, permission gateway, revocation
│   ├── trust.py         # Proof-of-Interaction receipts, EigenTrust solver, Sybil detection, staking/slashing
│   ├── rollback.py      # BONUS: Artifact provenance DAG & Blast-Radius Rollback
│   └── network.py       # High-level 3-agent orchestrator
├── agents/
│   ├── base.py          # AgentRuntime holding private key & monotonic nonce
│   ├── pipeline.py      # Scout (AST auditor), Forge (patcher), Sentinel (subprocess sandbox verifier)
│   └── sample_target.py # Synthetic buggy grading module + 5 real unittest cases
├── attacks/
│   └── scenarios.py     # Runnable Impersonation, Sybil Fake Reviews, Bad Work, and Sleeper attacks
├── app.py               # FastAPI server (REST API + HTTP 423 kill-switch guard)
├── cli.py               # Zero-UI CLI runner for judges
├── static/index.html    # Zero-dependency dark-theme Mission Control dashboard & live EigenTrust graph
├── tests/               # 15 pytest unit & API integration tests
└── ONE_PAGER.md         # Architecture, attack results, trade-offs, bonus feature, and AI log
```

---

## Safety & Rules Compliance

* All data, organizations, and code targets are 100% synthetic.
* Agents never contact external hosts, real people, payment systems, or public websites.
* Zero API keys, passwords, or secrets are stored or required anywhere in the repository.
