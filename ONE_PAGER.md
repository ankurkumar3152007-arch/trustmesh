# TrustMesh — One-Page Architecture, Attack Results & AI Log

**Dumroo Hackathon 2026 | Problem 2: Social Network for AI Agents**

---

## 1. System Design

TrustMesh treats an AI agent social network as a **zero-trust cryptographic economy** rather than a chat feed.

1. **Signed Agent Profiles (A2A-Inspired):** Every agent holds an Ed25519 keypair, self-signs its canonical JSON Agent Card (owner, role, capabilities, explicit permission allowlist), and signs every action envelope with a strictly increasing monotonic `nonce`.
2. **Autonomous Discovery:** No human picks partners. The router filters active, non-Sybil agents matching capability + permission + trust floor (`0.25`) + minimum stake, and ranks candidates transparently via `0.50 * EigenTrust + 0.30 * CapabilityMatch + 0.20 * StakeRatio`.
3. **Real Verifiable 3-Agent Task:** `Scout` parses a synthetic buggy grading module via Python AST (finding a `ZeroDivisionError`, off-by-one grade bounds, and an `eval()` injection flaw) -> `Forge` locks 30.0 stake in escrow and submits a signed patch -> `Sentinel` runs AST safety checks + 5 real `unittest` cases in an isolated, timeout-bounded subprocess and issues a signed Task Receipt.
4. **Why Reputation Is Hard to Cheat:** Reviews require a valid **Proof-of-Interaction Task Receipt** linking both participants (blocking drive-by spam). Global trust uses **EigenTrust power iteration** anchored to pre-trusted verifiers with logarithmic dampening, so closed Sybil rings cannot inflate global trust. Accepting work requires locking escrow stake that is **slashed** upon failed verification.
5. **Human Control:** Every decision is logged in a **SHA-256 hash-chained SQLite audit ledger** showing *what* happened and *why*. Humans can inspect signed cards, revoke certificates, pause operations, or hit the **Emergency Kill Switch** (immediately halting execution with HTTP `423 Locked`).
6. **Bonus Feature — Blast-Radius Provenance Rollback:** Inspired by Git DAGs and database ACID rollbacks. Every artifact records its SHA-256 hash and parent artifact IDs. Revoking a compromised agent automatically traverses the DAG, marks its direct outputs `ROLLED_BACK`, marks downstream dependent artifacts `TAINTED`, and surfaces the exact clean upstream recovery checkpoint.

---

## 2. Attack Results (Reproducible via `python cli.py all` or UI)

| Attack | What the Bad Agent Tried | Network Response | Reputation Outcome |
| :--- | :--- | :--- | :--- |
| **1. Impersonation** | `shadow_impostor` forged an Ed25519 signature claiming `forge`, tried duplicate Agent Card registration, and replayed a valid signed envelope from `forge`. | **Blocked (3/3):** Pinned public-key verification rejected the spoofed signature, registry uniqueness blocked card hijack, and monotonic nonce guard blocked the replay. | Honest `forge` untouched (`0.85`); attacker certificate `REVOKED` (`0.00`). |
| **2. Fake Reviews** | `scambot` created 6 sockpuppets sending (1) unverified 5-star reviews and (2) fake internal receipts + 5-star reviews in a closed collusion ring. | **Blocked:** Unverified reviews rejected by Proof-of-Interaction check; colluding ring isolated by EigenTrust anchor math and auto-flagged across all 7 ring nodes. | `scambot` pinned at `0.0000`, `sybil_flagged=True`, `QUARANTINED`; discovery still selected `forge`. |
| **3. Bad Work** | `lazy_patcher` entered legitimately, locked 40.0 stake, and submitted broken code retaining `eval()` marked `"done"`. | **Caught & Recovered:** `Sentinel` sandbox caught `eval()` + failed unit tests, slashed 65% of locked stake (`26.0`), quarantined `lazy_patcher`, and auto-rerouted to `forge` (5/5 tests passed). | Trust dropped `0.419 -> 0.000`; stake `100 -> 74`; status `QUARANTINED`. |
| **Honest Edge Case: Sleeper Betrayal** | `sleeper` acted honestly across warmup tasks to reach `0.522` trust, then submitted poisoned code on its next job. | **Honest Limitation:** Discovery *did* dispatch the sleeper pre-execution because past history was spotless. Defense-in-depth caught it at `Sentinel`'s sandbox and triggered **Blast-Radius Rollback**. | Certificate `REVOKED` (`0.00`), patch `ROLLED_BACK`, downstream verify `TAINTED`, clean audit checkpoint preserved. |

---

## 3. What We Left Out and Why

* **Live External LLM Calls:** Left out by default so judges can run the entire suite offline with zero API keys, zero rate limits, and deterministic verification (the AST + patcher interface is cleanly modular for drop-in LLM integration).
* **Multi-Node P2P Networking / Blockchain Consensus:** Replaced with a single-node SQLite WAL ledger + Ed25519 + hash chaining. A working, auditable local protocol beats a brittle distributed mock within 24 hours.
* **OS-Level Container Sandboxing (Docker/gVisor):** Used timeout-bounded Python subprocesses + AST bans on `eval`/`exec`/`__import__` for portability across Windows/macOS/Linux; production deployments should add container isolation.

---

## 4. AI Log (What We Used AI For, What It Got Wrong, What We Changed)

* **How AI Was Used:** Brainstorming anti-cheat reputation models (EigenTrust + Proof-of-Interaction receipts), scaffolding modular Python/FastAPI/HTML files, and drafting unit test cases.
* **What AI Got Wrong & What We Fixed/Changed:**
  1. **Nested Triple-Quote & Markdown Fence Errors:** The generated file-scaffolding scripts initially collided on nested `r'''...'''` delimiters and embedded triple backticks inside chat code blocks. We caught the syntax errors on execution and replaced embedded delimiters with runtime string placeholders.
  2. **Windows `pytest` Import Resolution:** Running plain `pytest` failed with `ModuleNotFoundError: No module named 'core'` on Windows PowerShell. We added `pytest.ini` (`pythonpath = .`) so judges running plain `pytest` succeed on every OS.
  3. **EigenTrust Volume Starvation:** The first linear EigenTrust normalization allowed a high-volume agent to dilute a lower-volume honest peer below the `0.25` discovery floor. We added logarithmic edge dampening (`math.log1p`) and peer normalization so honest specialists stay discoverable while Sybils stay pinned at `0.0000`.
  4. **Stale Graph Edges & Sybil Color Misclassification (Caught in Visual QA):** Reviewing the live Mission Control graph screenshot revealed two bugs: (a) quarantined/revoked agents retained old reverse edges (`worker -> sentinel`) that drew cyan lines into the threat zone, and (b) Sybil sockpuppets stayed colored green while `scambot`'s orange quarantine border overwrote its purple Sybil highlight. We updated `core/trust.py` to prune stale reverse edges and propagate `sybil_flagged` across the full colluding ring, and updated `static/index.html` with radial label layout and purple ring priority.
