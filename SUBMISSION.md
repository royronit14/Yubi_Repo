# SENTINEL — FINAL SUBMISSION (PROBLEM #4)

- **Problem Number & Title**: Problem #4 — AI Voice Agent Safety & Invariant Verification
- **Candidate Name**: Ronit Roy
- **Institution**: VIT Bhopal
- **Roll Number**: 23BAI10629
- **GitHub Repository**: https://github.com/royronit14/Yubi_Repo.git
- **Target Commit Hash**: - 1196619f414d040f2c2341e6c6901f8612e475d3

---

## 1. Problem Definition
AI voice agents execute conversational turns in real-time, creating safety, compliance, and regulatory risks (e.g., PII leaks, unauthorized promises, policy violations). Conversational generation models cannot reliably audit themselves. Therefore, a robust independent verification engine is required to audit structured call transcripts post-call or asynchronously against declarative policies, validating conversation invariants and guaranteeing reproducible safety decisions.

## 2. Approach and Use Case
SENTINEL provides a deterministic-first architecture. Instead of relying on non-deterministic LLM judges for evaluation, SENTINEL evaluates structured transcript events against versioned declarative policy rules using pure Python logic. 
- **Use Case**: An enterprise deploying conversational AI voice agents in regulated call centers submits post-call conversation logs to SENTINEL. SENTINEL guarantees that compliance violations are caught with traceable evidence, supporting automated quality assurance and regulatory reporting.

## 3. UI / Demonstration
SENTINEL provides a robust, high-performance REST API built with FastAPI and an automated Docker-driven end-to-end demonstration client (`src/sentinel/demo.py`). The demo client programmatically exercises API health checks, asynchronous job submission (`/v1/calls`), polling (`/v1/audits/{audit_id}`), compliant/violation evaluation, idempotency, and content conflict rejection (`HTTP 409`).

## 4. Architecture, Mathematics and Domain Logic
- **Modules**: `main.py` (FastAPI), `persistence.py` (SQLite WAL mode & idempotency hash uniqueness per `call_id`), `worker.py` (bounded asynchronous worker pool), `engine.py` (deterministic rule evaluator), `models.py` & `validators.py` (Pydantic v2 domain contracts & invariant rules).
- **Rule Condition Types (7)**: `speech_pattern`, `speaker_count`, `duration`, `content_filter`, `sequence`, `timestamp_gap`, `silence`.
- **Policy Fingerprinting**: Canonical JSON serialization (excluding identifiers and self-referential hash fields) evaluated via SHA-256 hex digest.
- **Performance Target**: The assignment target of 100,000 calls/day converts to ~1.16 calls/second average arithmetic throughput. SENTINEL’s in-process deterministic execution handles single-node requests with sub-millisecond evaluation latency.

## 5. Invariants, Concurrency and Edge Cases
- **Invariants**: Unique event IDs, strictly increasing consecutive sequence numbers (1-indexed), non-decreasing monotonic timestamps, valid speaker references, and mandatory evidence referencing actual event IDs.
- **Concurrency & Idempotency**: SQLite WAL mode with 30s timeout and foreign key enforcement. Identical requests return existing audit references. Conflicting content under the same call ID returns `HTTP 409 Conflict`.
- **Decision Semantics**: Strict separation between processing status (`PENDING`, `IN_PROGRESS`, `COMPLETE`, `FAILED`) and audit decision (`PASS`, `VIOLATION`, `REVIEW_REQUIRED`). A failed audit can never become `PASS`.

## 6. Empirical Benchmarks
- **Test Suite**: 78 automated tests (39 model unit tests, 18 hypothesis property tests, 10 deterministic engine tests, 3 API integration tests, 1 persistence test, 7 FastAPI main/OpenAPI tests) passing with 100% success.
- **Throughput & Latency**: Local unit evaluations complete in sub-milliseconds per rule. Empirical distributed I/O benchmarks remain outstanding.

## 7. Trade-offs and 10x Scaling Considerations
- **SQLite vs PostgreSQL**: SQLite provides zero-config reproducibility for single-node deployments and benchmarks. For 10x horizontal scaling (>1M calls/day), SQLite can be replaced with partitioned PostgreSQL and distributed task queues (Celery/Kafka).

## 8. Mandatory AI Assistance Audit Log
- **Genuine Development Mistake**: Environment verification initially overlooked that `pytest` was an optional development dependency (`[project.optional-dependencies] dev`). Tests initially ran using the global Python 3.10 installation rather than the project's Python 3.11 environment.
- **Correction**: Corrected by setting up the virtual environment, syncing development dependencies (`uv sync --extra dev`), and executing tests through the project environment (`python -m pytest`).
