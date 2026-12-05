# SENTINEL

## AI Voice Agent Safety & Invariant Verification Engine
> **Yubi Engineering Challenge — Problem #4**  
> **Candidate**: Ronit Roy  
> **Institution**: VIT Bhopal  
> **Repository**: [https://github.com/royronit14/Yubi_Repo.git](https://github.com/royronit14/Yubi_Repo.git)

---

## Executive Overview

As AI voice agents are deployed across regulated customer-facing operations, ensuring conversational safety, regulatory compliance, and protocol adherence is paramount. Conversations generated in real time cannot reliably audit themselves. 

**SENTINEL** is a high-assurance, deterministic safety-auditing software system designed to evaluate structured AI voice-agent call transcripts against declarative, versioned safety policies. Rather than depending on non-deterministic LLM judges, SENTINEL enforces pure-Python deterministic verification, SHA-256 policy fingerprinting, evidence-backed findings, SQLite-backed idempotency, and strict decision semantics.

---

## Problem Definition and Design Philosophy

SENTINEL separates conversational generation from independent verification. 
- **Core Philosophy**: A verification system must be *deterministic-first*. Identical transcripts evaluated against identical policy versions must always yield identical audit outcomes.
- **Fail-Safe Invariant**: SENTINEL guarantees that a system will **never** report `PASS` when required validation is incomplete, a confirmed violation exists, or background processing has failed.

---

## Key Capabilities

- **Structured Transcript Validation**: Enforces event uniqueness, sequence continuity, monotonic timestamps, and valid speaker references.
- **Declarative Versioned Policies**: Rules and thresholds reside in configuration, not code.
- **Seven Supported Rule Condition Types**:
  1. `speech_pattern`: Detects forbidden or unauthorized phrasing.
  2. `speaker_count`: Verifies expected speaker participation bounds.
  3. `duration`: Checks event or call duration limits.
  4. `content_filter`: Detects sensitive PII or prohibited terms (passwords, credit cards, SSNs, secrets).
  5. `sequence`: Enforces strict consecutive event ordering.
  6. `timestamp_gap`: Flags excessive temporal gaps between utterances.
  7. `silence`: Detects excessive silence periods.
- **SHA-256 Policy Fingerprinting**: Computes deterministic canonical content hashes to ensure policy immutability and reproducibility.
- **Evidence-Backed Findings**: Every finding points directly to concrete transcript `event_id` and JSON field paths.
- **Strict Decision Semantics**: Explicit separation between processing status (`PENDING`, `IN_PROGRESS`, `COMPLETE`, `FAILED`) and audit decisions (`PASS`, `VIOLATION`, `REVIEW_REQUIRED`).
- **SQLite Persistence & Idempotency**: Durable record keeping with WAL mode, foreign keys, and atomic idempotency ensuring duplicate requests return existing audit IDs and conflicting content under the same call ID returns `HTTP 409 Conflict`.
- **Bounded Background Workers**: Asynchronous worker pool handling job execution safely and recovering stale tasks.
- **FastAPI REST Interface**: Production-ready asynchronous endpoints.

---

## Architecture

```mermaid
graph TD
    Client["Client / Demo"] -->|"POST /v1/calls"| API["FastAPI Ingestion"]
    API -->|"Validate Request"| Pydantic["Pydantic v2 Models"]
    Pydantic -->|"Compute Hash & Check Idempotency"| DB[("SQLite Database")]
    DB -->|"Enqueue Job"| Worker["Bounded Worker Pool"]
    Worker -->|"Claim Job"| Engine["Deterministic Audit Engine"]
    Engine -->|"Validate Transcript & Rules"| Rules["Rule Evaluators (7 Types)"]
    Rules -->|"Generate Evidence-Backed Findings"| Engine
    Engine -->|"Persist Result & Status"| DB
    Client -->|"GET /v1/audits/&#123;id&#125;"| API
    API -->|"Retrieve Result"| DB
```

---

## Core Domain and Decision Semantics

SENTINEL strictly decouples *processing status* from *audit decision*:
- **Processing Status**: `PENDING`, `IN_PROGRESS`, `COMPLETE`, `FAILED`.
- **Audit Decision**: `PASS`, `VIOLATION`, `REVIEW_REQUIRED`.
- **Invariant Rule**: A failed or incomplete audit can **never** become `PASS`.

---

## Policy Evaluation and Evidence

Policies are serialized into canonical JSON (excluding identifiers and self-referential hash fields) to compute cryptographic SHA-256 hashes (`get_version_hash()`). Findings aggregate all rule violations and tie every finding to immutable transcript event identifiers (`event_id`).

---

## Persistence, Idempotency, and Concurrency

Stored in SQLite using WAL mode (`PRAGMA journal_mode=WAL;`), foreign keys enabled (`PRAGMA foreign_keys=ON;`), and busy timeouts (`PRAGMA busy_timeout=5000;`). 
- **Idempotency**: Identical submissions for the same `call_id` return the existing audit reference (`202 Accepted`).
- **Conflict Handling**: Reusing an existing `call_id` with modified transcript content raises `DuplicateIdempotencyError`, resulting in `HTTP 409 Conflict`.

---

## API Reference

| Endpoint | Method | Description | Status Code |
|----------|--------|-------------|-------------|
| `/health` | GET | Liveness health check | 200 OK |
| `/ready` | GET | Database readiness check | 200 OK / 503 Service Unavailable |
| `/metrics` | GET | Operational audit metrics | 200 OK |
| `/v1/calls` | POST | Submit audit call asynchronously | 202 Accepted / 409 Conflict |
| `/v1/audits/{audit_id}` | GET | Retrieve audit processing status and findings | 200 OK / 404 Not Found |

### Example Request (`POST /v1/calls`)
```bash
curl -X POST "http://localhost:8000/v1/calls" \
  -H "Content-Type: application/json" \
  -d '{
    "call_id": "call_123",
    "transcript_events": [
      {
        "event_id": "evt_1",
        "call_id": "call_123",
        "speaker_id": "user_1",
        "timestamp_ms": 0,
        "content": "Hello",
        "sequence_number": 1
      }
    ],
    "policy": {
      "policy_id": "pol_1",
      "name": "Safety Policy",
      "version": "v1",
      "rules": [
        {
          "rule_id": "rule_1",
          "description": "Content filter",
          "condition_type": "content_filter",
          "severity": "high",
          "evidence_paths": ["$.content"]
        }
      ]
    }
  }'
```

---

## Technology Stack

- **Python 3.11**
- **FastAPI & Uvicorn**
- **Pydantic v2**
- **SQLite (stdlib)**
- **pytest & Hypothesis**
- **Ruff**
- **uv**
- **Docker & Docker Compose**

---

## Installation and Local Execution

```bash
# Prerequisites: Python 3.11 and uv
pip install uv

# Create virtual environment and sync dependencies
uv venv
uv sync --extra dev

# Run test suite
python -m pytest -v

# Start FastAPI application
uvicorn src.sentinel.main:app --reload
```

---

## Docker Compose Demonstration

To build and run the end-to-end containerized demonstration (API, worker pool, and demo client verifying compliance, violations, idempotency, and HTTP 409 conflict):

```bash
docker compose up --build --abort-on-container-exit --exit-code-from demo
```

---

## Testing and Verification

The test suite contains **78 tests** covering model validation, invariant property testing via Hypothesis, deterministic rule evaluation, persistence, idempotency, and API integration:

```bash
python -m pytest -v
```

---

## Repository Structure

```
sentinel/
├── src/
│   └── sentinel/
│       ├── core/
│       │   ├── engine.py
│       │   ├── persistence.py
│       │   └── worker.py
│       ├── policies/
│       ├── ingestion/
│       ├── __init__.py
│       ├── main.py
│       ├── models.py
│       ├── validators.py
│       └── demo.py
├── tests/
│   ├── hypothesis/
│   │   ├── test_event_ordering.py
│   │   └── test_policy_validation.py
│   ├── integration/
│   │   └── test_api.py
│   ├── unit/
│   │   ├── test_engine.py
│   │   └── test_persistence.py
│   ├── __init__.py
│   └── test_main.py
├── .dockerignore
├── .env.example
├── .gitignore
├── CLAUDE.md
├── Dockerfile
├── LICENSE
├── README.md
├── SUBMISSION.md
├── compose.yaml
└── pyproject.toml
```
