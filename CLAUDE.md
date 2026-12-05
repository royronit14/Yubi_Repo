# Sentinel - AI Voice Agent Safety & Invariant Verification

## Project Objective
Build a reproducible, testable software system that audits structured AI voice-agent call transcripts, detects configured safety and policy violations, validates conversation invariants, and produces evidence-backed audit results.

## Locked Technology Stack (Phase 1)
- Python 3.11
- FastAPI
- Pydantic v2
- SQLite (standard library)
- Pytest
- Hypothesis
- HTTPX for API tests
- Ruff
- uv and uv.lock
- Docker

## Architectural Principles (Non-Negotiable)

1. **Deterministic-first verification** - All detection results must be reproducible with identical inputs and policy versions.

2. **Policy configuration separate from detector implementation** - Rules and policies live in configuration, not code.

3. **No external LLM API key required for mandatory sample demonstration** - Phase 1 must work without calling external services.

4. **Never produce PASS when a mandatory check failed or remained unresolved** - Fail explicitly and visibly.

5. **Every confirmed finding must contain traceable source evidence** - Evidence paths, line numbers, or record IDs required.

6. **Identical deterministic inputs and policy versions produce identical results** - Hash-based policy versioning for reproducibility.

7. **Never silently discard malformed data, detector failures, or conflicting records** - All anomalies must be logged and reported.

8. **No unnecessary frameworks, vendors, dependencies, or infrastructure** - Add only what is absolutely required.

9. **Do not claim production-scale throughput before benchmarking** - Measure and report actual performance.

10. **Keep implementation small, modular, and explainable** - Simplicity over cleverness.

## MANDATORY REPOSITORY CONTRACT
- README.md
- SUBMISSION.md
- Dockerfile
- src/
- tests/
- pyproject.toml
- uv.lock
- .python-version
- .gitignore
- .dockerignore
- .env.example
- CLAUDE.md
- docs/ (where justified)

## Phase 1 Restrictions (DO NOT IMPLEMENT YET)
- Do NOT implement the detection engine
- Do NOT introduce Redis, Kafka, Celery, LangChain, LangGraph, Kubernetes, or PostgreSQL
- Do NOT create empty modules just to make repository look enterprise-grade
- Do NOT write fake tests that assert trivial constants
- Do NOT claim Docker is verified unless actually built and run
- Do NOT modify files outside this project

## Working Directory
`C:\College-Work\Yubi_Repo`

## Git Configuration
- Default branch: main
- User: royronit14

## Blockers to Address
- [ ] uv needs to be installed (not available in current environment)
- [ ] Python 3.11 not available (have 3.14.7 and 3.10)
- [ ] uv.lock needs to be generated via `uv lock`