"""Main FastAPI Application for Sentinel (Stage 4)."""

from __future__ import annotations

import hashlib
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from src.sentinel.core.persistence import DatabaseManager, DuplicateIdempotencyError
from src.sentinel.core.worker import AuditWorkerPool
from src.sentinel.models import (
    AuditDecision,
    AuditResponse,
    AuditStatus,
    Finding,
    Policy,
    TranscriptEvent,
)

# Global instances
db_manager = DatabaseManager()
worker_pool = AuditWorkerPool(db=db_manager, num_workers=2)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager for startup and shutdown events."""
    await worker_pool.start()
    yield
    await worker_pool.stop()


app = FastAPI(
    title="Sentinel",
    description="AI Voice Agent Safety & Invariant Verification System",
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)


class HealthResponse(BaseModel):
    """Health check response model."""

    status: str = "healthy"
    version: str = "0.1.0"


class ReadinessResponse(BaseModel):
    """Readiness check response model."""

    ready: bool = True
    database: str = "connected"


class MetricsResponse(BaseModel):
    """Operational metrics response model."""

    total_audits: int
    completed_audits: int
    failed_audits: int
    pending_audits: int


class AuditSubmissionRequest(BaseModel):
    """Request model for submitting an audit call."""

    call_id: str = Field(..., min_length=1)
    transcript_events: list[TranscriptEvent] = Field(..., min_length=1)
    policy: Policy
    metadata: dict[str, Any] | None = None


class AuditSubmissionResponse(BaseModel):
    """Response model upon audit submission."""

    audit_id: str
    call_id: str
    status: AuditStatus
    message: str


@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check() -> HealthResponse:
    """Liveness health check endpoint."""
    return HealthResponse()


@app.get("/ready", response_model=ReadinessResponse, tags=["Health"])
async def readiness_check() -> ReadinessResponse:
    """Readiness check verifying database connectivity."""
    try:
        db_manager.get_audit_job("ping_test")
        return ReadinessResponse(ready=True, database="connected")
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Database unready: {str(e)}",
        ) from e


@app.get("/metrics", response_model=MetricsResponse, tags=["Operational"])
async def metrics() -> MetricsResponse:
    """Operational metrics endpoint."""
    with db_manager._get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM audit_jobs").fetchone()[0]
        completed = conn.execute(
            "SELECT COUNT(*) FROM audit_jobs WHERE status = ?", (AuditStatus.COMPLETE.value,)
        ).fetchone()[0]
        failed = conn.execute(
            "SELECT COUNT(*) FROM audit_jobs WHERE status = ?", (AuditStatus.FAILED.value,)
        ).fetchone()[0]
        pending = conn.execute(
            "SELECT COUNT(*) FROM audit_jobs WHERE status = ?", (AuditStatus.PENDING.value,)
        ).fetchone()[0]

    return MetricsResponse(
        total_audits=total,
        completed_audits=completed,
        failed_audits=failed,
        pending_audits=pending,
    )


@app.post(
    "/v1/calls",
    response_model=AuditSubmissionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Audits"],
)
async def submit_call(submission: AuditSubmissionRequest) -> AuditSubmissionResponse:
    """Submit an audit call request with strict idempotency."""
    # Compute deterministic idempotency hash from call_id, policy hash, and transcript content
    transcript_canonical = json.dumps(
        [e.model_dump(mode="json") for e in submission.transcript_events], sort_keys=True
    )
    policy_hash = submission.policy.get_version_hash()
    idempotency_raw = f"{submission.call_id}:{policy_hash}:{transcript_canonical}"
    idempotency_hash = hashlib.sha256(idempotency_raw.encode("utf-8")).hexdigest()

    audit_id = f"audit_{uuid.uuid4().hex[:12]}"

    try:
        existing_audit_id = db_manager.create_audit_job(
            audit_id=audit_id,
            call_id=submission.call_id,
            idempotency_hash=idempotency_hash,
            policy_version=policy_hash,
            policy=submission.policy,
            events=submission.transcript_events,
        )

        if existing_audit_id != audit_id:
            # Idempotent return of existing audit
            job = db_manager.get_audit_job(existing_audit_id)
            return AuditSubmissionResponse(
                audit_id=existing_audit_id,
                call_id=submission.call_id,
                status=AuditStatus(job["status"]) if job else AuditStatus.PENDING,
                message="Duplicate request handled idempotently. Existing audit retrieved.",
            )

        return AuditSubmissionResponse(
            audit_id=audit_id,
            call_id=submission.call_id,
            status=AuditStatus.PENDING,
            message="Audit submission accepted for processing.",
        )

    except DuplicateIdempotencyError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(e),
        ) from e
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid submission: {str(e)}",
        ) from e


@app.get("/v1/audits/{audit_id}", response_model=AuditResponse, tags=["Audits"])
async def get_audit_result(audit_id: str) -> AuditResponse:
    """Retrieve audit processing status and results."""
    job = db_manager.get_audit_job(audit_id)
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Audit job {audit_id} not found.",
        )

    findings = []
    if job["findings"]:
        findings_raw = json.loads(job["findings"])
        findings = [Finding.model_validate(f) for f in findings_raw]

    warnings = []
    if job["warnings"]:
        warnings = json.loads(job["warnings"])

    decision = AuditDecision(job["decision"]) if job["decision"] else AuditDecision.REVIEW_REQUIRED
    status_val = AuditStatus(job["status"])

    return AuditResponse(
        call_id=job["call_id"],
        decision=decision,
        findings=findings,
        status=status_val,
        completed_at=datetime_parse(job["completed_at"]) if job["completed_at"] else None,
        policy_version=job["policy_version"],
        warnings=warnings if warnings else None,
    )


def datetime_parse(dt_str: str) -> datetime | None:
    """Helper to parse datetime string."""
    try:
        return datetime.fromisoformat(dt_str)
    except Exception:
        return None


@app.get("/", tags=["Root"])
async def root() -> dict[str, str]:
    """Root endpoint returning basic info."""
    return {
        "name": "Sentinel",
        "description": "AI Voice Agent Safety & Invariant Verification System",
        "version": "0.1.0",
    }
