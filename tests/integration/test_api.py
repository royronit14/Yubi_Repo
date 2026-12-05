"""API integration tests for Sentinel FastAPI endpoints."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from src.sentinel.main import app, db_manager
from src.sentinel.models import (
    AuditStatus,
    Policy,
    PolicyRule,
    Severity,
    TranscriptEvent,
)


@pytest.fixture
def client() -> TestClient:
    """Create a FastAPI test client."""
    return TestClient(app)


def test_health_and_ready(client: TestClient) -> None:
    """Test health and readiness endpoints."""
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"

    r = client.get("/ready")
    assert r.status_code == 200
    assert r.json()["ready"] is True


def test_metrics_endpoint(client: TestClient) -> None:
    """Test metrics endpoint."""
    r = client.get("/metrics")
    assert r.status_code == 200
    data = r.json()
    assert "total_audits" in data
    assert "completed_audits" in data


def test_submit_and_get_audit(client: TestClient) -> None:
    """Test submitting a call, processing via worker logic, and verifying audit result."""
    rule = PolicyRule(
        rule_id="r1",
        description="test",
        condition_type="content_filter",
        severity=Severity.LOW,
        evidence_paths=["$.content"],
    )
    policy = Policy(policy_id="p1", name="test", version="v1", rules=(rule,))
    event = TranscriptEvent(
        event_id="e1",
        call_id="c1",
        speaker_id="s1",
        timestamp_ms=0,
        content="hello",
        sequence_number=1,
    )

    payload = {
        "call_id": "c1",
        "transcript_events": [event.model_dump(mode="json")],
        "policy": policy.model_dump(mode="json"),
    }

    r = client.post("/v1/calls", json=payload)
    assert r.status_code == 202
    data = r.json()
    audit_id = data["audit_id"]
    assert audit_id is not None

    # Simulate worker job claiming and processing
    import asyncio

    from src.sentinel.core.worker import AuditWorkerPool

    worker = AuditWorkerPool(db=db_manager, num_workers=1)
    job = db_manager.claim_pending_job()
    if job:
        asyncio.run(worker._process_job(job))

    # Get audit result
    r_audit = client.get(f"/v1/audits/{audit_id}")
    assert r_audit.status_code == 200
    audit_data = r_audit.json()
    assert audit_data["call_id"] == "c1"
    assert audit_data["status"] == AuditStatus.COMPLETE.value
    assert audit_data["decision"] == "pass"
