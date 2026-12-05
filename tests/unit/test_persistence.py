"""Unit tests for SQLite persistence layer."""

from __future__ import annotations

import hashlib
import json

import pytest

from src.sentinel.core.persistence import DatabaseManager, DuplicateIdempotencyError
from src.sentinel.models import (
    Policy,
    PolicyRule,
    Severity,
    TranscriptEvent,
)


def test_persistence_idempotency_and_conflict() -> None:
    """Test database idempotency creation and conflict handling."""
    db = DatabaseManager(":memory:")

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

    t_json_1 = json.dumps([event.model_dump(mode="json")], sort_keys=True)
    hash_1 = hashlib.sha256(f"c1:v1:{t_json_1}".encode()).hexdigest()

    audit_id_1 = db.create_audit_job("audit_1", "c1", hash_1, "v1", policy, [event])
    audit_id_2 = db.create_audit_job("audit_2", "c1", hash_1, "v1", policy, [event])

    # Should return existing audit_id_1 due to idempotency
    assert audit_id_1 == audit_id_2

    # Conflicting content with same call_id should raise DuplicateIdempotencyError
    event_diff = TranscriptEvent(
        event_id="e2",
        call_id="c1",
        speaker_id="s1",
        timestamp_ms=0,
        content="diff",
        sequence_number=1,
    )
    t_json_2 = json.dumps([event_diff.model_dump(mode="json")], sort_keys=True)
    hash_2 = hashlib.sha256(f"c1:v1:{t_json_2}".encode()).hexdigest()

    with pytest.raises(DuplicateIdempotencyError):
        db.create_audit_job("audit_3", "c1", hash_2, "v1", policy, [event_diff])
