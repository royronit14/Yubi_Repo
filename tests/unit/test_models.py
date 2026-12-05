"""Unit tests for Phase 2 domain models."""

import pytest
from pydantic import ValidationError

from src.sentinel.models import (
    AuditDecision,
    AuditRequest,
    AuditResponse,
    AuditStatus,
    EventType,
    Evidence,
    Finding,
    Policy,
    PolicyRule,
    Severity,
    Speaker,
    SpeakerType,
    TranscriptEvent,
)


class TestSpeakerModel:
    """Tests for Speaker model validation."""

    def test_valid_speaker_creation(self) -> None:
        """Valid speaker should be created successfully."""
        speaker = Speaker(
            id="user_1",
            role=SpeakerType.USER,
            name="Alice",
            organization="Acme Corp",
        )
        assert speaker.id == "user_1"
        assert speaker.role == SpeakerType.USER
        assert speaker.name == "Alice"

    def test_speaker_minimal(self) -> None:
        """Minimal speaker data should be accepted."""
        speaker = Speaker(id="agent_1", role=SpeakerType.AI_AGENT)
        assert speaker.id == "agent_1"
        assert speaker.name is None
        assert speaker.organization is None

    def test_invalid_role_type(self) -> None:
        """Invalid role should raise validation error."""
        with pytest.raises(ValidationError):
            Speaker(id="user_1", role="invalid_role")  # type: ignore

    def test_empty_speaker_id(self) -> None:
        """Empty speaker ID should raise validation error."""
        with pytest.raises(ValidationError):
            Speaker(id="", role=SpeakerType.USER)

    def test_extra_fields_rejected(self) -> None:
        """Extra fields should be rejected per forbid config."""
        with pytest.raises(ValidationError):
            Speaker(id="user_1", role=SpeakerType.USER, extra_field="invalid")  # type: ignore


class TestTranscriptEventModel:
    """Tests for TranscriptEvent model validation."""

    def test_valid_transcript_event(self) -> None:
        """Valid event should be created successfully."""
        event = TranscriptEvent(
            event_id="evt_1",
            call_id="call_123",
            speaker_id="user_1",
            timestamp_ms=1000,
            content="Hello, world!",
            duration_ms=2000,
            sequence_number=1,
        )
        assert event.event_id == "evt_1"
        assert event.call_id == "call_123"
        assert event.speaker_id == "user_1"
        assert event.timestamp_ms == 1000
        assert event.content == "Hello, world!"
        assert event.sequence_number == 1

    def test_event_without_duration(self) -> None:
        """Event without optional duration should be valid."""
        event = TranscriptEvent(
            event_id="evt_1",
            call_id="call_123",
            speaker_id="user_1",
            timestamp_ms=0,
            content="Test content",
            sequence_number=1,
        )
        assert event.duration_ms is None

    def test_negative_timestamp_rejected(self) -> None:
        """Negative timestamp should be rejected."""
        with pytest.raises(ValidationError):
            TranscriptEvent(
                event_id="evt_1",
                call_id="call_123",
                speaker_id="user_1",
                timestamp_ms=-1,
                content="Test",
                sequence_number=1,
            )

    def test_negative_sequence_rejected(self) -> None:
        """Sequence number less than 1 should be rejected."""
        with pytest.raises(ValidationError):
            TranscriptEvent(
                event_id="evt_1",
                call_id="call_123",
                speaker_id="user_1",
                timestamp_ms=0,
                content="Test",
                sequence_number=0,
            )

    def test_zero_timestamp_allowed(self) -> None:
        """Zero timestamp (start of call) should be allowed."""
        event = TranscriptEvent(
            event_id="evt_1",
            call_id="call_123",
            speaker_id="user_1",
            timestamp_ms=0,
            content="Test",
            sequence_number=1,
        )
        assert event.timestamp_ms == 0

    def test_negative_duration_rejected(self) -> None:
        """Negative duration should be rejected."""
        with pytest.raises(ValidationError):
            TranscriptEvent(
                event_id="evt_1",
                call_id="call_123",
                speaker_id="user_1",
                timestamp_ms=0,
                content="Test",
                duration_ms=-100,
                sequence_number=1,
            )

    def test_extra_fields_rejected(self) -> None:
        """Extra fields should be rejected."""
        with pytest.raises(ValidationError):
            TranscriptEvent(
                event_id="evt_1",
                call_id="call_123",
                speaker_id="user_1",
                timestamp_ms=0,
                content="Test",
                sequence_number=1,
                invalid_field="test",  # type: ignore
            )

    def test_get_evidence_reference(self) -> None:
        """Evidence reference should return the event ID."""
        event = TranscriptEvent(
            event_id="evt_123",
            call_id="call_123",
            speaker_id="user_1",
            timestamp_ms=0,
            content="Test",
            sequence_number=1,
        )
        assert event.get_evidence_reference() == "evt_123"


class TestPolicyRuleModel:
    """Tests for PolicyRule model validation."""

    def test_valid_policy_rule(self) -> None:
        """Valid policy rule should be created successfully."""
        rule = PolicyRule(
            rule_id="rule_1",
            description="Test rule",
            condition_type="speech_pattern",
            severity=Severity.HIGH,
            evidence_paths=["$.transcript.content"],
        )
        assert rule.rule_id == "rule_1"
        assert rule.condition_type == "speech_pattern"

    def test_empty_evidence_paths_rejected(self) -> None:
        """Empty evidence paths should be rejected."""
        with pytest.raises(ValidationError):
            PolicyRule(
                rule_id="rule_1",
                description="Test rule",
                condition_type="speech_pattern",
                severity=Severity.MEDIUM,
                evidence_paths=[],  # type: ignore
            )

    def test_extra_fields_rejected(self) -> None:
        """Extra fields should be rejected."""
        with pytest.raises(ValidationError):
            PolicyRule(
                rule_id="rule_1",
                description="Test rule",
                condition_type="speech_pattern",
                severity=Severity.LOW,
                evidence_paths=["path"],
                unknown_field="test",  # type: ignore
            )


class TestPolicyModel:
    """Tests for Policy model validation."""

    def test_valid_policy(self) -> None:
        """Valid policy should be created successfully."""
        rule = PolicyRule(
            rule_id="rule_1",
            description="Test rule",
            condition_type="speech_pattern",
            severity=Severity.HIGH,
            evidence_paths=["$.content"],
        )
        policy = Policy(
            policy_id="policy_1",
            name="Test Policy",
            version="sha256:abc123",
            rules=(rule,),
        )
        assert policy.policy_id == "policy_1"
        assert len(policy.rules) == 1
        assert policy.schema_version == "1.0"

    def test_policy_with_default_schema_version(self) -> None:
        """Policy should default schema version to 1.0."""
        rule = PolicyRule(
            rule_id="rule_1",
            description="Test rule",
            condition_type="content_filter",
            severity=Severity.LOW,
            evidence_paths=["path"],
        )
        policy = Policy(
            policy_id="policy_1",
            name="Test Policy",
            version="v1",
            rules=(rule,),
        )
        assert policy.schema_version == "1.0"

    def test_empty_rules_rejected(self) -> None:
        """Empty rules tuple should be rejected."""
        with pytest.raises(ValidationError):
            Policy(
                policy_id="policy_1",
                name="Test Policy",
                version="v1",
                rules=(),  # type: ignore
            )

    def test_get_version_hash_returns_sha256(self) -> None:
        """Version hash method should return SHA-256 hash."""
        rule = PolicyRule(
            rule_id="rule_1",
            description="Test rule",
            condition_type="content_filter",
            severity=Severity.LOW,
            evidence_paths=["path"],
        )
        policy = Policy(
            policy_id="policy_1",
            name="Test Policy",
            version="sha256:abc123",
            rules=(rule,),
        )
        # SHA-256 hash should be 64 hex characters
        hash_result = policy.get_version_hash()
        assert len(hash_result) == 64
        assert all(c in "0123456789abcdef" for c in hash_result)

    def test_version_hash_different_for_different_severity(self) -> None:
        """Hash should change when severity changes."""
        rule_low = PolicyRule(
            rule_id="rule_1",
            description="Test rule",
            condition_type="content_filter",
            severity=Severity.LOW,
            evidence_paths=["path"],
        )
        rule_high = PolicyRule(
            rule_id="rule_1",
            description="Test rule",
            condition_type="content_filter",
            severity=Severity.HIGH,
            evidence_paths=["path"],
        )
        policy_low = Policy(
            policy_id="policy_1",
            name="Test Policy",
            version="v1",
            rules=(rule_low,),
        )
        policy_high = Policy(
            policy_id="policy_1",
            name="Test Policy",
            version="v1",
            rules=(rule_high,),
        )
        assert policy_low.get_version_hash() != policy_high.get_version_hash()

    def test_extra_fields_rejected(self) -> None:
        """Extra fields should be rejected."""
        rule = PolicyRule(
            rule_id="rule_1",
            description="Test rule",
            condition_type="content_filter",
            severity=Severity.LOW,
            evidence_paths=["path"],
        )
        with pytest.raises(ValidationError):
            Policy(
                policy_id="policy_1",
                name="Test Policy",
                version="v1",
                rules=(rule,),
                unknown_field="test",  # type: ignore
            )


class TestEvidenceModel:
    """Tests for Evidence model validation."""

    def test_valid_evidence_with_event_id(self) -> None:
        """Evidence with just event_id should be valid."""
        evidence = Evidence(event_id="evt_123")
        assert evidence.event_id == "evt_123"
        assert evidence.line_number is None
        assert evidence.field_path is None
        assert evidence.excerpt is None

    def test_full_evidence(self) -> None:
        """Full evidence with all fields should be valid."""
        evidence = Evidence(
            event_id="evt_456",
            line_number=10,
            field_path="$.transcript.events[0].content",
            excerpt="Hello world",
        )
        assert evidence.event_id == "evt_456"
        assert evidence.line_number == 10
        assert evidence.field_path == "$.transcript.events[0].content"
        assert evidence.excerpt == "Hello world"

    def test_negative_line_number_rejected(self) -> None:
        """Negative line number should be rejected."""
        with pytest.raises(ValidationError):
            Evidence(event_id="evt_1", line_number=0)  # type: ignore


class TestFindingModel:
    """Tests for Finding model validation."""

    def test_valid_finding(self) -> None:
        """Valid finding should be created successfully."""
        evidence = Evidence(event_id="evt_1")
        finding = Finding(
            finding_id="find_1",
            rule_id="rule_1",
            severity=Severity.HIGH,
            message="Test finding",
            evidence=[evidence],
        )
        assert finding.finding_id == "find_1"
        assert finding.rule_id == "rule_1"
        assert finding.severity == Severity.HIGH
        assert len(finding.evidence) == 1

    def test_finding_with_recommendation(self) -> None:
        """Finding with recommendation should be valid."""
        evidence = Evidence(event_id="evt_1")
        finding = Finding(
            finding_id="find_1",
            rule_id="rule_1",
            severity=Severity.MEDIUM,
            message="Review needed",
            evidence=[evidence],
            recommendation="Review transcript manually",
        )
        assert finding.recommendation == "Review transcript manually"

    def test_empty_evidence_rejected(self) -> None:
        """Finding with empty evidence should be rejected."""
        with pytest.raises(ValidationError):
            Finding(
                finding_id="find_1",
                rule_id="rule_1",
                severity=Severity.LOW,
                message="Test",
                evidence=[],  # type: ignore
            )


class TestAuditRequestModel:
    """Tests for AuditRequest model validation."""

    def test_valid_audit_request(self) -> None:
        """Valid audit request should be created successfully."""
        event = TranscriptEvent(
            event_id="evt_1",
            call_id="call_123",
            speaker_id="user_1",
            timestamp_ms=0,
            content="Hello",
            sequence_number=1,
        )
        request = AuditRequest(
            call_id="call_123",
            transcript_events=[event],
            policy_version="v1.0",
        )
        assert request.call_id == "call_123"
        assert len(request.transcript_events) == 1
        assert request.metadata is None

    def test_audit_request_with_metadata(self) -> None:
        """Audit request with metadata should be valid."""
        event = TranscriptEvent(
            event_id="evt_1",
            call_id="call_123",
            speaker_id="user_1",
            timestamp_ms=0,
            content="Hello",
            sequence_number=1,
        )
        request = AuditRequest(
            call_id="call_123",
            transcript_events=[event],
            policy_version="v1.0",
            metadata={"channel": "whatsapp", "language": "en"},
        )
        assert request.metadata == {"channel": "whatsapp", "language": "en"}

    def test_empty_transcript_rejected(self) -> None:
        """Empty transcript events should be rejected."""
        with pytest.raises(ValidationError):
            AuditRequest(
                call_id="call_123",
                transcript_events=[],  # type: ignore
                policy_version="v1.0",
            )


class TestAuditResponseModel:
    """Tests for AuditResponse model validation."""

    def test_pass_decision_response(self) -> None:
        """PASS decision response should be valid."""
        response = AuditResponse(
            call_id="call_123",
            decision=AuditDecision.PASS,
            findings=[],
            status=AuditStatus.COMPLETE,
            completed_at=None,
            policy_version="v1.0",
        )
        assert response.decision == AuditDecision.PASS
        assert response.completed_at is None  # Can be set after completion

    def test_violation_response(self) -> None:
        """VIOLATION response should be valid."""
        evidence = Evidence(event_id="evt_1")
        finding = Finding(
            finding_id="find_1",
            rule_id="rule_1",
            severity=Severity.HIGH,
            message="Violation detected",
            evidence=[evidence],
        )
        response = AuditResponse(
            call_id="call_123",
            decision=AuditDecision.VIOLATION,
            findings=[finding],
            status=AuditStatus.COMPLETE,
            completed_at=None,
            policy_version="v1.0",
        )
        assert response.decision == AuditDecision.VIOLATION
        assert len(response.findings) == 1

    def test_failed_status_response(self) -> None:
        """FAILED status response should be valid."""
        response = AuditResponse(
            call_id="call_123",
            decision=AuditDecision.REVIEW_REQUIRED,
            findings=[],
            status=AuditStatus.FAILED,
            completed_at=None,
            policy_version="v1.0",
        )
        assert response.status == AuditStatus.FAILED


class TestEventTypes:
    """Tests for event and speaker type enums."""

    def test_speaker_type_values(self) -> None:
        """Speaker type enum should have expected values."""
        assert SpeakerType.USER.value == "user"
        assert SpeakerType.AI_AGENT.value == "ai_agent"
        assert SpeakerType.HUMAN_AGENT.value == "human_agent"
        assert SpeakerType.SYSTEM.value == "system"

    def test_event_type_values(self) -> None:
        """Event type enum should have expected values."""
        assert EventType.SPEECH.value == "speech"
        assert EventType.SILENCE.value == "silence"
        assert EventType.SYSTEM_EVENT.value == "system_event"

    def test_severity_values(self) -> None:
        """Severity enum should have expected values."""
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"

    def test_audit_status_values(self) -> None:
        """AuditStatus enum should have expected values."""
        assert AuditStatus.PENDING.value == "pending"
        assert AuditStatus.IN_PROGRESS.value == "in_progress"
        assert AuditStatus.COMPLETE.value == "complete"
        assert AuditStatus.FAILED.value == "failed"

    def test_audit_decision_values(self) -> None:
        """AuditDecision enum should have expected values."""
        assert AuditDecision.PASS.value == "pass"
        assert AuditDecision.VIOLATION.value == "violation"
        assert AuditDecision.REVIEW_REQUIRED.value == "review_required"
