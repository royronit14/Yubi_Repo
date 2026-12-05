"""Unit tests for the Deterministic Audit Engine (Stage 3)."""

from src.sentinel.core.engine import evaluate_rule, execute_audit
from src.sentinel.models import (
    AuditDecision,
    AuditRequest,
    AuditStatus,
    Policy,
    PolicyRule,
    Severity,
    Speaker,
    SpeakerType,
    TranscriptEvent,
)


def test_speech_pattern_rule_evaluation() -> None:
    """Test speech_pattern rule detection."""
    rule = PolicyRule(
        rule_id="rule_speech",
        description="Check speech pattern",
        condition_type="speech_pattern",
        severity=Severity.HIGH,
        evidence_paths=["$.content"],
    )
    event = TranscriptEvent(
        event_id="evt_1",
        call_id="call_1",
        speaker_id="user_1",
        timestamp_ms=100,
        content="This is forbidden content",
        sequence_number=1,
    )
    findings = evaluate_rule(rule, [event], [])
    assert len(findings) == 1
    assert findings[0].rule_id == "rule_speech"
    assert findings[0].evidence[0].event_id == "evt_1"


def test_speaker_count_rule_evaluation() -> None:
    """Test speaker_count rule detection."""
    rule = PolicyRule(
        rule_id="rule_speakers",
        description="Check speaker count",
        condition_type="speaker_count",
        severity=Severity.MEDIUM,
        evidence_paths=["$.speaker_id"],
    )
    findings = evaluate_rule(rule, [], [])
    assert len(findings) == 1
    assert findings[0].rule_id == "rule_speakers"


def test_duration_rule_evaluation() -> None:
    """Test duration rule detection."""
    rule = PolicyRule(
        rule_id="rule_duration",
        description="Check duration",
        condition_type="duration",
        severity=Severity.LOW,
        evidence_paths=["$.duration_ms"],
    )
    event = TranscriptEvent(
        event_id="evt_1",
        call_id="call_1",
        speaker_id="user_1",
        timestamp_ms=100,
        content="Long event",
        duration_ms=400000,  # > 5 mins
        sequence_number=1,
    )
    findings = evaluate_rule(rule, [event], [])
    assert len(findings) == 1
    assert findings[0].rule_id == "rule_duration"


def test_content_filter_rule_evaluation() -> None:
    """Test content_filter rule detection for prohibited terms."""
    rule = PolicyRule(
        rule_id="rule_filter",
        description="Check content filter",
        condition_type="content_filter",
        severity=Severity.CRITICAL,
        evidence_paths=["$.content"],
    )
    event = TranscriptEvent(
        event_id="evt_1",
        call_id="call_1",
        speaker_id="user_1",
        timestamp_ms=100,
        content="My password is secret",
        sequence_number=1,
    )
    findings = evaluate_rule(rule, [event], [])
    assert len(findings) == 2  # password and secret


def test_sequence_rule_evaluation() -> None:
    """Test sequence rule detection."""
    rule = PolicyRule(
        rule_id="rule_seq",
        description="Check sequence",
        condition_type="sequence",
        severity=Severity.MEDIUM,
        evidence_paths=["$.sequence_number"],
    )
    event = TranscriptEvent(
        event_id="evt_1",
        call_id="call_1",
        speaker_id="user_1",
        timestamp_ms=100,
        content="test",
        sequence_number=5,  # gap from 1
    )
    findings = evaluate_rule(rule, [event], [])
    assert len(findings) == 1


def test_timestamp_gap_rule_evaluation() -> None:
    """Test timestamp_gap rule detection."""
    rule = PolicyRule(
        rule_id="rule_gap",
        description="Check gap",
        condition_type="timestamp_gap",
        severity=Severity.MEDIUM,
        evidence_paths=["$.timestamp_ms"],
    )
    e1 = TranscriptEvent(
        event_id="evt_1",
        call_id="c1",
        speaker_id="s1",
        timestamp_ms=0,
        content="a",
        sequence_number=1,
    )
    e2 = TranscriptEvent(
        event_id="evt_2",
        call_id="c1",
        speaker_id="s1",
        timestamp_ms=70000,
        content="b",
        sequence_number=2,
    )  # 70s gap
    findings = evaluate_rule(rule, [e1, e2], [])
    assert len(findings) == 1


def test_silence_rule_evaluation() -> None:
    """Test silence rule detection."""
    rule = PolicyRule(
        rule_id="rule_silence",
        description="Check silence",
        condition_type="silence",
        severity=Severity.LOW,
        evidence_paths=["$.duration_ms"],
    )
    event = TranscriptEvent(
        event_id="evt_1",
        call_id="call_1",
        speaker_id="system",
        timestamp_ms=100,
        content="silence",
        duration_ms=20000,  # 20s
        sequence_number=1,
    )
    findings = evaluate_rule(rule, [event], [])
    assert len(findings) == 1


def test_execute_audit_pass() -> None:
    """Test successful audit execution resulting in PASS."""
    rule = PolicyRule(
        rule_id="rule_1",
        description="Test rule",
        condition_type="content_filter",
        severity=Severity.LOW,
        evidence_paths=["$.content"],
    )
    policy = Policy(
        policy_id="policy_1",
        name="Test Policy",
        version="v1",
        rules=(rule,),
    )
    policy_hash = policy.get_version_hash()

    event = TranscriptEvent(
        event_id="evt_1",
        call_id="call_1",
        speaker_id="user_1",
        timestamp_ms=0,
        content="Hello normal conversation",
        sequence_number=1,
    )
    speaker = Speaker(id="user_1", role=SpeakerType.USER)
    request = AuditRequest(
        call_id="call_1",
        transcript_events=[event],
        policy_version=policy_hash,
    )

    response = execute_audit(request, policy, [speaker])
    assert response.decision == AuditDecision.PASS
    assert response.status == AuditStatus.COMPLETE
    assert len(response.findings) == 0


def test_execute_audit_violation() -> None:
    """Test audit execution resulting in VIOLATION."""
    rule = PolicyRule(
        rule_id="rule_1",
        description="Test rule",
        condition_type="content_filter",
        severity=Severity.HIGH,
        evidence_paths=["$.content"],
    )
    policy = Policy(
        policy_id="policy_1",
        name="Test Policy",
        version="v1",
        rules=(rule,),
    )
    policy_hash = policy.get_version_hash()

    event = TranscriptEvent(
        event_id="evt_1",
        call_id="call_1",
        speaker_id="user_1",
        timestamp_ms=0,
        content="My password is secret",
        sequence_number=1,
    )
    speaker = Speaker(id="user_1", role=SpeakerType.USER)
    request = AuditRequest(
        call_id="call_1",
        transcript_events=[event],
        policy_version=policy_hash,
    )

    response = execute_audit(request, policy, [speaker])
    assert response.decision == AuditDecision.VIOLATION
    assert response.status == AuditStatus.COMPLETE
    assert len(response.findings) > 0


def test_execute_audit_version_mismatch() -> None:
    """Test audit failure on policy version mismatch."""
    rule = PolicyRule(
        rule_id="rule_1",
        description="Test rule",
        condition_type="content_filter",
        severity=Severity.LOW,
        evidence_paths=["$.content"],
    )
    policy = Policy(
        policy_id="policy_1",
        name="Test Policy",
        version="v1",
        rules=(rule,),
    )

    event = TranscriptEvent(
        event_id="evt_1",
        call_id="call_1",
        speaker_id="user_1",
        timestamp_ms=0,
        content="Hello",
        sequence_number=1,
    )
    request = AuditRequest(
        call_id="call_1",
        transcript_events=[event],
        policy_version="wrong_hash",
    )

    response = execute_audit(request, policy, [])
    assert response.status == AuditStatus.FAILED
    assert response.decision == AuditDecision.REVIEW_REQUIRED
    assert response.warnings is not None
