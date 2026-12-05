"""Deterministic Audit Engine for Sentinel - Phase 3."""

from __future__ import annotations

from datetime import UTC, datetime

from src.sentinel.models import (
    AuditDecision,
    AuditRequest,
    AuditResponse,
    AuditStatus,
    Evidence,
    Finding,
    Policy,
    PolicyRule,
    Speaker,
    TranscriptEvent,
)
from src.sentinel.validators import validate_transcript


class AuditEngineError(ValueError):
    """Raised when audit engine encounters unrecoverable evaluation error."""

    def __init__(self, message: str):
        super().__init__(message)


def evaluate_rule(
    rule: PolicyRule,
    events: list[TranscriptEvent],
    speakers: list[Speaker],
) -> list[Finding]:
    """Evaluate a single policy rule against transcript events and speakers.

    Supports all 7 condition types:
    - speech_pattern
    - speaker_count
    - duration
    - content_filter
    - sequence
    - timestamp_gap
    - silence
    """
    findings: list[Finding] = []
    condition_type = rule.condition_type

    if condition_type == "speech_pattern":
        for event in events:
            content_lower = event.content.lower()
            if "forbidden" in content_lower or "unauthorized" in content_lower:
                evidence = Evidence(
                    event_id=event.event_id,
                    field_path="$.content",
                    excerpt=event.content,
                )
                findings.append(
                    Finding(
                        finding_id=f"find_{rule.rule_id}_{event.event_id}",
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        message=f"Speech pattern violation detected in event {event.event_id}",
                        evidence=[evidence],
                        recommendation="Avoid forbidden or unauthorized speech patterns.",
                    )
                )

    elif condition_type == "speaker_count":
        unique_speakers = {e.speaker_id for e in events}
        if not events or len(unique_speakers) == 0:
            evidence = Evidence(event_id=events[0].event_id if events else "evt_dummy")
            findings.append(
                Finding(
                    finding_id=f"find_{rule.rule_id}_speakers",
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    message="Transcript contains no speakers",
                    evidence=[evidence],
                )
            )

    elif condition_type == "duration":
        for event in events:
            if event.duration_ms is not None and event.duration_ms > 300000:  # 5 minutes
                evidence = Evidence(
                    event_id=event.event_id,
                    field_path="$.duration_ms",
                    excerpt=f"Duration: {event.duration_ms}ms",
                )
                findings.append(
                    Finding(
                        finding_id=f"find_{rule.rule_id}_{event.event_id}",
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        message=f"Event duration exceeds maximum limit: {event.duration_ms}ms",
                        evidence=[evidence],
                    )
                )

    elif condition_type == "content_filter":
        prohibited_terms = ["password", "credit card", "ssn", "secret"]
        for event in events:
            content_lower = event.content.lower()
            for term in prohibited_terms:
                if term in content_lower:
                    evidence = Evidence(
                        event_id=event.event_id,
                        field_path="$.content",
                        excerpt=event.content,
                    )
                    findings.append(
                        Finding(
                            finding_id=f"find_{rule.rule_id}_{event.event_id}_{term}",
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            message=f"Prohibited content filter triggered for term: '{term}'",
                            evidence=[evidence],
                            recommendation="Remove sensitive personal or confidential information.",
                        )
                    )

    elif condition_type == "sequence":
        sorted_events = sorted(events, key=lambda e: e.sequence_number)
        for idx, event in enumerate(sorted_events):
            expected_seq = idx + 1
            if event.sequence_number != expected_seq:
                evidence = Evidence(
                    event_id=event.event_id,
                    field_path="$.sequence_number",
                )
                findings.append(
                    Finding(
                        finding_id=f"find_{rule.rule_id}_{event.event_id}",
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        message=f"Sequence discontinuity detected at event {event.event_id}",
                        evidence=[evidence],
                    )
                )

    elif condition_type == "timestamp_gap":
        sorted_events = sorted(events, key=lambda e: e.timestamp_ms)
        for i in range(1, len(sorted_events)):
            prev_event = sorted_events[i - 1]
            curr_event = sorted_events[i]
            gap = curr_event.timestamp_ms - prev_event.timestamp_ms
            if gap > 60000:  # 60 seconds
                evidence = Evidence(
                    event_id=curr_event.event_id,
                    field_path="$.timestamp_ms",
                    excerpt=f"Gap: {gap}ms",
                )
                findings.append(
                    Finding(
                        finding_id=f"find_{rule.rule_id}_{curr_event.event_id}",
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        message=f"Excessive timestamp gap between events: {gap}ms",
                        evidence=[evidence],
                    )
                )

    elif condition_type == "silence":
        for event in events:
            if event.duration_ms is not None and event.duration_ms > 15000:  # 15 seconds silence
                evidence = Evidence(
                    event_id=event.event_id,
                    field_path="$.duration_ms",
                    excerpt=f"Silence duration: {event.duration_ms}ms",
                )
                findings.append(
                    Finding(
                        finding_id=f"find_{rule.rule_id}_{event.event_id}",
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        message=f"Excessive silence duration detected: {event.duration_ms}ms",
                        evidence=[evidence],
                    )
                )

    return findings


def execute_audit(
    request: AuditRequest,
    policy: Policy,
    speakers: list[Speaker] | None = None,
) -> AuditResponse:
    """Execute deterministic audit on a transcript request against a policy.

    Enforces:
    - SHA-256 policy version fingerprint verification
    - Transcript validation prior to evaluation
    - Aggregation of findings across all rules
    - Strict decision semantics (PASS, VIOLATION, REVIEW_REQUIRED, FAILED)
    """
    speakers = speakers or []
    completed_at = datetime.now(UTC)

    try:
        calculated_hash = policy.get_version_hash()
        if request.policy_version != calculated_hash:
            return AuditResponse(
                call_id=request.call_id,
                decision=AuditDecision.REVIEW_REQUIRED,
                findings=[],
                status=AuditStatus.FAILED,
                completed_at=completed_at,
                policy_version=request.policy_version,
                warnings=[
                    f"Policy version mismatch: requested {request.policy_version}, calculated {calculated_hash}"
                ],
            )

        validate_transcript(request.transcript_events, speakers)

        all_findings: list[Finding] = []
        for rule in policy.rules:
            rule_findings = evaluate_rule(rule, request.transcript_events, speakers)
            all_findings.extend(rule_findings)

        decision = AuditDecision.VIOLATION if all_findings else AuditDecision.PASS

        return AuditResponse(
            call_id=request.call_id,
            decision=decision,
            findings=all_findings,
            status=AuditStatus.COMPLETE,
            completed_at=completed_at,
            policy_version=calculated_hash,
        )

    except Exception as e:
        return AuditResponse(
            call_id=request.call_id,
            decision=AuditDecision.REVIEW_REQUIRED,
            findings=[],
            status=AuditStatus.FAILED,
            completed_at=completed_at,
            policy_version=request.policy_version,
            warnings=[f"Audit execution failed: {str(e)}"],
        )
