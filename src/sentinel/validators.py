"""Validators for Sentinel - Phase 2 Core Contracts.

This module provides validation logic for transcript events, policy rules,
and audit decisions following the established invariants.
"""

from __future__ import annotations

from .models import (
    AuditDecision,
    AuditStatus,
    Evidence,
    Finding,
    Policy,
    Speaker,
    TranscriptEvent,
)

# Supported rule condition types for policy validation
SUPPORTED_RULE_CONDITION_TYPES: set[str] = {
    "speech_pattern",
    "speaker_count",
    "duration",
    "content_filter",
    "sequence",
    "timestamp_gap",
    "silence",
}


class TranscriptValidationError(ValueError):
    """Raised when transcript validation fails."""

    def __init__(self, message: str, field: str | None = None, event_id: str | None = None):
        self.field = field
        self.event_id = event_id
        super().__init__(message)


class PolicyValidationError(ValueError):
    """Raised when policy validation fails."""

    def __init__(self, message: str, rule_id: str | None = None, field: str | None = None):
        self.rule_id = rule_id
        self.field = field
        super().__init__(message)


class AuditStateError(ValueError):
    """Raised when audit state transitions are invalid."""

    def __init__(self, message: str, current_status: AuditStatus | None = None):
        self.current_status = current_status
        super().__init__(message)


def validate_speaker_references(
    events: list[TranscriptEvent], speakers: list[Speaker]
) -> list[str]:
    """Validate that all events have valid speaker references.

    Args:
        events: List of transcript events
        speakers: List of speakers in the transcript

    Returns:
        List of error messages for invalid speaker references

    Raises:
        TranscriptValidationError: If any invalid speaker references found
    """
    valid_speaker_ids = {s.id for s in speakers}
    errors = []

    for event in events:
        if event.speaker_id not in valid_speaker_ids:
            errors.append(f"Event {event.event_id} references unknown speaker: {event.speaker_id}")

    if errors:
        msg = "Invalid speaker references found"
        raise TranscriptValidationError(msg, event_id=events[0].event_id if events else None)

    return []


def validate_event_identity(events: list[TranscriptEvent]) -> None:
    """Validate event identity requirements.

    Ensures:
    - All events have unique IDs within the call
    - All events have valid sequence numbers
    - Event IDs are non-empty strings

    Args:
        events: List of transcript events

    Raises:
        TranscriptValidationError: If identity requirements violated
    """
    if not events:
        msg = "Transcript cannot be empty"
        raise TranscriptValidationError(msg)

    seen_ids: set[str] = set()
    seen_sequences: set[int] = set()

    for event in events:
        # Check for duplicate event IDs
        if event.event_id in seen_ids:
            msg = f"Duplicate event ID: {event.event_id}"
            raise TranscriptValidationError(
                msg,
                event_id=event.event_id,
            )
        seen_ids.add(event.event_id)

        # Check for duplicate sequence numbers
        if event.sequence_number in seen_sequences:
            msg = f"Duplicate sequence number: {event.sequence_number} at event {event.event_id}"
            raise TranscriptValidationError(
                msg,
                event_id=event.event_id,
            )
        seen_sequences.add(event.sequence_number)

        # Validate event_id is non-empty
        if not event.event_id.strip():
            msg = "Event ID cannot be empty"
            raise TranscriptValidationError(msg, event_id=event.event_id)


def validate_event_ordering(events: list[TranscriptEvent]) -> None:
    """Validate event ordering invariants.

    Ensures:
    - Sequence numbers are strictly increasing starting from 1
    - Timestamps are monotonically non-decreasing with sequence order

    Args:
        events: List of transcript events

    Raises:
        TranscriptValidationError: If ordering requirements violated
    """
    if not events:
        return

    # Sort by sequence number for validation
    sorted_events = sorted(events, key=lambda e: e.sequence_number)

    # Check sequence numbers start at 1 and are consecutive
    expected_seq = 1
    prev_timestamp = -1

    for event in sorted_events:
        if event.sequence_number != expected_seq:
            msg = f"Sequence number gap: expected {expected_seq}, got {event.sequence_number} at event {event.event_id}"
            raise TranscriptValidationError(msg)
        expected_seq += 1

        # Check timestamp monotonicity
        if event.timestamp_ms < prev_timestamp:
            msg = f"Timestamp decreased from {prev_timestamp} to {event.timestamp_ms} at event {event.event_id}"
            raise TranscriptValidationError(msg)
        prev_timestamp = event.timestamp_ms


def validate_transcript(events: list[TranscriptEvent], speakers: list[Speaker]) -> list[str]:
    """Validate a complete transcript.

    Validates all transcript invariants:
    - Event identity (unique IDs, valid sequence numbers)
    - Event ordering (monotonic timestamps, consecutive sequences)
    - Speaker references (all events reference valid speakers)

    Args:
        events: List of transcript events
        speakers: List of speakers

    Returns:
        Empty list if valid, otherwise raises ValidationError

    Raises:
        TranscriptValidationError: If validation fails
    """
    validate_event_identity(events)
    validate_event_ordering(events)
    validate_speaker_references(events, speakers)

    return []


def validate_policy_rule(rule_model, supported_types: set[str] | None = None) -> list[str]:
    """Validate a policy rule.

    Args:
        rule_model: PolicyRule model instance
        supported_types: Set of supported condition types (defaults to SUPPORTED_RULE_CONDITION_TYPES)

    Returns:
        List of validation error messages

    Raises:
        PolicyValidationError: If unknown rule type found
    """
    types = supported_types or SUPPORTED_RULE_CONDITION_TYPES
    errors = []

    if rule_model.condition_type not in types:
        msg = (
            f"Unknown rule condition type: {rule_model.condition_type}. "
            f"Supported types: {sorted(types)}"
        )
        error_msg = f"Unknown rule condition type: {rule_model.condition_type}"
        errors.append(msg)
        raise PolicyValidationError(error_msg, rule_id=rule_model.rule_id)

    return errors


def validate_policy(policy: Policy, supported_types: set[str] | None = None) -> list[str]:
    """Validate a complete policy.

    Args:
        policy: Policy model instance
        supported_types: Set of supported condition types

    Returns:
        Empty list if valid, otherwise raises ValidationError

    Raises:
        PolicyValidationError: If any rule has unknown type
    """
    types = supported_types or SUPPORTED_RULE_CONDITION_TYPES

    for rule in policy.rules:
        if rule.condition_type not in types:
            msg = f"Unknown rule condition type: {rule.condition_type}"
            raise PolicyValidationError(msg, rule_id=rule.rule_id)

    return []


def validate_evidence_against_transcript(evidence: Evidence, events: list[TranscriptEvent]) -> None:
    """Validate that evidence references a valid event.

    Args:
        evidence: Evidence instance
        events: List of valid transcript events

    Raises:
        TranscriptValidationError: If evidence references non-existent event
    """
    valid_event_ids = {e.event_id for e in events}

    if evidence.event_id not in valid_event_ids:
        msg = f"Evidence references non-existent event: {evidence.event_id}"
        raise TranscriptValidationError(
            msg,
            event_id=evidence.event_id,
        )


def validate_findings_evidence(findings: list[Finding], events: list[TranscriptEvent]) -> None:
    """Validate that all findings reference valid evidence.

    Args:
        findings: List of findings
        events: List of transcript events

    Raises:
        TranscriptValidationError: If any evidence references invalid event
    """
    for finding in findings:
        for evidence in finding.evidence:
            validate_evidence_against_transcript(evidence, events)


def validate_audit_decision(
    decision: AuditDecision,
    status: AuditStatus,
    findings: list[Finding],
) -> None:
    """Validate audit decision meets semantic requirements.

    Rules:
    - PASS only when status is COMPLETE and no violations
    - VIOLATION requires at least one finding
    - FAILED status cannot result in PASS
    - INCOMPLETE status cannot result in PASS

    Args:
        decision: Intended audit decision
        status: Audit processing status
        findings: List of findings

    Raises:
        AuditStateError: If decision/status combination is invalid
    """
    # FAILED and non-COMPLETE status cannot result in PASS
    if (
        status in (AuditStatus.FAILED, AuditStatus.PENDING, AuditStatus.IN_PROGRESS)
        and decision == AuditDecision.PASS
    ):
        msg = f"Cannot have PASS decision with status: {status.value}"
        raise AuditStateError(
            msg,
            current_status=status,
        )

    # PASS requires complete status and no violations
    if decision == AuditDecision.PASS and status != AuditStatus.COMPLETE:
        msg = f"PASS decision requires COMPLETE status, got: {status.value}"
        raise AuditStateError(
            msg,
            current_status=status,
        )

    # VIOLATION requires at least one finding
    if decision == AuditDecision.VIOLATION and not findings:
        msg = "VIOLATION decision requires at least one finding"
        raise AuditStateError(msg)

    # Verify no findings for PASS decision
    if decision == AuditDecision.PASS and findings:
        msg = "PASS decision cannot have findings"
        raise AuditStateError(msg)


def calculate_audit_decision(
    status: AuditStatus,
    findings: list[Finding],
    has_unresolved_requirements: bool = False,
) -> AuditDecision:
    """Calculate the appropriate audit decision based on status and findings.

    Args:
        status: Audit processing status
        findings: List of findings
        has_unresolved_requirements: Whether required checks remain unresolved

    Returns:
        The calculated AuditDecision
    """
    if status == AuditStatus.FAILED:
        return AuditDecision.REVIEW_REQUIRED

    if status in (AuditStatus.PENDING, AuditStatus.IN_PROGRESS):
        return AuditDecision.REVIEW_REQUIRED

    if status == AuditStatus.COMPLETE:
        if has_unresolved_requirements:
            return AuditDecision.REVIEW_REQUIRED

        if findings:
            return AuditDecision.VIOLATION

        return AuditDecision.PASS

    return AuditDecision.REVIEW_REQUIRED


def validate_evidence_references(events: list[TranscriptEvent], evidence: Evidence) -> bool:
    """Check if evidence references a valid event.

    Args:
        events: List of transcript events
        evidence: Evidence to validate

    Returns:
        True if evidence references valid event, False otherwise
    """
    valid_ids = {e.event_id for e in events}
    return evidence.event_id in valid_ids
