"""Domain models for Sentinel - Phase 2 Core Contracts."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SpeakerType(StrEnum):
    """Types of speakers in a call transcript."""

    USER = "user"
    AI_AGENT = "ai_agent"
    HUMAN_AGENT = "human_agent"
    SYSTEM = "system"


class EventType(StrEnum):
    """Types of events in a transcript."""

    SPEECH = "speech"
    SILENCE = "silence"
    SYSTEM_EVENT = "system_event"


class Severity(StrEnum):
    """Severity levels for findings and rules."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class AuditStatus(StrEnum):
    """Processing status of an audit."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETE = "complete"
    FAILED = "failed"


class AuditDecision(StrEnum):
    """Final decisions for audit results."""

    PASS = "pass"
    VIOLATION = "violation"
    REVIEW_REQUIRED = "review_required"


class Speaker(BaseModel):
    """A participant in a transcript call."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1, description="Unique speaker identifier")
    role: SpeakerType = Field(..., description="Type classification of speaker")
    name: str | None = Field(None, description="Optional display name")
    organization: str | None = Field(None, description="Optional organization context")


class TranscriptEvent(BaseModel):
    """A single event in a transcript."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=1, description="Unique event identifier")
    call_id: str = Field(..., min_length=1, description="Parent call identifier")
    speaker_id: str = Field(..., min_length=1, description="Speaker who generated this event")
    timestamp_ms: int = Field(..., ge=0, description="Relative milliseconds from call start")
    content: str = Field(..., description="Event content")
    duration_ms: int | None = Field(None, ge=0, description="Optional event duration")
    sequence_number: int = Field(..., ge=1, description="Event order within call (1-indexed)")

    def get_evidence_reference(self) -> str:
        """Return a stable reference to this event for evidence linking."""
        return self.event_id


class CallIdentity(BaseModel):
    """Identity information for a call."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(..., min_length=1, description="Unique identifier for the call")
    session_id: str = Field(..., min_length=1, description="Parent session/container identifier")
    created_at: datetime = Field(..., description="When the call started")


class AuditRequest(BaseModel):
    """Request to audit a transcript."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(..., min_length=1, description="Call to audit")
    transcript_events: list[TranscriptEvent] = Field(
        ..., min_length=1, description="Events in the transcript"
    )
    policy_version: str = Field(
        ..., min_length=1, description="Hash of policy version used for audit"
    )
    metadata: dict[str, Any] | None = Field(None, description="Additional audit context")


class Evidence(BaseModel):
    """Evidence for a finding, referencing a specific event."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(
        ..., min_length=1, description="Reference to the event that produced evidence"
    )
    line_number: int | None = Field(None, ge=1, description="Line number in source data")
    field_path: str | None = Field(None, description="JSONPath to the evidence field")
    excerpt: str | None = Field(None, description="Relevant snippet from the event")


class Finding(BaseModel):
    """A finding from policy rule evaluation."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=1, description="Unique identifier for this finding")
    rule_id: str = Field(..., min_length=1, description="Policy rule that triggered this finding")
    severity: Severity = Field(..., description="Severity of the finding")
    message: str = Field(..., min_length=1, description="Human-readable description")
    evidence: list[Evidence] = Field(..., min_length=1, description="Source evidence")
    recommendation: str | None = Field(None, description="Suggested action")


class AuditResponse(BaseModel):
    """Response from an audit completion."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(..., min_length=1, description="Call that was audited")
    decision: AuditDecision = Field(..., description="Final audit decision")
    findings: list[Finding] = Field(default_factory=list, description="List of findings")
    status: AuditStatus = Field(..., description="Audit processing status")
    completed_at: datetime | None = Field(
        None, description="Timestamp when audit completed (None if incomplete/failed)"
    )
    policy_version: str = Field(..., min_length=1, description="Policy version used for audit")
    warnings: list[str] | None = Field(None, description="Any warnings during audit")


class PolicyRule(BaseModel):
    """A single policy rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=1, description="Unique rule identifier")
    description: str = Field(
        ..., min_length=1, description="Human-readable description of the rule"
    )
    condition_type: str = Field(
        ..., min_length=1, description="Type of condition (registered rule type)"
    )
    severity: Severity = Field(..., description="Rule severity for findings")
    evidence_paths: list[str] = Field(..., min_length=1, description="Paths to find evidence")


class Policy(BaseModel):
    """A complete policy definition."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(..., min_length=1, description="Unique policy identifier")
    name: str = Field(..., min_length=1, description="Human-readable policy name")
    version: str = Field(..., min_length=1, description="Content hash for reproducibility")
    rules: tuple[PolicyRule, ...] = Field(..., min_length=1, description="Policy rules")
    schema_version: str = Field(default="1.0", description="Policy schema version")

    def _canonical_serialization(self) -> str:
        """Serialize policy to canonical JSON for hashing.

        Excludes:
        - policy_id: Not part of policy content, is an identifier
        - version: Self-referential, computed from content

        Includes:
        - name: Policy name (semantic content)
        - schema_version: Version of the policy schema
        - rules: Full rule definitions with all semantic fields
        """
        content = {
            "name": self.name,
            "schema_version": self.schema_version,
            "rules": [
                {
                    "rule_id": rule.rule_id,
                    "description": rule.description,
                    "condition_type": rule.condition_type,
                    "severity": rule.severity.value,
                    "evidence_paths": rule.evidence_paths,
                }
                for rule in self.rules
            ],
        }
        # Use sort_keys for deterministic ordering
        return json.dumps(content, sort_keys=True, separators=(",", ":"))

    def get_version_hash(self) -> str:
        """Calculate the deterministic SHA-256 hash for this policy.

        The hash is computed from canonical serialization of:
        - name: Human-readable policy name
        - schema_version: Schema version (default "1.0")
        - rules: Full rule definitions including condition_type, severity, evidence_paths

        Excluded from hash:
        - policy_id: Is an identifier, not semantic content
        - version: Is the computed hash itself (self-referential)

        Returns:
            Hexadecimal SHA-256 hash string
        """
        canonical = self._canonical_serialization()
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class PolicyValidationError(BaseModel):
    """Error when validating a policy."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str | None = Field(None, description="Rule that failed validation")
    field: str = Field(..., min_length=1, description="Field that failed validation")
    message: str = Field(..., min_length=1, description="Error description")
