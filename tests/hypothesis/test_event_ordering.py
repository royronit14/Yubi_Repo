"""Property-based tests for transcript event ordering and invariants using Hypothesis.

These tests verify:
- Event identity (unique IDs and sequence numbers)
- Event ordering (monotonic timestamps, consecutive sequences)
- Speaker reference validity
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from src.sentinel.models import (
    Speaker,
    SpeakerType,
    TranscriptEvent,
)
from src.sentinel.validators import (
    TranscriptValidationError,
    validate_event_identity,
    validate_event_ordering,
    validate_speaker_references,
    validate_transcript,
)


def generate_event_id() -> st.SearchStrategy[str]:
    """Generate valid event IDs."""
    return st.from_regex(
        r"evt_[a-z0-9_]+",
        fullmatch=True,
    ).filter(lambda x: len(x) >= 4)


def generate_speaker_id() -> st.SearchStrategy[str]:
    """Generate valid speaker IDs."""
    return st.from_regex(
        r"speaker_[a-z0-9_]+",
        fullmatch=True,
    ).filter(lambda x: len(x) >= 8)


# Hypothesis strategies
event_id_strategy = generate_event_id()
speaker_id_strategy = generate_speaker_id()
call_id_strategy = st.from_regex(r"call_[a-z0-9_]+", fullmatch=True)
string_content_strategy = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "S")),
    min_size=1,
    max_size=500,
)
timestamp_ms_strategy = st.integers(min_value=0, max_value=86400000)  # Up to 24 hours
duration_ms_strategy = st.integers(min_value=0, max_value=300000)  # Up to 5 minutes


def make_transcript_event(
    sequence: int,
    call_id: str,
    speaker_id: str,
    timestamp_ms: int = 0,
) -> TranscriptEvent:
    """Helper to create a TranscriptEvent."""
    return TranscriptEvent(
        event_id=f"evt_{sequence}",
        call_id=call_id,
        speaker_id=speaker_id,
        timestamp_ms=timestamp_ms,
        content="Test content",
        sequence_number=sequence,
    )


# ============================================================================
# Property: Event Identity
# ============================================================================


@pytest.mark.hypothesis
class TestEventIdentityProperties:
    """Hypothesis tests for event identity invariants."""

    @given(
        n_events=st.integers(min_value=1, max_value=50),
        call_id=call_id_strategy,
        speaker_id=speaker_id_strategy,
    )
    def test_unique_sequence_numbers_all_valid(
        self, n_events: int, call_id: str, speaker_id: str
    ) -> None:
        """All sequence numbers should be unique and in range [1, n]."""
        events = [
            make_transcript_event(seq, call_id, speaker_id, timestamp_ms=seq * 100)
            for seq in range(1, n_events + 1)
        ]

        # Should not raise
        validate_event_identity(events)

    @given(
        n_events=st.integers(min_value=2, max_value=20),
        call_id=call_id_strategy,
        speaker_id=speaker_id_strategy,
    )
    def test_duplicate_sequence_numbers_rejected(
        self, n_events: int, call_id: str, speaker_id: str
    ) -> None:
        """Duplicate sequence numbers should be rejected."""
        events = []
        for seq in range(1, n_events + 1):
            event = make_transcript_event(seq, call_id, speaker_id, timestamp_ms=seq * 100)
            events.append(event)

        # Add a duplicate at the end
        events.append(make_transcript_event(1, call_id, speaker_id, timestamp_ms=0))

        # Sort to ensure the duplicate is adjacent
        events.sort(key=lambda e: e.sequence_number)

        # Should raise
        with pytest.raises(TranscriptValidationError):
            validate_event_identity(events)

    @given(event_id=event_id_strategy)
    def test_valid_event_id_accepted(self, event_id: str) -> None:
        """Valid event IDs should be accepted."""
        event = TranscriptEvent(
            event_id=event_id,
            call_id="call_test",
            speaker_id="speaker_test",
            timestamp_ms=0,
            content="content",
            sequence_number=1,
        )
        events = [event]
        validate_event_identity(events)


# ============================================================================
# Property: Event Ordering
# ============================================================================


@pytest.mark.hypothesis
class TestEventOrderingProperties:
    """Hypothesis tests for event ordering invariants."""

    @given(
        n_events=st.integers(min_value=1, max_value=50),
        call_id=call_id_strategy,
        speaker_id=speaker_id_strategy,
    )
    def test_monotonic_timestamps_ascending(
        self, n_events: int, call_id: str, speaker_id: str
    ) -> None:
        """Timestamps must be monotonic with sequence order."""
        events = [
            make_transcript_event(seq, call_id, speaker_id, timestamp_ms=seq * 100)
            for seq in range(1, n_events + 1)
        ]

        # Should not raise
        validate_event_ordering(events)

    @given(
        n_events=st.integers(min_value=3, max_value=20),
        call_id=call_id_strategy,
        speaker_id=speaker_id_strategy,
    )
    def test_decreasing_timestamp_rejected(
        self, n_events: int, call_id: str, speaker_id: str
    ) -> None:
        """Decreasing timestamps should be rejected."""
        events = [
            make_transcript_event(seq, call_id, speaker_id, timestamp_ms=(n_events - seq) * 100)
            for seq in range(1, n_events + 1)
        ]

        # Should raise
        with pytest.raises(TranscriptValidationError):
            validate_event_ordering(events)

    @given(
        n_events=st.integers(min_value=2, max_value=20),
        call_id=call_id_strategy,
        speaker_id=speaker_id_strategy,
    )
    def test_consecutive_sequence_numbers(
        self, n_events: int, call_id: str, speaker_id: str
    ) -> None:
        """Sequence numbers must be consecutive starting from 1."""
        events = [
            make_transcript_event(seq, call_id, speaker_id, timestamp_ms=seq * 100)
            for seq in range(1, n_events + 1)
        ]

        # Should not raise
        validate_event_ordering(events)

    @given(
        n_events=st.integers(min_value=2, max_value=10),
        call_id=call_id_strategy,
        speaker_id=speaker_id_strategy,
        gap=st.integers(min_value=1, max_value=3),
    )
    def test_sequence_gap_rejected(
        self, n_events: int, call_id: str, speaker_id: str, gap: int
    ) -> None:
        """Sequence number gaps should be rejected."""
        events = []
        seq = 1
        for _ in range(n_events):
            events.append(make_transcript_event(seq, call_id, speaker_id, timestamp_ms=seq * 100))
            seq += gap + 1  # Skip some sequence numbers

        # Should raise
        with pytest.raises(TranscriptValidationError):
            validate_event_ordering(events)


# ============================================================================
# Property: Speaker References
# ============================================================================


@pytest.mark.hypothesis
class TestSpeakerReferenceProperties:
    """Hypothesis tests for speaker reference invariants."""

    @given(
        n_events=st.integers(min_value=1, max_value=20),
        n_speakers=st.integers(min_value=1, max_value=5),
    )
    def test_valid_speaker_references(self, n_events: int, n_speakers: int) -> None:
        """All events referencing valid speakers should pass."""
        call_id = "call_test"
        speakers = [Speaker(id=f"speaker_{i}", role=SpeakerType.USER) for i in range(n_speakers)]
        valid_speaker_ids = {s.id for s in speakers}

        events = [
            TranscriptEvent(
                event_id=f"evt_{i}",
                call_id=call_id,
                speaker_id=list(valid_speaker_ids)[i % len(valid_speaker_ids)],
                timestamp_ms=i * 100,
                content="content",
                sequence_number=i + 1,
            )
            for i in range(n_events)
        ]

        # Should not raise
        validate_speaker_references(events, speakers)

    @given(
        n_events=st.integers(min_value=1, max_value=10),
    )
    def test_invalid_speaker_reference_rejected(self, n_events: int) -> None:
        """Events with invalid speaker references should be rejected."""
        call_id = "call_test"
        speakers = [Speaker(id="speaker_valid", role=SpeakerType.USER)]

        events = [
            TranscriptEvent(
                event_id=f"evt_{i}",
                call_id=call_id,
                speaker_id="speaker_invalid",  # Invalid reference
                timestamp_ms=i * 100,
                content="content",
                sequence_number=i + 1,
            )
            for i in range(n_events)
        ]

        # Should raise
        with pytest.raises(TranscriptValidationError):
            validate_speaker_references(events, speakers)


# ============================================================================
# Integration: Full Transcript Validation
# ============================================================================


@pytest.mark.hypothesis
class TestFullTranscriptProperties:
    """Hypothesis tests for complete transcript validation."""

    @given(
        n_events=st.integers(min_value=1, max_value=30),
        n_speakers=st.integers(min_value=1, max_value=5),
        call_id=call_id_strategy,
    )
    def test_valid_transcript_passes(self, n_events: int, n_speakers: int, call_id: str) -> None:
        """A valid transcript should pass all validation."""
        speakers = [Speaker(id=f"speaker_{i}", role=SpeakerType.USER) for i in range(n_speakers)]
        valid_speaker_ids = [s.id for s in speakers]

        events = [
            TranscriptEvent(
                event_id=f"evt_{i}",
                call_id=call_id,
                speaker_id=valid_speaker_ids[i % len(valid_speaker_ids)],
                timestamp_ms=i * 100,
                content="content",
                sequence_number=i + 1,
            )
            for i in range(n_events)
        ]

        # Should not raise
        errors = validate_transcript(events, speakers)
        assert errors == []

    @given(
        n_events=st.integers(min_value=2, max_value=15),
        call_id=call_id_strategy,
    )
    def test_empty_speaker_list_rejected(self, n_events: int, call_id: str) -> None:
        """Empty speaker list should be invalid (no speakers to reference)."""
        speakers: list[Speaker] = []

        events = [
            TranscriptEvent(
                event_id=f"evt_{i}",
                call_id=call_id,
                speaker_id="speaker_0",
                timestamp_ms=i * 100,
                content="content",
                sequence_number=i + 1,
            )
            for i in range(n_events)
        ]

        # Should raise for invalid speaker references
        with pytest.raises(TranscriptValidationError):
            validate_speaker_references(events, speakers)
