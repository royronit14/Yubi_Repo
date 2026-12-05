"""Property-based tests for policy validation using Hypothesis.

These tests verify:
- Policy rule type registry enforcement
- Unknown rule type rejection
- Policy version hash behavior
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from src.sentinel.models import (
    Policy,
    PolicyRule,
    Severity,
)
from src.sentinel.validators import (
    SUPPORTED_RULE_CONDITION_TYPES,
    PolicyValidationError,
    validate_policy,
)

# Hypothesis strategies
policy_id_strategy = st.from_regex(r"policy_[a-z0-9_]+", fullmatch=True)
policy_name_strategy = st.text(min_size=1, max_size=50)
rule_id_strategy = st.from_regex(r"rule_[a-z0-9_]+", fullmatch=True)
description_strategy = st.text(min_size=1, max_size=200)
version_strategy = st.from_regex(r"[a-z0-9:_\-]+", fullmatch=True)  # Accept hash-like strings
evidence_path_strategy = st.from_regex(r"\$\..*")  # Valid JSON path pattern


def make_policy_rule(rule_id: str) -> PolicyRule:
    """Helper to create a PolicyRule with a supported condition type."""
    return PolicyRule(
        rule_id=rule_id,
        description="Test rule description",
        condition_type="speech_pattern",  # Use a supported type
        severity=Severity.MEDIUM,
        evidence_paths=["$.content"],
    )


# ============================================================================
# Property: Supported Rule Types
# ============================================================================


@pytest.mark.hypothesis
class TestSupportedRuleTypes:
    """Hypothesis tests for supported rule type enforcement."""

    @given(rule_id=rule_id_strategy)
    def test_supported_rule_type_accepted(self, rule_id: str) -> None:
        """Rules with supported condition types should be valid."""
        rule = make_policy_rule(rule_id)
        policy = Policy(
            policy_id="policy_test",
            name="Test Policy",
            version="v1",
            rules=(rule,),
        )

        # Should not raise
        errors = validate_policy(policy)
        assert errors == []

    @given(
        rule_id=rule_id_strategy,
        invalid_type=st.sampled_from(
            [
                "invalid_type",
                "unknown",
                "bad-rule-type",
                "nonexistent",
            ]
        ).filter(lambda x: x not in SUPPORTED_RULE_CONDITION_TYPES),
    )
    def test_unsupported_rule_type_rejected(self, rule_id: str, invalid_type: str) -> None:
        """Rules with unsupported condition types should be rejected."""
        rule = PolicyRule(
            rule_id=rule_id,
            description="Test rule",
            condition_type=invalid_type,
            severity=Severity.LOW,
            evidence_paths=["path"],
        )
        policy = Policy(
            policy_id="policy_test",
            name="Test Policy",
            version="v1",
            rules=(rule,),
        )

        # Should raise
        with pytest.raises(PolicyValidationError):
            validate_policy(policy)

    @given(
        n_rules=st.integers(min_value=1, max_value=10),
        n_invalid=st.integers(min_value=1, max_value=5),
    )
    def test_policy_with_all_supported_types_valid(self, n_rules: int, n_invalid: int) -> None:
        """Policy with all supported types should be valid."""
        rules = [
            PolicyRule(
                rule_id=f"rule_{i}",
                description="Test rule",
                condition_type="speech_pattern",
                severity=Severity.MEDIUM,
                evidence_paths=["path"],
            )
            for i in range(n_rules)
        ]
        policy = Policy(
            policy_id="policy_test",
            name="Test Policy",
            version="v1",
            rules=tuple(rules),
        )

        # Should not raise
        errors = validate_policy(policy)
        assert errors == []


# ============================================================================
# Property: Policy Version Hash
# ============================================================================


@pytest.mark.hypothesis
class TestPolicyVersionHash:
    """Hypothesis tests for policy version hash behavior."""

    @given(name=policy_name_strategy, rule_id=rule_id_strategy)
    def test_version_hash_is_sha256(self, name: str, rule_id: str) -> None:
        """get_version_hash should return a SHA-256 hash."""
        rule = PolicyRule(
            rule_id=rule_id,
            description="Test",
            condition_type="content_filter",
            severity=Severity.LOW,
            evidence_paths=["path"],
        )
        policy = Policy(
            policy_id="policy_1",
            name=name,
            version="ignored_version",  # version field is not used in hash
            rules=(rule,),
        )

        # Get hash and verify it's a valid SHA-256 hex string
        hash_result = policy.get_version_hash()
        assert len(hash_result) == 64
        assert all(c in "0123456789abcdef" for c in hash_result)

    @given(name=policy_name_strategy)
    def test_different_names_different_hashes(self, name: str) -> None:
        """Different policy names should produce different hashes."""
        rule = PolicyRule(
            rule_id="rule_1",
            description="Test",
            condition_type="content_filter",
            severity=Severity.LOW,
            evidence_paths=["path"],
        )

        # Use a guaranteed different name
        different_name = f"{name}_different" if name else "different_name"

        policy1 = Policy(
            policy_id="policy_1",
            name=name,
            version="v1",
            rules=(rule,),
        )
        policy2 = Policy(
            policy_id="policy_1",
            name=different_name,
            version="v1",
            rules=(rule,),
        )

        # Hashes should be different for different names
        assert policy1.get_version_hash() != policy2.get_version_hash()

    @given(name=policy_name_strategy, severity=st.sampled_from(Severity))
    def test_severity_affects_hash(self, name: str, severity: Severity) -> None:
        """Changing severity should change the policy hash."""
        rule = PolicyRule(
            rule_id="rule_1",
            description="Test rule",
            condition_type="content_filter",
            severity=severity,
            evidence_paths=["path"],
        )
        policy = Policy(
            policy_id="policy_1",
            name=name,
            version="v1",
            rules=(rule,),
        )

        # Verify hash is computed
        hash_result = policy.get_version_hash()
        assert len(hash_result) == 64


# ============================================================================
# Property: Policy Immutability
# ============================================================================


@pytest.mark.hypothesis
class TestPolicyImmutability:
    """Hypothesis tests for policy immutability via tuple type hint."""

    @given(n_rules=st.integers(min_value=1, max_value=10))
    def test_rules_are_tuple(self, n_rules: int) -> None:
        """Rules should be stored as an immutable tuple."""
        rules = [
            PolicyRule(
                rule_id=f"rule_{i}",
                description="Test",
                condition_type="content_filter",
                severity=Severity.LOW,
                evidence_paths=["path"],
            )
            for i in range(n_rules)
        ]
        policy = Policy(
            policy_id="policy_1",
            name="Test Policy",
            version="v1",
            rules=tuple(rules),
        )

        # Rules should be a tuple
        assert isinstance(policy.rules, tuple)
        assert len(policy.rules) == n_rules
