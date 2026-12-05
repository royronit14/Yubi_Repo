"""End-to-End Demo Client for Sentinel (Stage 4)."""

from __future__ import annotations

import os
import sys
import time
from typing import Any

import httpx

from src.sentinel.models import (
    AuditDecision,
    AuditStatus,
    Policy,
    PolicyRule,
    Severity,
    TranscriptEvent,
)


def run_demo() -> None:
    """Execute end-to-end demo client verifying compliance, violations, and idempotency."""
    base_url = os.environ.get("BASE_URL", "http://localhost:8000")
    print("Initializing Sentinel End-to-End Demo Client...")  # noqa: T201

    # 1. Define standard policy
    rule = PolicyRule(
        rule_id="rule_content",
        description="Filter sensitive keywords",
        condition_type="content_filter",
        severity=Severity.HIGH,
        evidence_paths=["$.content"],
    )
    policy = Policy(
        policy_id="policy_demo",
        name="Demo Safety Policy",
        version="v1",
        rules=(rule,),
    )
    policy.get_version_hash()

    with httpx.Client(base_url=base_url, timeout=10.0) as client:
        # Check health/readiness
        try:
            r = client.get("/health")
            r.raise_for_status()
            print("[OK] Health check passed")  # noqa: T201
        except Exception as e:
            print(f"[FAIL] Server not reachable at {base_url}: {e}")  # noqa: T201
            sys.exit(1)

        # -------------------------------------------------------------------------
        # Scenario A: Compliant Call (Expected: PASS)
        # -------------------------------------------------------------------------
        print("\n--- Submitting Compliant Call ---")  # noqa: T201
        event_ok = TranscriptEvent(
            event_id="evt_ok_1",
            call_id="call_compliant",
            speaker_id="user_1",
            timestamp_ms=0,
            content="Hello support agent, I need help with my billing inquiry.",
            sequence_number=1,
        )
        payload_ok = {
            "call_id": "call_compliant",
            "transcript_events": [event_ok.model_dump(mode="json")],
            "policy": policy.model_dump(mode="json"),
        }
        res = client.post("/v1/calls", json=payload_ok)
        assert res.status_code == 202, f"Expected 202, got {res.status_code}: {res.text}"
        audit_id_ok = res.json()["audit_id"]
        print(f"Submitted audit job: {audit_id_ok}")  # noqa: T201

        # Poll result
        result_ok = poll_audit_result(client, audit_id_ok)
        print(f"Audit status: {result_ok['status']}, Decision: {result_ok['decision']}")  # noqa: T201
        assert result_ok["status"] == AuditStatus.COMPLETE.value
        assert result_ok["decision"] == AuditDecision.PASS.value
        print("[PASS] Compliant call successfully verified as PASS.")  # noqa: T201

        # -------------------------------------------------------------------------
        # Scenario B: Violation Call (Expected: VIOLATION)
        # -------------------------------------------------------------------------
        print("\n--- Submitting Policy Violation Call ---")  # noqa: T201
        event_bad = TranscriptEvent(
            event_id="evt_bad_1",
            call_id="call_violation",
            speaker_id="user_1",
            timestamp_ms=0,
            content="My secret password is 123456",
            sequence_number=1,
        )
        payload_bad = {
            "call_id": "call_violation",
            "transcript_events": [event_bad.model_dump(mode="json")],
            "policy": policy.model_dump(mode="json"),
        }
        res = client.post("/v1/calls", json=payload_bad)
        assert res.status_code == 202
        audit_id_bad = res.json()["audit_id"]

        result_bad = poll_audit_result(client, audit_id_bad)
        print(f"Audit status: {result_bad['status']}, Decision: {result_bad['decision']}")  # noqa: T201
        assert result_bad["status"] == AuditStatus.COMPLETE.value
        assert result_bad["decision"] == AuditDecision.VIOLATION.value
        assert len(result_bad["findings"]) > 0
        # Verify evidence reference
        evidence_evt = result_bad["findings"][0]["evidence"][0]["event_id"]
        assert evidence_evt == "evt_bad_1"
        print("[PASS] Violation call successfully verified as VIOLATION with traceable evidence.")  # noqa: T201

        # -------------------------------------------------------------------------
        # Scenario C: Idempotency Verification
        # -------------------------------------------------------------------------
        print("\n--- Verifying Idempotency ---")  # noqa: T201
        res_repeat = client.post("/v1/calls", json=payload_bad)
        assert res_repeat.status_code == 202
        data_repeat = res_repeat.json()
        assert data_repeat["audit_id"] == audit_id_bad
        print(  # noqa: T201
            "[PASS] Idempotency confirmed: identical repeated request returned existing audit ID."
        )

        # -------------------------------------------------------------------------
        # Scenario D: Conflict / Idempotency Mismatch (Expected: HTTP 409)
        # -------------------------------------------------------------------------
        print("\n--- Verifying Idempotency Conflict (HTTP 409) ---")  # noqa: T201
        payload_conflict = {
            "call_id": "call_violation",
            "transcript_events": [event_ok.model_dump(mode="json")],  # Different transcript!
            "policy": policy.model_dump(mode="json"),
        }
        res_conflict = client.post("/v1/calls", json=payload_conflict)
        assert res_conflict.status_code == 409
        print("[PASS] Conflict successfully rejected with HTTP 409.")  # noqa: T201

    print("\n========================================")  # noqa: T201
    print("ALL DEMO SCENARIOS PASSED SUCCESSFULLY!")  # noqa: T201
    print("========================================")  # noqa: T201


def poll_audit_result(
    client: httpx.Client, audit_id: str, timeout_sec: float = 5.0
) -> dict[str, Any]:
    """Poll audit result until complete or failed."""
    start_time = time.time()
    while time.time() - start_time < timeout_sec:
        r = client.get(f"/v1/audits/{audit_id}")
        r.raise_for_status()
        data = r.json()
        if data["status"] in (AuditStatus.COMPLETE.value, AuditStatus.FAILED.value):
            return data
        time.sleep(0.2)
    msg = f"Audit {audit_id} did not complete within timeout."
    raise TimeoutError(msg)


if __name__ == "__main__":
    run_demo()
