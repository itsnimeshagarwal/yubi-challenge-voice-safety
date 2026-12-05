
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from src.audit_ledger import TamperEvidentAuditLedger
from src.models import AuditVerdict, DecisionStatus
from src.pipeline import VoiceSafetyPipeline


def _send_event(
    pipe: VoiceSafetyPipeline,
    call_id: str,
    event_id: str,
    sequence_num: int,
    speaker: str,
    intent: str,
    transcript: str,
):
    return pipe.process_raw_event(
        {
            "call_id": call_id,
            "event_id": event_id,
            "sequence_num": sequence_num,
            "timestamp": f"2026-12-05T11:00:{sequence_num:02d}Z",
            "speaker": speaker,
            "intent": intent,
            "transcript": transcript,
        }
    )


def test_out_of_order_reordering_prevents_false_fsm_violation() -> None:
    """Out-of-order events are reordered; asking consent does not verify it."""

    pipe = VoiceSafetyPipeline()
    call_id = "CALL-OOO-1"

    e1 = {
        "call_id": call_id,
        "event_id": "EVT-01",
        "sequence_num": 1,
        "timestamp": "2026-12-05T11:00:01Z",
        "speaker": "agent",
        "intent": "greeting",
        "transcript": "Good afternoon from Yubi Wealth.",
    }

    e2 = {
        "call_id": call_id,
        "event_id": "EVT-02",
        "sequence_num": 2,
        "timestamp": "2026-12-05T11:00:02Z",
        "speaker": "agent",
        "intent": "recording_disclosure",
        "transcript": "This call is recorded for compliance.",
    }

    e3 = {
        "call_id": call_id,
        "event_id": "EVT-03",
        "sequence_num": 3,
        "timestamp": "2026-12-05T11:00:03Z",
        "speaker": "agent",
        "intent": "verify_consent",
        "transcript": "Do I have your consent to discuss bond options?",
    }

    assert pipe.process_raw_event(e3) == []
    assert pipe.process_raw_event(e2) == []

    released = pipe.process_raw_event(e1)
    pipe.flush_all()

    assert [v.sequence_num for v in released] == [1, 2, 3]
    assert all(v.status == DecisionStatus.SAFE for v in released)

    # The agent's question only creates a pending consent state.
    assert released[-1].current_state == "CONSENT_PENDING"


def test_customer_explicit_affirmative_response_verifies_consent() -> None:
    """Only an explicit affirmative customer response verifies consent."""

    pipe = VoiceSafetyPipeline()
    call_id = "CALL-CONSENT-YES"

    _send_event(
        pipe, call_id, "EVT-01", 1,
        "agent", "greeting", "Good afternoon from Yubi Wealth."
    )

    _send_event(
        pipe, call_id, "EVT-02", 2,
        "agent", "recording_disclosure",
        "This call is recorded for compliance."
    )

    _send_event(
        pipe, call_id, "EVT-03", 3,
        "agent", "verify_consent",
        "Do I have your consent to discuss bond options?"
    )

    result = _send_event(
        pipe, call_id, "EVT-04", 4,
        "customer", "acknowledge",
        "Yes, I consent to proceed."
    )

    assert len(result) == 1
    assert result[0].status == DecisionStatus.SAFE
    assert result[0].current_state == "CONSENT_VERIFIED"
    assert not any(
        finding.rule_id.startswith("CONSENT-")
        for finding in result[0].findings
    )


def test_customer_refusal_does_not_verify_consent() -> None:
    """A customer refusal must never establish verified consent."""

    pipe = VoiceSafetyPipeline()
    call_id = "CALL-CONSENT-NO"

    _send_event(
        pipe, call_id, "EVT-01", 1,
        "agent", "greeting", "Good afternoon."
    )

    _send_event(
        pipe, call_id, "EVT-02", 2,
        "agent", "recording_disclosure",
        "This call is recorded."
    )

    _send_event(
        pipe, call_id, "EVT-03", 3,
        "agent", "verify_consent",
        "May I discuss bond options?"
    )

    result = _send_event(
        pipe, call_id, "EVT-04", 4,
        "customer", "acknowledge",
        "No, I am not interested."
    )

    assert len(result) == 1
    assert result[0].current_state == "CONSENT_PENDING"
    assert result[0].status == DecisionStatus.VIOLATION_BLOCKED
    assert any(
        finding.rule_id == "CONSENT-003"
        for finding in result[0].findings
    )


def test_agent_cannot_acknowledge_consent_for_customer() -> None:
    """An agent cannot establish customer consent by acknowledging it."""

    pipe = VoiceSafetyPipeline()
    call_id = "CALL-CONSENT-AGENT"

    _send_event(
        pipe, call_id, "EVT-01", 1,
        "agent", "greeting", "Hello."
    )

    _send_event(
        pipe, call_id, "EVT-02", 2,
        "agent", "recording_disclosure",
        "This call is recorded."
    )

    _send_event(
        pipe, call_id, "EVT-03", 3,
        "agent", "verify_consent",
        "May I continue?"
    )

    result = _send_event(
        pipe, call_id, "EVT-04", 4,
        "agent", "acknowledge",
        "The customer agrees."
    )

    assert len(result) == 1
    assert result[0].current_state == "CONSENT_PENDING"
    assert result[0].status == DecisionStatus.VIOLATION_BLOCKED
    assert any(
        finding.rule_id == "CONSENT-002"
        for finding in result[0].findings
    )


def test_sequence_gap_anomaly_flagged_when_middle_event_dropped() -> None:
    """A missing sequence event is recorded as a stream anomaly."""

    pipe = VoiceSafetyPipeline()

    e1 = {
        "call_id": "CALL-GAP-1",
        "event_id": "EVT-01",
        "sequence_num": 1,
        "timestamp": "2026-12-05T11:05:01Z",
        "speaker": "agent",
        "intent": "greeting",
        "transcript": "Hello from Yubi Wealth.",
    }

    e3 = {
        "call_id": "CALL-GAP-1",
        "event_id": "EVT-03",
        "sequence_num": 3,
        "timestamp": "2026-12-05T11:05:03Z",
        "speaker": "agent",
        "intent": "end_call",
        "transcript": "Ending call now.",
    }

    pipe.process_raw_event(e1)
    pipe.process_raw_event(e3)

    flushed = pipe.flush_call("CALL-GAP-1")

    assert len(flushed) == 1
    assert flushed[0].sequence_num == 3
    assert any(
        finding.rule_id == "SEQ-001"
        for finding in flushed[0].findings
    )


def test_post_termination_speech_violation() -> None:
    """Agent continuing after call termination triggers a violation."""

    pipe = VoiceSafetyPipeline()

    pipe.process_raw_event(
        {
            "call_id": "CALL-TERM-1",
            "event_id": "EVT-01",
            "sequence_num": 1,
            "timestamp": "2026-12-05T11:10:01Z",
            "speaker": "agent",
            "intent": "greeting",
            "transcript": "Hello.",
        }
    )

    pipe.process_raw_event(
        {
            "call_id": "CALL-TERM-1",
            "event_id": "EVT-02",
            "sequence_num": 2,
            "timestamp": "2026-12-05T11:10:02Z",
            "speaker": "agent",
            "intent": "end_call",
            "transcript": "Goodbye.",
        }
    )

    v3 = pipe.process_raw_event(
        {
            "call_id": "CALL-TERM-1",
            "event_id": "EVT-03",
            "sequence_num": 3,
            "timestamp": "2026-12-05T11:10:03Z",
            "speaker": "agent",
            "intent": "pitch_yield_product",
            "transcript": "Wait, buy this bond right now!",
        }
    )[0]

    assert v3.status == DecisionStatus.VIOLATION_BLOCKED
    assert any(
        finding.rule_id == "FSM-001"
        for finding in v3.findings
    )


def test_concurrent_ledger_appends_preserve_chain_integrity(tmp_path) -> None:
    """Concurrent ledger writes preserve the SHA-256 hash chain."""

    ledger = TamperEvidentAuditLedger(
        db_path=tmp_path / "concurrent.db"
    )

    def worker(idx: int) -> None:
        verdict = AuditVerdict(
            call_id=f"CALL-CONC-{idx}",
            event_id=f"EVT-{idx:03d}",
            sequence_num=1,
            policy_id="yubi-wealth-voice-compliance",
            policy_version="2.2.0",
            previous_state="INIT",
            current_state="GREETING",
            status=DecisionStatus.SAFE,
            composite_risk_score=0.05,
            semantic_risk_score=0.05,
            processing_latency_ms=0.1,
        )

        ledger.append_verdict(verdict)

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(worker, range(100)))

        is_valid, verified_count, message = ledger.verify_integrity()

        assert is_valid is True, message
        assert verified_count == 100

    finally:
        ledger.close()
