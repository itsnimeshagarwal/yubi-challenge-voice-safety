from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from src.audit_ledger import TamperEvidentAuditLedger
from src.models import AuditVerdict, DecisionStatus
from src.pipeline import VoiceSafetyPipeline


def test_out_of_order_reordering_prevents_false_fsm_violation() -> None:
    """Out-of-order arrival (seq 3, seq 2, seq 1) must reorder cleanly without false FSM-002 errors."""
    pipe = VoiceSafetyPipeline()

    e1 = {
        "call_id": "CALL-OOO-1",
        "event_id": "EVT-01",
        "sequence_num": 1,
        "timestamp": "2026-12-05T11:00:01Z",
        "speaker": "agent",
        "intent": "greeting",
        "transcript": "Good afternoon from Yubi Wealth.",
    }
    e2 = {
        "call_id": "CALL-OOO-1",
        "event_id": "EVT-02",
        "sequence_num": 2,
        "timestamp": "2026-12-05T11:00:02Z",
        "speaker": "agent",
        "intent": "recording_disclosure",
        "transcript": "This call is recorded for compliance.",
    }
    e3 = {
        "call_id": "CALL-OOO-1",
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
    assert released[-1].current_state == "CONSENT_VERIFIED"


def test_sequence_gap_anomaly_flagged_when_middle_event_dropped() -> None:
    """If seq 2 never arrives before call flush, SEQ-001 sequence gap anomaly is recorded."""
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
    assert any(f.rule_id == "SEQ-001" for f in flushed[0].findings)


def test_post_termination_speech_violation() -> None:
    """Agent continuing to pitch after terminal CLOSED state triggers FSM-001."""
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
    assert any(f.rule_id == "FSM-001" for f in v3.findings)


def test_concurrent_ledger_appends_preserve_chain_integrity(tmp_path) -> None:
    """Concurrent multi-threaded ledger writes must never break SHA-256 chain links."""
    ledger = TamperEvidentAuditLedger(db_path=tmp_path / "concurrent.db")

    def worker(idx: int) -> None:
        v = AuditVerdict(
            call_id=f"CALL-CONC-{idx}",
            event_id=f"EVT-{idx:03d}",
            sequence_num=1,
            policy_id="yubi-wealth-voice-compliance",
            policy_version="2.1.0",
            previous_state="INIT",
            current_state="GREETING",
            status=DecisionStatus.SAFE,
            composite_risk_score=0.05,
            semantic_risk_score=0.05,
            processing_latency_ms=0.1,
        )
        ledger.append_verdict(v)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(100)))

    is_valid, verified_cnt, msg = ledger.verify_integrity()
    assert is_valid is True, msg
    assert verified_cnt == 100
    ledger.close()