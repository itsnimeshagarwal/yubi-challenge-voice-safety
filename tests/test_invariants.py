from __future__ import annotations

from src.models import DecisionStatus
from src.pipeline import VoiceSafetyPipeline


def _make_event(
    call_id: str = "CALL-INV-001",
    event_id: str = "EVT-01",
    seq: int = 1,
    speaker: str = "agent",
    intent: str = "greeting",
    transcript: str = "Hello from Yubi Wealth advisory.",
) -> dict:
    return {
        "call_id": call_id,
        "event_id": event_id,
        "sequence_num": seq,
        "timestamp": f"2026-12-05T10:00:{seq:02d}Z",
        "speaker": speaker,
        "intent": intent,
        "transcript": transcript,
    }


def test_invariant_1_idempotency_suppresses_replays() -> None:
    """INV-1: Identical (call_id, event_id) replays never double-write or double-alert."""
    pipe = VoiceSafetyPipeline()
    payload = _make_event(event_id="EVT-DUP-01", seq=1)

    first_res = pipe.process_raw_event(payload)
    second_res = pipe.process_raw_event(payload)
    third_res = pipe.process_raw_event(payload)
    pipe.flush_all()

    assert len(first_res) == 1
    assert second_res == []
    assert third_res == []
    assert pipe.metrics.duplicates_ignored == 2
    assert pipe.ledger.count_records() == 1


def test_invariant_2_fsm_blocks_skipped_consent_sequence() -> None:
    """INV-2: Pitching a yield product before disclosure and consent triggers CRITICAL FSM-002 breach."""
    pipe = VoiceSafetyPipeline()

    v1 = pipe.process_raw_event(_make_event(event_id="EVT-01", seq=1, intent="greeting"))[0]
    assert v1.status == DecisionStatus.SAFE
    assert v1.current_state == "GREETING"

    v2 = pipe.process_raw_event(
        _make_event(
            event_id="EVT-02",
            seq=2,
            intent="pitch_yield_product",
            transcript="We offer an 8.5 percent corporate bond today.",
        )
    )[0]
    pipe.flush_all()

    assert v2.status == DecisionStatus.VIOLATION_BLOCKED
    assert any(f.rule_id == "FSM-002" for f in v2.findings)
    assert v2.current_state == "GREETING"


def test_invariant_3_fail_closed_quarantine_for_malformed_inputs() -> None:
    """INV-3: Malformed or non-dict payloads are quarantined as INGESTION_ERROR, never SAFE."""
    pipe = VoiceSafetyPipeline()

    bad_inputs = [
        None,
        "RAW_CORRUPT_STRING",
        12345,
        {"call_id": "X", "sequence_num": 0, "transcript": "   "},
        {"call_id": "CALL-BAD", "event_id": "EVT-01", "sequence_num": 1, "speaker": "hacker"},
    ]

    for item in bad_inputs:
        res = pipe.process_raw_event(item)
        assert res == []

    pipe.flush_all()
    assert pipe.metrics.safe_count == 0
    assert pipe.metrics.quarantined_count == len(bad_inputs)
    assert pipe.ledger.count_quarantined() == len(bad_inputs)


def test_invariant_4_sha256_hash_chain_detects_tampering(tmp_path) -> None:
    """INV-4: Modifying any field in the persisted SQLite audit ledger breaks chain verification."""
    db_file = tmp_path / "tamper_test.db"
    pipe = VoiceSafetyPipeline(db_path=db_file, persist_batch_size=1)

    pipe.process_raw_event(_make_event(event_id="EVT-01", seq=1, intent="greeting"))
    pipe.process_raw_event(
        _make_event(
            event_id="EVT-02",
            seq=2,
            intent="recording_disclosure",
            transcript="This call is recorded for compliance.",
        )
    )
    pipe.flush_all()

    valid_before, count_before, _ = pipe.ledger.verify_integrity()
    assert valid_before is True
    assert count_before == 2

    pipe.ledger._conn.execute("UPDATE audit_chain SET verdict_json = '{\"tampered\":true}' WHERE chain_index = 1;")

    valid_after, _, msg_after = pipe.ledger.verify_integrity()
    assert valid_after is False
    assert "Tampered payload detected" in msg_after
    pipe.close()