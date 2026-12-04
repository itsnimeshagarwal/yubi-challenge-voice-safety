from __future__ import annotations

import heapq
import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from src.models import CallEvent, QuarantinedEvent


@dataclass
class CallStreamBuffer:
    """Per-call sequence tracking and min-heap jitter buffer for out-of-order events."""

    next_expected_seq: int = 1
    seen_event_ids: set[str] = field(default_factory=set)
    heap: list[tuple[int, CallEvent]] = field(default_factory=list)
    duplicate_count: int = 0
    out_of_order_reordered_count: int = 0


class StreamIngestionManager:
    """
    Validates raw incoming call payloads, quarantines malformed inputs (fail-closed),
    enforces idempotency per (call_id, event_id), and reorders out-of-order sequences
    using a bounded min-heap per active call.
    """

    def __init__(self, max_buffer_events: int = 16, max_sequence_gap: int = 5) -> None:
        self.max_buffer_events = max_buffer_events
        self.max_sequence_gap = max_sequence_gap
        self._call_buffers: dict[str, CallStreamBuffer] = {}
        self.quarantine_log: list[QuarantinedEvent] = []
        self.total_received: int = 0
        self.total_duplicates_ignored: int = 0

    def ingest_raw(self, raw_payload: Any) -> tuple[list[CallEvent], QuarantinedEvent | None, bool]:
        """
        Ingests a single raw payload dictionary.

        Returns:
            (ready_events, quarantined_event, is_duplicate)
            - ready_events: 0 or more CallEvents ready for ordered policy evaluation.
            - quarantined_event: Populated if payload failed schema/type validation.
            - is_duplicate: True if (call_id, event_id) was already seen.
        """
        self.total_received += 1

        if not isinstance(raw_payload, dict):
            q_event = self._quarantine(raw_payload, f"Expected dict payload, got {type(raw_payload).__name__}")
            return [], q_event, False

        try:
            event = CallEvent.model_validate(raw_payload)
        except ValidationError as exc:
            error_summary = "; ".join(f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in exc.errors())
            q_event = self._quarantine(raw_payload, f"Schema validation failed: {error_summary}")
            return [], q_event, False

        buf = self._call_buffers.setdefault(event.call_id, CallStreamBuffer())

        # Invariant 1: Strict Idempotency on (call_id, event_id)
        if event.event_id in buf.seen_event_ids:
            buf.duplicate_count += 1
            self.total_duplicates_ignored += 1
            return [], None, True

        buf.seen_event_ids.add(event.event_id)

        # Ignore stale sequences that already passed the watermark
        if event.sequence_num < buf.next_expected_seq:
            buf.duplicate_count += 1
            self.total_duplicates_ignored += 1
            return [], None, True

        # Exact expected sequence arrived -> emit immediately + drain contiguous buffered items
        if event.sequence_num == buf.next_expected_seq:
            ready: list[CallEvent] = [event]
            buf.next_expected_seq += 1
            while buf.heap and buf.heap[0][0] == buf.next_expected_seq:
                _, buffered_event = heapq.heappop(buf.heap)
                ready.append(buffered_event)
                buf.next_expected_seq += 1
                buf.out_of_order_reordered_count += 1
            return ready, None, False

        # Out-of-order future sequence -> push into bounded min-heap
        heapq.heappush(buf.heap, (event.sequence_num, event))

        # Bounded watermark advancement if gap or buffer size exceeds configured tolerance
        ready = []
        gap = buf.heap[0][0] - buf.next_expected_seq
        if len(buf.heap) > self.max_buffer_events or gap > self.max_sequence_gap:
            while buf.heap:
                seq, buffered_event = heapq.heappop(buf.heap)
                ready.append(buffered_event)
                buf.next_expected_seq = seq + 1
                buf.out_of_order_reordered_count += 1
                if len(buf.heap) <= self.max_buffer_events and (not buf.heap or buf.heap[0][0] == buf.next_expected_seq):
                    while buf.heap and buf.heap[0][0] == buf.next_expected_seq:
                        s_next, ev_next = heapq.heappop(buf.heap)
                        ready.append(ev_next)
                        buf.next_expected_seq = s_next + 1
                    break

        return ready, None, False

    def flush_call(self, call_id: str) -> list[CallEvent]:
        """Drains any remaining buffered out-of-order events when a call stream ends."""
        buf = self._call_buffers.get(call_id)
        if not buf or not buf.heap:
            return []
        drained: list[CallEvent] = []
        while buf.heap:
            seq, ev = heapq.heappop(buf.heap)
            drained.append(ev)
            buf.next_expected_seq = max(buf.next_expected_seq, seq + 1)
            buf.out_of_order_reordered_count += 1
        return drained

    def flush_all(self) -> list[CallEvent]:
        """Drains all remaining buffered events across every call."""
        all_drained: list[CallEvent] = []
        for call_id in list(self._call_buffers.keys()):
            all_drained.extend(self.flush_call(call_id))
        return all_drained

    def get_call_stats(self, call_id: str) -> dict[str, int]:
        buf = self._call_buffers.get(call_id)
        if not buf:
            return {"duplicates_ignored": 0, "reordered_events": 0, "buffered_pending": 0}
        return {
            "duplicates_ignored": buf.duplicate_count,
            "reordered_events": buf.out_of_order_reordered_count,
            "buffered_pending": len(buf.heap),
        }

    def _quarantine(self, raw_payload: Any, reason: str) -> QuarantinedEvent:
        q_event = QuarantinedEvent(
            quarantine_id=f"QUAR-{uuid.uuid4().hex[:12].upper()}",
            raw_payload=raw_payload,
            error_reason=reason,
        )
        self.quarantine_log.append(q_event)
        return q_event