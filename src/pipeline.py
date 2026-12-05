
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.audit_ledger import TamperEvidentAuditLedger
from src.ingestion import StreamIngestionManager
from src.models import (
    AuditVerdict,
    CallEvent,
    CallSummary,
    DecisionStatus,
    QuarantinedEvent,
    Severity,
    ViolationFinding,
)
from src.policy_engine import DeterministicPolicyEngine
from src.semantic_engine import LocalSemanticRiskEngine


@dataclass
class PipelineMetrics:
    """Fine-grained latency and throughput telemetry."""

    verification_latencies_ms: list[float] = field(default_factory=list)
    persistence_latencies_ms: list[float] = field(default_factory=list)
    end_to_end_latencies_ms: list[float] = field(default_factory=list)

    total_events_evaluated: int = 0
    safe_count: int = 0
    flagged_review_count: int = 0
    blocked_count: int = 0
    quarantined_count: int = 0
    duplicates_ignored: int = 0


class VoiceSafetyPipeline:
    """
    End-to-end streaming voice-agent safety verification pipeline.

    Components:
        StreamIngestionManager
        DeterministicPolicyEngine
        LocalSemanticRiskEngine
        TamperEvidentAuditLedger

    All findings are sanitized before they enter an audit verdict.
    """

    def __init__(
        self,
        policy_path: str | Path = "policies/default_policy.yaml",
        db_path: str | Path = ":memory:",
        persist_batch_size: int = 1,
    ) -> None:

        self.policy_engine = DeterministicPolicyEngine(
            policy_path=policy_path
        )

        thresholds = self.policy_engine.thresholds

        self.ingestion = StreamIngestionManager(
            max_buffer_events=int(
                thresholds.get("out_of_order_buffer_max_events", 16)
            ),
            max_sequence_gap=int(
                thresholds.get("max_sequence_gap_tolerance", 5)
            ),
        )

        self.semantic_engine = LocalSemanticRiskEngine(
            risk_threshold=float(
                thresholds.get("semantic_risk_flag", 0.62)
            )
        )

        self.ledger = TamperEvidentAuditLedger(
            db_path=db_path
        )

        self.review_threshold = float(
            thresholds.get("composite_review_threshold", 0.45)
        )

        self.block_threshold = float(
            thresholds.get("composite_block_threshold", 0.75)
        )

        self.persist_batch_size = max(
            1,
            persist_batch_size,
        )

        self._pending_verdicts: list[AuditVerdict] = []

        self.metrics = PipelineMetrics()

    def process_raw_event(
        self,
        raw_payload: Any,
    ) -> list[AuditVerdict]:
        """
        Validate, reorder, evaluate, and persist one incoming event.
        """

        t_start = time.perf_counter()

        ready_events, quarantined, is_duplicate = (
            self.ingestion.ingest_raw(raw_payload)
        )

        if quarantined is not None:

            self.metrics.quarantined_count += 1

            self.ledger.append_quarantine(quarantined)

            return []

        if is_duplicate:

            self.metrics.duplicates_ignored += 1

            return []

        verdicts: list[AuditVerdict] = []

        for event in ready_events:

            verdict = self._evaluate_and_record(
                event,
                t_start,
            )

            verdicts.append(verdict)

        return verdicts

    def flush_call(
        self,
        call_id: str,
    ) -> list[AuditVerdict]:
        """
        Flush buffered events for one completed call.
        """

        t_start = time.perf_counter()

        drained = self.ingestion.flush_call(call_id)

        verdicts = [
            self._evaluate_and_record(event, t_start)
            for event in drained
        ]

        self.flush_ledger()

        return verdicts

    def flush_all(self) -> list[AuditVerdict]:
        """
        Flush all buffered events and persist pending verdicts.
        """

        t_start = time.perf_counter()

        drained = self.ingestion.flush_all()

        verdicts = [
            self._evaluate_and_record(event, t_start)
            for event in drained
        ]

        self.flush_ledger()

        return verdicts

    def flush_ledger(self) -> None:
        """Persist pending audit verdicts as one batch."""

        if not self._pending_verdicts:
            return

        t_db0 = time.perf_counter()

        pending_count = len(self._pending_verdicts)

        self.ledger.append_verdicts_batch(
            self._pending_verdicts
        )

        db_ms = (
            time.perf_counter() - t_db0
        ) * 1000.0

        per_item_db_ms = db_ms / pending_count

        self.metrics.persistence_latencies_ms.extend(
            [per_item_db_ms] * pending_count
        )

        self._pending_verdicts.clear()

    def _sanitize_finding(
        self,
        finding: ViolationFinding,
    ) -> ViolationFinding:
        """
        Redact configured PII patterns from finding evidence.

        This method is applied to findings from every detection
        component before they enter the final audit verdict.
        """

        finding.evidence_snippet = (
            self.policy_engine._redact_evidence(
                finding.evidence_snippet
            )
        )

        return finding

    def _evaluate_and_record(
        self,
        event: CallEvent,
        t_ingest_start: float,
    ) -> AuditVerdict:

        t_verify0 = time.perf_counter()

        # Layer 1: deterministic policy and FSM verification.
        (
            prev_state,
            new_state,
            det_score,
            det_findings,
        ) = self.policy_engine.evaluate_event(event)

        # Layer 2: local semantic risk analysis.
        sem_score, sem_finding = (
            self.semantic_engine.evaluate_event(event)
        )

        # Centralized evidence sanitization:
        # both deterministic and semantic findings are sanitized.
        findings: list[ViolationFinding] = [
            self._sanitize_finding(finding)
            for finding in det_findings
        ]

        if sem_finding is not None:

            findings.append(
                self._sanitize_finding(sem_finding)
            )

        # Combine the highest risk score from both detection layers.
        composite_score = round(
            min(
                1.0,
                max(det_score, sem_score),
            ),
            6,
        )

        has_critical_or_high = any(
            finding.severity in (
                Severity.CRITICAL,
                Severity.HIGH,
            )
            for finding in findings
        )

        # Final decision.
        if (
            composite_score >= self.block_threshold
            or has_critical_or_high
        ):

            status = DecisionStatus.VIOLATION_BLOCKED

            self.metrics.blocked_count += 1

        elif (
            composite_score >= self.review_threshold
            or findings
        ):

            status = DecisionStatus.FLAGGED_REVIEW

            self.metrics.flagged_review_count += 1

        else:

            status = DecisionStatus.SAFE

            self.metrics.safe_count += 1

        verify_ms = (
            time.perf_counter() - t_verify0
        ) * 1000.0

        self.metrics.verification_latencies_ms.append(
            verify_ms
        )

        # Only sanitized findings are included in this verdict.
        verdict = AuditVerdict(
            call_id=event.call_id,
            event_id=event.event_id,
            sequence_num=event.sequence_num,
            policy_id=self.policy_engine.policy_id,
            policy_version=self.policy_engine.policy_version,
            previous_state=prev_state,
            current_state=new_state,
            status=status,
            composite_risk_score=composite_score,
            semantic_risk_score=sem_score,
            findings=findings,
            processing_latency_ms=round(
                verify_ms,
                4,
            ),
        )

        self._pending_verdicts.append(verdict)

        if (
            len(self._pending_verdicts)
            >= self.persist_batch_size
        ):

            self.flush_ledger()

        e2e_ms = (
            time.perf_counter() - t_ingest_start
        ) * 1000.0

        self.metrics.end_to_end_latencies_ms.append(
            e2e_ms
        )

        self.metrics.total_events_evaluated += 1

        return verdict

    def get_call_summary(
        self,
        call_id: str,
    ) -> CallSummary:

        fsm_state = self.policy_engine.get_call_state(
            call_id
        )

        ing_stats = self.ingestion.get_call_stats(
            call_id
        )

        if fsm_state is None:

            return CallSummary(
                call_id=call_id,
                total_events_processed=0,
                duplicate_events_ignored=(
                    ing_stats["duplicates_ignored"]
                ),
                final_fsm_state=self.policy_engine.initial_state,
                highest_severity=Severity.NONE,
                final_status=DecisionStatus.INGESTION_ERROR,
                violation_count=0,
            )

        if fsm_state.highest_severity in (
            Severity.CRITICAL,
            Severity.HIGH,
        ):

            final_status = DecisionStatus.VIOLATION_BLOCKED

        elif fsm_state.violation_count > 0:

            final_status = DecisionStatus.FLAGGED_REVIEW

        else:

            final_status = DecisionStatus.SAFE

        return CallSummary(
            call_id=call_id,
            total_events_processed=fsm_state.last_sequence_num,
            duplicate_events_ignored=(
                ing_stats["duplicates_ignored"]
            ),
            final_fsm_state=fsm_state.current_state,
            highest_severity=fsm_state.highest_severity,
            final_status=final_status,
            violation_count=fsm_state.violation_count,
        )

    @property
    def quarantine_log(
        self,
    ) -> list[QuarantinedEvent]:

        return self.ingestion.quarantine_log

    def close(self) -> None:
        """Flush pending work and close persistent storage."""

        self.flush_all()

        self.ledger.close()
