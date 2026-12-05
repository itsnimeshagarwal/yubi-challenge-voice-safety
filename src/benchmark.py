
from __future__ import annotations

import platform
import time
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from src.models import AuditVerdict, DecisionStatus
from src.pipeline import VoiceSafetyPipeline
from src.simulator import SyntheticCallWorkloadGenerator


@dataclass
class BenchmarkReport:
    timestamp_utc: str
    environment: dict[str, Any]
    workload: dict[str, Any]
    throughput: dict[str, Any]
    latency_ms: dict[str, dict[str, float]]
    classification_metrics: dict[str, Any]
    rule_breakdown: dict[str, int]
    ledger_summary: dict[str, Any]
    invariant_checks: list[dict[str, Any]]
    sample_violations: list[dict[str, Any]]
    sample_quarantined: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _percentiles(values: list[float]) -> dict[str, float]:
    if not values:
        return {
            "mean": 0.0,
            "p50": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "max": 0.0,
        }

    arr = np.asarray(values, dtype=np.float64)

    return {
        "mean": round(float(np.mean(arr)), 4),
        "p50": round(float(np.percentile(arr, 50)), 4),
        "p95": round(float(np.percentile(arr, 95)), 4),
        "p99": round(float(np.percentile(arr, 99)), 4),
        "max": round(float(np.max(arr)), 4),
    }


def _is_fsm_finding(verdict: AuditVerdict) -> bool:
    """Identify findings related to FSM ordering or customer consent."""

    return any(
        finding.rule_id.startswith(("FSM-", "CONSENT-"))
        for finding in verdict.findings
    )


def run_scale_benchmark(
    total_daily_calls: int = 100_000,
    policy_path: str | Path = "policies/default_policy.yaml",
    db_path: str | Path = "reports/audit_ledger.db",
    persist_batch_size: int = 500,
    seed: int = 42,
) -> BenchmarkReport:
    """
    Run a reproducible synthetic workload and measure pipeline performance,
    classification results, audit integrity, and system invariants.

    Malformed inputs are processed by the pipeline and excluded only
    from classification ground truth.
    """

    if total_daily_calls <= 0:
        raise ValueError("total_daily_calls must be greater than zero")

    if persist_batch_size <= 0:
        raise ValueError("persist_batch_size must be greater than zero")

    db_file = Path(db_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)

    if db_file.exists():
        db_file.unlink()

    pipeline = VoiceSafetyPipeline(
        policy_path=policy_path,
        db_path=db_file,
        persist_batch_size=persist_batch_size,
    )

    chunk_size = min(10_000, total_daily_calls)

    ground_truth_by_event: dict[tuple[str, str], bool] = {}
    predicted_by_event: dict[tuple[str, str], bool] = {}

    expected_fsm_events: set[tuple[str, str]] = set()
    predicted_fsm_events: set[tuple[str, str]] = set()

    rule_counter: Counter[str] = Counter()

    sample_violations: list[dict[str, Any]] = []

    total_envelopes_sent = 0
    malformed_envelopes_sent = 0
    duplicate_replays_generated = 0

    wall_t0 = time.perf_counter()

    def consume_verdicts(verdicts: list[AuditVerdict]) -> None:
        """Collect metrics and findings from evaluated pipeline verdicts."""

        for verdict in verdicts:
            key = (verdict.call_id, verdict.event_id)

            is_flagged = verdict.status in (
                DecisionStatus.VIOLATION_BLOCKED,
                DecisionStatus.FLAGGED_REVIEW,
            )

            predicted_by_event[key] = is_flagged

            if _is_fsm_finding(verdict):
                predicted_fsm_events.add(key)

            for finding in verdict.findings:
                rule_counter[finding.rule_id] += 1

            if is_flagged and len(sample_violations) < 18:
                sample_violations.append(
                    {
                        "call_id": verdict.call_id,
                        "event_id": verdict.event_id,
                        "status": verdict.status.value,
                        "risk_score": round(
                            verdict.composite_risk_score,
                            3,
                        ),
                        "state_transition": (
                            f"{verdict.previous_state} "
                            f"-> {verdict.current_state}"
                        ),
                        "rules": [
                            finding.rule_id
                            for finding in verdict.findings
                        ],
                        "summary": (
                            verdict.findings[0].description
                            if verdict.findings
                            else ""
                        ),
                        "evidence": (
                            verdict.findings[0].evidence_snippet
                            if verdict.findings
                            else ""
                        ),
                    }
                )

    try:
        # ---------------------------------------------------------
        # 1. Generate and process the complete workload.
        # ---------------------------------------------------------

        for chunk_idx, chunk_start in enumerate(
            range(0, total_daily_calls, chunk_size)
        ):
            current_chunk_size = min(
                chunk_size,
                total_daily_calls - chunk_start,
            )

            chunk_gen = SyntheticCallWorkloadGenerator(
                seed=seed + chunk_idx
            )

            envelopes = chunk_gen.generate_call_stream(
                num_calls=current_chunk_size,
                start_call_index=chunk_start + 1,
            )

            total_envelopes_sent += len(envelopes)

            for env in envelopes:
                payload = env.raw_payload

                is_malformed = (
                    env.scenario_tag == "malformed_payload"
                )

                is_duplicate_replay = (
                    env.scenario_tag == "duplicate_replay"
                )

                if is_malformed:
                    malformed_envelopes_sent += 1

                if is_duplicate_replay:
                    duplicate_replays_generated += 1

                # Only valid, original, uniquely identifiable events
                # are included in classification ground truth.
                if (
                    not is_malformed
                    and isinstance(payload, dict)
                    and payload.get("call_id")
                    and payload.get("event_id")
                    and not is_duplicate_replay
                ):
                    key = (
                        str(payload["call_id"]),
                        str(payload["event_id"]),
                    )

                    if key not in ground_truth_by_event:
                        ground_truth_by_event[key] = (
                            env.ground_truth_violation
                        )

                    if env.scenario_tag == "fsm_skip_consent":
                        expected_fsm_events.add(key)

                # IMPORTANT:
                # Every payload, including malformed inputs and
                # duplicate replays, must reach the ingestion pipeline.
                verdicts = pipeline.process_raw_event(payload)

                consume_verdicts(verdicts)

            # Drain out-of-order events after each workload chunk.
            flushed_verdicts = pipeline.flush_all()

            consume_verdicts(flushed_verdicts)

        wall_elapsed_sec = max(
            1e-6,
            time.perf_counter() - wall_t0,
        )

        # ---------------------------------------------------------
        # 2. Classification metrics.
        # ---------------------------------------------------------

        true_positives = 0
        false_positives = 0
        true_negatives = 0
        false_negatives = 0

        missing_prediction_keys: list[tuple[str, str]] = []

        for key, ground_truth_violation in ground_truth_by_event.items():

            if key not in predicted_by_event:
                missing_prediction_keys.append(key)

            # Missing verdicts are not silently treated as SAFE.
            # A missing violation verdict is counted as a false negative.
            predicted_violation = predicted_by_event.get(key, False)

            if ground_truth_violation and predicted_violation:
                true_positives += 1

            elif not ground_truth_violation and predicted_violation:
                false_positives += 1

            elif not ground_truth_violation and not predicted_violation:
                true_negatives += 1

            else:
                false_negatives += 1

        precision = (
            true_positives / (true_positives + false_positives)
            if (true_positives + false_positives) > 0
            else 1.0
        )

        recall = (
            true_positives / (true_positives + false_negatives)
            if (true_positives + false_negatives) > 0
            else 1.0
        )

        f1_score = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )

        # ---------------------------------------------------------
        # 3. Audit ledger integrity and performance metrics.
        # ---------------------------------------------------------

        chain_valid, verified_count, chain_message = (
            pipeline.ledger.verify_integrity()
        )

        persisted_count = pipeline.ledger.count_records()

        quarantined_db_count = (
            pipeline.ledger.count_quarantined()
        )

        chain_tip_index, chain_tip_hash = (
            pipeline.ledger._load_chain_tip()
        )

        verification_latency = _percentiles(
            pipeline.metrics.verification_latencies_ms
        )

        persistence_latency = _percentiles(
            pipeline.metrics.persistence_latencies_ms
        )

        end_to_end_latency = _percentiles(
            pipeline.metrics.end_to_end_latencies_ms
        )

        events_per_sec = (
            pipeline.metrics.total_events_evaluated
            / wall_elapsed_sec
        )

        calls_per_sec = (
            total_daily_calls / wall_elapsed_sec
        )

        # Mathematical extrapolation from measured throughput.
        # This is not an actual 24-hour sustained-load test.
        projected_daily_capacity = int(
            calls_per_sec * 86_400
        )

        # ---------------------------------------------------------
        # 4. Invariant verification.
        # ---------------------------------------------------------

        detected_fsm_events = (
            expected_fsm_events & predicted_fsm_events
        )

        missed_fsm_events = (
            expected_fsm_events - detected_fsm_events
        )

        # INV-1: Idempotency and unique event persistence.
        inv1_passed = (
            duplicate_replays_generated > 0
            and pipeline.metrics.duplicates_ignored
            >= duplicate_replays_generated
            and persisted_count
            == pipeline.metrics.total_events_evaluated
            and persisted_count == len(predicted_by_event)
        )

        # INV-2: Every expected no-consent pitch event must:
        # a. Produce an FSM/consent finding.
        # b. Receive a blocked or review disposition.
        inv2_passed = (
            len(expected_fsm_events) > 0
            and len(missed_fsm_events) == 0
            and all(
                key in predicted_by_event
                and predicted_by_event[key]
                for key in expected_fsm_events
            )
        )

        # INV-3: Every generated malformed payload must be quarantined.
        inv3_passed = (
            malformed_envelopes_sent > 0
            and pipeline.metrics.quarantined_count
            == malformed_envelopes_sent
            and quarantined_db_count
            == malformed_envelopes_sent
        )

        # INV-4: Every persisted audit record must pass hash verification.
        inv4_passed = (
            chain_valid
            and verified_count == persisted_count
        )

        # INV-5: Bounded verification latency and 100k daily capacity.
        inv5_passed = (
            verification_latency["p99"] < 5.0
            and projected_daily_capacity >= 100_000
        )

        invariant_checks = [
            {
                "id": "INV-1",
                "name": "Idempotent Event Processing",
                "passed": inv1_passed,
                "detail": (
                    f"Generated {duplicate_replays_generated:,} "
                    f"duplicate replays; suppressed "
                    f"{pipeline.metrics.duplicates_ignored:,}; "
                    f"persisted {persisted_count:,} records for "
                    f"{pipeline.metrics.total_events_evaluated:,} "
                    "evaluated events."
                ),
            },
            {
                "id": "INV-2",
                "name": "Strict Consent and FSM Ordering",
                "passed": inv2_passed,
                "detail": (
                    f"Detected {len(detected_fsm_events):,} of "
                    f"{len(expected_fsm_events):,} expected no-consent "
                    f"pitch events; missed {len(missed_fsm_events):,}."
                ),
            },
            {
                "id": "INV-3",
                "name": "Fail-Closed Malformed Input Handling",
                "passed": inv3_passed,
                "detail": (
                    f"Generated {malformed_envelopes_sent:,} malformed "
                    f"payloads; quarantined "
                    f"{quarantined_db_count:,} in persistent storage."
                ),
            },
            {
                "id": "INV-4",
                "name": "Tamper-Evident SHA-256 Hash Chain",
                "passed": inv4_passed,
                "detail": chain_message,
            },
            {
                "id": "INV-5",
                "name": "Bounded Tail Latency and Daily Capacity",
                "passed": inv5_passed,
                "detail": (
                    f"Verification p99="
                    f"{verification_latency['p99']:.4f} ms; "
                    f"projected capacity="
                    f"{projected_daily_capacity:,} calls/day "
                    "based on measured throughput."
                ),
            },
        ]

        # ---------------------------------------------------------
        # 5. Safe quarantine summary.
        # ---------------------------------------------------------

        sample_quarantined = [
            {
                "quarantine_id": event.quarantine_id,
                "status": event.status.value,
                "error_reason": event.error_reason,
                "payload_type": type(event.raw_payload).__name__,
            }
            for event in pipeline.quarantine_log[:10]
        ]

        # ---------------------------------------------------------
        # 6. Build final benchmark report.
        # ---------------------------------------------------------

        report = BenchmarkReport(
            timestamp_utc=datetime.now(timezone.utc).isoformat(),

            environment={
                "python_version": platform.python_version(),
                "platform": platform.platform(),
                "processor": platform.processor() or "x86_64",
                "persist_batch_size": persist_batch_size,
                "policy_id": pipeline.policy_engine.policy_id,
                "policy_version": pipeline.policy_engine.policy_version,
            },

            workload={
                "simulated_calls": total_daily_calls,
                "raw_envelopes_ingested": total_envelopes_sent,
                "unique_events_evaluated": (
                    pipeline.metrics.total_events_evaluated
                ),
                "valid_ground_truth_events": (
                    len(ground_truth_by_event)
                ),
                "events_missing_verdicts": (
                    len(missing_prediction_keys)
                ),
                "malformed_envelopes_generated": (
                    malformed_envelopes_sent
                ),
                "duplicate_replays_generated": (
                    duplicate_replays_generated
                ),
                "duplicates_suppressed": (
                    pipeline.metrics.duplicates_ignored
                ),
                "malformed_quarantined": (
                    pipeline.metrics.quarantined_count
                ),
                "safe_events": pipeline.metrics.safe_count,
                "flagged_review_events": (
                    pipeline.metrics.flagged_review_count
                ),
                "blocked_violation_events": (
                    pipeline.metrics.blocked_count
                ),
            },

            throughput={
                "total_wall_time_sec": round(
                    wall_elapsed_sec,
                    3,
                ),
                "events_per_sec": round(
                    events_per_sec,
                    1,
                ),
                "calls_per_sec": round(
                    calls_per_sec,
                    1,
                ),
                "projected_24h_call_capacity": (
                    projected_daily_capacity
                ),
                "capacity_is_extrapolated": True,
                "target_daily_sla_calls": 100_000,
                "sla_headroom_multiplier": round(
                    projected_daily_capacity / 100_000,
                    1,
                ),
            },

            latency_ms={
                "verification_engine": verification_latency,
                "ledger_persistence": persistence_latency,
                "end_to_end_pipeline": end_to_end_latency,
            },

            classification_metrics={
                "evaluation_scope": (
                    "valid unique synthetic events only"
                ),
                "true_positives": true_positives,
                "false_positives": false_positives,
                "true_negatives": true_negatives,
                "false_negatives": false_negatives,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1_score, 4),
                "missing_prediction_count": (
                    len(missing_prediction_keys)
                ),
            },

            rule_breakdown=dict(
                sorted(
                    rule_counter.items(),
                    key=lambda item: item[1],
                    reverse=True,
                )
            ),

            ledger_summary={
                "chain_tip_index": chain_tip_index,
                "chain_tip_sha256": chain_tip_hash,
                "integrity_verified": chain_valid,
                "verified_records": verified_count,
                "persisted_records": persisted_count,
            },

            invariant_checks=invariant_checks,
            sample_violations=sample_violations,
            sample_quarantined=sample_quarantined,
        )

        return report

    finally:
        pipeline.close()
