from __future__ import annotations

import argparse
import sys

from src.benchmark import run_scale_benchmark
from src.reporter import generate_html_dashboard, write_json_report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Yubi Sentinel: High-Throughput AI Voice Agent Safety & Invariant Verification Engine"
    )
    parser.add_argument(
        "--calls",
        type=int,
        default=100_000,
        help="Number of daily voice calls to simulate and audit (default: 100000)",
    )
    parser.add_argument(
        "--policy",
        type=str,
        default="policies/default_policy.yaml",
        help="Path to declarative YAML policy specification",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=250,
        help="Transactional SQLite ledger commit batch size (default: 250)",
    )
    args = parser.parse_args()

    print("=" * 78)
    print("  YUBI SENTINEL | AI Voice Agent Safety & Invariant Verification Engine")
    print("=" * 78)
    print(f"[1/3] Running {args.calls:,}-call realistic + adversarial streaming audit...")

    report = run_scale_benchmark(
        total_daily_calls=args.calls,
        policy_path=args.policy,
        db_path="reports/audit_ledger.db",
        persist_batch_size=args.batch_size,
    )

    json_path = write_json_report(report, "reports/benchmark_metrics.json")
    html_path = generate_html_dashboard(report, "reports/audit_dashboard.html")

    w = report.workload
    t = report.throughput
    v_lat = report.latency_ms["verification_engine"]
    e2e_lat = report.latency_ms["end_to_end_pipeline"]
    cls = report.classification_metrics

    print(f"[2/3] Simulation complete in {t['total_wall_time_sec']}s:")
    print(f"      - Calls Audited        : {w['simulated_calls']:,} ({t['calls_per_sec']:,.0f} calls/sec)")
    print(f"      - Events Evaluated     : {w['unique_events_evaluated']:,} ({t['events_per_sec']:,.0f} events/sec)")
    print(f"      - 24h Capacity         : {t['projected_24h_call_capacity']:,} calls/day ({t['sla_headroom_multiplier']}x SLA)")
    print(f"      - Verification Latency : p50={v_lat['p50']:.4f} ms | p95={v_lat['p95']:.4f} ms | p99={v_lat['p99']:.4f} ms")
    print(f"      - End-to-End Latency   : p50={e2e_lat['p50']:.4f} ms | p95={e2e_lat['p95']:.4f} ms | p99={e2e_lat['p99']:.4f} ms")
    print(f"      - Detection Accuracy   : Precision={cls['precision']:.4f} | Recall={cls['recall']:.4f} | F1={cls['f1_score']:.4f}")
    print(f"      - Dispositions         : SAFE={w['safe_events']:,} | BLOCKED={w['blocked_violation_events']:,} | FLAGGED={w['flagged_review_events']:,} | QUARANTINED={w['malformed_quarantined']:,} | DUPS_IGNORED={w['duplicates_suppressed']:,}")
    print("\n[3/3] System Invariant Verification Results:")

    all_passed = True
    for inv in report.invariant_checks:
        mark = "PASS" if inv["passed"] else "FAIL"
        all_passed = all_passed and bool(inv["passed"])
        print(f"      [{mark}] {inv['id']}: {inv['name']}")
        print(f"             -> {inv['detail']}")

    print("\nArtifacts generated:")
    print(f"  - JSON Metrics    : {json_path}")
    print(f"  - HTML Dashboard  : {html_path}")
    print(f"  - Audit Ledger DB : reports/audit_ledger.db")
    print("=" * 78)

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())