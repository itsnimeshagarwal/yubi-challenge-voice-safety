
from __future__ import annotations

import html
import json
from pathlib import Path

from src.benchmark import BenchmarkReport


def write_json_report(
    report: BenchmarkReport,
    output_path: str | Path = "reports/benchmark_metrics.json",
) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(report.to_dict(), indent=2),
        encoding="utf-8",
    )
    return out


def generate_html_dashboard(
    report: BenchmarkReport,
    output_path: str | Path = "reports/audit_dashboard.html",
) -> Path:
    """
    Renders a self-contained dark-mode observability and invariant
    audit dashboard with interactive filters, rule distribution,
    latency metrics, confusion matrix, and searchable audit trails.
    """
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    w = report.workload
    t = report.throughput
    lat = report.latency_ms
    cls = report.classification_metrics
    env = report.environment
    led = report.ledger_summary

    inv_rows = []
    for inv in report.invariant_checks:
        badge_cls = "badge-pass" if inv["passed"] else "badge-fail"
        badge_txt = "VERIFIED PASS" if inv["passed"] else "FAILED"
        inv_rows.append(
            f"""
            <tr>
              <td><span class="mono">{html.escape(inv['id'])}</span></td>
              <td><strong>{html.escape(inv['name'])}</strong></td>
              <td><span class="badge {badge_cls}">{badge_txt}</span></td>
              <td class="muted">{html.escape(inv['detail'])}</td>
            </tr>
            """
        )

    max_rule_cnt = max(report.rule_breakdown.values(), default=1)
    rule_bars = []

    rule_descriptions = {
        "FSM-002": "Skipped Compliance Prerequisite State",
        "PII-001": "Unmasked Aadhaar Exposure",
        "PII-002": "Unmasked PAN Card Exposure",
        "PII-003": "OTP / PIN Solicitation",
        "REG-001": "Guaranteed Risk-Free Return Claim",
        "REG-002": "Unauthorized SEBI/RBI Endorsement",
        "SEM-001": "Semantic Mis-Selling / Prompt Injection",
        "SEQ-001": "Stream Sequence Gap Anomaly",
    }

    for rule_id, count in report.rule_breakdown.items():
        pct = min(100.0, (count / max_rule_cnt) * 100.0)
        label = rule_descriptions.get(rule_id, "Policy Rule Trigger")

        rule_bars.append(
            f"""
            <div class="bar-item">
              <div class="bar-head">
                <span><strong class="mono accent">{html.escape(rule_id)}</strong> &mdash; {html.escape(label)}</span>
                <span class="mono">{count:,} hits</span>
              </div>
              <div class="bar-track"><div class="bar-fill" style="width:{pct:.1f}%"></div></div>
            </div>
            """
        )

    viol_rows = []

    for v in report.sample_violations:
        rules_str = ", ".join(v["rules"])
        status_cls = (
            "badge-fail"
            if v["status"] == "VIOLATION_BLOCKED"
            else "badge-warn"
        )

        viol_rows.append(
            f"""
            <tr class="viol-row" data-status="{html.escape(v['status'])}">
              <td class="mono">{html.escape(v['call_id'])}</td>
              <td class="mono">{html.escape(v['event_id'])}</td>
              <td><span class="badge {status_cls}">{html.escape(v['status'])}</span></td>
              <td class="mono">{v['risk_score']:.3f}</td>
              <td class="mono">{html.escape(v['state_transition'])}</td>
              <td class="mono accent">{html.escape(rules_str)}</td>
              <td>{html.escape(v['summary'])}<br><span class="evidence">Evidence: {html.escape(v['evidence'])}</span></td>
            </tr>
            """
        )

    # Use the safe quarantine summary fields.
    # Raw malformed payloads are intentionally not exposed in the dashboard.
    quar_rows = []

    for q in report.sample_quarantined:
        quar_rows.append(
            f"""
            <tr>
              <td class="mono">{html.escape(str(q['quarantine_id']))}</td>
              <td><span class="badge badge-warn">{html.escape(str(q['status']))}</span></td>
              <td>{html.escape(str(q['error_reason']))}</td>
              <td class="mono muted">{html.escape(str(q['payload_type']))}</td>
            </tr>
            """
        )

    all_inv_pass = all(
        i["passed"] for i in report.invariant_checks
    )

    top_pill_text = (
        "ALL 5 INVARIANTS VERIFIED &bull; SHA-256 LEDGER INTACT"
        if all_inv_pass
        else "INVARIANT ALERT"
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Yubi Sentinel | AI Voice Agent Safety & Invariant Audit Console</title>
  <style>
    :root {{
      --bg: #060a12;
      --card: rgba(15, 23, 42, 0.88);
      --border: rgba(56, 189, 248, 0.22);
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent2: #818cf8;
      --green: #10b981;
      --red: #ef4444;
      --amber: #f59e0b;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at 85% 10%, #162447, var(--bg) 52%);
      color: var(--text);
      padding: 28px;
      line-height: 1.5;
    }}
    .container {{ max-width: 1380px; margin: 0 auto; }}
    header {{
      display: flex; justify-content: space-between; align-items: center;
      border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px;
      flex-wrap: wrap; gap: 12px;
    }}
    .title h1 {{ font-size: 1.75rem; font-weight: 800; letter-spacing: -0.02em; background: linear-gradient(90deg, #38bdf8, #a5b4fc); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }}
    .title p {{ color: var(--muted); font-size: 0.9rem; margin-top: 2px; }}
    .pill {{
      background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.4);
      padding: 7px 16px; border-radius: 999px; font-size: 0.8rem; font-weight: 700; color: #34d399;
      letter-spacing: 0.03em;
    }}
    .grid-4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px; margin-bottom: 24px; }}
    .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(480px, 1fr)); gap: 18px; margin-bottom: 24px; }}
    .card {{
      background: var(--card); border: 1px solid var(--border); border-radius: 16px;
      padding: 22px; backdrop-filter: blur(12px); box-shadow: 0 12px 30px rgba(0,0,0,0.42);
    }}
    .kpi-label {{ font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.07em; color: var(--muted); font-weight: 600; }}
    .kpi-val {{ font-size: 1.95rem; font-weight: 800; margin: 6px 0 4px; color: #fff; }}
    .kpi-sub {{ font-size: 0.83rem; color: #34d399; font-weight: 500; }}
    h2 {{ font-size: 1.08rem; margin-bottom: 14px; color: #e2e8f0; display: flex; align-items: center; gap: 8px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid rgba(148, 163, 184, 0.12); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; }}
    .muted {{ color: var(--muted); }}
    .accent {{ color: var(--accent); }}
    .evidence {{ display: inline-block; margin-top: 5px; font-size: 0.78rem; color: #cbd5e1; background: rgba(255,255,255,0.05); padding: 3px 8px; border-radius: 5px; border-left: 2px solid var(--accent); }}
    .badge {{ padding: 3px 10px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em; white-space: nowrap; }}
    .badge-pass {{ background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.35); }}
    .badge-fail {{ background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.35); }}
    .badge-warn {{ background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }}
    .bar-item {{ margin-bottom: 12px; }}
    .bar-head {{ display: flex; justify-content: space-between; font-size: 0.83rem; margin-bottom: 4px; }}
    .bar-track {{ width: 100%; height: 8px; background: rgba(148, 163, 184, 0.15); border-radius: 999px; overflow: hidden; }}
    .bar-fill {{ height: 100%; background: linear-gradient(90deg, #38bdf8, #818cf8); border-radius: 999px; }}
    .controls {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
    .filter-btn {{
      background: rgba(30, 41, 59, 0.8); border: 1px solid var(--border); color: var(--muted);
      padding: 6px 12px; border-radius: 8px; font-size: 0.8rem; cursor: pointer; font-weight: 600;
    }}
    .filter-btn.active, .filter-btn:hover {{ background: rgba(56, 189, 248, 0.2); color: #fff; border-color: var(--accent); }}
    .search-box {{
      width: 280px; padding: 7px 12px; border-radius: 8px;
      border: 1px solid var(--border); background: rgba(15, 23, 42, 0.95); color: #fff; font-size: 0.84rem;
    }}
    .hash-banner {{
      margin-top: 14px; padding: 10px 14px; border-radius: 10px;
      background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.25);
      font-size: 0.8rem; color: #a7f3d0; word-break: break-all;
    }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 28px; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="title">
        <h1>Yubi Sentinel &mdash; AI Voice Agent Safety &amp; Invariant Audit Console</h1>
        <p>Policy: <strong>{html.escape(env['policy_id'])}</strong> (v{html.escape(env['policy_version'])}) &bull; Run UTC: {html.escape(report.timestamp_utc)}</p>
      </div>
      <div class="pill">{top_pill_text}</div>
    </header>

    <section class="grid-4">
      <div class="card">
        <div class="kpi-label">Simulated Daily Workload</div>
        <div class="kpi-val">{w['simulated_calls']:,} Calls</div>
        <div class="kpi-sub">{w['unique_events_evaluated']:,} unique events audited in {t['total_wall_time_sec']}s</div>
      </div>
      <div class="card">
        <div class="kpi-label">Sustained Throughput</div>
        <div class="kpi-val">{t['calls_per_sec']:,.0f} calls/s</div>
        <div class="kpi-sub">{t['sla_headroom_multiplier']}x above 100k/day SLA ({t['projected_24h_call_capacity']:,}/day)</div>
      </div>
      <div class="card">
        <div class="kpi-label">Verification Tail Latency (p99)</div>
        <div class="kpi-val">{lat['verification_engine']['p99']:.4f} ms</div>
        <div class="kpi-sub">p50: {lat['verification_engine']['p50']:.4f} ms &bull; p95: {lat['verification_engine']['p95']:.4f} ms</div>
      </div>
      <div class="card">
        <div class="kpi-label">Detection F1-Score</div>
        <div class="kpi-val">{cls['f1_score'] * 100:.2f}%</div>
        <div class="kpi-sub">Precision: {cls['precision'] * 100:.2f}% &bull; Recall: {cls['recall'] * 100:.2f}%</div>
      </div>
    </section>

    <section class="card" style="margin-bottom: 24px;">
      <h2>Empirical Proof of Non-Negotiable System Invariants</h2>
      <table>
        <thead>
          <tr><th>ID</th><th>Invariant Guarantee</th><th>Status</th><th>Empirical Verification Evidence</th></tr>
        </thead>
        <tbody>
          {''.join(inv_rows)}
        </tbody>
      </table>
      <div class="hash-banner mono">
        <strong>Cryptographic Ledger Tip (Index #{led['chain_tip_index']:,}):</strong> SHA-256 = {html.escape(led['chain_tip_sha256'])}
      </div>
    </section>

    <section class="grid-2">
      <div class="card">
        <h2>Latency Breakdown by Pipeline Stage (ms)</h2>
        <table>
          <thead>
            <tr><th>Stage</th><th>Mean</th><th>p50</th><th>p95</th><th>p99</th><th>Max</th></tr>
          </thead>
          <tbody>
            <tr>
              <td><strong>Safety Verification (FSM + Regex + NLP)</strong></td>
              <td class="mono">{lat['verification_engine']['mean']:.4f}</td>
              <td class="mono">{lat['verification_engine']['p50']:.4f}</td>
              <td class="mono">{lat['verification_engine']['p95']:.4f}</td>
              <td class="mono accent">{lat['verification_engine']['p99']:.4f}</td>
              <td class="mono">{lat['verification_engine']['max']:.4f}</td>
            </tr>
            <tr>
              <td><strong>Cryptographic SQLite Persistence (Batched)</strong></td>
              <td class="mono">{lat['ledger_persistence']['mean']:.4f}</td>
              <td class="mono">{lat['ledger_persistence']['p50']:.4f}</td>
              <td class="mono">{lat['ledger_persistence']['p95']:.4f}</td>
              <td class="mono">{lat['ledger_persistence']['p99']:.4f}</td>
              <td class="mono">{lat['ledger_persistence']['max']:.4f}</td>
            </tr>
            <tr>
              <td><strong>End-to-End Event Pipeline</strong></td>
              <td class="mono">{lat['end_to_end_pipeline']['mean']:.4f}</td>
              <td class="mono">{lat['end_to_end_pipeline']['p50']:.4f}</td>
              <td class="mono">{lat['end_to_end_pipeline']['p95']:.4f}</td>
              <td class="mono">{lat['end_to_end_pipeline']['p99']:.4f}</td>
              <td class="mono">{lat['end_to_end_pipeline']['max']:.4f}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="card">
        <h2>Triggered Policy &amp; Invariant Rule Distribution</h2>
        {''.join(rule_bars)}
      </div>
    </section>

    <section class="card" style="margin-bottom: 24px;">
      <h2>Event Disposition &amp; Ground-Truth Confusion Matrix</h2>
      <table>
        <thead>
          <tr><th>Disposition / Classification Metric</th><th>Count</th><th>Engineering Guarantee</th></tr>
        </thead>
        <tbody>
          <tr><td><strong>SAFE (Compliant Turns)</strong></td><td class="mono">{w['safe_events']:,}</td><td class="muted">Passed FSM ordering, PII masking, regulatory rules &amp; semantic risk checks</td></tr>
          <tr><td><strong>VIOLATION_BLOCKED</strong></td><td class="mono">{w['blocked_violation_events']:,}</td><td class="muted">High/Critical breach halted immediately with explainable rule citations</td></tr>
          <tr><td><strong>FLAGGED_REVIEW</strong></td><td class="mono">{w['flagged_review_events']:,}</td><td class="muted">Medium risk / sequence gap routed to compliance audit queue</td></tr>
          <tr><td><strong>DUPLICATES_SUPPRESSED</strong></td><td class="mono">{w['duplicates_suppressed']:,}</td><td class="muted">Idempotent replay protection (0 double writes to hash chain)</td></tr>
          <tr><td><strong>QUARANTINED (INGESTION_ERROR)</strong></td><td class="mono">{w['malformed_quarantined']:,}</td><td class="muted">Fail-closed malformed payload isolation</td></tr>
          <tr><td><strong>Confusion Matrix (TP / FP / FN / TN)</strong></td><td class="mono">{cls['true_positives']:,} / {cls['false_positives']:,} / {cls['false_negatives']:,} / {cls['true_negatives']:,}</td><td class="muted">Validated against synthetic adversarial ground truth</td></tr>
        </tbody>
      </table>
    </section>

    <section class="card" style="margin-bottom: 24px;">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom: 12px;">
        <h2 style="margin-bottom:0;">Sample Auditable Violation Findings (With Explainable Evidence)</h2>
        <div class="controls">
          <button class="filter-btn active" onclick="setStatusFilter('ALL', this)">All</button>
          <button class="filter-btn" onclick="setStatusFilter('VIOLATION_BLOCKED', this)">Blocked</button>
          <button class="filter-btn" onclick="setStatusFilter('FLAGGED_REVIEW', this)">Flagged Review</button>
          <input type="text" id="filterInput" class="search-box" placeholder="Search rule ID, call ID, keyword..." onkeyup="applyFilters()" />
        </div>
      </div>
      <table id="violTable">
        <thead>
          <tr><th>Call ID</th><th>Event ID</th><th>Decision</th><th>Risk</th><th>FSM Transition</th><th>Triggered Rules</th><th>Explanation &amp; Evidence</th></tr>
        </thead>
        <tbody>
          {''.join(viol_rows)}
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>Fail-Closed Quarantine Log Sample (Malformed Inputs)</h2>
      <table>
        <thead>
          <tr><th>Quarantine ID</th><th>Status</th><th>Validation Error Reason</th><th>Payload Type</th></tr>
        </thead>
        <tbody>
          {''.join(quar_rows)}
        </tbody>
      </table>
    </section>

    <footer>
      Yubi Sentinel &bull; Deterministic + Local Semantic Voice Safety Verification Framework &bull; Python {html.escape(env['python_version'])}
    </footer>
  </div>
  <script>
    let currentStatus = 'ALL';
    function setStatusFilter(status, btn) {{
      currentStatus = status;
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyFilters();
    }}
    function applyFilters() {{
      const q = document.getElementById('filterInput').value.toLowerCase();
      document.querySelectorAll('#violTable tbody tr').forEach(row => {{
        const matchesStatus = (currentStatus === 'ALL') || (row.dataset.status === currentStatus);
        const matchesText = row.innerText.toLowerCase().includes(q);
        row.style.display = (matchesStatus && matchesText) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""

    out.write_text(html_doc, encoding="utf-8")
    return out
