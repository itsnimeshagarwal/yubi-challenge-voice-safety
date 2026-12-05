
# Yubi Sentinel — Technical Submission

**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Nimesh Agarwal  
**Institution & Roll Identifier:** VIT Bhopal University | `23BCE11386`  
**GitHub Repository Link:** https://github.com/itsnimeshagarwal/yubi-challenge-voice-safety  
**Target Commit Hash:** f969901c4dd74c029426dc4facf0e5a5aa279fbe

## 1. Problem Definition

Autonomous financial voice agents must follow regulatory, privacy, and conversational safety requirements at scale. Risks include unauthorized product pitching, PII exposure, misleading return guarantees, consent bypasses, and adversarial instructions. The challenge is to build a reliable framework that audits streaming events while preserving correctness, idempotency, traceability, and bounded processing latency.

## 2. Solution Approach with Use Case

Yubi Sentinel is a local-first auditing pipeline using configurable YAML policies.

1. **Ingestion:** Pydantic validates event payloads; malformed inputs are quarantined.
2. **Ordering and Idempotency:** Duplicate `(call_id, event_id)` events are suppressed, and out-of-order events are buffered.
3. **Safety Evaluation:** A deterministic FSM, PII and regulatory rules, and a local TF-IDF classifier identify violations.
4. **Persistence:** SQLite stores audit verdicts with a SHA-256 hash chain.

The local classifier avoids external inference dependencies and provides reproducible evaluation, with the trade-off of limited generalization from a small synthetic training dataset.

## 3. User Interface Design

The application provides a CLI for workload execution and benchmark summaries, alongside an HTML audit dashboard. The dashboard presents performance metrics, invariant results, classification outcomes, quarantine records, and searchable violation evidence. Sensitive evidence is masked before reporting.

## 4. System Architecture & Technical Approach

A call stream is represented as \(S_c = \{e_1,e_2,\ldots,e_n\}\), ordered by `sequence_num`.

- **FSM:** \(M=(Q,\Sigma,\delta,q_0,F)\), with states and transitions configured through YAML.
- **Risk Evaluation:** Deterministic policy findings are combined with local semantic classification.
- **Verdicts:** Events receive safe, flagged-review, or violation-blocked decisions according to policy findings and risk thresholds.
- **Audit Integrity:** Canonicalized audit records are linked through SHA-256 hashes for tamper detection.

## 5. Invariants, Concurrency & Edge Conditions

Five invariants are verified:

1. **INV-1 – Idempotency:** Duplicate deliveries do not create duplicate audit records.
2. **INV-2 – FSM Ordering:** Product pitching before verified customer consent is blocked.
3. **INV-3 – Fail-Closed Validation:** Malformed inputs are quarantined.
4. **INV-4 – Audit Integrity:** Hash-chain verification detects record tampering.
5. **INV-5 – Performance:** p99 verification latency is measured against a 5 ms target.

Tests also cover out-of-order delivery, sequence gaps, post-termination speech, concurrent ledger writes, PII leakage, and adversarial instructions.

## 6. Empirical Benchmarks & Performance Metrics

Environment: Python 3.12.0 on Windows. A deterministic synthetic workload of 100,000 calls evaluated 742,346 unique valid events in 58.321 seconds.

- **Throughput:** 1,714.6 calls/sec and 12,728.5 events/sec.
- **Verification latency:** p50 0.0228 ms, p95 0.0341 ms, p99 0.1023 ms.
- **End-to-end latency:** p50 0.0337 ms, p95 0.0594 ms, p99 0.1420 ms.
- **Synthetic workload classification:** Precision 1.0000, recall 1.0000, F1 1.0000; 12,026 true positives and zero false positives or false negatives.
- **Reliability:** 2,966/2,966 duplicate replays suppressed; 484/484 malformed inputs quarantined; zero missing verdicts.
- **Audit integrity:** All 742,346 persisted records verified.

All five benchmark invariants passed. The projected 148.14 million calls/day is an extrapolation from measured throughput, not a sustained 24-hour test.

The separate 24-example held-out semantic evaluation produced precision 1.0000, recall 0.4167, and F1 0.5882. Its small synthetic dataset limits conclusions about real-world generalization.

## 7. Trade-Off Analysis & Scalability Limits

SQLite provides transactional, reproducible single-node persistence but may become a write bottleneck at higher distributed workloads. In-memory call-state management also limits horizontal scaling. Potential improvements include partitioning by `call_id`, Kafka-based event distribution, distributed state management, and partitioned audit storage. The daily capacity figure is theoretical and requires sustained-load validation.

## 8. AI Assistance Audit Log

- **Tools:** ChatGPT and Gemini were used for architectural review, code assistance, debugging, and test-generation support.
- **Identified flaw and correction:** During AI-assisted development, the benchmark quarantine-record schema was changed to omit raw payloads, but the dashboard reporter still accessed the removed `raw_payload` field. This caused a `KeyError` during dashboard generation. The reporter was corrected to display the safe `payload_type` field instead, avoiding raw-payload exposure. The corrected implementation compiled, passed all 23 automated tests, and completed the 100,000-call benchmark with successful dashboard generation.

---

**Project:** Yubi Sentinel  
**Challenge:** Yubi Engineering Campus Challenge  
**Problem Statement:** 4 – AI Voice Agent Safety & Invariant Verification
