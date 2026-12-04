# Yubi Sentinel — Technical Submission

**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Nimesh Agarwal  
**Institution & Roll Identifier:** VIT Bhopal University | `23BCE11386`  
**GitHub Repository Link:** https://github.com/itsnimeshagarwal/yubi-challenge-voice-safety  
**Target Commit Hash:** `1213c7713d5e2d6465e4c079eb561c9a389b2cd8`

---

## 1. Problem Definition

Autonomous voice agents operating in financial services must comply with regulatory, privacy, and conversational sequencing requirements at scale. Potential risks include unauthorized financial product recommendations, sensitive PII exposure (Aadhaar, PAN, OTPs), misleading return guarantees, and adversarial conversational instructions.

The challenge is to develop a deterministic, fault-tolerant verification framework capable of auditing streaming voice-agent events while maintaining correctness, idempotency, audit integrity, and bounded processing latency without depending on external LLM APIs during evaluation.

## 2. Solution Approach with Use Case

Yubi Sentinel is a local-first voice-agent auditing platform that processes structured call events and evaluates them against declarative policies defined in `policies/default_policy.yaml`.

1. **Fail-Closed Ingestion:** Pydantic v2 validates incoming events. Invalid payloads are quarantined and recorded as `INGESTION_ERROR`.
2. **Idempotency & Event Ordering:** Duplicate `(call_id, event_id)` events are suppressed, while out-of-order events are handled using sequence-aware buffering.
3. **Multi-Layer Safety Evaluation:** A deterministic Finite State Machine (FSM), PII detection rules, regulatory checks, and a local TF-IDF-based classifier identify potential violations.
4. **Tamper-Evident Persistence:** Audit verdicts are stored in SQLite with a SHA-256-based cryptographic hash chain.

**Trade-Off Rationale:** A lightweight local semantic classifier is preferred over external LLM APIs to provide reproducible inference, reduce network dependencies, and maintain predictable execution performance.

## 3. User Interface Design

The primary interface is a CLI providing structured execution logs and verification results. A lightweight HTML audit dashboard is planned to display compliance findings, invariant results, risk distributions, classification metrics, and searchable violation evidence with masked PII.

## 4. System Architecture & Technical Approach

A call stream is represented as \(S_c = \{e_1,e_2,\ldots,e_n\}\), ordered by `sequence_num`.

- **FSM:** Compliance is modeled as \(M=(Q,\Sigma,\delta,q_0,F)\), with configurable states and transitions loaded from YAML.
- **Risk Evaluation:** Deterministic policy findings are combined with a local semantic classifier to generate an explainable risk verdict.
- **Classification:** Events are categorized as `SAFE`, `FLAGGED_REVIEW`, or `VIOLATION_BLOCKED`, according to configured policy thresholds.
- **Cryptographic Integrity:** Each audit record is linked to its predecessor using SHA-256 over canonicalized record data, maintaining verifiable audit lineage.

## 5. Invariants, Concurrency & Edge Conditions

The implementation is designed to enforce five core invariants:

1. **INV-1 – Idempotency:** Repeated event deliveries must not create duplicate audit decisions or alerts.
2. **INV-2 – Strict FSM Ordering:** Financial product pitching before verified consent must trigger a `CRITICAL` policy violation.
3. **INV-3 – Fail-Closed Validation:** Malformed events must be quarantined rather than classified as safe.
4. **INV-4 – Tamper-Evident Lineage:** Unauthorized modifications to persisted audit records must be detectable through hash-chain verification.
5. **INV-5 – Bounded Tail Latency:** Measure and optimize p99 verification latency against the target of less than 5 ms under the defined workload.

Additional test scenarios include out-of-order events, missing sequence numbers, post-termination speech, concurrent ledger operations, duplicate deliveries, and adversarial paraphrasing.

## 6. Empirical Benchmarks & Performance Metrics

The system will be evaluated using Python 3.12 and a reproducible synthetic workload of 100,000 simulated calls.

The benchmark will report:

- **Execution:** Total wall-clock time and successfully processed calls per second.
- **Verification Latency:** Mean, p50, p95, and p99 event-processing latency.
- **Pipeline Latency:** End-to-end processing latency, including ingestion, policy evaluation, semantic analysis, and persistence.
- **Classification:** Precision, recall, F1-score, true positives, false positives, false negatives, and true negatives.
- **Reliability:** Duplicate events, quarantined events, dropped records, and invariant failures.

**Final benchmark results:** To be populated from the verified execution report before submission.

## 7. Trade-Off Analysis & Scalability Limits

SQLite provides lightweight, transactional persistence and is suitable for a reproducible single-node evaluation environment. Batching can improve write throughput but introduces a bounded persistence and recovery trade-off.

At substantially higher distributed workloads, SQLite write contention and in-memory call-state management may become bottlenecks. Potential scaling approaches include partitioning streams by `call_id`, Kafka-based event distribution, Redis-backed state management, and partitioned audit storage.

## 8. AI Assistance Audit Log (Mandatory)

- **Tools Utilized:** Gemini and ChatGPT for architectural review, code assistance, debugging, and test-generation support.
- **Identified AI Flaw & Correction:** Document an actual AI-generated implementation error encountered during development, including the affected module, how it was identified, the technical correction, and the resulting test or benchmark evidence.

**Final AI audit entry:** To be completed using the actual development and debugging history.

---

**Project:** Yubi Sentinel  
**Challenge:** Yubi Engineering Campus Challenge  
**Problem Statement:** 4 – AI Voice Agent Safety & Invariant Verification