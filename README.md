# Yubi Sentinel
### AI Voice Agent Safety & Invariant Verification Engine

**Yubi Engineering Campus Challenge | Problem 4**

Yubi Sentinel is a local-first validation and auditing framework for autonomous voice-agent interactions. It combines deterministic policy enforcement, finite state-machine verification, local semantic risk classification, event validation, and a SHA-256-based audit ledger.

The project evaluates synthetic workloads representing 100,000 daily voice-agent calls and measures correctness, processing performance, and audit integrity.

---

## 1. Project Overview

### Key capabilities

- **Deterministic compliance:** YAML-configured policies, conversation-state validation, and regulatory rule detection.
- **Fail-closed ingestion:** Schema validation, duplicate suppression, event ordering, and malformed-event quarantine.
- **PII detection:** Detection and redaction of sensitive information in audit evidence.
- **Semantic risk analysis:** Local TF-IDF and Logistic Regression classification of potentially unsafe conversational content.
- **Tamper-evident auditing:** Transactional SQLite persistence and SHA-256 hash-chain verification.
- **Quantitative evaluation:** Throughput, latency percentiles, classification metrics, and invariant checks.
- **Audit reporting:** JSON benchmark results and an HTML audit dashboard.

The core pipeline does not require external LLM API calls.

## 2. System Architecture

```text
Incoming Voice-Agent Events
           |
           v
+---------------------------+
| Event Ingestion           |
| Schema Validation         |
| Deduplication & Ordering  |
| Malformed-Event Quarantine|
+-------------+-------------+
              |
              v
+---------------------------+
| Deterministic Policy      |
| YAML Policy Rules         |
| Conversation FSM          |
| PII & Compliance Checks   |
+-------------+-------------+
              |
              v
+---------------------------+
| Semantic Risk Engine      |
| TF-IDF Features           |
| Logistic Regression      |
| Risk Classification      |
+-------------+-------------+
              |
              v
+---------------------------+
| Verification Pipeline    |
| Findings & Risk Assessment|
| Audit Verdict Generation |
+-------------+-------------+
              |
              v
+---------------------------+
| Audit Ledger              |
| SQLite Persistence        |
| SHA-256 Hash Chain        |
| Integrity Verification    |
+-------------+-------------+
              |
              v
+---------------------------+
| Benchmark & Reporting     |
| Metrics and Invariants    |
| JSON Report & HTML UI     |
+---------------------------+
```

### Processing flow

1. Validate incoming event payloads and quarantine malformed inputs.
2. Suppress duplicate events and handle out-of-order event delivery.
3. Evaluate deterministic policy rules and conversation-state transitions.
4. Run local semantic classification on relevant conversational content.
5. Combine findings into an auditable verification verdict.
6. Persist audit records and verify their cryptographic integrity.
7. Generate benchmark metrics and an HTML audit dashboard.

## 3. Core Engineering Invariants

The benchmark explicitly checks five system guarantees:

| ID | Invariant | Verification |
|---|---|---|
| INV-01 | Idempotent processing | Duplicate events do not create duplicate audit decisions. |
| INV-02 | Consent and state enforcement | No-consent product-pitch events are detected. |
| INV-03 | Fail-closed validation | Malformed events are quarantined. |
| INV-04 | Audit integrity | Persisted audit records pass hash verification. |
| INV-05 | Performance target | Verification p99 and extrapolated daily capacity are measured against configured targets. |

Additional automated tests cover invalid transitions, consent refusal, sequence gaps, PII exposure, adversarial inputs, and concurrent ledger writes.

## 4. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12 | Core processing engine |
| Pydantic | Data validation and domain models |
| PyYAML | Policy configuration |
| NumPy | Numerical operations |
| Scikit-learn | Semantic classification |
| TF-IDF | Text feature extraction |
| Logistic Regression | Local risk classifier |
| SQLite | Persistent audit storage |
| SHA-256 | Audit integrity verification |
| pytest | Automated tests |
| Docker | Containerized execution |
| uv | Dependency management and lockfile |

Dependencies are managed through `pyproject.toml` and the committed `uv.lock` file.

## 5. Repository Structure

```text
yubi-challenge-voice-safety/
├── README.md
├── SUBMISSION.md
├── Dockerfile
├── pyproject.toml
├── uv.lock
├── policies/
│   └── default_policy.yaml
├── src/
│   ├── __init__.py
│   ├── models.py
│   ├── ingestion.py
│   ├── policy_engine.py
│   ├── semantic_engine.py
│   ├── semantic_evaluation.py
│   ├── audit_ledger.py
│   ├── pipeline.py
│   ├── simulator.py
│   ├── benchmark.py
│   ├── reporter.py
│   └── main.py
├── tests/
│   ├── __init__.py
│   ├── test_invariants.py
│   ├── test_edge_cases.py
│   ├── test_adversarial.py
│   └── test_semantic_evaluation.py
└── reports/
    ├── benchmark_metrics.json
    ├── semantic_holdout_metrics.json
    └── audit_dashboard.html
```

### Main module responsibilities

| Module | Responsibility |
|---|---|
| `ingestion.py` | Event validation, deduplication, ordering, and quarantine |
| `policy_engine.py` | Deterministic compliance rules and FSM verification |
| `semantic_engine.py` | Local semantic risk classification |
| `semantic_evaluation.py` | Independent held-out classifier evaluation |
| `audit_ledger.py` | SQLite audit persistence and hash-chain verification |
| `pipeline.py` | End-to-end verification orchestration |
| `simulator.py` | Synthetic workload generation |
| `benchmark.py` | Performance, classification, and invariant measurements |
| `reporter.py` | JSON and HTML audit reporting |
| `main.py` | Benchmark execution entry point |

## 6. Testing & Verification

Run the automated test suite:

```bash
uv run pytest -v
```

The tests cover:

- Duplicate event replay and idempotency.
- Conversation-state ordering and consent enforcement.
- Malformed input handling and quarantine.
- PII detection and evidence redaction.
- Audit hash-chain integrity.
- Concurrent ledger writes.
- Adversarial conversational patterns.
- Semantic holdout evaluation and training/holdout overlap checks.

The benchmark additionally checks duplicate suppression, no-consent pitch detection, malformed-event quarantine, audit integrity, and performance targets.

## 7. Empirical Performance & Semantic Evaluation

### 100,000-call synthetic benchmark

Measured in Docker using Python 3.12:

| Metric | Result |
|---|---:|
| Simulated calls | 100,000 |
| Unique valid events evaluated | 742,346 |
| Runtime | 61.491 seconds |
| Call throughput | 1,626 calls/second |
| Event throughput | 12,072 events/second |
| Verification p50 | 0.0188 ms |
| Verification p95 | 0.0355 ms |
| Verification p99 | 0.0954 ms |
| End-to-end p99 | 0.1449 ms |
| Synthetic benchmark precision | 1.000 |
| Synthetic benchmark recall | 1.000 |
| Synthetic benchmark F1 | 1.000 |

All five benchmark invariants passed. The workload included 2,966 duplicate events suppressed and 484 malformed events quarantined.

The estimated daily capacity is approximately **140.5 million calls**, calculated by extrapolating measured throughput. This is a projection, not a sustained 24-hour production measurement.

### Independent semantic holdout evaluation

The semantic classifier was evaluated separately on 24 manually curated synthetic holdout examples, with no exact normalized phrase overlap against its training examples.

| Metric | Result |
|---|---:|
| Training examples | 43 |
| Holdout examples | 24 |
| Precision | 1.000 |
| Recall | 0.4167 |
| F1-score | 0.5882 |
| Exact phrase overlap | 0 |

The limited holdout recall demonstrates that the classifier can miss unsafe examples. The dataset is small and synthetic, so these results do not establish real-world detection accuracy or production readiness.

### Reproducibility

- Benchmark metrics: `reports/benchmark_metrics.json`
- Semantic evaluation: `reports/semantic_holdout_metrics.json`
- Audit dashboard: `reports/audit_dashboard.html`

Performance depends on the execution environment and workload. The reported results are from the documented Docker run, not a production deployment.

## 8. Execution

### Prerequisites

- Python 3.12
- uv
- Docker Desktop (for containerized execution)

### Option 1: Docker

Build the image:

```bash
docker build -t yubi-sentinel .
```

Run the container:

```bash
docker run --rm -v "${PWD}/reports:/app/reports" yubi-sentinel
```

The default container command runs the automated test suite and then executes the 100,000-call benchmark.

On PowerShell, `${PWD}` resolves to the current directory.

### Option 2: Local execution

Install the exact locked dependencies:

```bash
uv sync --frozen
```

Run tests:

```bash
uv run pytest -v
```

Run the benchmark:

```bash
uv run python -m src.main --calls 100000
```

Generated reports are written to the `reports/` directory.

---

## 9. Engineering Trade-offs and Limitations

- The semantic classifier uses a small synthetic training dataset and requires broader, representative evaluation before production use.
- SQLite provides simple transactional persistence but would require partitioning or a distributed storage architecture for sustained large-scale multi-worker deployments.
- The daily capacity estimate extrapolates a finite benchmark and does not account for production traffic variability, network latency, or infrastructure failures.
- The current implementation is a validation and simulation platform, not a deployed voice-agent service.

A production-scale extension could introduce partitioned event processing, distributed queues, horizontally scaled workers, and centralized audit storage.

## 10. Engineering Philosophy

Yubi Sentinel combines deterministic policy enforcement with local semantic analysis and cryptographically verifiable audit records.

The objective is to make safety checks measurable, explainable, reproducible, and testable rather than relying exclusively on probabilistic model decisions.

**Built for reliable auditing. Designed for measurable safety. Engineered for scale.**

---

**Project:** Yubi Sentinel  
**Challenge:** Yubi Engineering Campus Challenge  
**Problem:** 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate:** Nimesh Agarwal  
**Institution:** Vellore Institute of Technology – Bhopal University