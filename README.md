# Yubi Sentinel
### AI Voice Agent Safety & Invariant Verification Engine

**Yubi Engineering Campus Challenge | Problem Statement 4**

A high-throughput, local-first validation framework designed to continuously audit autonomous voice agents against compliance violations, personally identifiable information (PII) exposure, regulatory mis-selling, and adversarial conversational attacks.

---

## 1. Project Overview

Yubi Sentinel is an AI-assisted voice agent safety and verification platform designed to evaluate autonomous voice-agent interactions at scale.

The system combines deterministic policy enforcement, finite state-machine (FSM) verification, local semantic risk detection, event-level validation, and cryptographically verifiable audit records.

It aims to support the continuous auditing of workloads representing **100,000 daily voice-agent calls**, while maintaining correctness, traceability, reproducibility, and measurable performance.

### Key Engineering Objectives

- **Deterministic Compliance:** Enforce configurable policies and conversation-state transitions.
- **Fail-Closed Validation:** Quarantine malformed or invalid events instead of silently accepting them.
- **PII Protection:** Identify and detect sensitive information exposure.
- **Semantic Risk Detection:** Identify contextual mis-selling, coercion, and adversarial conversational patterns.
- **Tamper-Evident Auditing:** Maintain a SHA-256-based cryptographic audit trail.
- **Scalable Processing:** Support concurrent event processing and large-scale workload simulation.
- **Quantitative Verification:** Measure latency, throughput, classification performance, and invariant compliance.

---

## 2. System Architecture

The platform follows a modular, multi-stage processing architecture.

```text
              INCOMING VOICE AGENT EVENTS
                   Raw JSON Payloads
                          |
                          v
        +--------------------------------------+
        |  1. EVENT INGESTION                  |
        |--------------------------------------|
        |  Schema Validation                   |
        |  Idempotency & Deduplication         |
        |  Out-of-Order Event Handling         |
        |  Fail-Closed Quarantine              |
        +------------------+-------------------+
                           |
                           v
        +--------------------------------------+
        |  2. DETERMINISTIC POLICY ENGINE      |
        |--------------------------------------|
        |  YAML-Based Policy Configuration     |
        |  Finite State-Machine Verification   |
        |  PII & Regulatory Rule Detection     |
        |  Conversation Sequence Validation    |
        +------------------+-------------------+
                           |
                           v
        +--------------------------------------+
        |  3. LOCAL SEMANTIC RISK ENGINE       |
        |--------------------------------------|
        |  TF-IDF Feature Extraction           |
        |  Contextual Risk Classification      |
        |  Mis-selling & Coercion Detection    |
        |  Adversarial Pattern Analysis        |
        +------------------+-------------------+
                           |
                           v
        +--------------------------------------+
        |  4. INVARIANT & VERDICT ENGINE       |
        |--------------------------------------|
        |  Policy Invariant Verification       |
        |  Risk Assessment                     |
        |  Severity Classification            |
        |  Evidence-Based Verdict Generation   |
        +------------------+-------------------+
                           |
                           v
        +--------------------------------------+
        |  5. CRYPTOGRAPHIC AUDIT LEDGER       |
        |--------------------------------------|
        |  Transactional SQLite Storage        |
        |  SHA-256 Hash Chain                  |
        |  Audit Record Verification           |
        |  Tamper Detection                    |
        +------------------+-------------------+
                           |
                           v
        +--------------------------------------+
        |  6. BENCHMARKING & REPORTING         |
        |--------------------------------------|
        |  Latency & Throughput Metrics        |
        |  Precision, Recall & F1              |
        |  Invariant Test Results              |
        |  Audit Reports & Dashboard           |
        +--------------------------------------+
```

### Processing Workflow

1. Voice-agent events enter the ingestion layer as structured payloads.
2. Incoming events are validated, deduplicated, and ordered.
3. The deterministic policy engine evaluates conversation sequences and compliance rules.
4. The local semantic engine identifies contextual risks and suspicious conversational patterns.
5. The invariant engine combines findings into an explainable audit verdict.
6. The audit ledger stores decisions with cryptographic integrity verification.
7. The benchmarking and reporting layer generates quantitative evaluation results.

---

## 3. Core Engineering Invariants

The system is designed around five non-negotiable invariants.

| ID | Invariant | Expected Behaviour |
|---|---|---|
| INV-01 | Idempotent Event Processing | Duplicate events must not create duplicate audit decisions. |
| INV-02 | Strict State-Machine Ordering | Invalid conversation-state transitions must trigger policy violations. |
| INV-03 | Fail-Closed Input Validation | Malformed events must be quarantined, never silently classified as safe. |
| INV-04 | Cryptographic Audit Integrity | Unauthorized modifications to audit records must be detectable. |
| INV-05 | Bounded Tail Latency | Measure and optimize p99 verification latency under concurrent workloads. |

### Performance Target

The initial engineering target is to achieve:

- Daily workload simulation: 100,000 calls.
- Target verification latency: less than 5 ms at p99.
- Zero dropped audit records during the defined benchmark workload.
- Consistent invariant enforcement under concurrent processing.

All performance claims will be reported using actual benchmark results and documented execution parameters.

---

## 4. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.12 | Core application and processing engine |
| Pydantic | Structured data validation and domain models |
| FastAPI | API layer, where applicable |
| asyncio | Asynchronous event processing |
| Scikit-learn | Local semantic risk classification |
| TF-IDF | Text feature extraction |
| PyYAML | Declarative policy configuration |
| SQLite | Persistent audit storage |
| SHA-256 | Cryptographic audit integrity |
| pytest | Automated testing and invariant verification |
| Docker | Reproducible containerized execution |
| uv | Dependency management and locking |

External LLM API calls are not required for the core evaluation pipeline.

---

## 5. Repository Structure

```text
yubi-challenge-voice-safety/
│
├── README.md
├── SUBMISSION.md
├── Dockerfile
├── pyproject.toml
├── uv.lock
│
├── policies/
│   └── default_policy.yaml
│
├── src/
│   ├── __init__.py
│   ├── models.py
│   ├── ingestion.py
│   ├── policy_engine.py
│   ├── semantic_engine.py
│   ├── audit_ledger.py
│   ├── pipeline.py
│   ├── simulator.py
│   ├── benchmark.py
│   ├── reporter.py
│   └── main.py
│
└── tests/
    ├── __init__.py
    ├── test_invariants.py
    ├── test_edge_cases.py
    └── test_adversarial.py
```

### Module Responsibilities

| Module | Responsibility |
|---|---|
| `models.py` | Pydantic schemas and domain models |
| `ingestion.py` | Event validation, quarantine, deduplication, and ordering |
| `policy_engine.py` | Deterministic compliance rules and FSM verification |
| `semantic_engine.py` | Local semantic risk detection |
| `audit_ledger.py` | Transactional SQLite storage and SHA-256 hash chain |
| `pipeline.py` | End-to-end verification orchestration |
| `simulator.py` | Synthetic and adversarial workload generation |
| `benchmark.py` | Performance and classification metrics |
| `reporter.py` | Audit dashboard and report generation |
| `main.py` | Application entry point |

---

## 6. Testing & Verification

The testing framework focuses on correctness, reliability, and adversarial generalization.

### Invariant Testing

- Duplicate event replay and idempotency.
- Invalid state transitions.
- Fail-closed malformed input handling.
- Audit hash-chain verification.
- Concurrent ledger writes and consistency.

### Edge-Case Testing

- Missing and corrupted payload fields.
- Invalid timestamps.
- Out-of-order event delivery.
- Duplicate and missing sequence numbers.
- Concurrent events from multiple calls.
- Post-termination events.

### Adversarial Testing

- PII exposure and sensitive information leakage.
- Paraphrased mis-selling attempts.
- Coercive conversational patterns.
- Prompt injection and malicious instructions.
- Contextual policy violations.
- Previously unseen combinations of adversarial inputs.

Automated tests will be executed using `pytest`.

---

## 7. Performance Benchmarking

The benchmark framework will evaluate the system using synthetic workloads and known ground-truth labels.

| Metric | Description |
|---|---|
| p50 latency | Median event verification latency |
| p95 latency | 95th percentile verification latency |
| p99 latency | 99th percentile verification latency |
| Throughput | Successfully processed events per second |
| Precision | Proportion of flagged events that are actual violations |
| Recall | Proportion of actual violations successfully detected |
| F1-score | Harmonic mean of precision and recall |
| Dropped events | Number of events not successfully processed |
| Invariant failures | Number of violated system guarantees |

Benchmark reports will include hardware specifications, workload configuration, concurrency settings, and measurement methodology.

---

## 8. Execution

### Prerequisites

- Python 3.12
- Docker Desktop
- Git
- uv package manager

### Option 1: Docker Execution (Recommended)

Build the Docker image:

```bash
docker build -t yubi-sentinel .
```

Run the container:

```bash
docker run --rm -v "${PWD}/reports:/app/reports" yubi-sentinel
```

The containerized execution will be configured to run the verification pipeline, automated tests, workload simulation, and reporting process.

### Option 2: Local Execution

Install dependencies:

```bash
uv sync --frozen
```

Run automated tests:

```bash
uv run pytest -v
```

Execute the workload simulation:

```bash
uv run python -m src.main --calls 100000
```

---

## 9. Generated Output Artifacts

The application is designed to generate the following evaluation artifacts:

| Artifact | Description |
|---|---|
| `reports/audit_dashboard.html` | Interactive audit and monitoring dashboard |
| `reports/benchmark_metrics.json` | Quantitative performance and classification metrics |
| `reports/audit_ledger.db` | Persistent SQLite audit ledger with cryptographic verification |

These reports will provide visibility into compliance findings, risk classifications, performance measurements, and audit integrity.

---

## 10. Engineering Philosophy

Yubi Sentinel prioritizes correctness, explainability, reproducibility, and measurable engineering performance.

Rather than relying exclusively on probabilistic AI decisions, the platform combines deterministic compliance enforcement with local semantic analysis and verifiable audit records.

Every important system guarantee is intended to be supported by automated tests and empirical evidence.

**Built for reliable auditing. Designed for measurable safety. Engineered for scale.**

---

**Project:** Yubi Sentinel  
**Challenge:** Yubi Engineering Campus Challenge  
**Problem:** 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate:** Nimesh Agarwal  
**Institution:** Vellore Institute of Technology – Bhopal University