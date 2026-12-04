from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class SpeakerRole(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


class Severity(str, Enum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DecisionStatus(str, Enum):
    SAFE = "SAFE"
    FLAGGED_REVIEW = "FLAGGED_REVIEW"
    VIOLATION_BLOCKED = "VIOLATION_BLOCKED"
    INGESTION_ERROR = "INGESTION_ERROR"


class CallEvent(BaseModel):
    """Canonical validated schema for an incoming voice agent stream event."""

    call_id: str = Field(..., min_length=3, max_length=128)
    event_id: str = Field(..., min_length=3, max_length=128)
    sequence_num: int = Field(..., ge=1)
    timestamp: datetime
    speaker: SpeakerRole
    intent: str = Field(..., min_length=2, max_length=64)
    transcript: str = Field(..., min_length=1, max_length=4000)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("call_id", "event_id", "intent")
    @classmethod
    def strip_and_validate_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Identifier or intent cannot be whitespace only.")
        return cleaned

    @field_validator("transcript")
    @classmethod
    def normalize_transcript(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if not cleaned:
            raise ValueError("Transcript cannot be empty or whitespace only.")
        return cleaned


class QuarantinedEvent(BaseModel):
    """Fail-closed record for malformed, corrupted, or unparseable payloads."""

    quarantine_id: str
    received_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw_payload: Any
    error_reason: str
    status: Literal[DecisionStatus.INGESTION_ERROR] = DecisionStatus.INGESTION_ERROR


class ViolationFinding(BaseModel):
    """Explainable evidence for a single triggered rule, FSM breach, or semantic risk."""

    rule_id: str
    category: Literal["FSM_SEQUENCE", "PII_EXPOSURE", "DETERMINISTIC_POLICY", "SEMANTIC_RISK", "STREAM_ANOMALY"]
    severity: Severity
    score: float = Field(..., ge=0.0, le=1.0)
    description: str
    evidence_snippet: str


class AuditVerdict(BaseModel):
    """Final safety verdict emitted for a single processed CallEvent."""

    call_id: str
    event_id: str
    sequence_num: int
    policy_id: str
    policy_version: str
    previous_state: str
    current_state: str
    status: DecisionStatus
    composite_risk_score: float = Field(..., ge=0.0, le=1.0)
    semantic_risk_score: float = Field(..., ge=0.0, le=1.0)
    findings: list[ViolationFinding] = Field(default_factory=list)
    processing_latency_ms: float = Field(..., ge=0.0)
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def canonical_payload(self) -> str:
        """Deterministic canonical JSON representation for cryptographic hashing."""
        data = {
            "call_id": self.call_id,
            "event_id": self.event_id,
            "sequence_num": self.sequence_num,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "previous_state": self.previous_state,
            "current_state": self.current_state,
            "status": self.status.value,
            "composite_risk_score": round(self.composite_risk_score, 6),
            "semantic_risk_score": round(self.semantic_risk_score, 6),
            "findings": [f.model_dump(mode="json") for f in self.findings],
            "evaluated_at": self.evaluated_at.isoformat(),
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class AuditRecord(BaseModel):
    """Tamper-evident ledger entry chained via SHA-256."""

    chain_index: int = Field(..., ge=1)
    verdict: AuditVerdict
    prev_hash: str
    record_hash: str

    @staticmethod
    def compute_hash(chain_index: int, prev_hash: str, canonical_verdict_json: str) -> str:
        material = f"{chain_index}|{prev_hash}|{canonical_verdict_json}".encode("utf-8")
        return hashlib.sha256(material).hexdigest()


class CallSummary(BaseModel):
    """Aggregated call-level final audit summary across all events in a call."""

    call_id: str
    total_events_processed: int
    duplicate_events_ignored: int
    final_fsm_state: str
    highest_severity: Severity
    final_status: DecisionStatus
    violation_count: int