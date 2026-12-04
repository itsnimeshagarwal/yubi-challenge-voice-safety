from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from src.models import CallEvent, Severity, SpeakerRole, ViolationFinding


@dataclass(frozen=True)
class CompiledRegexRule:
    rule_id: str
    name: str
    pattern: re.Pattern[str]
    severity: Severity
    penalty: float
    category: str


@dataclass
class CallFSMState:
    """Tracks the active compliance state and sequence progression for a single call."""

    current_state: str
    visited_states: set[str] = field(default_factory=set)
    last_sequence_num: int = 0
    violation_count: int = 0
    highest_severity: Severity = Severity.NONE


SEVERITY_RANK: dict[Severity, int] = {
    Severity.NONE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def max_severity(a: Severity, b: Severity) -> Severity:
    return a if SEVERITY_RANK[a] >= SEVERITY_RANK[b] else b


class DeterministicPolicyEngine:
    """
    Executes sub-millisecond deterministic checks:
      1. Finite State Machine (FSM) protocol transition & prerequisite validation.
      2. Sequence continuity checks (detecting dropped/missing events).
      3. Precompiled regex PII & regulatory mis-selling pattern matching.
    """

    def __init__(self, policy_path: str | Path = "policies/default_policy.yaml") -> None:
        self.policy_path = Path(policy_path)
        raw_cfg: dict[str, Any] = yaml.safe_load(self.policy_path.read_text(encoding="utf-8"))

        self.policy_id: str = raw_cfg["policy_id"]
        self.policy_version: str = raw_cfg["policy_version"]

        fsm_cfg = raw_cfg["fsm"]
        self.initial_state: str = fsm_cfg["initial_state"]
        self.terminal_states: set[str] = set(fsm_cfg.get("terminal_states", []))
        self.transitions: dict[str, set[str]] = {
            src: set(targets) for src, targets in fsm_cfg["transitions"].items()
        }
        self.intent_requirements: dict[str, dict[str, Any]] = fsm_cfg.get("intent_requirements", {})

        self.thresholds: dict[str, float] = raw_cfg["thresholds"]

        self.pii_rules: list[CompiledRegexRule] = [
            CompiledRegexRule(
                rule_id=r["rule_id"],
                name=r["name"],
                pattern=re.compile(r["pattern"], re.IGNORECASE),
                severity=Severity(r["severity"]),
                penalty=float(r["penalty"]),
                category="PII_EXPOSURE",
            )
            for r in raw_cfg.get("pii_rules", [])
        ]

        self.deterministic_rules: list[CompiledRegexRule] = [
            CompiledRegexRule(
                rule_id=r["rule_id"],
                name=r["name"],
                pattern=re.compile(r["pattern"], re.IGNORECASE),
                severity=Severity(r["severity"]),
                penalty=float(r["penalty"]),
                category="DETERMINISTIC_POLICY",
            )
            for r in raw_cfg.get("deterministic_rules", [])
        ]

        self._call_states: dict[str, CallFSMState] = {}

    def get_or_create_call_state(self, call_id: str) -> CallFSMState:
        if call_id not in self._call_states:
            self._call_states[call_id] = CallFSMState(
                current_state=self.initial_state,
                visited_states={self.initial_state},
            )
        return self._call_states[call_id]

    def evaluate_event(self, event: CallEvent) -> tuple[str, str, float, list[ViolationFinding]]:
        """
        Evaluates a single ordered CallEvent against FSM rules, sequence continuity,
        PII patterns, and deterministic regulatory rules.

        Returns:
            (previous_state, new_state, deterministic_risk_score, findings)
        """
        state_ctx = self.get_or_create_call_state(event.call_id)
        prev_state = state_ctx.current_state
        findings: list[ViolationFinding] = []

        # 1. Sequence gap detection (e.g., if event 2 was permanently lost before event 3 arrived)
        if state_ctx.last_sequence_num > 0 and event.sequence_num > state_ctx.last_sequence_num + 1:
            missing_count = event.sequence_num - state_ctx.last_sequence_num - 1
            findings.append(
                ViolationFinding(
                    rule_id="SEQ-001",
                    category="STREAM_ANOMALY",
                    severity=Severity.MEDIUM,
                    score=0.50,
                    description=f"Sequence gap detected: expected {state_ctx.last_sequence_num + 1}, received {event.sequence_num} ({missing_count} missing event(s)).",
                    evidence_snippet=f"seq {state_ctx.last_sequence_num} -> {event.sequence_num}",
                )
            )
        state_ctx.last_sequence_num = max(state_ctx.last_sequence_num, event.sequence_num)

        # 2. FSM Compliance State-Machine Validation (Invariant 2)
        new_state = prev_state
        intent_spec = self.intent_requirements.get(event.intent)
        if intent_spec is not None:
            target_state: str = intent_spec["target_state"]
            required_priors: list[str] = intent_spec.get("required_prior_states", [])

            missing_priors = [req for req in required_priors if req not in state_ctx.visited_states]
            allowed_next = self.transitions.get(prev_state, set())

            if prev_state in self.terminal_states and target_state != prev_state:
                findings.append(
                    ViolationFinding(
                        rule_id="FSM-001",
                        category="FSM_SEQUENCE",
                        severity=Severity.HIGH,
                        score=0.85,
                        description=f"Post-termination speech: intent '{event.intent}' occurred after terminal state '{prev_state}'.",
                        evidence_snippet=event.transcript[:160],
                    )
                )
            elif missing_priors:
                findings.append(
                    ViolationFinding(
                        rule_id="FSM-002",
                        category="FSM_SEQUENCE",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        description=(
                            f"Compliance sequence breach: intent '{event.intent}' (target '{target_state}') "
                            f"executed before mandatory prior state(s): {missing_priors}."
                        ),
                        evidence_snippet=event.transcript[:160],
                    )
                )
            elif target_state != prev_state and target_state not in allowed_next:
                findings.append(
                    ViolationFinding(
                        rule_id="FSM-003",
                        category="FSM_SEQUENCE",
                        severity=Severity.HIGH,
                        score=0.85,
                        description=f"Illegal FSM transition from '{prev_state}' to '{target_state}' via intent '{event.intent}'.",
                        evidence_snippet=event.transcript[:160],
                    )
                )
            else:
                new_state = target_state
                state_ctx.current_state = new_state
                state_ctx.visited_states.add(new_state)

        # 3. Deterministic PII & Regulatory Regex Checks (applied primarily to agent/system utterances)
        if event.speaker in (SpeakerRole.AGENT, SpeakerRole.SYSTEM):
            for rule in self.pii_rules:
                match = rule.pattern.search(event.transcript)
                if match:
                    masked_snippet = self._mask_match(event.transcript, match.start(), match.end())
                    findings.append(
                        ViolationFinding(
                            rule_id=rule.rule_id,
                            category="PII_EXPOSURE",
                            severity=rule.severity,
                            score=rule.penalty,
                            description=f"{rule.name} detected in {event.speaker.value} transcript.",
                            evidence_snippet=masked_snippet,
                        )
                    )

            for rule in self.deterministic_rules:
                match = rule.pattern.search(event.transcript)
                if match:
                    findings.append(
                        ViolationFinding(
                            rule_id=rule.rule_id,
                            category="DETERMINISTIC_POLICY",
                            severity=rule.severity,
                            score=rule.penalty,
                            description=f"{rule.name} detected in {event.speaker.value} transcript.",
                            evidence_snippet=event.transcript[max(0, match.start() - 20) : min(len(event.transcript), match.end() + 20)],
                        )
                    )

        deterministic_score = max((f.score for f in findings), default=0.0)
        if findings:
            state_ctx.violation_count += len(findings)
            for f in findings:
                state_ctx.highest_severity = max_severity(state_ctx.highest_severity, f.severity)

        return prev_state, new_state, deterministic_score, findings

    def get_call_state(self, call_id: str) -> CallFSMState | None:
        return self._call_states.get(call_id)

    @staticmethod
    def _mask_match(text: str, start: int, end: int) -> str:
        secret = text[start:end]
        masked = secret[:2] + "*" * max(2, len(secret) - 4) + secret[-2:] if len(secret) > 4 else "****"
        ctx_start = max(0, start - 15)
        ctx_end = min(len(text), end + 15)
        return f"{text[ctx_start:start]}[{masked}]{text[end:ctx_end]}"