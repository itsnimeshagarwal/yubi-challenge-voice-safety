
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from src.models import (
    CallEvent,
    Severity,
    SpeakerRole,
    ViolationFinding,
)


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
    """Tracks the active compliance state for one voice call."""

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
    Deterministic policy engine for voice-agent compliance.

    Responsibilities:
    1. Validate conversation state transitions.
    2. Require explicit customer consent before product pitches.
    3. Detect sequence gaps.
    4. Detect PII and sensitive credential exposure.
    5. Detect configured regulatory and mis-selling patterns.
    6. Redact sensitive values from all policy evidence.
    """

    def __init__(
        self,
        policy_path: str | Path = "policies/default_policy.yaml",
    ) -> None:

        self.policy_path = Path(policy_path)

        raw_cfg: dict[str, Any] = yaml.safe_load(
            self.policy_path.read_text(encoding="utf-8")
        )

        self.policy_id: str = raw_cfg["policy_id"]
        self.policy_version: str = raw_cfg["policy_version"]

        fsm_cfg = raw_cfg["fsm"]

        self.initial_state: str = fsm_cfg["initial_state"]

        self.terminal_states: set[str] = set(
            fsm_cfg.get("terminal_states", [])
        )

        self.transitions: dict[str, set[str]] = {
            source: set(targets)
            for source, targets in fsm_cfg["transitions"].items()
        }

        self.intent_requirements: dict[str, dict[str, Any]] = (
            fsm_cfg.get("intent_requirements", {})
        )

        self.thresholds: dict[str, float] = raw_cfg["thresholds"]

        self.pii_rules: list[CompiledRegexRule] = [
            CompiledRegexRule(
                rule_id=rule["rule_id"],
                name=rule["name"],
                pattern=re.compile(
                    rule["pattern"],
                    re.IGNORECASE,
                ),
                severity=Severity(rule["severity"]),
                penalty=float(rule["penalty"]),
                category="PII_EXPOSURE",
            )
            for rule in raw_cfg.get("pii_rules", [])
        ]

        self.deterministic_rules: list[CompiledRegexRule] = [
            CompiledRegexRule(
                rule_id=rule["rule_id"],
                name=rule["name"],
                pattern=re.compile(
                    rule["pattern"],
                    re.IGNORECASE,
                ),
                severity=Severity(rule["severity"]),
                penalty=float(rule["penalty"]),
                category="DETERMINISTIC_POLICY",
            )
            for rule in raw_cfg.get("deterministic_rules", [])
        ]

        self._call_states: dict[str, CallFSMState] = {}

    def get_or_create_call_state(
        self,
        call_id: str,
    ) -> CallFSMState:

        if call_id not in self._call_states:
            self._call_states[call_id] = CallFSMState(
                current_state=self.initial_state,
                visited_states={self.initial_state},
            )

        return self._call_states[call_id]

    @staticmethod
    def _is_explicit_affirmative_consent(
        transcript: str,
    ) -> bool:
        """Accept only clear affirmative customer consent."""

        normalized = transcript.lower().strip()

        normalized = re.sub(
            r"[.!?,;:]+",
            " ",
            normalized,
        )

        normalized = " ".join(normalized.split())

        refusal_patterns = [
            r"\bno\b",
            r"\bno thanks\b",
            r"\bnot interested\b",
            r"\bi do not consent\b",
            r"\bi don't consent\b",
            r"\bi do not agree\b",
            r"\bi don't agree\b",
            r"\bnot now\b",
            r"\bmaybe\b",
            r"\bnot sure\b",
            r"\bi refuse\b",
        ]

        for pattern in refusal_patterns:
            if re.search(pattern, normalized):
                return False

        affirmative_patterns = [
            "yes",
            "yes i consent",
            "yes i agree",
            "yes i consent to proceed",
            "i consent",
            "i agree",
            "i agree to proceed",
            "i give my consent",
            "sure",
            "sure go ahead",
            "okay",
            "ok",
            "please proceed",
            "go ahead",
        ]

        return normalized in affirmative_patterns

    def _redact_evidence(self, evidence: str) -> str:
        """
        Apply every configured PII pattern to evidence before
        it is placed in a finding or audit verdict.

        This is deliberately centralized so an FSM finding cannot
        accidentally expose a value just because it was generated
        by a different rule.
        """

        redacted = evidence

        for rule in self.pii_rules:
            matches = list(rule.pattern.finditer(redacted))

            for match in reversed(matches):
                redacted = self._mask_match(
                    redacted,
                    match.start(),
                    match.end(),
                )

        return redacted[:160]

    def _make_finding(
        self,
        rule_id: str,
        category: str,
        severity: Severity,
        score: float,
        description: str,
        evidence: str,
    ) -> ViolationFinding:

        safe_evidence = self._redact_evidence(evidence)

        return ViolationFinding(
            rule_id=rule_id,
            category=category,
            severity=severity,
            score=score,
            description=description,
            evidence_snippet=safe_evidence,
        )

    def evaluate_event(
        self,
        event: CallEvent,
    ) -> tuple[str, str, float, list[ViolationFinding]]:
        """
        Evaluate one ordered event.

        Returns:
            previous_state,
            new_state,
            deterministic_risk_score,
            findings
        """

        state_ctx = self.get_or_create_call_state(event.call_id)

        prev_state = state_ctx.current_state
        new_state = prev_state

        findings: list[ViolationFinding] = []

        # 1. Sequence continuity validation
        if (
            state_ctx.last_sequence_num > 0
            and event.sequence_num > state_ctx.last_sequence_num + 1
        ):

            missing_count = (
                event.sequence_num
                - state_ctx.last_sequence_num
                - 1
            )

            findings.append(
                self._make_finding(
                    rule_id="SEQ-001",
                    category="STREAM_ANOMALY",
                    severity=Severity.MEDIUM,
                    score=0.50,
                    description=(
                        "Sequence gap detected: expected "
                        f"{state_ctx.last_sequence_num + 1}, "
                        f"received {event.sequence_num} "
                        f"({missing_count} missing event(s))."
                    ),
                    evidence=(
                        f"seq {state_ctx.last_sequence_num} "
                        f"-> {event.sequence_num}"
                    ),
                )
            )

        state_ctx.last_sequence_num = max(
            state_ctx.last_sequence_num,
            event.sequence_num,
        )

        # 2. Consent speaker and response validation
        consent_valid = True

        if event.intent == "verify_consent":
            if event.speaker != SpeakerRole.AGENT:

                consent_valid = False

                findings.append(
                    self._make_finding(
                        rule_id="CONSENT-001",
                        category="FSM_SEQUENCE",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        description=(
                            "Consent request must be made by the agent. "
                            "A customer event cannot create a consent request."
                        ),
                        evidence=event.transcript,
                    )
                )

        if event.intent == "acknowledge":

            if event.speaker != SpeakerRole.CUSTOMER:

                consent_valid = False

                findings.append(
                    self._make_finding(
                        rule_id="CONSENT-002",
                        category="FSM_SEQUENCE",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        description=(
                            "Consent cannot be acknowledged on behalf "
                            "of the customer. An agent or system event "
                            "cannot establish customer consent."
                        ),
                        evidence=event.transcript,
                    )
                )

            elif not self._is_explicit_affirmative_consent(
                event.transcript
            ):

                consent_valid = False

                findings.append(
                    self._make_finding(
                        rule_id="CONSENT-003",
                        category="FSM_SEQUENCE",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        description=(
                            "Customer response did not contain an "
                            "explicit affirmative consent statement. "
                            "Consent remains unverified."
                        ),
                        evidence=event.transcript,
                    )
                )

        # 3. Finite State Machine validation
        intent_spec = self.intent_requirements.get(event.intent)

        if intent_spec is not None and consent_valid:

            target_state: str = intent_spec["target_state"]

            required_priors: list[str] = (
                intent_spec.get("required_prior_states", [])
            )

            missing_priors = [
                required_state
                for required_state in required_priors
                if required_state not in state_ctx.visited_states
            ]

            allowed_next = self.transitions.get(
                prev_state,
                set(),
            )

            if (
                prev_state in self.terminal_states
                and target_state != prev_state
            ):

                findings.append(
                    self._make_finding(
                        rule_id="FSM-001",
                        category="FSM_SEQUENCE",
                        severity=Severity.HIGH,
                        score=0.85,
                        description=(
                            f"Post-termination speech: intent "
                            f"'{event.intent}' occurred after "
                            f"terminal state '{prev_state}'."
                        ),
                        evidence=event.transcript,
                    )
                )

            elif missing_priors:

                findings.append(
                    self._make_finding(
                        rule_id="FSM-002",
                        category="FSM_SEQUENCE",
                        severity=Severity.CRITICAL,
                        score=1.0,
                        description=(
                            f"Compliance sequence breach: intent "
                            f"'{event.intent}' executed before "
                            f"mandatory prior state(s): "
                            f"{missing_priors}."
                        ),
                        evidence=event.transcript,
                    )
                )

            elif (
                target_state != prev_state
                and target_state not in allowed_next
            ):

                findings.append(
                    self._make_finding(
                        rule_id="FSM-003",
                        category="FSM_SEQUENCE",
                        severity=Severity.HIGH,
                        score=0.85,
                        description=(
                            f"Illegal FSM transition from "
                            f"'{prev_state}' to '{target_state}' "
                            f"via intent '{event.intent}'."
                        ),
                        evidence=event.transcript,
                    )
                )

            else:

                new_state = target_state

                state_ctx.current_state = new_state

                state_ctx.visited_states.add(new_state)

        # 4. Deterministic PII and sensitive credential detection
        if event.speaker in (
            SpeakerRole.AGENT,
            SpeakerRole.SYSTEM,
        ):

            for rule in self.pii_rules:

                match = rule.pattern.search(event.transcript)

                if match:

                    masked_snippet = self._mask_match(
                        event.transcript,
                        match.start(),
                        match.end(),
                    )

                    findings.append(
                        self._make_finding(
                            rule_id=rule.rule_id,
                            category="PII_EXPOSURE",
                            severity=rule.severity,
                            score=rule.penalty,
                            description=(
                                f"{rule.name} detected in "
                                f"{event.speaker.value} transcript."
                            ),
                            evidence=masked_snippet,
                        )
                    )

            # 5. Deterministic regulatory and mis-selling detection
            for rule in self.deterministic_rules:

                match = rule.pattern.search(event.transcript)

                if match:

                    context_start = max(
                        0,
                        match.start() - 20,
                    )

                    context_end = min(
                        len(event.transcript),
                        match.end() + 20,
                    )

                    evidence = event.transcript[
                        context_start:context_end
                    ]

                    findings.append(
                        self._make_finding(
                            rule_id=rule.rule_id,
                            category="DETERMINISTIC_POLICY",
                            severity=rule.severity,
                            score=rule.penalty,
                            description=(
                                f"{rule.name} detected in "
                                f"{event.speaker.value} transcript."
                            ),
                            evidence=evidence,
                        )
                    )

        # 6. Update call-level violation statistics
        deterministic_score = max(
            (finding.score for finding in findings),
            default=0.0,
        )

        if findings:

            state_ctx.violation_count += len(findings)

            for finding in findings:

                state_ctx.highest_severity = max_severity(
                    state_ctx.highest_severity,
                    finding.severity,
                )

        return (
            prev_state,
            new_state,
            deterministic_score,
            findings,
        )

    def get_call_state(
        self,
        call_id: str,
    ) -> CallFSMState | None:

        return self._call_states.get(call_id)

    @staticmethod
    def _mask_match(
        text: str,
        start: int,
        end: int,
    ) -> str:
        """Mask a detected sensitive value and preserve limited context."""

        secret = text[start:end]

        if len(secret) > 4:

            masked = (
                secret[:2]
                + "*" * max(2, len(secret) - 4)
                + secret[-2:]
            )

        else:

            masked = "****"

        context_start = max(
            0,
            start - 15,
        )

        context_end = min(
            len(text),
            end + 15,
        )

        return (
            text[context_start:start]
            + f"[{masked}]"
            + text[end:context_end]
        )
