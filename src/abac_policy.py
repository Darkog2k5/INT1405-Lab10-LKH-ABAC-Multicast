"""ABAC (Attribute-Based Access Control) Policy Engine for Multicast Publishing."""

from dataclasses import dataclass
from datetime import time
from typing import Tuple


@dataclass(frozen=True)
class SubjectAttributes:
    """Attributes describing a multicast client."""
    client_id: str
    role: str


@dataclass(frozen=True)
class EnvironmentAttributes:
    """Environmental attributes at evaluation time."""
    current_time: str  # HH:MM (24-hour format)


@dataclass(frozen=True)
class PolicyDecision:
    """Result of an ABAC policy evaluation."""
    allowed: bool
    reason: str
    policy_expr: str


def _parse_hhmm(time_str: str) -> time:
    parts = time_str.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Invalid time format '{time_str}', expected HH:MM")
    hour, minute = int(parts[0]), int(parts[1])
    return time(hour=hour, minute=minute)


class ABACPolicyEngine:
    """
    Evaluates the mandatory multicast publishing policy:
        ALLOW IF Client.Role == 'Publisher' AND Time >= 08:00 AND Time <= 18:00
    """

    POLICY_EXPR = "ALLOW IF Client.Role == 'Publisher' AND Time >= 08:00 AND Time <= 18:00"

    def __init__(
        self,
        required_role: str = "Publisher",
        start_time: str = "08:00",
        end_time: str = "18:00",
    ) -> None:
        self.required_role = required_role
        self.start_time_str = start_time
        self.end_time_str = end_time
        self._start = _parse_hhmm(start_time)
        self._end = _parse_hhmm(end_time)

    def evaluate(
        self,
        subject: SubjectAttributes,
        env: EnvironmentAttributes,
    ) -> PolicyDecision:
        try:
            now = _parse_hhmm(env.current_time)
        except ValueError as exc:
            return PolicyDecision(
                allowed=False,
                reason=f"Invalid time attribute: {exc}",
                policy_expr=self.POLICY_EXPR,
            )

        role_ok = subject.role == self.required_role
        time_ok = self._start <= now <= self._end

        if role_ok and time_ok:
            return PolicyDecision(
                allowed=True,
                reason=(
                    f"Role='{subject.role}' matches '{self.required_role}' "
                    f"and Time={env.current_time} is within [{self.start_time_str}, {self.end_time_str}]"
                ),
                policy_expr=self.POLICY_EXPR,
            )

        failures = []
        if not role_ok:
            failures.append(f"Role='{subject.role}' != '{self.required_role}'")
        if not time_ok:
            failures.append(
                f"Time={env.current_time} outside [{self.start_time_str}, {self.end_time_str}]"
            )

        return PolicyDecision(
            allowed=False,
            reason="; ".join(failures),
            policy_expr=self.POLICY_EXPR,
        )

    def check_publish(self, client_id: str, role: str, current_time: str) -> Tuple[bool, str]:
        decision = self.evaluate(
            SubjectAttributes(client_id=client_id, role=role),
            EnvironmentAttributes(current_time=current_time),
        )
        return decision.allowed, decision.reason
