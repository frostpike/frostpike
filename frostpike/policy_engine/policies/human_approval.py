"""
HumanApprovalPolicy — Pauses agent execution for human sign-off.

For high-risk or irreversible actions, a human must explicitly
approve before the agent proceeds.

Classic use cases:
    - Sending emails to >N recipients
    - Deleting files / database records
    - Modifying production systems
    - Transferring funds or making purchases
    - Publishing content publicly
    - Any action above a configured risk threshold
"""

from __future__ import annotations

import re
from typing import Callable, List, Optional, Set

from frostpike.policy_engine.context import EvaluationPhase, PolicyContext
from frostpike.policy_engine.decision import PolicyAction, PolicyMatch
from frostpike.policy_engine.policies.base import BasePolicy


# ── High-risk action keywords ──────────────────────────────────

_HIGH_RISK_PATTERNS = [
    re.compile(
        r"(?i)\b(delete|drop|truncate|wipe|erase|destroy|purge)\b"
        r".{0,60}(database|table|record|file|data|user|account)",
        re.MULTILINE,
    ),
    re.compile(
        r"(?i)\b(publish|release|deploy|push to production|go live)\b",
        re.MULTILINE,
    ),
    re.compile(
        r"(?i)\b(send|email|notify).{0,30}\b(\d{2,}|all|everyone|every user)\b.{0,30}"
        r"\b(user|customer|subscriber|recipient)\b",
        re.MULTILINE,
    ),
    re.compile(
        r"(?i)\b(transfer|wire|send|pay).{0,40}\$?\d+[,\d]*(?:\.\d{2})?\b",
        re.MULTILINE,
    ),
    re.compile(
        r"(?i)\b(modify|update|change|alter).{0,40}"
        r"\b(production|prod|live|main|master)\b",
        re.MULTILINE,
    ),
]

# Tools that always require human approval
_HIGH_RISK_TOOLS = {
    "deletefiletool", "dropdatabasetool", "sendmailtool",
    "sendemailtool", "deploymenttool", "paymenttool",
    "wiretransfertool", "publishtool",
}


class HumanApprovalPolicy(BasePolicy):
    """
    Requires explicit human approval for high-risk agent actions.

    When triggered, the agent is paused and an approval request
    is sent to the configured approval handler. Execution resumes
    only after approval is granted.

    Approval handler receives the context and returns True/False.

    Example:
        async def slack_approval(context: PolicyContext) -> bool:
            return await send_slack_approval_request(
                action=context.tool_call.tool_name,
                args=context.tool_call.args,
                user=context.user.user_id,
            )

        policy = HumanApprovalPolicy(
            approval_handler=slack_approval,
            high_risk_tools={"DeleteFileTool", "DeploymentTool"},
        )
    """

    name = "HumanApprovalPolicy"
    description = "Requires human approval for high-risk actions"
    default_action = PolicyAction.HUMAN_APPROVAL
    applies_to = {
        EvaluationPhase.INPUT_RECEIVED,
        EvaluationPhase.PRE_TOOL_CALL,
    }

    def __init__(
        self,
        approval_handler: Optional[Callable[[PolicyContext], bool]] = None,
        high_risk_tools: Optional[Set[str]] = None,
        high_risk_patterns: Optional[List[re.Pattern]] = None,
        action: PolicyAction = PolicyAction.HUMAN_APPROVAL,
        severity: str = "HIGH",
        enabled: bool = True,
        auto_approve_admins: bool = False,
    ) -> None:
        super().__init__(action=action, severity=severity, enabled=enabled)
        self._approval_handler = approval_handler
        self._high_risk_tools: Set[str] = {
            t.lower() for t in (high_risk_tools or set())
        }
        self._extra_patterns = high_risk_patterns or []
        self.auto_approve_admins = auto_approve_admins

    def evaluate(self, context: PolicyContext) -> PolicyMatch:
        if not self.should_evaluate(context):
            return self._allow()

        # Auto-approve for admin users if configured
        if self.auto_approve_admins and context.user.is_admin:
            return self._allow()

        # ── Check 1: High-risk tool call ───────────────────
        if context.tool_call:
            tool_lower = context.tool_call.tool_name.lower()
            if tool_lower in _HIGH_RISK_TOOLS or tool_lower in self._high_risk_tools:
                return self._trigger(
                    reason=(
                        f"Tool '{context.tool_call.tool_name}' requires "
                        f"human approval before execution."
                    ),
                    metadata={
                        "tool_name": context.tool_call.tool_name,
                        "args": context.tool_call.args,
                    },
                )

        # ── Check 2: High-risk action in text ─────────────
        text = context.active_text
        if text:
            all_patterns = _HIGH_RISK_PATTERNS + self._extra_patterns
            for pattern in all_patterns:
                match = pattern.search(text)
                if match:
                    return self._trigger(
                        reason=(
                            f"High-risk action detected: '{match.group(0)[:80]}'. "
                            f"Human approval required."
                        ),
                        metadata={"matched_text": match.group(0)[:80]},
                    )

        return self._allow()
