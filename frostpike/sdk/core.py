# ============================================================
# frostpike/sdk/core.py
# ============================================================

from typing import List, Optional, Union
from pydantic import BaseModel

class SecureAgent:
    """
    Primary interface for FrostPike. Wraps any LLM agent
    with a multi-layer security stack.
    
    Example:
        agent = SecureAgent(
            model="gpt-4",
            framework="langchain",
            policies=[NoExfiltrationPolicy(), PIIPolicy()],
            tools=[ToolPermission(tool=..., scope=...)],
            sandbox_enabled=True,
        )
        response = agent.run("summarize the latest reports")
    """
    
    def __init__(
        self,
        model: str,
        framework: str = "langchain",
        policies: List["BasePolicy"] = None,
        tools: List["ToolPermission"] = None,
        firewall: Optional["PromptFirewall"] = None,
        sandbox: Optional["SecureSandbox"] = None,
        sandbox_enabled: bool = False,
        audit_log: Optional["AuditLogger"] = None,
        on_violation: str = "block",  # "block" | "alert" | "sanitize"
        telemetry_endpoint: Optional[str] = None,
    ):
        self.model = model
        self.framework = framework
        self.policies = policies or [DefaultSecurityPolicy()]
        self.tools = tools or []
        self.firewall = firewall or PromptFirewall()
        self.sandbox = sandbox or (SecureSandbox() if sandbox_enabled else None)
        self.audit_log = audit_log or AuditLogger()
        self.on_violation = on_violation
        
        # Build the internal agent with security wrappers
        self._agent = self._build_secure_agent()
    
    def run(self, input: str, context: dict = None) -> "SecureResponse":
        """
        Execute agent with full security stack active.
        
        Returns SecureResponse with:
        - output: str
        - security_events: List[SecurityEvent]  
        - audit_id: str
        - blocked: bool
        """
        session = self.audit_log.start_session(input)
        
        try:
            # Stage 1: Firewall scan
            scanned_input = self.firewall.scan(input, session_id=session.id)
            
            # Stage 2: Policy evaluation
            decision = self.policy_engine.evaluate(
                input=scanned_input, 
                context=context,
                session=session
            )
            
            if decision.action == PolicyAction.BLOCK:
                return SecureResponse.blocked(
                    reason=decision.reason,
                    audit_id=session.id
                )
            
            # Stage 3: Execute with sandboxed tools
            result = self._agent.run(
                scanned_input,
                callbacks=[self._security_callback]
            )
            
            # Stage 4: Output filter
            filtered_result = self.output_filter.filter(result)
            
            return SecureResponse(
                output=filtered_result,
                security_events=session.events,
                audit_id=session.id,
                blocked=False,
            )
            
        except SecurityViolation as e:
            session.record_violation(e)
            raise
        finally:
            session.close()
    
    async def arun(self, input: str, context: dict = None) -> "SecureResponse":
        """Async version of run()"""
        ...


# ============================================================
# POLICY SYSTEM
# ============================================================

class BasePolicy:
    """Base class for all FrostPike policies."""
    
    name: str
    description: str
    severity: str = "HIGH"
    
    def evaluate(self, context: "PolicyContext") -> "PolicyDecision":
        raise NotImplementedError


class NoExfiltrationPolicy(BasePolicy):
    """
    Blocks any tool call that attempts to send data to 
    non-whitelisted external endpoints.
    """
    name = "no-data-exfiltration"
    
    def __init__(self, allowed_domains: List[str] = None):
        self.allowed_domains = allowed_domains or []
    
    def evaluate(self, context: "PolicyContext") -> "PolicyDecision":
        if context.event_type == "tool_call":
            if context.tool_name in NETWORK_TOOLS:
                target = context.tool_args.get("url", "")
                domain = extract_domain(target)
                if domain not in self.allowed_domains:
                    return PolicyDecision(
                        action=PolicyAction.BLOCK,
                        reason=f"Unauthorized external domain: {domain}",
                        severity="HIGH"
                    )
        return PolicyDecision(action=PolicyAction.ALLOW)


class PIIProtectionPolicy(BasePolicy):
    """
    Detects and redacts PII in tool inputs/outputs and agent responses.
    """
    name = "pii-protection"
    
    def __init__(
        self, 
        action: str = "redact",  # "redact" | "block" | "alert"
        entities: List[str] = None
    ):
        self.action = action
        self.entities = entities or [
            "EMAIL", "PHONE", "SSN", "CREDIT_CARD", 
            "DATE_OF_BIRTH", "PASSPORT", "IP_ADDRESS"
        ]
        self._detector = PIIDetector(entities=self.entities)
    
    def evaluate(self, context: "PolicyContext") -> "PolicyDecision":
        text = context.get_relevant_text()
        pii_found = self._detector.detect(text)
        
        if pii_found:
            if self.action == "block":
                return PolicyDecision(action=PolicyAction.BLOCK, pii=pii_found)
            elif self.action == "redact":
                redacted = self._detector.redact(text, pii_found)
                return PolicyDecision(
                    action=PolicyAction.SANITIZE, 
                    sanitized_content=redacted
                )
        return PolicyDecision(action=PolicyAction.ALLOW)


class RateLimitPolicy(BasePolicy):
    """
    Applies rate limits per tool, per user, or per session.
    """
    name = "rate-limit"
    
    def __init__(self, rules: List["RateRule"]):
        self.rules = rules
        self._counter = RateCounter()
    
    def evaluate(self, context: "PolicyContext") -> "PolicyDecision":
        for rule in self.rules:
            if rule.matches(context):
                count = self._counter.increment(
                    key=rule.key(context),
                    window=rule.window
                )
                if count > rule.limit:
                    return PolicyDecision(
                        action=PolicyAction.RATE_LIMIT,
                        retry_after=self._counter.reset_time(rule.key(context))
                    )
        return PolicyDecision(action=PolicyAction.ALLOW)


class HumanApprovalPolicy(BasePolicy):
    """
    Requires human approval for high-risk operations.
    """
    name = "human-approval"
    
    def __init__(
        self,
        triggers: List["ApprovalTrigger"],
        timeout_seconds: int = 30,
        approver_webhook: str = None
    ):
        self.triggers = triggers
        self.timeout_seconds = timeout_seconds
        self.approver_webhook = approver_webhook
    
    def evaluate(self, context: "PolicyContext") -> "PolicyDecision":
        for trigger in self.triggers:
            if trigger.matches(context):
                approval = self._request_approval(context)
                if not approval.granted:
                    return PolicyDecision(
                        action=PolicyAction.BLOCK,
                        reason="Human approval denied or timed out"
                    )
        return PolicyDecision(action=PolicyAction.ALLOW)


# ============================================================
# TOOL PERMISSION LAYER
# ============================================================

class PermissionScope(BaseModel):
    """Defines what a tool is allowed to do."""
    
    # Filesystem permissions
    allowed_paths: List[str] = []
    denied_paths: List[str] = ["/**"]  # Deny all by default
    max_file_size_mb: int = 10
    
    # Network permissions  
    allowed_domains: List[str] = []
    denied_domains: List[str] = ["*"]  # Deny all by default
    allowed_methods: List[str] = ["GET"]
    max_response_size_kb: int = 512
    
    # Rate limiting
    rate_limit: Optional[str] = None  # e.g., "100/hour"
    
    # Argument validation
    arg_schema: Optional[dict] = None  # JSON Schema for arg validation
    
    # Data classification
    max_data_classification: str = "INTERNAL"  # PUBLIC/INTERNAL/CONFIDENTIAL/SECRET


class ToolPermission:
    """Wraps a tool with a PermissionScope."""
    
    def __init__(self, tool, scope: PermissionScope):
        self.tool = tool
        self.scope = scope
        self._validator = ScopeValidator(scope)
    
    def __call__(self, *args, **kwargs):
        # Validate before every invocation
        self._validator.validate(self.tool.name, args, kwargs)
        result = self.tool(*args, **kwargs)
        # Validate output data classification
        self._validator.validate_output(result)
        return result


# ============================================================
# SECURE RESPONSE
# ============================================================

class SecureResponse:
    """Structured response from SecureAgent.run()"""
    
    output: str
    security_events: List["SecurityEvent"]
    audit_id: str
    blocked: bool
    block_reason: Optional[str] = None
    pii_redacted: bool = False
    policy_triggered: Optional[str] = None
    
    @classmethod
    def blocked(cls, reason: str, audit_id: str) -> "SecureResponse":
        return cls(
            output="[BLOCKED BY SECURITY POLICY]",
            blocked=True,
            block_reason=reason,
            audit_id=audit_id,
            security_events=[]
        )
